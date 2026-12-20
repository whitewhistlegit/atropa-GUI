"""Tests for atropa.backend.privilege — the core run/backup/log layer."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from atropa.backend import privilege
from atropa.backend.privilege import PrivilegeError


# --------------------------------------------------------------- _run/CommandResult --

def test_run_unprivileged_ok(fake_run):
    fake_run.set_response(["echo", "hi"], stdout="hi\n", returncode=0)
    result = privilege.run_unprivileged(["echo", "hi"])
    assert result.ok
    assert result.stdout == "hi\n"
    assert result.returncode == 0


def test_run_unprivileged_failure_not_ok(fake_run):
    fake_run.set_response(["false"], stdout="", stderr="boom", returncode=1)
    result = privilege.run_unprivileged(["false"])
    assert not result.ok
    assert result.stderr == "boom"


def test_run_missing_binary_raises_privilege_error(fake_run, monkeypatch):
    def raise_not_found(*a, **k):
        raise FileNotFoundError()

    monkeypatch.setattr(privilege, "_subprocess_run", raise_not_found)
    with pytest.raises(PrivilegeError, match="Command not found"):
        privilege.run_unprivileged(["nonexistent-tool"])


def test_run_timeout_raises_privilege_error(fake_run, monkeypatch):
    def raise_timeout(*a, **k):
        raise subprocess.TimeoutExpired(cmd="slow", timeout=1)

    monkeypatch.setattr(privilege, "_subprocess_run", raise_timeout)
    with pytest.raises(PrivilegeError, match="timed out"):
        privilege.run_unprivileged(["slow-tool"])


# --------------------------------------------------------------- command locale --

def test_command_env_pins_the_locale_and_drops_the_language_list(monkeypatch):
    monkeypatch.setenv("LC_ALL", "de_DE.UTF-8")
    monkeypatch.setenv("LANGUAGE", "de:en")
    monkeypatch.setenv("ATROPA_TEST_MARKER", "kept")

    env = privilege._command_env()

    assert env["LC_ALL"] == "C.UTF-8"
    assert "LANGUAGE" not in env
    assert env["ATROPA_TEST_MARKER"] == "kept"
    assert os.environ["LANGUAGE"] == "de:en"  # the app's own environment isn't touched


def test_a_command_runs_in_the_pinned_locale_whatever_the_session_says(monkeypatch):
    # A real child, not a stand-in. Under a non-English language list pacman -Ss
    # translated its "[installed]" marker and the search read every package as
    # not installed.
    monkeypatch.setenv("LANG", "de_DE.UTF-8")
    monkeypatch.setenv("LANGUAGE", "de:en")
    script = "import os; print(os.environ.get('LC_ALL'), os.environ.get('LANGUAGE'))"

    result = privilege.run_unprivileged([sys.executable, "-c", script])

    assert result.stdout.strip() == "C.UTF-8 None"


# --------------------------------------------------------------- run_privileged --

def test_run_privileged_uses_pkexec_when_available(fake_run, fake_which):
    fake_run.set_response(["pkexec"], stdout="ok", returncode=0)
    privilege.run_privileged(["systemctl", "restart", "sshd"])
    assert fake_run.last_call() == ["pkexec", "systemctl", "restart", "sshd"]


def test_run_privileged_falls_back_to_sudo_when_no_pkexec(fake_run, fake_which):
    fake_which.discard("pkexec")
    fake_which.add("sudo")
    privilege.run_privileged(["systemctl", "restart", "sshd"])
    assert fake_run.last_call() == ["sudo", "-A", "systemctl", "restart", "sshd"]


def test_run_privileged_raises_when_neither_available(fake_run, fake_which):
    fake_which.discard("pkexec")
    with pytest.raises(PrivilegeError, match="Neither pkexec nor sudo"):
        privilege.run_privileged(["systemctl", "restart", "sshd"])


def test_run_privileged_prefers_pkexec_over_sudo(fake_run, fake_which):
    fake_which.add("sudo")  # both present
    privilege.run_privileged(["whoami"])
    assert fake_run.last_call()[0] == "pkexec"


# --------------------------------------------------------------- backup_file --

def test_backup_file_returns_none_when_source_missing(privilege_paths, tmp_path):
    missing = tmp_path / "does-not-exist.conf"
    assert privilege.backup_file(str(missing)) is None


def test_backup_file_copies_content_and_writes_manifest(privilege_paths, tmp_path):
    src = tmp_path / "sshd_config"
    src.write_text("PermitRootLogin yes\n")

    backup_name = privilege.backup_file(str(src))

    assert backup_name is not None
    assert backup_name.startswith("sshd_config.")
    assert backup_name.endswith(".bak")

    backup_path = privilege_paths.backup_dir / backup_name
    assert backup_path.read_text() == "PermitRootLogin yes\n"

    manifest_lines = privilege_paths.manifest.read_text().strip().splitlines()
    assert len(manifest_lines) == 1
    entry = json.loads(manifest_lines[0])
    assert entry["original_path"] == str(src)
    assert entry["backup_file"] == backup_name


def test_backup_file_falls_back_to_privileged_read_on_permission_error(
    privilege_paths, tmp_path, monkeypatch, fake_run, fake_which
):
    src = tmp_path / "protected.conf"
    src.write_text("secret=1\n")

    def raise_permission_error(self, *a, **k):
        raise PermissionError()

    monkeypatch.setattr("pathlib.Path.read_bytes", raise_permission_error)
    fake_run.set_response(["pkexec", "cat", "--", str(src)], stdout="secret=1\n", returncode=0)

    backup_name = privilege.backup_file(str(src))
    assert backup_name is not None
    assert (privilege_paths.backup_dir / backup_name).read_text() == "secret=1\n"


def test_backups_are_owner_only(privilege_paths, tmp_path, monkeypatch, fake_run, fake_which):
    # A backup can be a root-only file read through `cat` (/etc/shadow,
    # sudoers.d); it must not land in the user's home as 0644.
    import stat

    src = tmp_path / "protected.conf"
    src.write_text("secret=1\n")
    privilege_paths.backup_dir.mkdir(mode=0o755, parents=True)  # as older versions left it

    def raise_permission_error(self, *a, **k):
        raise PermissionError()

    monkeypatch.setattr("pathlib.Path.read_bytes", raise_permission_error)
    fake_run.set_response(["pkexec", "cat", "--", str(src)], stdout="secret=1\n", returncode=0)

    backup_name = privilege.backup_file(str(src))

    assert stat.S_IMODE((privilege_paths.backup_dir / backup_name).stat().st_mode) == 0o600
    assert stat.S_IMODE(privilege_paths.backup_dir.stat().st_mode) == 0o700


def test_backup_file_read_failure_returns_none(
    privilege_paths, tmp_path, monkeypatch, fake_run, fake_which
):
    src = tmp_path / "protected.conf"
    src.write_text("secret=1\n")

    def raise_permission_error(self, *a, **k):
        raise PermissionError()

    monkeypatch.setattr("pathlib.Path.read_bytes", raise_permission_error)
    fake_run.set_response(["pkexec", "cat", "--", str(src)], stdout="", stderr="denied", returncode=1)

    assert privilege.backup_file(str(src)) is None


# --------------------------------------------------------------- restore_file --

def test_restore_file_writes_content_back(privilege_paths, tmp_path, fake_run, fake_which):
    backup = privilege_paths.backup_dir / "sshd_config.20260101_000000_000000.bak"
    privilege_paths.backup_dir.mkdir(parents=True, exist_ok=True)
    backup.write_text("PermitRootLogin no\n")

    target = "/etc/ssh/sshd_config"
    fake_run.set_response(["pkexec", "tee", target], stdout="", returncode=0)

    result = privilege.restore_file(backup.name, target)

    assert result.ok
    call = fake_run.last_call()
    assert call == ["pkexec", "tee", target]


def test_restore_file_missing_backup_raises(privilege_paths):
    with pytest.raises(PrivilegeError, match="no longer exists"):
        privilege.restore_file("nope.bak", "/etc/ssh/sshd_config")


@pytest.mark.parametrize(
    "target",
    ["/etc/sudoers", "/etc/apparmor.d/../sudoers", "/etc//ssh/sshd_config", "etc/ssh/sshd_config", "/efi/loader/x.conf"],
)
def test_restore_file_refuses_paths_atropa_does_not_back_up(privilege_paths, fake_run, target):
    # Anything running as the user can add a manifest entry - Restore must not become "write any file as root".
    privilege_paths.backup_dir.mkdir(parents=True, exist_ok=True)
    (privilege_paths.backup_dir / "planted.bak").write_text("evil ALL=(ALL) NOPASSWD: ALL\n")
    with pytest.raises(PrivilegeError, match="isn't a file Atropa backs up"):
        privilege.restore_file("planted.bak", target)
    assert fake_run.calls == []


def test_authenticate_asks_for_the_password_without_changing_anything(fake_run, fake_which):
    assert privilege.authenticate().ok
    assert fake_run.calls == [["pkexec", "true"]]


def test_authenticate_is_not_ok_when_the_prompt_is_dismissed(fake_run, fake_which):
    fake_run.set_response(["pkexec", "true"], returncode=126, stderr="Request dismissed")
    assert not privilege.authenticate().ok


def test_restore_file_refuses_a_backup_outside_the_backup_dir(privilege_paths, fake_run):
    with pytest.raises(PrivilegeError, match="isn't the name of a backup"):
        privilege.restore_file("../../.ssh/id_ed25519", "/etc/ssh/sshd_config")
    assert fake_run.calls == []


@pytest.mark.parametrize(
    "target",
    [
        "/etc/ssh/sshd_config", "/etc/fail2ban/jail.d/sshd.local", "/etc/sysctl.d/99-atropa-hardening.conf",
        "/etc/default/grub", "/etc/apparmor.d/usr.bin.firefox", "/boot/loader/loader.conf", "/etc/pacman.conf",
    ],
)
def test_restorable_accepts_what_atropa_backs_up(fake_run, fake_which, target):
    assert privilege.restorable(target)


def test_restorable_asks_bootctl_where_the_esp_is(fake_run, fake_which):
    fake_which.add("bootctl")
    fake_run.set_response(["bootctl", "--print-esp-path"], stdout="/mnt/esp\n")
    assert privilege.restorable("/mnt/esp/loader/loader.conf")
    assert not privilege.restorable("/mnt/other/loader/loader.conf")


# --------------------------------------------------------------- listing helpers --

def test_list_backups_empty_when_no_manifest(privilege_paths):
    assert privilege.list_backups() == []


def test_list_backups_most_recent_first(privilege_paths):
    privilege_paths.backup_dir.mkdir(parents=True, exist_ok=True)
    with open(privilege_paths.manifest, "w", encoding="utf-8") as f:
        f.write(json.dumps({"timestamp": "1", "original_path": "/a", "backup_file": "a.bak"}) + "\n")
        f.write(json.dumps({"timestamp": "2", "original_path": "/b", "backup_file": "b.bak"}) + "\n")

    entries = privilege.list_backups()
    assert [e["original_path"] for e in entries] == ["/b", "/a"]


def test_list_backups_skips_corrupt_lines(privilege_paths):
    privilege_paths.backup_dir.mkdir(parents=True, exist_ok=True)
    with open(privilege_paths.manifest, "w", encoding="utf-8") as f:
        f.write("not json\n")
        f.write(json.dumps({"timestamp": "1", "original_path": "/a", "backup_file": "a.bak"}) + "\n")

    entries = privilege.list_backups()
    assert len(entries) == 1


def test_get_recent_actions_empty_when_no_log(privilege_paths):
    assert privilege.get_recent_actions() == []


def test_get_recent_actions_most_recent_first_and_limited(privilege_paths):
    privilege_paths.log_path.write_text("line1\nline2\nline3\n")
    actions = privilege.get_recent_actions(limit=2)
    assert actions == ["line3", "line2"]


# --------------------------------------------------------------- action-log isolation --

def test_action_log_follows_current_log_path(privilege_paths, fake_run):
    # The handler must resolve LOG_PATH at write time - a handler bound at
    # import time ignored the redirect and wrote into the real home dir.
    privilege.run_unprivileged(["true"])
    assert "RUN: true" in privilege_paths.log_path.read_text()


def test_user_data_paths_are_isolated_without_requesting_the_fixture(tmp_path):
    # privilege_paths is autouse, so even a test that never names it can't
    # reach the real ~/.local/share/atropa.
    for path in (privilege.LOG_PATH, privilege.BACKUP_DIR, privilege.BACKUP_MANIFEST):
        assert tmp_path in path.parents


def test_importing_privilege_creates_nothing_on_disk(tmp_path):
    home = tmp_path / "fresh-home"
    home.mkdir()
    repo_root = Path(privilege.__file__).resolve().parents[2]
    subprocess.run(
        [sys.executable, "-c", "import atropa.backend.privilege"],
        env={"HOME": str(home), "PYTHONPATH": str(repo_root)},
        check=True,
    )
    assert list(home.rglob("*")) == []


# --------------------------------------------------------------- run_privileged_streaming --

class _FakeStdout:
    """Iterable stand-in for Popen.stdout that yields pre-scripted lines."""

    def __init__(self, lines: list[str]):
        self._lines = lines

    def __iter__(self):
        return iter(self._lines)

    def close(self):
        pass


class _FakeStdin:
    """Stand-in for Popen.stdin that remembers what was written even after close()."""

    def __init__(self):
        self.written = ""
        self.closed = False

    def write(self, text):
        self.written += text

    def close(self):
        self.closed = True


class _FakePopen:
    """Minimal stand-in for subprocess.Popen used by run_privileged_streaming."""

    def __init__(self, argv, stdout_lines=None, returncode=0, wait_raises=None, stdin_writable=True):
        self.args = argv
        self.pid = 4242
        self.stdout = _FakeStdout(stdout_lines or [])
        self.stderr = None  # merged into stdout, as run_*_streaming ask for
        self.stdin = _FakeStdin() if stdin_writable else None
        self._returncode = returncode
        self._wait_raises = wait_raises

    def wait(self, timeout=None):
        if self._wait_raises:
            raise self._wait_raises
        return self._returncode


def test_run_privileged_streaming_calls_on_line_for_each_line(monkeypatch, fake_which):
    calls = []
    fake_popen = _FakePopen(None, stdout_lines=["downloading 10%", "downloading 50%", "done"], returncode=0)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: fake_popen)

    result = privilege.run_privileged_streaming(["pacman", "-Syu", "--noconfirm"], on_line=calls.append)

    assert calls == ["downloading 10%", "downloading 50%", "done"]
    assert result.ok
    assert result.stdout == "downloading 10%\ndownloading 50%\ndone"
    assert result.stderr == ""


def test_run_privileged_streaming_uses_pkexec_prefix(monkeypatch, fake_which):
    captured_argv = {}

    def fake_popen_factory(argv, **kwargs):
        captured_argv["argv"] = argv
        return _FakePopen(argv, stdout_lines=[])

    monkeypatch.setattr(subprocess, "Popen", fake_popen_factory)
    privilege.run_privileged_streaming(["restorecon", "-Rv", "/home"], on_line=lambda _l: None)
    assert captured_argv["argv"] == ["pkexec", "restorecon", "-Rv", "/home"]


def test_streamed_commands_run_in_the_pinned_locale_too(monkeypatch):
    monkeypatch.setenv("LANGUAGE", "de:en")
    captured = {}

    def fake_popen_factory(argv, **kwargs):
        captured["env"] = kwargs["env"]
        return _FakePopen(argv, stdout_lines=[])

    monkeypatch.setattr(subprocess, "Popen", fake_popen_factory)
    privilege.run_unprivileged_streaming(["make", "conf", "all"], on_line=lambda _l: None)

    assert captured["env"]["LC_ALL"] == "C.UTF-8"
    assert "LANGUAGE" not in captured["env"]


def test_run_privileged_streaming_reports_nonzero_returncode(monkeypatch, fake_which):
    fake_popen = _FakePopen(None, stdout_lines=["error: something broke"], returncode=1)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: fake_popen)

    result = privilege.run_privileged_streaming(["pacman", "-Syu"], on_line=lambda _l: None)
    assert not result.ok
    assert result.returncode == 1


def test_run_privileged_streaming_missing_binary_raises(monkeypatch, fake_which):
    def raise_not_found(*a, **k):
        raise FileNotFoundError()

    monkeypatch.setattr(subprocess, "Popen", raise_not_found)
    with pytest.raises(PrivilegeError, match="Command not found"):
        privilege.run_privileged_streaming(["nonexistent-tool"], on_line=lambda _l: None)


def test_run_privileged_streaming_timeout_kills_process_and_raises(monkeypatch, fake_which):
    fake_popen = _FakePopen(None, stdout_lines=[], wait_raises=subprocess.TimeoutExpired(cmd="slow", timeout=1))
    killed = []
    fake_popen.kill = lambda: killed.append(True)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: fake_popen)

    with pytest.raises(PrivilegeError, match="timed out"):
        privilege.run_privileged_streaming(["pacman", "-Syu"], on_line=lambda _l: None, timeout=1)
    assert killed == [True]


def test_run_privileged_streaming_writes_input_text_to_stdin(monkeypatch, fake_which):
    fake_popen = _FakePopen(None, stdout_lines=[])
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: fake_popen)

    privilege.run_privileged_streaming(["some-tool"], on_line=lambda _l: None, input_text="hello\n")
    assert fake_popen.stdin.written == "hello\n"
    assert fake_popen.stdin.closed


def test_run_privileged_streaming_no_pkexec_falls_back_to_sudo(monkeypatch, fake_which):
    fake_which.discard("pkexec")
    fake_which.add("sudo")
    captured_argv = {}

    def fake_popen_factory(argv, **kwargs):
        captured_argv["argv"] = argv
        return _FakePopen(argv, stdout_lines=[])

    monkeypatch.setattr(subprocess, "Popen", fake_popen_factory)
    privilege.run_privileged_streaming(["pacman", "-Syu"], on_line=lambda _l: None)
    assert captured_argv["argv"] == ["sudo", "-A", "pacman", "-Syu"]


# --------------------------------------------------------------- run_unprivileged_streaming --

def test_run_unprivileged_streaming_calls_on_line_for_each_line(monkeypatch):
    calls = []
    fake_popen = _FakePopen(None, stdout_lines=["compiling base", "compiling modules", "done"], returncode=0)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: fake_popen)

    result = privilege.run_unprivileged_streaming(["make", "-C", "/src", "conf", "all"], on_line=calls.append)

    assert calls == ["compiling base", "compiling modules", "done"]
    assert result.ok
    assert result.stdout == "compiling base\ncompiling modules\ndone"


def test_run_unprivileged_streaming_never_uses_pkexec_prefix(monkeypatch):
    """No fake_which fixture at all - if this accidentally routed through
    _resolve_privileged_prefix(), it would raise PrivilegeError since
    pkexec/sudo aren't faked as available here."""
    captured_argv = {}

    def fake_popen_factory(argv, **kwargs):
        captured_argv["argv"] = argv
        return _FakePopen(argv, stdout_lines=[])

    monkeypatch.setattr(subprocess, "Popen", fake_popen_factory)
    privilege.run_unprivileged_streaming(["make", "-C", "/src", "all"], on_line=lambda _l: None)
    assert captured_argv["argv"] == ["make", "-C", "/src", "all"]


def test_run_unprivileged_streaming_reports_nonzero_returncode(monkeypatch):
    fake_popen = _FakePopen(None, stdout_lines=["error: module failed to compile"], returncode=1)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: fake_popen)

    result = privilege.run_unprivileged_streaming(["make", "all"], on_line=lambda _l: None)
    assert not result.ok
    assert result.returncode == 1


def test_run_unprivileged_streaming_missing_binary_raises(monkeypatch):
    def raise_not_found(*a, **k):
        raise FileNotFoundError()

    monkeypatch.setattr(subprocess, "Popen", raise_not_found)
    with pytest.raises(PrivilegeError, match="Command not found"):
        privilege.run_unprivileged_streaming(["nonexistent-tool"], on_line=lambda _l: None)


def test_run_unprivileged_streaming_timeout_kills_process_and_raises(monkeypatch):
    fake_popen = _FakePopen(None, stdout_lines=[], wait_raises=subprocess.TimeoutExpired(cmd="slow", timeout=1))
    killed = []
    fake_popen.kill = lambda: killed.append(True)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: fake_popen)

    with pytest.raises(PrivilegeError, match="timed out"):
        privilege.run_unprivileged_streaming(["make", "all"], on_line=lambda _l: None, timeout=1)
    assert killed == [True]


# --------------------------------------------------------------- timeouts that actually hold --

SLEEPER = [sys.executable, "-c", "import time; time.sleep(10)"]


def test_streaming_timeout_holds_for_a_command_that_prints_nothing():
    # The timeout used to be checked only after the output ended, so a
    # silent command ran for as long as it liked.
    import time

    start = time.monotonic()
    with pytest.raises(PrivilegeError, match="timed out after 1s"):
        privilege.run_unprivileged_streaming(SLEEPER, on_line=lambda _l: None, timeout=1)
    assert time.monotonic() - start < 5


def test_run_timeout_holds_for_a_real_command():
    import time

    start = time.monotonic()
    with pytest.raises(PrivilegeError, match="timed out after 1s"):
        privilege.run_unprivileged(SLEEPER, timeout=1)
    assert time.monotonic() - start < 5


class _RootChild:
    """A Popen whose child runs as root: we may not signal it, and it never exits."""

    def __init__(self, *_args, **_kwargs):
        self.pid = 31337
        self.stdin = self.stdout = self.stderr = None
        self.waited_without_limit = False

    def communicate(self, _input=None, timeout=None):
        raise subprocess.TimeoutExpired(cmd="pkexec", timeout=timeout)

    def kill(self):
        raise PermissionError(1, "Operation not permitted")

    def wait(self, timeout=None):
        if timeout is None:
            self.waited_without_limit = True
            raise AssertionError("would hang: waited for a root child with no limit")
        raise subprocess.TimeoutExpired(cmd="pkexec", timeout=timeout)


def test_a_root_child_that_cant_be_killed_is_reported_not_waited_for(monkeypatch, fake_which):
    # subprocess.run's own timeout handling raised PermissionError from kill()
    # and then waited for the root child forever.
    monkeypatch.setattr(subprocess, "Popen", _RootChild)
    with pytest.raises(PrivilegeError, match="couldn't be stopped.*PID 31337"):
        privilege.run_privileged(["pacman", "-Syu"], timeout=1)


def test_a_streaming_root_child_that_cant_be_killed_is_reported(monkeypatch, fake_which):
    fake_popen = _FakePopen(None, stdout_lines=[], wait_raises=subprocess.TimeoutExpired(cmd="slow", timeout=1))

    def refuse():
        raise PermissionError(1, "Operation not permitted")

    fake_popen.kill = refuse
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: fake_popen)
    with pytest.raises(PrivilegeError, match="couldn't be stopped.*PID 4242"):
        privilege.run_privileged_streaming(["pacman", "-Syu"], on_line=lambda _l: None, timeout=1)


# --------------------------------------------------------------- unreadable directories --

def _unsearchable(monkeypatch, path):
    """`path` behind a directory we can't search: Path.exists() raises (Python 3.11-3.13) and so does reading it."""
    real_exists, real_read_bytes = Path.exists, Path.read_bytes

    def exists(self, *args, **kwargs):
        if str(self) == str(path):
            raise PermissionError(13, "Permission denied", str(self))
        return real_exists(self, *args, **kwargs)

    def read_bytes(self):
        if str(self) == str(path):
            raise PermissionError(13, "Permission denied", str(self))
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "exists", exists)
    monkeypatch.setattr(Path, "read_bytes", read_bytes)


def test_path_exists_says_none_when_it_cant_tell(monkeypatch, tmp_path):
    target = tmp_path / "root-only" / "file"
    _unsearchable(monkeypatch, target)
    assert privilege.path_exists(target) is None
    assert privilege.path_exists(tmp_path) is True
    assert privilege.path_exists(tmp_path / "missing") is False


def test_backup_file_reads_through_an_unsearchable_directory_as_root(monkeypatch, fake_run, fake_which, privilege_paths):
    # This crashed with PermissionError before ever trying the privileged read.
    target = "/efi/loader/loader.conf"
    _unsearchable(monkeypatch, target)
    fake_run.set_response(["pkexec", "cat", "--", target], stdout="timeout 3\n")
    name = privilege.backup_file(target)
    assert name is not None
    assert (privilege_paths.backup_dir / name).read_text() == "timeout 3\n"


def test_list_backups_marks_what_restore_file_takes(privilege_paths, fake_run, fake_which):
    privilege_paths.backup_dir.mkdir(parents=True, exist_ok=True)
    with open(privilege_paths.manifest, "w", encoding="utf-8") as f:
        f.write(json.dumps({"timestamp": "1", "original_path": "/etc/ssh/sshd_config", "backup_file": "s.bak"}) + "\n")
        f.write(json.dumps({"timestamp": "2", "original_path": "/etc/sudoers", "backup_file": "t.bak"}) + "\n")
        f.write(json.dumps({"timestamp": "3", "original_path": "/etc/default/grub", "backup_file": "../x"}) + "\n")
        f.write(json.dumps(["not", "an", "entry"]) + "\n")
        f.write(json.dumps({"timestamp": "4", "original_path": None, "backup_file": "u.bak"}) + "\n")

    entries = privilege.list_backups()
    assert [(e["original_path"], e["restorable"]) for e in entries] == [
        ("/etc/default/grub", False), ("/etc/sudoers", False), ("/etc/ssh/sshd_config", True),
    ]


# --------------------------------------------------------- no shell anywhere --

_PACKAGE_ROOT = Path(__file__).resolve().parent.parent / "atropa"


def test_no_module_starts_a_command_through_a_shell():
    """
    The whole safety model rests on argument lists: a package name or a
    username must never be able to turn into `; rm -rf /`. Grep for
    "shell=True" would match this repo's own docstrings, so walk the AST
    instead and inspect the actual call keywords.
    """
    offenders = []
    for path in sorted(_PACKAGE_ROOT.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name in {"Popen", "run", "call", "check_call", "check_output"}:
                for keyword in node.keywords:
                    if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value:
                        offenders.append(f"{path}:{node.lineno} shell={keyword.value.value!r}")
            if (
                isinstance(func, ast.Attribute)
                and func.attr in {"system", "popen"}
                and isinstance(func.value, ast.Name)
                and func.value.id == "os"
            ):
                offenders.append(f"{path}:{node.lineno} os.{func.attr}()")
    assert offenders == [], f"shell execution found: {offenders}"


# ------------------------------------------------------- privileged helper --

def _installed_helper(tmp_path):
    path = tmp_path / "atropa-helper"
    path.write_text("#!/usr/bin/python3\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def test_the_test_environment_never_uses_a_host_installed_helper():
    # makepkg check() runs on machines where the package already installed it.
    assert privilege.helper_available() is False


def test_run_privileged_goes_through_the_helper_when_installed(tmp_path, monkeypatch, fake_run, fake_which):
    helper = _installed_helper(tmp_path)
    monkeypatch.setattr(privilege, "HELPER_PATH", helper)

    privilege.run_privileged(["systemctl", "daemon-reload"])

    assert fake_run.last_call() == ["pkexec", str(helper), "systemctl", "daemon-reload"]


def test_missing_helper_keeps_the_old_per_command_pkexec(tmp_path, monkeypatch, fake_run, fake_which):
    monkeypatch.setattr(privilege, "HELPER_PATH", tmp_path / "missing")

    privilege.run_privileged(["true"])

    assert fake_run.last_call() == ["pkexec", "true"]


def test_a_helper_this_account_cant_run_is_an_error_not_a_fallback(tmp_path, monkeypatch, fake_run, fake_which):
    """It exists, so this isn't a source checkout: a broken install or a
    policy denial. Falling back to per-command pkexec hid both."""
    helper = _installed_helper(tmp_path)
    helper.chmod(0o644)
    monkeypatch.setattr(privilege, "HELPER_PATH", helper)

    with pytest.raises(PrivilegeError, match="isn't allowed to run it"):
        privilege.run_privileged(["true"])
    assert fake_run.calls == []


def test_a_helper_that_cant_even_be_looked_at_is_an_error(tmp_path, monkeypatch, fake_run, fake_which):
    helper = _installed_helper(tmp_path)
    monkeypatch.setattr(privilege, "HELPER_PATH", helper)
    real_stat = type(helper).stat

    def denied(self, *args, **kwargs):
        if self == helper:
            raise PermissionError(13, "Permission denied")
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(type(helper), "stat", denied)
    monkeypatch.setattr(privilege, "helper_available", lambda: False)

    with pytest.raises(PrivilegeError, match="can't be read"):
        privilege.run_privileged(["true"])


def test_helper_is_used_with_the_sudo_fallback_too(tmp_path, monkeypatch, fake_run, fake_which):
    helper = _installed_helper(tmp_path)
    monkeypatch.setattr(privilege, "HELPER_PATH", helper)
    fake_which.discard("pkexec")
    fake_which.add("sudo")

    privilege.run_privileged(["systemctl", "daemon-reload"])

    assert fake_run.last_call() == ["sudo", "-A", str(helper), "systemctl", "daemon-reload"]


def test_root_equivalent_operations_go_to_the_ask_helper(tmp_path, monkeypatch, fake_run, fake_which):
    keep = _installed_helper(tmp_path)
    ask = tmp_path / "atropa-helper-ask"
    ask.write_bytes(keep.read_bytes())
    ask.chmod(0o755)
    monkeypatch.setattr(privilege, "HELPER_PATH", keep)
    monkeypatch.setattr(privilege, "ASK_HELPER_PATH", ask)

    privilege.run_privileged(["setenforce", "0"])
    privilege.run_privileged(["tee", "/etc/pacman.conf"], input_text="")
    privilege.run_privileged(["systemctl", "daemon-reload"])

    assert fake_run.calls[-3:] == [
        ["pkexec", str(ask), "setenforce", "0"],
        ["pkexec", str(ask), "tee", "/etc/pacman.conf"],
        ["pkexec", str(keep), "systemctl", "daemon-reload"],
    ]


def test_authenticate_is_never_answered_by_a_remembered_authorization(tmp_path, monkeypatch, fake_run, fake_which):
    # It unlocks controls that must not be within reach without a password.
    keep = _installed_helper(tmp_path)
    ask = tmp_path / "atropa-helper-ask"
    ask.write_bytes(keep.read_bytes())
    ask.chmod(0o755)
    monkeypatch.setattr(privilege, "HELPER_PATH", keep)
    monkeypatch.setattr(privilege, "ASK_HELPER_PATH", ask)

    privilege.authenticate()

    assert fake_run.last_call() == ["pkexec", str(ask), "true"]


def test_an_install_without_the_ask_helper_refuses_before_prompting(tmp_path, monkeypatch, fake_run, fake_which):
    monkeypatch.setattr(privilege, "HELPER_PATH", _installed_helper(tmp_path))
    monkeypatch.setattr(privilege, "ASK_HELPER_PATH", tmp_path / "missing")

    with pytest.raises(privilege.PrivilegeError, match="asks for your password every time"):
        privilege.run_privileged(["useradd", "-m", "-s", "/bin/bash", "bob"])
    assert fake_run.calls == []
