"""
atropa.backend.privilege
---------------------------
Central place for running commands that need root privileges.

Design goals:
 - Never ask the whole app to run as root. The GUI runs as a normal user.
 - Individual privileged actions go through `pkexec`, which pops a native
   polkit auth dialog (password prompt) for just that one command.
 - Every privileged call is logged (path configurable) so users can audit
   exactly what Atropa ran on their system.
 - All subprocess calls use argument lists (never shell=True) to avoid
   shell-injection issues from user-supplied strings (package names, etc).
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Callable

LOG_PATH = Path.home() / ".local" / "share" / "atropa" / "actions.log"

# Installed by install.sh / the PKGBUILD, root-owned. When it exists, every
# privileged call goes through it instead of running the tool directly, so
# pkexec picks up the annotated `auth_admin_keep` action and one password
# covers a whole operation instead of one prompt per command.
HELPER_PATH = Path("/usr/lib/atropa/atropa-helper")
# The same helper installed a second time, with a plain auth_admin action:
# root-equivalent operations (see helper.needs_fresh_auth) go through it
# and ask for the password every time.
ASK_HELPER_PATH = Path("/usr/lib/atropa/atropa-helper-ask")

# Where backups go when the helper is installed: it makes them itself, as
# root, right before it overwrites a file (see helper.backup_before_write).
# The manifest is world-readable, the copies root-only.
SYSTEM_BACKUP_DIR = Path("/var/lib/atropa/backups")
SYSTEM_BACKUP_MANIFEST = SYSTEM_BACKUP_DIR / "manifest.jsonl"

# Where backups went before that, and still go without the helper (a source
# checkout). Anything running as the user can change these, so with the
# helper installed they can be viewed but not restored.
BACKUP_DIR = Path.home() / ".local" / "share" / "atropa" / "backups"
BACKUP_MANIFEST = BACKUP_DIR / "manifest.jsonl"


class _ActionLogHandler(logging.Handler):
    """
    Appends each record to whatever LOG_PATH is *when the record is
    written*, not when this module was imported. A FileHandler opened at
    import time pinned every log line to the real ~/.local/share/atropa
    before anything could repoint LOG_PATH - which is how the test suite,
    despite redirecting LOG_PATH into a temp dir, kept writing over a
    thousand fake `pkexec cat /etc/shadow`-style entries into the
    developer's real activity log. Opening the file per record is cheap at
    this log's volume, and importing this module no longer creates
    anything on disk.
    """

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = self.format(record)
            LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception:  # noqa: BLE001 - a logging failure must never break the command being logged
            self.handleError(record)


logger = logging.getLogger("atropa.privilege")
_handler = _ActionLogHandler()
_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
logger.addHandler(_handler)
logger.setLevel(logging.INFO)


class PrivilegeError(RuntimeError):
    """Raised when a privileged command fails or pkexec is unavailable."""


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class _StillRunning(Exception):
    """A command hit its timeout and couldn't be stopped."""

    def __init__(self, pid: int):
        super().__init__(pid)
        self.pid = pid


def _stop(proc: subprocess.Popen) -> bool:
    """
    Kill proc and reap it. False if we may not signal it: a command pkexec
    started runs as root, and an unprivileged process can't kill a root
    one - Popen.kill() raises PermissionError for it.
    """
    try:
        proc.kill()
    except ProcessLookupError:
        pass  # already gone
    except PermissionError:
        return False
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        return False
    return True


def _abandon(proc: subprocess.Popen) -> None:
    """Close our ends of proc's pipes without waiting for it."""
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _command_env() -> dict[str, str]:
    """
    The environment every command is started in: the app's own, with the
    locale pinned to C.UTF-8. Atropa reads what commands print, and they
    translate it - pacman -Ss translates its "[installed]" marker, so on
    a system set to another language the package search showed everything
    as not installed. LANGUAGE goes as well: glibc ignores it under a C
    locale, but Python's gettext (ufw, firewall-cmd, semanage) goes by it
    before anything else. pkexec and sudo both hand these variables on,
    so a privileged command prints the same as an unprivileged one.
    C.UTF-8 rather than C, so the output stays UTF-8.
    """
    env = dict(os.environ)
    env["LC_ALL"] = "C.UTF-8"
    env.pop("LANGUAGE", None)
    return env


# -- password prompts in flight ------------------------------------------------
#
# A pkexec waiting for a password still has the user's real uid, so it may
# be signalled; once authenticated it sets every uid to root and execs the
# command, and can't be. Signal 0 tells the two apart - the same permission
# check the real SIGTERM faces, so the test and the action can't disagree.
# (Reading /proc/<pid>/comm instead failed for a confined staff user: the
# policy moves pkexec to policykit_pkexec_t, whose /proc entries staff_t
# can't read but may signal.) A prompt nobody answers (no polkit agent, a
# dialog behind another window) used to hang its page until the command's
# own timeout.

AUTH_TIMEOUT = 120  # seconds a password prompt may wait before it's cancelled

_prompts: dict[int, subprocess.Popen] = {}
_prompts_lock = threading.Lock()


# pkexec's own exit status for a dismissed authentication dialog: a
# cancelled prompt reports the same, so every caller's `.ok` path - its
# rollback included (sshd_config is restored when `sshd -t` isn't ok) -
# runs exactly as for a dialog the user dismissed.
CANCELLED_RETURNCODE = 126


def _waiting_for_password(proc: subprocess.Popen) -> bool:
    if proc.poll() is not None:  # first: an unreaped zombie would answer signal 0 too
        return False
    try:
        os.kill(proc.pid, 0)
    except OSError:  # EPERM: authenticated and running as root; ESRCH: gone
        return False
    return True


def _track(proc: subprocess.Popen, argv: list[str]) -> None:
    if not argv or os.path.basename(argv[0]) != "pkexec" or not isinstance(getattr(proc, "pid", None), int):
        return
    proc.atropa_cancelled = ""  # type: ignore[attr-defined]
    done = proc.atropa_done = threading.Event()  # type: ignore[attr-defined]
    with _prompts_lock:
        _prompts[proc.pid] = proc

    def watchdog() -> None:
        if not done.wait(AUTH_TIMEOUT) and _waiting_for_password(proc):
            _cancel(proc, f"Nobody answered the password prompt within {AUTH_TIMEOUT // 60} minutes, so it was "
                          "cancelled. Is a polkit authentication agent running?")

    threading.Thread(target=watchdog, daemon=True).start()


def _untrack(proc: subprocess.Popen) -> None:
    with _prompts_lock:
        _prompts.pop(getattr(proc, "pid", None), None)
    event = getattr(proc, "atropa_done", None)
    if event is not None:
        event.set()


def _cancel(proc: subprocess.Popen, reason: str) -> bool:
    if not _waiting_for_password(proc):
        return False
    proc.atropa_cancelled = reason  # type: ignore[attr-defined]
    try:
        proc.terminate()
    except PermissionError:
        # Answered in between: it exec'd the command as root (or exited).
        proc.atropa_cancelled = ""  # type: ignore[attr-defined]
        return False
    return True


def waiting_prompts() -> int:
    """How many password prompts Atropa started are waiting for an answer right now."""
    with _prompts_lock:
        procs = list(_prompts.values())
    return sum(1 for proc in procs if _waiting_for_password(proc))


def cancel_prompts() -> int:
    """Cancel every password prompt still waiting. Commands already running as root aren't touched."""
    with _prompts_lock:
        procs = list(_prompts.values())
    return sum(1 for proc in procs if _cancel(proc, "The password prompt was cancelled."))


def _cancelled_reason(proc: subprocess.Popen, returncode: int | None) -> str:
    """Why the run was cancelled - only if our SIGTERM is what ended it; otherwise ""."""
    import signal

    reason = getattr(proc, "atropa_cancelled", "")
    return reason if reason and returncode == -signal.SIGTERM else ""


def _subprocess_run(argv: list[str], input=None, capture_output=True, text=True, timeout=None):  # noqa: A002
    """
    The part of subprocess.run() Atropa uses, minus its one unbounded wait:
    at a timeout subprocess.run kills the child and then waits for it with
    no limit. A child pkexec started runs as root, so the kill raised
    PermissionError and the wait after it never returned - a hung
    privileged command hung its worker thread for good. Here such a child
    is left running and reported (_StillRunning) instead.
    """
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE if input is not None else None,
        stdout=subprocess.PIPE if capture_output else None,
        stderr=subprocess.PIPE if capture_output else None,
        text=text,
        env=_command_env(),
    )
    _track(proc, argv)
    try:
        stdout, stderr = proc.communicate(input, timeout=timeout)
    except subprocess.TimeoutExpired:
        if not _stop(proc):
            _abandon(proc)
            raise _StillRunning(proc.pid) from None
        _abandon(proc)
        raise
    finally:
        _untrack(proc)
    reason = _cancelled_reason(proc, proc.returncode)
    if reason:
        return SimpleNamespace(returncode=CANCELLED_RETURNCODE, stdout="", stderr=reason)
    return SimpleNamespace(returncode=proc.returncode, stdout=stdout, stderr=stderr)


def _run(argv: list[str], input_text: str | None = None, timeout: int = 300) -> CommandResult:
    logger.info("RUN: %s", " ".join(argv))
    try:
        proc = _subprocess_run(argv, input=input_text, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise PrivilegeError(f"Command not found: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise PrivilegeError(f"Command timed out after {timeout}s: {' '.join(argv)}") from exc
    except _StillRunning as exc:
        raise PrivilegeError(
            f"Command timed out after {timeout}s and couldn't be stopped - it runs as root (PID {exc.pid}), "
            f"so it may still be running: {' '.join(argv)}"
        ) from exc

    result = CommandResult(proc.returncode, proc.stdout, proc.stderr)
    if not result.ok:
        logger.warning("FAILED (%s): %s", result.returncode, result.stderr.strip())
    return result


def run_unprivileged(argv: list[str], input_text: str | None = None, timeout: int = 120) -> CommandResult:
    """Run a read-only / non-destructive command as the current user."""
    return _run(argv, input_text=input_text, timeout=timeout)


def _installed(path: Path) -> bool:
    try:
        return path.is_file() and os.access(path, os.X_OK)
    except OSError:
        return False


def _unusable_reason(path: Path) -> str | None:
    """
    None when `path` is missing (or usable); otherwise why this user can't run
    it. A helper that exists but can't be run is a broken install or a policy
    denial - not a source checkout - so it mustn't quietly fall back.
    """
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"it can't be read ({exc.strerror or exc})"
    if not path.is_file():
        return "it isn't a regular file"
    if not os.access(path, os.X_OK):
        return f"this account isn't allowed to run it (mode {st.st_mode & 0o7777:o})"
    return None


def helper_available() -> bool:
    """True when the root-owned helper is installed and executable."""
    return _installed(HELPER_PATH)


def _resolve_privileged_prefix(argv: list[str]) -> list[str]:
    """
    Picks the pkexec/sudo prefix for a privileged command, or raises if
    neither is available. Shared by run_privileged() and
    run_privileged_streaming() so both stay in sync.

    With the helper installed the prefix ends in its path: pkexec then
    matches the helper's polkit action (allow_active=auth_admin_keep), so
    the first authentication is remembered for the next few minutes. Without
    it - a source checkout, or an install that skipped install.sh - the old
    per-command pkexec behavior is kept rather than failing outright. A
    helper that exists but this account can't run raises instead: falling
    back there hid broken installs and policy denials behind extra prompts.

    Root-equivalent operations go to the ask helper instead, whose action
    is never remembered. An install from before it existed has only the
    keep helper, which refuses them; say so here rather than after a
    password prompt.
    """
    if shutil.which("pkexec"):
        prefix = ["pkexec"]
    elif shutil.which("sudo"):
        prefix = ["sudo", "-A"]
    else:
        raise PrivilegeError(
            "Neither pkexec nor sudo is available. Install 'polkit' to use "
            "privileged actions in Atropa."
        )
    if not helper_available():
        reason = _unusable_reason(HELPER_PATH)
        if reason is None:  # not installed: a source checkout keeps per-command pkexec
            return prefix
        raise PrivilegeError(
            f"{HELPER_PATH} is installed, but {reason}. Atropa won't fall back to asking for your password "
            "for every command: reinstall Atropa (the package or install.sh), or check the SELinux "
            "policy for your account."
        )
    from atropa import helper as helper_policy  # the installed helper's own rules

    if helper_policy.needs_fresh_auth(argv):
        if not _installed(ASK_HELPER_PATH):
            raise PrivilegeError(
                f"This change needs {ASK_HELPER_PATH}, which asks for your password every time; "
                "reinstall Atropa (the package or install.sh) to get it."
            )
        return prefix + [str(ASK_HELPER_PATH)]
    return prefix + [str(HELPER_PATH)]


# -- faillock guard ---------------------------------------------------------------
#
# Every password prompt counts toward pam_faillock (a cancelled one too), and
# once the account is locked the prompt that could fix it is refused as
# well. So before each prompt the caller's own tally is read (no root
# needed): locked - don't prompt at all; one failure from the lock - ask the
# UI first (set_prompt_guard). Either refusal reads like a dismissed dialog
# (126), so callers' rollback paths run.

PROMPT_GUARD_ENABLED = True
_prompt_guard: Callable[[object], bool] | None = None


def set_prompt_guard(fn: Callable[[object], bool] | None) -> None:
    """fn(tally) -> True to go ahead with a prompt that would lock the account if it failed."""
    global _prompt_guard
    _prompt_guard = fn


def _polkit_asks_for_own_password() -> bool:
    """polkit asks a wheel member for their own password (Arch's 50-default.rules); others, for an admin's."""
    import grp

    try:
        return grp.getgrnam("wheel").gr_gid in os.getgroups() or os.getgid() == grp.getgrnam("wheel").gr_gid
    except KeyError:
        return False


def _will_prompt(argv: list[str]) -> bool:
    """
    Whether running `argv` will show a password prompt. A keep-tier helper
    call doesn't while polkit still holds its authorization (auth_admin_keep,
    about five minutes) - the later steps of a multi-step change, its
    rollback included. pkcheck answers without prompting (0: authorized,
    2: would need authentication). Plain pkexec and the ask tier always ask.
    """
    if not helper_available() or not shutil.which("pkexec") or not shutil.which("pkcheck"):
        return True
    from atropa import helper as helper_policy

    if helper_policy.needs_fresh_auth(argv):
        return True
    try:
        check = _subprocess_run(["pkcheck", "--action-id", "org.atropa.pkexec.run", "--process", str(os.getpid())],
                                capture_output=True, text=True, timeout=10)
    except Exception:  # noqa: BLE001 - can't tell: assume it asks
        return True
    return check.returncode != 0


def _faillock_refusal(argv: list[str]) -> CommandResult | None:
    if not PROMPT_GUARD_ENABLED or os.geteuid() == 0 or not _polkit_asks_for_own_password():
        return None
    if not _will_prompt(argv):
        return None  # already authorized: no prompt, nothing to count
    from . import faillock

    tally = faillock.own_tally()
    if tally is None:
        return None
    if tally.locked:
        until = f"until {tally.locked_until:%H:%M}" if tally.locked_until else "until an admin resets it"
        return CommandResult(CANCELLED_RETURNCODE, "", (
            f"Not asked: your account is locked by pam_faillock ({tally.failures} failed attempts) {until}, so a "
            "password prompt would be refused and the lock extended. Wait for it to lift."))
    if tally.last_try and _prompt_guard is not None and not _prompt_guard(tally):
        return CommandResult(CANCELLED_RETURNCODE, "", (
            "Not asked: one more failed or cancelled password prompt would lock your account (every login) "
            f"for {tally.unlock_time // 60} min."))
    return None


def run_privileged(argv: list[str], input_text: str | None = None, timeout: int = 600) -> CommandResult:
    """
    Run a command as root via pkexec.

    pkexec shows a native polkit dialog asking the logged-in user to
    authenticate (password or fingerprint), scoped to this one command.
    Falls back to `sudo -A` (askpass) if pkexec isn't present, and raises
    if neither is available rather than silently doing something insecure.
    """
    refused = _faillock_refusal(argv)
    if refused is not None:
        return refused
    full_argv = _resolve_privileged_prefix(argv) + argv
    return _run(full_argv, input_text=input_text, timeout=timeout)


def authenticate() -> CommandResult:
    """
    Asks for the administrator password without changing anything - it
    runs `true` as root. For unlocking a control that shouldn't be within
    reach without one; not ok when the prompt is dismissed.
    """
    return run_privileged(["true"])


def _run_streaming(argv: list[str], on_line: Callable[[str], None], input_text: str | None, timeout: int) -> CommandResult:
    """
    Shared Popen + live-line-streaming implementation. `argv` must already
    include any privilege-escalation prefix the caller needs (or none, for
    an unprivileged call) - this function itself doesn't know or care
    which.
    """
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if input_text is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            env=_command_env(),
        )
    except FileNotFoundError as exc:
        raise PrivilegeError(f"Command not found: {argv[0]}") from exc
    _track(proc, argv)

    # Output is read on its own thread so the timeout below counts while
    # the command is running: reading inline blocked until the command
    # closed its output, so a command that hung without printing (or kept
    # printing) ran as long as it liked, whatever `timeout` said.
    lines: list[str] = []

    def read_output() -> None:
        if proc.stdout is None:
            return
        try:
            for raw_line in proc.stdout:
                line = raw_line.rstrip("\n")
                lines.append(line)
                on_line(line)
        except (OSError, ValueError):
            pass  # pipe closed under us after a timeout

    reader = threading.Thread(target=read_output, daemon=True)
    reader.start()

    if input_text is not None and proc.stdin is not None:
        try:
            proc.stdin.write(input_text)
            proc.stdin.close()
        except BrokenPipeError:
            pass  # exited without reading it; its exit status says why

    try:
        returncode = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        _untrack(proc)
        stopped = _stop(proc)
        _abandon(proc)
        if not stopped:
            raise PrivilegeError(
                f"Command timed out after {timeout}s and couldn't be stopped - it runs as root "
                f"(PID {proc.pid}), so it may still be running: {' '.join(argv)}"
            ) from exc
        raise PrivilegeError(f"Command timed out after {timeout}s: {' '.join(argv)}") from exc
    _untrack(proc)
    reader.join(timeout=5)  # whatever it printed right before exiting
    reason = _cancelled_reason(proc, returncode)

    output = "\n".join(lines)
    result = CommandResult(CANCELLED_RETURNCODE, output, reason) if reason else CommandResult(returncode, output, "")
    if not result.ok:
        logger.warning("FAILED (%s): %s", result.returncode, output[-500:])
    return result


def run_privileged_streaming(
    argv: list[str],
    on_line: Callable[[str], None],
    input_text: str | None = None,
    timeout: int = 1800,
) -> CommandResult:
    """
    Like run_privileged(), but calls on_line(text) for each line of
    combined stdout/stderr as it's produced, instead of blocking silently
    until the whole command finishes. Meant for genuinely long operations
    (a full system upgrade, a live filesystem relabel) where the UI should
    show real progress rather than one toast then silence.

    stdout and stderr are merged (stderr redirected into stdout) since the
    caller just wants a readable progress log, not a machine-parsed
    CommandResult split the way run_privileged() gives - the returned
    CommandResult.stderr is always empty; .stdout holds everything.
    """
    refused = _faillock_refusal(argv)
    if refused is not None:
        on_line(refused.stderr)
        return CommandResult(refused.returncode, refused.stderr, refused.stderr)
    full_argv = _resolve_privileged_prefix(argv) + argv
    logger.info("RUN (streaming, privileged): %s", " ".join(full_argv))
    return _run_streaming(full_argv, on_line, input_text, timeout)


def run_unprivileged_streaming(
    argv: list[str],
    on_line: Callable[[str], None],
    input_text: str | None = None,
    timeout: int = 1800,
) -> CommandResult:
    """
    Like run_unprivileged(), but streams output line-by-line via on_line()
    instead of blocking silently, for genuinely long *unprivileged*
    operations (e.g. compiling a full SELinux policy source tree, which
    can take several minutes) where the UI should show live progress.
    Never goes through pkexec, unlike run_privileged_streaming() - if a
    caller needs root, use that instead rather than escalating this one.
    """
    logger.info("RUN (streaming, unprivileged): %s", " ".join(argv))
    return _run_streaming(argv, on_line, input_text, timeout)


def path_exists(path: str | Path) -> bool | None:
    """
    Path.exists(), except None when it can't be told: on Python 3.11-3.13
    Path.exists() raises PermissionError instead of answering when a
    directory on the way isn't searchable by us - a root-only EFI system
    partition, a 0700 /var/lib/aide - which crashed whatever asked.
    """
    try:
        return Path(path).exists()
    except PermissionError:
        return None


# ------------------------------------------------------ backups & history --
#
# Every module that edits an existing config file (sshd_config, GRUB
# defaults, faillock.conf, SELinux config, ...) should call backup_file()
# on it first. This is the one place that logic lives, so every module
# gets a one-click way back for free instead of each one reinventing it.


def backup_file(path: str) -> str | None:
    """
    Backs `path` up before a risky edit touches it. With the helper
    installed this does nothing and returns None: the helper backs the file
    up itself, as root, when the edit writes it - a copy made here, in the
    home directory, is one anything running as the user could change before
    Restore wrote it back as root.

    Without the helper (a source checkout) it copies `path` into BACKUP_DIR
    with a timestamp suffix and returns the backup's filename, or None if
    the source doesn't exist yet (nothing to back up).
    """
    if helper_available():
        return None
    src = Path(path)
    if path_exists(src) is False:
        return None  # can't-tell (None) falls through to the privileged read below

    # Owner-only, directory and files alike: a backup can be a copy of a
    # root-only file (read through `cat` below), and the user's default
    # umask would otherwise leave it readable as 0644 in a 0755 directory.
    BACKUP_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(BACKUP_DIR, 0o700)  # also tightens a directory made by older versions
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    backup_name = f"{src.name}.{timestamp}.bak"
    dest = BACKUP_DIR / backup_name

    try:
        content = src.read_bytes()
    except FileNotFoundError:
        return None  # gone since the check above
    except PermissionError:
        # Some config files (e.g. sshd host key related bits) may not be
        # user-readable; fall back to a privileged read rather than skipping
        # the backup silently.
        result = run_privileged(["cat", "--", str(src)])
        if not result.ok:
            logger.warning("Backup failed for %s: %s", path, result.stderr.strip())
            return None
        content = result.stdout.encode("utf-8")

    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(content)
    with open(BACKUP_MANIFEST, "a", encoding="utf-8") as f:
        f.write(json.dumps({"timestamp": timestamp, "original_path": str(src), "backup_file": backup_name}) + "\n")
    logger.info("Backed up %s -> %s", path, dest)
    return backup_name


def restorable(path: str) -> bool:
    """
    True for the files Atropa backs up before editing them - the only
    places restore_file() writes to. The manifest lives in your home
    directory, where anything running as you can add an entry: without
    this check, a planted entry made Restore write any file as root.
    """
    # Imported here: each of these modules imports this one.
    from . import apparmor, bootloader, hardening, pacman, security, selinux, system_config

    if not isinstance(path, str) or not path.startswith("/") or os.path.normpath(path) != path:
        return False  # relative, or "..", "." or "//" in it
    target = Path(path)
    backed_up = {
        Path(p)
        for p in (
            hardening.SYSCTL_HARDENING_FILE, hardening.FAIL2BAN_SSHD_JAIL, hardening.USBGUARD_RULES,
            hardening.FAILLOCK_CONF, hardening.PWQUALITY_CONF, security.SSHD_CONFIG, selinux.SELINUX_CONFIG,
            bootloader.GRUB_DEFAULT_PATH, system_config.LOCALE_GEN_PATH, pacman.PACMAN_CONF,
            *hardening.PAM_SU_FILES, hardening.PAM_SYSTEM_AUTH,
        )
    }
    if target in backed_up or Path(apparmor.PROFILES_DIR) in target.parents:
        return True
    if target.parts[-2:] == ("loader", "loader.conf"):  # systemd-boot's, on the ESP
        esp = target.parent.parent
        return esp in bootloader.ESP_CANDIDATES or esp == bootloader.esp_path()
    return False


def _is_backup_name(name: str) -> bool:
    """A plain file name, so BACKUP_DIR / name stays inside BACKUP_DIR."""
    return isinstance(name, str) and "/" not in name and name not in ("", ".", "..")


def restore_file(backup_file_name: str, original_path: str, stored: str = "home") -> CommandResult:
    """
    Writes a previously-made backup back to its original location. Always
    privileged, since everything we back up lives under /etc or on the
    ESP. Refuses a path restorable() turns down.

    stored="system" is a backup in SYSTEM_BACKUP_DIR: the helper reads it
    and writes it back itself, so its content never passes through
    anything the user can change. stored="home" is one in BACKUP_DIR,
    which is only restored when there's no helper to have made it.
    """
    if not restorable(original_path):
        raise PrivilegeError(f"{original_path} isn't a file Atropa backs up, so it won't restore over it")
    if not _is_backup_name(backup_file_name):
        raise PrivilegeError(f"{backup_file_name!r} isn't the name of a backup")
    if stored == "system":
        result = run_privileged(["backup-restore", backup_file_name, original_path])
    elif stored == "home":
        if helper_available():
            raise PrivilegeError(
                f"{backup_file_name} is kept in your home directory, where it could have been changed; "
                "Atropa only restores the backups it keeps in " + str(SYSTEM_BACKUP_DIR)
            )
        src = BACKUP_DIR / backup_file_name
        if not src.exists():
            raise PrivilegeError(f"Backup {backup_file_name} no longer exists")
        content = src.read_text(encoding="utf-8", errors="replace")
        result = run_privileged(["tee", original_path], input_text=content)
    else:
        raise PrivilegeError(f"unknown backup store {stored!r}")
    if result.ok:
        logger.info("Restored %s from %s", original_path, backup_file_name)
    return result


def read_backup(backup_file_name: str, stored: str = "home") -> str:
    """A backup's content. A system one is root-only, so it's read through the helper."""
    if not _is_backup_name(backup_file_name):
        raise PrivilegeError(f"{backup_file_name!r} isn't the name of a backup")
    if stored == "system":
        result = run_privileged(["backup-show", backup_file_name])
        if not result.ok:
            raise PrivilegeError(result.stderr.strip() or f"Couldn't read {backup_file_name}")
        return result.stdout
    return (BACKUP_DIR / backup_file_name).read_text(encoding="utf-8", errors="replace")


def _manifest_entries(manifest: Path) -> list[dict]:
    try:
        text = manifest.read_text(encoding="utf-8", errors="replace")
    except (FileNotFoundError, NotADirectoryError):
        return []
    except PermissionError:
        logger.warning("Can't read %s", manifest)
        return []
    entries = []
    for line in text.strip().splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(entry, dict) and all(
            isinstance(entry.get(key), str) for key in ("timestamp", "original_path", "backup_file")
        ):
            entries.append(entry)
    return entries


def list_backups(limit: int = 200) -> list[dict]:
    """
    Most-recent-first list of {timestamp, original_path, backup_file,
    stored, restorable} entries from both stores; stored is "system" or
    "home" (pass it on to read_backup/restore_file) and restorable says
    whether restore_file() takes the entry.
    """
    helper = helper_available()
    entries = []
    for stored, manifest in (("system", SYSTEM_BACKUP_MANIFEST), ("home", BACKUP_MANIFEST)):
        for entry in _manifest_entries(manifest):
            entry["stored"] = stored
            entries.append(entry)
    # Timestamps are fixed-width (YYYYmmdd_HHMMSS_ffffff), so they sort as text.
    entries.sort(key=lambda entry: entry["timestamp"], reverse=True)
    entries = entries[:limit]
    for entry in entries:
        store_ok = helper if entry["stored"] == "system" else not helper
        entry["restorable"] = store_ok and restorable(entry["original_path"]) and _is_backup_name(entry["backup_file"])
    return entries


def get_recent_actions(limit: int = 200) -> list[str]:
    """Most-recent-first tail of the action log (every privileged command Atropa has run)."""
    if not LOG_PATH.exists():
        return []
    lines = LOG_PATH.read_text(encoding="utf-8", errors="replace").strip().splitlines()
    return list(reversed(lines[-limit:]))
