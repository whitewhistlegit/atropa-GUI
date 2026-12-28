"""
Shared pytest fixtures for the atropa.backend test suite.

The backend modules are deliberately GTK-free and funnel every subprocess
call through `backend.privilege.run_privileged` / `run_unprivileged`, both
of which bottom out in `subprocess.run`. That means we only need to fake
one thing (subprocess.run) to unit-test parsing/logic across every module,
without ever touching the real system.

Fixtures:
    fake_run     -- registers canned CompletedProcess-like responses keyed
                     by an argv prefix; records every call made.
    fake_which   -- controls which command-line tools "exist" (shutil.which).
    privilege_paths -- AUTOUSE: redirects HOME and every per-user data path
                        (action log, backups, SELinux review artifacts, the
                        downloaded policy source, the legacy ArchYaST dir)
                        under tmp_path, so no test can
                        touch the real ~/.local/share/atropa - even one that
                        never asks for this fixture by name.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from types import SimpleNamespace

import pytest

from atropa import helper
from atropa.backend import aide, apparmor, hardening, lockdown, migration, policy_source, privilege, refpolicy_build, rootkit, selinux


@dataclass
class _FakeResult:
    stdout: str = ""
    stderr: str = ""
    returncode: int = 0


class FakeRun:
    """Registers and serves canned subprocess responses; records calls made."""

    def __init__(self):
        self._responses: dict[tuple, _FakeResult] = {}
        self.calls: list[list[str]] = []
        self.inputs: list[str | None] = []  # stdin text passed with each call, parallel to `calls`

    def set_response(self, argv_prefix, stdout="", stderr="", returncode=0):
        """Any call whose argv starts with argv_prefix gets this response.
        More specific (longer) prefixes are matched first."""
        self._responses[tuple(argv_prefix)] = _FakeResult(stdout, stderr, returncode)

    def __call__(self, argv, input=None, capture_output=True, text=True, timeout=None):
        self.calls.append(list(argv))
        self.inputs.append(input)
        best_match = None
        for prefix, resp in self._responses.items():
            if tuple(argv[: len(prefix)]) == prefix:
                if best_match is None or len(prefix) > len(best_match[0]):
                    best_match = (prefix, resp)
        resp = best_match[1] if best_match else _FakeResult()
        return SimpleNamespace(returncode=resp.returncode, stdout=resp.stdout, stderr=resp.stderr)

    def last_call(self) -> list[str] | None:
        return self.calls[-1] if self.calls else None

    def call_containing(self, needle: str) -> list[str] | None:
        for call in self.calls:
            if needle in call:
                return call
        return None


@pytest.fixture
def fake_run(monkeypatch):
    fr = FakeRun()
    # privilege._subprocess_run is the one place commands are started from
    # (subprocess.run's interface, run through Popen); subprocess.run is
    # patched too so nothing slips through to a real command.
    monkeypatch.setattr(privilege, "_subprocess_run", fr)
    monkeypatch.setattr(subprocess, "run", fr)
    return fr


@pytest.fixture(autouse=True)
def pkexec_on_path(monkeypatch):
    """
    Every test sees pkexec, whatever the host has.

    GitHub's Ubuntu runners ship sudo but not polkit, so a test that reaches
    run_privileged() without requesting fake_which used to resolve to
    ["sudo", "-A", ...] there and to ["pkexec", ...] on an Arch machine - green
    locally, red in CI, for a reason having nothing to do with the code under
    test. Tests that deliberately exercise the sudo/no-privilege fallback
    request fake_which and discard pkexec, which overrides this fixture.
    """
    import shutil

    real_which = shutil.which

    def which(name):
        if name == "pkexec":
            return "/usr/bin/pkexec"
        return real_which(name)

    monkeypatch.setattr(shutil, "which", which)


@pytest.fixture
def fake_which(monkeypatch):
    """Default: only 'pkexec' is 'installed'. Tests add more via fake_which.add(...)."""
    available = {"pkexec"}

    def which(name):
        return f"/usr/bin/{name}" if name in available else None

    monkeypatch.setattr(shutil, "which", which)
    return available


@pytest.fixture(autouse=True)
def privilege_paths(monkeypatch, tmp_path):
    """
    Redirects every path Atropa writes per-user data to into tmp_path, for
    every test. Autouse on purpose: when this was opt-in, tests that forgot
    it (AppArmor rule toggles, SELinux Setup Mode) wrote real backups and
    manifest entries into the developer's own ~/.local/share/atropa, which
    then showed up as restorable "backups" in the real Activity page.
    Tests that need the paths can still request this fixture by name.
    """
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    backup_dir = tmp_path / "backups"
    manifest = backup_dir / "manifest.jsonl"
    log_path = tmp_path / "actions.log"
    monkeypatch.setattr(privilege, "BACKUP_DIR", backup_dir)
    monkeypatch.setattr(privilege, "BACKUP_MANIFEST", manifest)
    system_backups = tmp_path / "system-backups"
    monkeypatch.setattr(privilege, "SYSTEM_BACKUP_DIR", system_backups)
    monkeypatch.setattr(privilege, "SYSTEM_BACKUP_MANIFEST", system_backups / "manifest.jsonl")
    monkeypatch.setattr(helper, "BACKUP_STORE", str(tmp_path / "helper-backups"))
    # The su PAM files are read directly; never the developer's real ones.
    monkeypatch.setattr(hardening, "PAM_SU_FILES", (tmp_path / "pam.d" / "su", tmp_path / "pam.d" / "su-l"))
    monkeypatch.setattr(privilege, "LOG_PATH", log_path)

    review_base = tmp_path / "selinux-review"
    monkeypatch.setattr(selinux, "REVIEW_BASE_DIR", review_base)
    monkeypatch.setattr(selinux, "REVIEW_MODULES_DIR", review_base / "modules")
    monkeypatch.setattr(selinux, "APPROVED_MODULES_DIR", review_base / "approved")
    monkeypatch.setattr(selinux, "SETUP_MODE_STATE_FILE", review_base / "setup_mode_state.json")
    monkeypatch.setattr(selinux, "LAST_REVIEW_FILE", review_base / "last_review.json")

    monkeypatch.setattr(migration, "OLD_USER_DATA_DIR", tmp_path / "archyast")
    monkeypatch.setattr(refpolicy_build, "ATROPA_POLICY_DIR", tmp_path / "refpolicy-atropa")
    monkeypatch.setattr(aide, "LAST_CHECK_FILE", tmp_path / "aide_last_check.json")
    monkeypatch.setattr(lockdown, "LOCKDOWN_FILE", tmp_path / "lockdown.json")
    monkeypatch.setattr(rootkit, "LAST_SCAN_FILE", tmp_path / "rootkit_last_scan.json")
    monkeypatch.setattr(rootkit, "DB_DIR", tmp_path / "rkhunter-db")
    monkeypatch.setattr(policy_source, "TREES_FILE", review_base / "policy-trees.json")
    monkeypatch.setattr(policy_source, "CACHE_DIR", tmp_path / "policy-source-cache")

    return SimpleNamespace(backup_dir=backup_dir, manifest=manifest, log_path=log_path, home=home)


@pytest.fixture(autouse=True)
def no_host_helper(monkeypatch, tmp_path):
    """
    The privileged helper is installed at a fixed system path by install.sh
    and by the package itself. `makepkg`'s check() runs this suite on a
    machine where that may already have happened - and then every expected
    ["pkexec", "systemctl", ...] argv gains the helper, so the build fails
    for a reason that has nothing to do with the code. Tests that exercise
    the helper opt in by monkeypatching HELPER_PATH themselves.
    """
    monkeypatch.setattr(privilege, "HELPER_PATH", tmp_path / "atropa-helper-not-installed")
    monkeypatch.setattr(privilege, "ASK_HELPER_PATH", tmp_path / "atropa-helper-ask-not-installed")


@pytest.fixture(autouse=True)
def kernel_state(monkeypatch, tmp_path):
    """
    Points the checks that read live kernel state (the active LSM list,
    AppArmor's enabled flag and securityfs directory) at paths under
    tmp_path that don't exist unless a test creates them, so no result
    depends on the kernel the tests happen to run on. GitHub's Ubuntu
    runners have AppArmor on, which is how "AppArmor isn't available"
    tests passed locally and failed in CI.
    """
    kernel = tmp_path / "kernel"
    kernel.mkdir()
    state = SimpleNamespace(
        lsm=kernel / "lsm", apparmor_enabled=kernel / "apparmor-enabled", apparmor_securityfs=kernel / "apparmor"
    )
    monkeypatch.setattr(hardening, "LSM_LIST", state.lsm)
    monkeypatch.setattr(hardening, "APPARMOR_ENABLED_PARAM", state.apparmor_enabled)
    monkeypatch.setattr(hardening, "APPARMOR_SECURITYFS", state.apparmor_securityfs)
    monkeypatch.setattr(apparmor, "SECURITYFS_DIR", state.apparmor_securityfs)
    # selinuxfs likewise: absent unless a test creates <tmp>/kernel/selinuxfs/enforce.
    from atropa.backend import selinux as selinux_mod

    state.selinuxfs = kernel / "selinuxfs"
    monkeypatch.setattr(selinux_mod, "SELINUXFS", state.selinuxfs)
    return state


@pytest.fixture(autouse=True)
def ufw_conf(monkeypatch, tmp_path):
    """
    firewall_status() reads /etc/ufw/ufw.conf: point it under tmp_path so
    no result depends on the developer's own firewall. Absent means disabled.
    """
    from atropa.backend import security

    conf = tmp_path / "ufw.conf"
    monkeypatch.setattr(security, "UFW_CONF", conf)
    return conf


def set_ufw(fake_run, active: bool) -> None:
    """The firewall state firewall_status() reads without root: ufw.conf and ufw.service."""
    from atropa.backend import security

    security.UFW_CONF.write_text(f"ENABLED={'yes' if active else 'no'}\n")
    fake_run.set_response(["systemctl", "is-active", "ufw"], stdout="active\n" if active else "inactive\n",
                          returncode=0 if active else 3)
    fake_run.set_response(["systemctl", "is-enabled", "ufw"], stdout="enabled\n" if active else "disabled\n",
                          returncode=0 if active else 1)
    # What ufw itself says as root, for callers that confirm (firewall_rules).
    fake_run.set_response(["pkexec", "ufw", "status", "verbose"],
                          stdout=f"Status: {'active' if active else 'inactive'}\n")


@pytest.fixture(autouse=True)
def no_host_policy(monkeypatch):
    """
    Denial Review asks the *running* SELinux policy (via setools) whether a
    rule already allows a denial. Tests must not depend on whichever policy
    the machine running them has loaded; the ones about that check pass a
    fake checker to selinux.advise_denials() directly.
    """
    from atropa.backend import selinux

    monkeypatch.setattr(selinux, "_policy_checker", lambda: None)


@pytest.fixture
def module_dirs(monkeypatch, tmp_path):
    """SELinux review/approved module directories under tmp_path (Denial Review and Load Policy tests)."""
    from atropa.backend import selinux

    review_base = tmp_path / "selinux-review"
    modules_dir = review_base / "modules"
    approved_dir = review_base / "approved"
    monkeypatch.setattr(selinux, "REVIEW_BASE_DIR", review_base)
    monkeypatch.setattr(selinux, "REVIEW_MODULES_DIR", modules_dir)
    monkeypatch.setattr(selinux, "APPROVED_MODULES_DIR", approved_dir)
    monkeypatch.setattr(selinux, "SETUP_MODE_STATE_FILE", review_base / "setup_mode_state.json")
    monkeypatch.setattr(selinux, "LAST_REVIEW_FILE", review_base / "last_review.json")
    return modules_dir, approved_dir


_REAL_STORE_MARKER_CANDIDATES = None


@pytest.fixture(autouse=True)
def store_marker(monkeypatch, tmp_path):
    """
    A developer's machine may be store-managed (~/.config/atropa/store-synced),
    which turns off every module install: point the check at tmp_path, where
    the marker exists only if a test creates it.
    """
    from atropa.backend import selinux

    global _REAL_STORE_MARKER_CANDIDATES
    if _REAL_STORE_MARKER_CANDIDATES is None:
        _REAL_STORE_MARKER_CANDIDATES = selinux.store_marker_candidates
    marker = tmp_path / "store-synced"
    monkeypatch.setattr(selinux, "store_marker_candidates", lambda: [marker])
    monkeypatch.setattr(selinux, "SYSTEM_STORE_MODE", tmp_path / "store-managed.conf")
    return marker


@pytest.fixture(autouse=True)
def helper_store_mode(monkeypatch, tmp_path):
    """The helper reads /etc/atropa/store-managed.conf: point it under tmp_path, absent unless a test writes it."""
    from atropa import helper

    path = tmp_path / "helper-store-managed.conf"
    monkeypatch.setattr(helper, "STORE_MODE_FILE", str(path))
    return path


@pytest.fixture(autouse=True)
def no_faillock_guard(monkeypatch):
    """The faillock guard reads the caller's own tally before each prompt: off unless a test turns it on."""
    from atropa.backend import privilege

    monkeypatch.setattr(privilege, "PROMPT_GUARD_ENABLED", False)
