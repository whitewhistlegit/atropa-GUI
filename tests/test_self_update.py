"""atropa.backend.self_update: check and build as the user, never install."""
from __future__ import annotations

import pytest

from atropa.backend import self_update
from atropa.backend.privilege import CommandResult

URL = self_update.REPO_URL


def _no_root(fake_run) -> bool:
    return not any(call[0] in ("pkexec", "sudo") for call in fake_run.calls)


def test_atropa_git_behind_main(fake_run):
    fake_run.set_response(["pacman", "-Q", "atropa-git"], stdout="atropa-git 0.3.0.r164.g7a3cfd9-1\n")
    fake_run.set_response(["git", "ls-remote", URL, "refs/heads/main"],
                          stdout="2094866aaaa\trefs/heads/main\n")
    info = self_update.check()
    assert (info.package, info.latest, info.available) == ("atropa-git", "2094866", True)
    assert _no_root(fake_run)


def test_atropa_git_up_to_date(fake_run):
    fake_run.set_response(["pacman", "-Q", "atropa-git"], stdout="atropa-git 0.3.0.r164.g7a3cfd9-1\n")
    fake_run.set_response(["git", "ls-remote", URL, "refs/heads/main"], stdout="7a3cfd9bbbb\trefs/heads/main\n")
    assert self_update.check().available is False


def test_stable_compares_release_tags_numerically(fake_run):
    fake_run.set_response(["pacman", "-Q", "atropa-git"], returncode=1)
    fake_run.set_response(["pacman", "-Q", "atropa"], stdout="atropa 0.3.0-1\n")
    fake_run.set_response(["git", "ls-remote", "--tags", "--refs", URL],
                          stdout="a\trefs/tags/v0.2.0\nb\trefs/tags/v0.10.0\nc\trefs/tags/v0.3.0\n")
    info = self_update.check()
    assert (info.latest, info.available) == ("0.10.0", True)


def test_a_source_checkout_is_told_to_git_pull(fake_run):
    fake_run.set_response(["pacman", "-Q"], returncode=1)
    info = self_update.check()
    assert info.package == "" and not info.available and "git pull" in info.detail


def test_unreachable_repository_raises(fake_run):
    fake_run.set_response(["pacman", "-Q", "atropa-git"], stdout="atropa-git 0.3.0.r164.g7a3cfd9-1\n")
    fake_run.set_response(["git", "ls-remote"], returncode=128, stderr="Could not resolve host")
    with pytest.raises(RuntimeError, match="Could not resolve host"):
        self_update.check()


def test_build_clones_and_makepkgs_as_the_user_and_never_installs(monkeypatch, tmp_path, fake_which):
    fake_which.update({"git", "makepkg"})
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    pkg = tmp_path / "atropa-git-0.3.0.r166.gabc1234-1-any.pkg.tar.zst"
    pkg.write_bytes(b"x")
    streamed = []
    monkeypatch.setattr(self_update, "run_unprivileged_streaming",
                        lambda argv, on_line, timeout=0: streamed.append(argv) or CommandResult(0, "", ""))
    monkeypatch.setattr(self_update, "run_unprivileged", lambda argv, **_k: CommandResult(0, f"{pkg}\n", ""))

    built = self_update.build("atropa-git", lambda _l: None)

    assert built.ok and built.package_path == str(pkg)
    assert built.command == f"sudo pacman -U {pkg}"
    assert streamed[0][:4] == ["git", "clone", "--depth", "1"]
    assert streamed[1][-3:] == ["makepkg", "-fC", "--noconfirm"]
    assert streamed[1][2].endswith("update/repo/packaging/arch")
    assert not any("pacman" in argv for argv in streamed)


def test_build_reports_makepkgs_last_line(monkeypatch, tmp_path, fake_which):
    fake_which.update({"git", "makepkg"})
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    results = iter([CommandResult(0, "", ""), CommandResult(4, "==> ERROR: A failure occurred in check().", "")])
    monkeypatch.setattr(self_update, "run_unprivileged_streaming", lambda *_a, **_k: next(results))
    built = self_update.build("atropa", lambda _l: None)
    assert not built.ok and "check()" in built.error


def test_build_refuses_other_packages():
    with pytest.raises(ValueError):
        self_update.build("linux", lambda _l: None)
