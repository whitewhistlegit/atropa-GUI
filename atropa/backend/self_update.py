"""
atropa.backend.self_update
----------------------------
Check for a newer Atropa and build it - never install it.

Installing a package file is root code, and the helper deliberately refuses
`pacman -U` on anything pacman didn't download itself. So Atropa stops at
the built package and hands back the one `sudo pacman -U` command for the
user to run: the same trust as `makepkg -si`, with nothing loosened.

Everything here runs as the user. Checking reads the installed package with
`pacman -Q` and the repository with `git ls-remote`; building shallow-clones
the repository into ~/.cache/atropa/update and runs makepkg on the PKGBUILD
for the installed flavour (atropa-git tracks main, atropa the latest release).
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .privilege import CommandResult, run_unprivileged, run_unprivileged_streaming

REPO_URL = "https://github.com/whitewhistlegit/atropa-GUI"
PACKAGES = ("atropa-git", "atropa")
PKGBUILD_DIRS = {"atropa-git": "packaging/arch", "atropa": "packaging/arch/atropa"}

_SHA = re.compile(r"\.g([0-9a-f]{7,40})(?:-|$)")
_TAG = re.compile(r"refs/tags/v(\d+(?:\.\d+)*)$")


def build_dir() -> Path:
    cache = os.environ.get("XDG_CACHE_HOME", "")
    base = Path(cache) if cache and os.path.isabs(cache) else Path.home() / ".cache"
    return base / "atropa" / "update"


@dataclass
class UpdateInfo:
    package: str  # "atropa-git", "atropa", or "" when not installed from a package
    installed: str  # the installed version
    latest: str = ""  # main's commit (git) or the newest release (stable)
    available: bool = False
    detail: str = ""


@dataclass
class BuiltUpdate:
    ok: bool
    package_path: str = ""
    error: str = ""

    @property
    def command(self) -> str:
        return f"sudo pacman -U {shlex.quote(self.package_path)}" if self.package_path else ""


def installed_package() -> tuple[str, str]:
    """(package name, version) of the installed Atropa package, or ("", "")."""
    for name in PACKAGES:
        result = run_unprivileged(["pacman", "-Q", name])
        parts = result.stdout.split()
        if result.ok and len(parts) == 2 and parts[0] == name:
            return name, parts[1]
    return "", ""


def _ls_remote(*patterns: str, tags: bool = False) -> list[str]:
    result = run_unprivileged(["git", "ls-remote", *(["--tags", "--refs"] if tags else []), REPO_URL, *patterns],
                              timeout=60)
    if not result.ok:
        raise RuntimeError(f"Couldn't reach {REPO_URL}: {result.stderr.strip() or 'git ls-remote failed'}")
    return result.stdout.splitlines()


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", version.split("-")[0])[:3])


def check() -> UpdateInfo:
    """Is a newer Atropa available? Reads the network (git ls-remote) - call it when asked, not on page load."""
    package, version = installed_package()
    if not package:
        from atropa import __version__

        return UpdateInfo("", __version__, detail="Not installed from a package (a source checkout?): "
                                                   "update it with git pull")
    if package == "atropa-git":
        heads = [line.split()[0] for line in _ls_remote("refs/heads/main") if line.strip()]
        if not heads:
            raise RuntimeError("The repository has no main branch")
        head = heads[0]
        m = _SHA.search(version)
        if m is None:
            return UpdateInfo(package, version, head[:7], True, "The installed version names no commit")
        available = not head.startswith(m.group(1))
        return UpdateInfo(package, version, head[:7], available,
                          f"main is at {head[:7]}" if available else "Up to date with main")
    tags = [m.group(1) for line in _ls_remote(tags=True) if (m := _TAG.search(line.strip()))]
    if not tags:
        raise RuntimeError("The repository has no release tags")
    latest = max(tags, key=_version_key)
    available = _version_key(latest) > _version_key(version)
    return UpdateInfo(package, version, latest, available,
                      f"Release {latest} is out" if available else "Up to date with the latest release")


def build(package: str, on_line: Callable[[str], None]) -> BuiltUpdate:
    """
    Shallow-clone the repository and makepkg the PKGBUILD for `package`,
    as the user. Returns the package file; installing it is left to the user.
    """
    if package not in PKGBUILD_DIRS:
        raise ValueError(f"{package!r} isn't an Atropa package")
    for tool in ("git", "makepkg"):
        if not shutil.which(tool):
            raise RuntimeError(f"'{tool}' isn't installed")
    work = build_dir()
    repo = work / "repo"
    if repo.exists():
        shutil.rmtree(repo)
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    on_line(f"Cloning {REPO_URL}…")
    result = run_unprivileged_streaming(["git", "clone", "--depth", "1", REPO_URL, str(repo)], on_line, timeout=600)
    if not result.ok:
        return BuiltUpdate(False, error=_last_line(result, "git clone failed"))
    pkgdir = repo / PKGBUILD_DIRS[package]
    on_line(f"Building {package} with makepkg (its own tests run too)…")
    result = run_unprivileged_streaming(["env", "-C", str(pkgdir), "makepkg", "-fC", "--noconfirm"], on_line,
                                        timeout=1800)
    if not result.ok:
        return BuiltUpdate(False, error=_last_line(result, "makepkg failed"))
    # --packagelist names the files even when makepkg.conf sets PKGDEST.
    listed = run_unprivileged(["env", "-C", str(pkgdir), "makepkg", "--packagelist"])
    paths = [p for p in listed.stdout.split() if os.path.isfile(p)]
    if not paths:
        return BuiltUpdate(False, error="makepkg finished, but its package file wasn't found")
    return BuiltUpdate(True, package_path=paths[0])


def _last_line(result: CommandResult, fallback: str) -> str:
    """Streaming runs merge stderr into stdout: the last line is usually the error."""
    lines = [line for line in (result.stdout + "\n" + result.stderr).splitlines() if line.strip()]
    return lines[-1].strip() if lines else fallback
