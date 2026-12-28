"""
atropa.backend.faillock
-------------------------
pam_faillock tallies: how close an account is to being locked out, and
resetting them.

pam_faillock sits in system-auth, which polkit's PAM stack includes, so
every password prompt Atropa starts counts toward it - and a cancelled one
counts as a failure. With the defaults, three in fifteen minutes lock every
login (SDDM included) for ten minutes. Once locked, the prompt that would
unlock you is refused too, so for your own account the only useful help is
before the lock: privilege.py asks this module before each prompt.

Your own tally is readable without root (/run/faillock/<you> is yours);
other accounts' need root.
"""

from __future__ import annotations

import os
import pwd
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from .privilege import CommandResult, run_privileged, run_unprivileged

TALLY_DIR = Path("/run/faillock")


@dataclass
class Tally:
    """
    An account's failure records, judged the way pam_faillock judges them:
    the failures within fail_interval of the *latest* one count, and a lock
    lasts unlock_time from that latest failure (0: until an admin resets it).
    """
    user: str
    times: list  # every valid failure record
    deny: int
    fail_interval: int  # seconds
    unlock_time: int  # seconds; 0 = until an admin resets it
    readable: bool = True

    @property
    def last(self) -> datetime | None:
        return max(self.times) if self.times else None

    @property
    def counted(self) -> int:
        """Failures pam_faillock counts toward the lock: within fail_interval of the latest one."""
        last = self.last
        return sum(1 for t in self.times if last - t <= timedelta(seconds=self.fail_interval)) if last else 0

    @property
    def locked(self) -> bool:
        if self.counted < self.deny:
            return False
        return self.unlock_time == 0 or datetime.now() < self.last + timedelta(seconds=self.unlock_time)

    @property
    def locked_until(self) -> datetime | None:
        if not self.locked or self.unlock_time == 0:
            return None
        return self.last + timedelta(seconds=self.unlock_time)

    @property
    def failures(self) -> int:
        """While locked, the failures that locked it; otherwise those a new failure now would count with."""
        if self.locked:
            return self.counted
        now = datetime.now()
        return sum(1 for t in self.times if now - t <= timedelta(seconds=self.fail_interval))

    @property
    def last_try(self) -> bool:
        """One more failure locks the account."""
        return not self.locked and self.failures >= self.deny - 1

    def describe(self) -> str:
        if not self.readable:
            return "Couldn't read its failure records"
        if self.locked:
            if self.locked_until is None:
                return f"Locked after {self.counted} failures - until an admin resets it"
            return f"Locked after {self.counted} failures, until {self.locked_until:%H:%M}"
        if not self.failures:
            return "No recent failed attempts"
        window = f"{self.fail_interval // 60} min" if self.fail_interval % 60 == 0 else f"{self.fail_interval} s"
        text = f"{self.failures} of {self.deny} failed attempts in the last {window}"
        return text + (" - one more locks it" if self.last_try else "")


def _settings() -> tuple[int, int, int]:
    from . import hardening

    status = hardening.faillock_status()

    def number(key: str) -> int:
        value = status.get(key, hardening.FAILLOCK_DEFAULTS[key])
        return int(value) if str(value).isdigit() else int(hardening.FAILLOCK_DEFAULTS[key])

    return number("deny"), number("fail_interval"), number("unlock_time")


def parse(user: str, output: str, deny: int, fail_interval: int, unlock_time: int) -> Tally:
    """
    A Tally from `faillock --user USER` output: a "user:" line, a "When Type
    Source Valid" header, then one record per line - "2026-12-28 01:25:13
    TTY /dev/tty2 V". Every valid (V) record is kept: whether it still
    counts depends on the latest one, not on now (see Tally).
    """
    times = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[-1] != "V":
            continue
        try:
            times.append(datetime.strptime(f"{fields[0]} {fields[1]}", "%Y-%m-%d %H:%M:%S"))
        except ValueError:
            continue
    return Tally(user, times, deny, fail_interval, unlock_time)


def current_user() -> str:
    return pwd.getpwuid(os.getuid()).pw_name


def own_tally() -> Tally | None:
    """This account's tally, read without root; None when faillock can't be run."""
    user = current_user()
    try:
        result = run_unprivileged(["faillock", "--user", user], timeout=10)
    except Exception:  # noqa: BLE001 - faillock missing (no pam_faillock): nothing to guard
        return None
    if not result.ok:
        return None
    return parse(user, result.stdout, *_settings())


def tallied_users() -> list[str]:
    """Accounts with a tally file (anyone who has failed since boot); listing the directory needs no root."""
    try:
        return sorted(p.name for p in TALLY_DIR.iterdir() if p.is_file())
    except OSError:
        return []


def tally(user: str) -> Tally:
    """Any account's tally, read as root."""
    deny, interval, unlock = _settings()
    result = run_privileged(["faillock", "--user", user])
    if not result.ok:
        return Tally(user, [], deny, interval, unlock, readable=False)
    return parse(user, result.stdout, deny, interval, unlock)


def reset(user: str) -> CommandResult:
    """Clear an account's failure records (asks for the password every time)."""
    return run_privileged(["faillock", "--user", user, "--reset"])
