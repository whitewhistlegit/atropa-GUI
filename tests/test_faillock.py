"""atropa.backend.faillock and the faillock guard in privilege.py."""
from __future__ import annotations

from datetime import datetime, timedelta

from atropa.backend import faillock, privilege

NOW = datetime(2026, 12, 28, 12, 0, 0)


def _record(minutes_ago: float, valid: str = "V") -> str:
    when = NOW - timedelta(minutes=minutes_ago)
    return f"{when:%Y-%m-%d %H:%M:%S} TTY   /dev/tty2                                            {valid}"


def _output(*records: str) -> str:
    return "me:\nWhen                Type  Source                                           Valid\n" + "\n".join(records)


def test_only_valid_failures_inside_the_window_count():
    t = faillock.parse("me", _output(_record(1), _record(3, "I"), _record(30)), 3, 900, 600, now=NOW)
    assert (t.failures, t.last) == (1, NOW - timedelta(minutes=1))


def test_two_of_three_is_the_last_try_and_three_is_locked():
    two = faillock.parse("me", _output(_record(2), _record(1)), 3, 900, 600, now=NOW)
    assert two.last_try and not two.locked and "one more locks it" in two.describe()
    recent = datetime.now()  # "locked" is judged against the real clock
    three = faillock.parse("me", _output(*(f"{recent - timedelta(seconds=s):%Y-%m-%d %H:%M:%S} TTY x V"
                                           for s in (30, 20, 10))), 3, 900, 600, now=recent)
    assert three.locked and three.locked_until is not None and "Locked after 3 failures" in three.describe()


def test_unlock_time_zero_locks_until_an_admin_resets_it():
    recent = datetime.now()
    t = faillock.parse("me", _output(*(f"{recent - timedelta(seconds=s):%Y-%m-%d %H:%M:%S} TTY x V"
                                       for s in (3, 2, 1))), 3, 900, 0, now=recent)
    assert t.locked and t.locked_until is None and "until an admin resets it" in t.describe()


def _guarded(monkeypatch, tally):
    monkeypatch.setattr(privilege, "PROMPT_GUARD_ENABLED", True)
    monkeypatch.setattr(privilege, "_polkit_asks_for_own_password", lambda: True)
    monkeypatch.setattr(privilege.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(faillock, "own_tally", lambda: tally)


def test_a_locked_account_isnt_prompted_at_all(monkeypatch, fake_run, fake_which):
    recent = datetime.now()
    locked = faillock.Tally("me", 3, 3, 900, 600, last=recent)
    _guarded(monkeypatch, locked)
    result = privilege.run_privileged(["true"])
    assert result.returncode == privilege.CANCELLED_RETURNCODE and "locked by pam_faillock" in result.stderr
    assert fake_run.calls == []


def test_the_last_try_asks_first(monkeypatch, fake_run, fake_which):
    _guarded(monkeypatch, faillock.Tally("me", 2, 3, 900, 600, last=datetime.now()))
    asked = []
    privilege.set_prompt_guard(lambda t: asked.append(t.failures) or False)
    try:
        result = privilege.run_privileged(["true"])
        assert result.returncode == privilege.CANCELLED_RETURNCODE and fake_run.calls == [] and asked == [2]
        privilege.set_prompt_guard(lambda t: True)
        privilege.run_privileged(["true"])
        assert fake_run.last_call() == ["pkexec", "true"]
    finally:
        privilege.set_prompt_guard(None)


def test_no_check_when_polkit_asks_for_another_admins_password(monkeypatch, fake_run, fake_which):
    monkeypatch.setattr(privilege, "PROMPT_GUARD_ENABLED", True)
    monkeypatch.setattr(privilege, "_polkit_asks_for_own_password", lambda: False)
    monkeypatch.setattr(faillock, "own_tally", lambda: (_ for _ in ()).throw(AssertionError("read")))
    privilege.run_privileged(["true"])
    assert fake_run.last_call() == ["pkexec", "true"]


def test_reset_asks_every_time_and_reading_doesnt():
    from atropa import helper

    assert helper.validate_command(["faillock", "--user", "mum"]) == (helper.KEEP, ["--user", "mum"])
    assert helper.validate_command(["faillock", "--user", "mum", "--reset"])[0] == helper.ASK
    assert helper.needs_fresh_auth(["faillock", "--user", "mum", "--reset"])
