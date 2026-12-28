"""atropa.backend.faillock and the faillock guard in privilege.py."""
from __future__ import annotations

from datetime import datetime, timedelta

from atropa.backend import faillock, privilege

def _output(*records: str) -> str:
    return "me:\nWhen                Type  Source                                           Valid\n" + "\n".join(records)


def _recent(*seconds_ago: int) -> str:
    now = datetime.now()
    return _output(*(f"{now - timedelta(seconds=s):%Y-%m-%d %H:%M:%S} TTY x V" for s in seconds_ago))


def test_invalid_records_dont_count_and_the_window_is_from_the_latest():
    t = faillock.parse("me", _recent(60, 180, 1800), 3, 900, 600)
    assert t.counted == 2  # 1800 s before the latest is outside fail_interval
    now = datetime.now()
    t = faillock.parse("me", _output(f"{now - timedelta(seconds=60):%Y-%m-%d %H:%M:%S} TTY x V",
                                     f"{now - timedelta(seconds=30):%Y-%m-%d %H:%M:%S} TTY x I"), 3, 900, 600)
    assert len(t.times) == 1


def test_two_of_three_is_the_last_try_and_three_is_locked():
    two = faillock.parse("me", _recent(120, 60), 3, 900, 600)
    assert two.last_try and not two.locked and "one more locks it" in two.describe()
    three = faillock.parse("me", _recent(30, 20, 10), 3, 900, 600)
    assert three.locked and three.locked_until is not None and "Locked after 3 failures" in three.describe()


def test_unlock_time_zero_locks_until_reset_even_with_old_records():
    """pam_faillock: with unlock_time 0, three failures an hour ago still lock the account."""
    t = faillock.parse("me", _recent(3600, 3590, 3580), 3, 900, 0)
    assert t.locked and t.locked_until is None and "until an admin resets it" in t.describe()


def test_a_lock_longer_than_the_window_still_holds_after_the_window():
    """unlock_time 3600 > fail_interval 900: locked 20 minutes after the last failure, though it's out of the window."""
    t = faillock.parse("me", _recent(1220, 1210, 1200), 3, 900, 3600)
    assert t.locked and t.counted == 3


def _guarded(monkeypatch, tally):
    monkeypatch.setattr(privilege, "PROMPT_GUARD_ENABLED", True)
    monkeypatch.setattr(privilege, "_will_prompt", lambda argv: True)
    monkeypatch.setattr(privilege, "_polkit_asks_for_own_password", lambda: True)
    monkeypatch.setattr(privilege.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(faillock, "own_tally", lambda: tally)


def test_a_locked_account_isnt_prompted_at_all(monkeypatch, fake_run, fake_which):
    recent = datetime.now()
    locked = faillock.Tally("me", [recent, recent, recent], 3, 900, 600)
    _guarded(monkeypatch, locked)
    result = privilege.run_privileged(["true"])
    assert result.returncode == privilege.CANCELLED_RETURNCODE and "locked by pam_faillock" in result.stderr
    assert fake_run.calls == []


def test_the_last_try_asks_first(monkeypatch, fake_run, fake_which):
    _guarded(monkeypatch, faillock.Tally("me", [datetime.now(), datetime.now()], 3, 900, 600))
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


def test_no_guard_when_polkit_already_holds_the_authorization(monkeypatch, fake_run, fake_which):
    """The later steps of a multi-step change - its rollback included - don't prompt, so they aren't refused."""
    recent = datetime.now()
    _guarded(monkeypatch, faillock.Tally("me", [recent] * 3, 3, 900, 600))
    monkeypatch.setattr(privilege, "_will_prompt", lambda argv: False)
    privilege.run_privileged(["true"])
    assert fake_run.last_call() == ["pkexec", "true"]


def test_will_prompt_asks_pkcheck_only_for_the_keep_tier(monkeypatch, fake_run, fake_which, tmp_path):
    from atropa import helper as helper_policy

    fake_which.update({"pkexec", "pkcheck"})
    monkeypatch.setattr(privilege, "helper_available", lambda: True)
    monkeypatch.setattr(helper_policy, "needs_fresh_auth", lambda argv: argv[0] == "setenforce")
    fake_run.set_response(["pkcheck"], returncode=0)
    assert privilege._will_prompt(["systemctl", "restart", "sshd"]) is False  # authorization still held
    fake_run.set_response(["pkcheck"], returncode=2)
    assert privilege._will_prompt(["systemctl", "restart", "sshd"]) is True
    assert privilege._will_prompt(["setenforce", "0"]) is True  # the ask tier always asks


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
