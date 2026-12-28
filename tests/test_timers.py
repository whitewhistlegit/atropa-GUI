"""Scheduled tasks: timer schedules, last-run results from the journal, and cron."""

from __future__ import annotations

import json
from datetime import datetime, timedelta

import pytest

from atropa.backend import timers

STARTING, EXIT, FAILED = timers._STARTING, timers._PROCESS_EXIT, timers._UNIT_FAILED
SUCCESS, JOB_DONE, JOB_FAILED = timers._UNIT_SUCCESS, timers._JOB_DONE, timers._JOB_FAILED


def _journal(*records) -> str:
    return "\n".join(json.dumps({"__REALTIME_TIMESTAMP": str(1_798_000_000_000_000 + i), **r})
                     for i, r in enumerate(records))


# -- schedules ------------------------------------------------------------------

@pytest.mark.parametrize("spec, words", [
    ("*-*-* 00:00:00", "every day at 00:00"),
    ("Mon *-*-* 00:00:00", "every Monday at 00:00"),
    ("*-*-01 03:30:00", "monthly on day 1 at 03:30"),
    ("*-*-* *:00:00", "every hour"),
    ("*-*-* *:15:00", "every hour at :15"),
    ("Mon..Fri *-*-* 09:00:00", "Mon..Fri *-*-* 09:00:00"),  # anything else stays as systemd wrote it
])
def test_describe_calendar(spec, words):
    assert timers.describe_calendar(spec) == words


def test_schedule_lists_every_trigger():
    props = timers.parse_show(
        "Id=systemd-tmpfiles-clean.timer\n"
        "TimersMonotonic={ OnUnitActiveUSec=1d ; next_elapse=1d 15min }\n"
        "TimersMonotonic={ OnBootUSec=15min ; next_elapse=15min }\n")
    assert timers.parse_schedule(props["systemd-tmpfiles-clean.timer"]) == [
        "every 1d after the last run started", "15min after boot"]


# -- runs -----------------------------------------------------------------------

def test_a_failed_oneshot_run_keeps_its_exit_status():
    runs = timers.parse_runs(_journal(
        {"MESSAGE_ID": STARTING, "UNIT": "aide-check.service"},
        {"MESSAGE_ID": EXIT, "UNIT": "aide-check.service", "EXIT_STATUS": "7"},
        {"MESSAGE_ID": FAILED, "UNIT": "aide-check.service", "UNIT_RESULT": "exit-code"},
        {"MESSAGE_ID": JOB_FAILED, "UNIT": "aide-check.service", "JOB_RESULT": "failed"},
    ))
    run = runs["aide-check.service"]
    assert run.failed and run.exit_status == 7
    assert run.describe() == "failed (exit status 7)"


def test_only_the_latest_run_counts():
    runs = timers.parse_runs(_journal(
        {"MESSAGE_ID": STARTING, "UNIT": "x.service"},
        {"MESSAGE_ID": FAILED, "UNIT": "x.service", "UNIT_RESULT": "timeout"},
        {"MESSAGE_ID": STARTING, "UNIT": "x.service"},
        {"MESSAGE_ID": SUCCESS, "UNIT": "x.service"},
        {"MESSAGE_ID": JOB_DONE, "UNIT": "x.service", "JOB_RESULT": "done"},
    ))
    assert runs["x.service"].result == "success"


def test_a_service_without_starting_records_opens_its_run_with_started():
    # Type=simple services log "Started X" (a done start job) and no "Starting".
    runs = timers.parse_runs(_journal(
        {"MESSAGE_ID": JOB_DONE, "UNIT": "s.service", "JOB_RESULT": "done"},
        {"MESSAGE_ID": FAILED, "UNIT": "s.service", "UNIT_RESULT": "exit-code"},
        {"MESSAGE_ID": JOB_DONE, "UNIT": "s.service", "JOB_RESULT": "done"},
    ))
    assert runs["s.service"].result == "success"  # the later run replaced the failed one


def test_a_started_run_without_an_outcome_is_running():
    runs = timers.parse_runs(_journal({"MESSAGE_ID": STARTING, "UNIT": "long.service"}))
    assert runs["long.service"].result == "running" and not runs["long.service"].failed


def test_user_units_are_keyed_by_user_unit():
    runs = timers.parse_runs(_journal(
        {"MESSAGE_ID": STARTING, "USER_UNIT": "mine.service", "UNIT": "user@1000.service"},
        {"MESSAGE_ID": SUCCESS, "USER_UNIT": "mine.service", "UNIT": "user@1000.service"},
    ))
    assert runs["mine.service"].result == "success" and "user@1000.service" not in runs


def test_unrelated_and_broken_journal_lines_are_ignored():
    text = _journal({"MESSAGE_ID": "0" * 32, "UNIT": "x.service"}) + "\nnot json\n"
    assert timers.parse_runs(text) == {}


# -- the list -------------------------------------------------------------------

def _listing(fake_run, journal="", journal_err="", user=False):
    prefix = ["systemctl", "--user"] if user else ["systemctl"]
    now = datetime.now()
    fake_run.set_response([*prefix, "list-timers"], stdout=json.dumps([
        {"unit": "aide-check.timer", "activates": "aide-check.service",
         "next": int((now + timedelta(hours=5)).timestamp() * 1e6), "last": int((now - timedelta(hours=3)).timestamp() * 1e6)},
        {"unit": "fstrim.timer", "activates": "fstrim.service",
         "next": int((now + timedelta(days=3)).timestamp() * 1e6), "last": 0},
    ]))
    fake_run.set_response([*prefix, "show"], stdout=(
        "Id=aide-check.timer\nUnitFileState=enabled\nActiveState=active\nPersistent=yes\n"
        "TimersCalendar={ OnCalendar=*-*-* 00:00:00 ; next_elapse=@1798498800 }\n\n"
        "Id=fstrim.timer\nUnitFileState=static\nActiveState=active\n"
        "TimersCalendar={ OnCalendar=Mon *-*-* 00:00:00 ; next_elapse=@1798498800 }\n\n"
        "Id=aide-check.service\nDescription=AIDE check\nActiveState=inactive\n\n"
        "Id=fstrim.service\nDescription=Discard unused blocks\nActiveState=inactive\n"))
    fake_run.set_response(["journalctl"], stdout=journal, stderr=journal_err)


def test_list_timers_puts_failed_runs_first(fake_run):
    _listing(fake_run, journal=_journal(
        {"MESSAGE_ID": STARTING, "UNIT": "aide-check.service"},
        {"MESSAGE_ID": EXIT, "UNIT": "aide-check.service", "EXIT_STATUS": "7"},
        {"MESSAGE_ID": FAILED, "UNIT": "aide-check.service", "UNIT_RESULT": "exit-code"}))
    listed = timers.list_timers()
    first, second = listed.timers
    assert first.unit == "aide-check.timer" and first.run.failed and first.persistent
    assert first.schedule == ["every day at 00:00"] and first.can_toggle
    assert second.last is None and not second.can_toggle  # static: started by something else
    journal_call = next(c for c in fake_run.calls if c[0] == "journalctl")
    assert "aide-check.service" in journal_call and "fstrim.service" in journal_call


def test_an_unreadable_system_journal_is_explained(fake_run):
    _listing(fake_run, journal_err="Hint: You are currently not seeing messages from other users and the system.")
    assert "can't read the system journal" in timers.list_timers().journal_note


def test_user_timers_use_the_user_manager(fake_run):
    _listing(fake_run, user=True)
    timers.list_timers(user=True)
    assert all(call[:2] in (["systemctl", "--user"], ["journalctl", "--user"]) for call in fake_run.calls)


def test_a_failing_listing_is_an_error(fake_run):
    fake_run.set_response(["systemctl", "--user", "list-timers"], stderr="Failed to connect to bus", returncode=1)
    assert timers.list_timers(user=True).error == "Failed to connect to bus"


def test_run_now_and_switching_a_system_timer_need_root(fake_run):
    timer = timers.Timer(unit="aide-check.timer", service="aide-check.service", user=False)
    timers.run_now(timer)
    timers.set_enabled(timer, False)
    starts = [c for c in fake_run.calls if "start" in c or "disable" in c]
    assert any(c[-2:] == ["start", "aide-check.service"] for c in starts)
    assert any(c[-3:] == ["disable", "aide-check.timer", "--now"] for c in starts)
    assert all(c[0] != "systemctl" for c in starts)  # through the privileged prefix, not as the user


def test_your_own_timers_are_switched_without_root(fake_run):
    timer = timers.Timer(unit="mine.timer", service="mine.service", user=True)
    timers.set_enabled(timer, True)
    assert fake_run.last_call() == ["systemctl", "--user", "enable", "mine.timer", "--now"]


def test_the_helper_allows_the_timer_commands():
    from atropa import helper

    assert helper.COMMANDS["systemctl"](["start", "aide-check.service"])[1] == ["start", "aide-check.service"]
    assert helper.COMMANDS["systemctl"](["disable", "aide-check.timer", "--now"])[1][-1] == "--now"


# -- cron -----------------------------------------------------------------------

def test_parse_system_crontab():
    jobs = timers.parse_crontab(
        "# Run the hourly jobs\nSHELL=/bin/bash\nMAILTO=root\n"
        "01 * * * * root run-parts /etc/cron.hourly\n@reboot root /usr/local/bin/once\nbroken line\n",
        "/etc/cron.d/0hourly", system=True)
    assert [(j.schedule, j.user, j.command) for j in jobs] == [
        ("01 * * * *", "root", "run-parts /etc/cron.hourly"), ("at boot", "root", "/usr/local/bin/once")]


def test_parse_user_crontab_has_no_user_field():
    jobs = timers.parse_crontab("*/5 * * * * ~/bin/sync --quiet\n", "your crontab", system=False)
    assert jobs[0].command == "~/bin/sync --quiet" and jobs[0].user == ""


def test_cron_state_reports_a_stopped_daemon(fake_run, monkeypatch, tmp_path):
    crond = tmp_path / "cron.d"
    crond.mkdir()
    (crond / "0hourly").write_text("01 * * * * root run-parts /etc/cron.hourly\n")
    hourly = tmp_path / "cron.hourly"
    hourly.mkdir()
    (hourly / "0anacron").write_text("#!/bin/sh\n")
    monkeypatch.setattr(timers, "CRON_FILES", (tmp_path / "crontab", crond))
    monkeypatch.setattr(timers, "CRON_DIRS", {"hourly": hourly})
    fake_run.set_response(["crontab", "-l"], stderr="no crontab for you", returncode=1)
    fake_run.set_response(["systemctl", "show"], stdout=(
        "Id=cronie.service\nLoadState=loaded\nActiveState=inactive\n\n"
        "Id=cron.service\nLoadState=not-found\nActiveState=inactive\n"))
    state = timers.cron_state()
    assert state.installed and state.daemon == "cronie.service" and not state.running
    assert [j.source for j in state.jobs] == [str(crond / "0hourly"), str(hourly)]


def test_no_cron_at_all(fake_run, monkeypatch, tmp_path):
    monkeypatch.setattr(timers, "CRON_FILES", (tmp_path / "crontab", tmp_path / "cron.d"))
    monkeypatch.setattr(timers, "CRON_DIRS", {})

    def missing(*_a, **_k):
        raise FileNotFoundError("crontab")

    monkeypatch.setattr(timers, "run_unprivileged", missing)
    assert not timers.cron_state().installed


def test_relative_times():
    from atropa.ui.pages.scheduled_tasks import relative

    now = datetime(2026, 12, 28, 12, 0)
    assert relative(now + timedelta(hours=5, minutes=10), now) == "in 5 h 10 min"
    assert relative(now - timedelta(minutes=12), now) == "12 min ago"
    assert relative(now + timedelta(days=3, hours=1), now) == "in 3 days"
    assert relative(None, now) == ""
