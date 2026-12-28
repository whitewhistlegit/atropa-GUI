"""
atropa.backend.timers
-----------------------
Scheduled tasks: systemd timers (the machine's and your own) and cron.

Everything here reads without root. When a timer last fired comes from
systemd; whether that run worked comes from the journal, because systemd
forgets a finished oneshot service's result once it unloads the unit.
Running a task now, or switching a timer on or off, goes through the same
systemctl calls as the Services page.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .privilege import CommandResult, run_privileged, run_unprivileged

# systemd's catalog IDs for a unit's lifecycle messages.
_STARTING = "7d4958e842da4a758f6c1cdc7b36dcc5"  # "Starting X..."
_PROCESS_EXIT = "98e322203f7a4ed290d09fe03c09fe15"  # "Main process exited, code=..., status=N"
_UNIT_FAILED = "d9b373ed55a64feb8242e02dbe79a49c"  # "Failed with result 'exit-code'"
_UNIT_SUCCESS = "7ad2d189f7e94e70a38c781354912448"  # "Deactivated successfully"
_JOB_DONE = "39f53479d3a045ac8e11786248231fbf"  # "Finished X" / "Started X" (JOB_RESULT=done)
_JOB_FAILED = "be02cf6855d2428ba40df7e9d022f03d"  # "Failed to start X"
_LIFECYCLE = {_STARTING, _PROCESS_EXIT, _UNIT_FAILED, _UNIT_SUCCESS, _JOB_DONE, _JOB_FAILED}

_SCHEDULE = re.compile(r"\{\s*(?P<key>\w+)=(?P<value>.*?)\s*;\s*next_elapse=")
_WEEKDAYS = {"Mon": "Monday", "Tue": "Tuesday", "Wed": "Wednesday", "Thu": "Thursday",
             "Fri": "Friday", "Sat": "Saturday", "Sun": "Sunday"}
_MONOTONIC = {
    "OnBootUSec": "{} after boot",
    "OnStartupUSec": "{} after the service manager starts",
    "OnActiveUSec": "{} after the timer starts",
    "OnUnitActiveUSec": "every {} after the last run started",
    "OnUnitInactiveUSec": "{} after the last run finished",
}


@dataclass
class Run:
    """One run of a timer's service, as the journal recorded it."""
    started: datetime | None = None
    result: str = ""  # "success", "running", or systemd's failure result ("exit-code", "timeout", ...)
    exit_status: int | None = None

    @property
    def failed(self) -> bool:
        return self.result not in ("", "success", "running")

    def describe(self) -> str:
        if self.result == "success":
            return "succeeded"
        if self.result == "running":
            return "still running"
        if self.failed:
            if self.result == "exit-code" and self.exit_status is not None:
                return f"failed (exit status {self.exit_status})"
            return f"failed ({self.result})"
        return "result not in the journal"


@dataclass
class Timer:
    unit: str
    service: str
    user: bool  # a timer of your own service manager (systemctl --user)
    description: str = ""
    schedule: list = field(default_factory=list)  # human-readable triggers
    next: datetime | None = None
    last: datetime | None = None
    persistent: bool = False  # catches up on a run missed while the machine was off
    unit_file_state: str = ""  # enabled / disabled / static / ...
    active: str = ""  # the timer's ActiveState
    run: Run = field(default_factory=Run)

    @property
    def can_toggle(self) -> bool:
        """static timers are pulled in by something else and can't be enabled or disabled by themselves."""
        return self.unit_file_state in ("enabled", "disabled")

    @property
    def enabled(self) -> bool:
        return self.unit_file_state == "enabled" or self.active == "active"


@dataclass
class TimerList:
    timers: list = field(default_factory=list)
    error: str = ""  # why the list couldn't be read at all
    journal_note: str = ""  # why run results may be missing (journal access)


# -- schedules ------------------------------------------------------------------

def describe_calendar(spec: str) -> str:
    """A few common OnCalendar shapes in words; anything else as systemd wrote it."""
    spec = spec.strip()
    m = re.fullmatch(r"(?:(?P<day>Mon|Tue|Wed|Thu|Fri|Sat|Sun) )?\*-\*-(?P<date>\*|\d\d) "
                     r"(?P<h>\*|\d\d):(?P<m>\d\d):00", spec)
    if not m:
        return spec
    hour, minute = m.group("h"), m.group("m")
    if hour == "*":
        return "every hour" if minute == "00" else f"every hour at :{minute}"
    at = f"at {hour}:{minute}"
    if m.group("day") and m.group("date") == "*":
        return f"every {_WEEKDAYS[m.group('day')]} {at}"
    if m.group("day"):
        return spec
    if m.group("date") == "*":
        return f"every day {at}"
    return f"monthly on day {int(m.group('date'))} {at}"


def parse_schedule(props: dict) -> list[str]:
    triggers = []
    for line in props.get("TimersCalendar", []) + props.get("TimersMonotonic", []):
        m = _SCHEDULE.search(line)
        if not m:
            continue
        key, value = m.group("key"), m.group("value")
        if key == "OnCalendar":
            triggers.append(describe_calendar(value))
        else:
            triggers.append(_MONOTONIC.get(key, key + " {}").format(value))
    return triggers


# -- reading --------------------------------------------------------------------

def _systemctl(user: bool) -> list[str]:
    return ["systemctl", "--user"] if user else ["systemctl"]


def _when(microseconds) -> datetime | None:
    try:
        value = int(microseconds or 0)
    except (TypeError, ValueError):
        return None
    return datetime.fromtimestamp(value / 1_000_000) if value > 0 else None


def _unix(value: str) -> datetime | None:
    """systemctl show --timestamp=unix values: "@1798412407"; empty when unset."""
    m = re.fullmatch(r"@(\d+)", (value or "").strip())
    return datetime.fromtimestamp(int(m.group(1))) if m else None


def parse_show(text: str) -> dict[str, dict]:
    """`systemctl show A B ...` output: {Id: {property: value or [values]}} (Timers* may repeat)."""
    units = {}
    for block in text.split("\n\n"):
        props: dict = {"TimersCalendar": [], "TimersMonotonic": []}
        for line in block.splitlines():
            key, sep, value = line.partition("=")
            if not sep:
                continue
            if key in ("TimersCalendar", "TimersMonotonic"):
                props[key].append(value)
            else:
                props[key] = value
        if props.get("Id"):
            units[props["Id"]] = props
    return units


def parse_runs(journal_json: str) -> dict[str, Run]:
    """
    The latest run of each unit from `journalctl -o json` lifecycle records
    (oldest first). "Starting X..." opens a run, and the start job's
    "Finished"/"Failed to start" closes it; a service that logs no
    "Starting" (Type=simple) opens one with its "Started X". The exit,
    failure and "Deactivated successfully" records settle how it went.
    """
    runs: dict[str, Run] = {}
    starting: set[str] = set()  # units whose run opened with "Starting" and whose start job hasn't closed
    for line in journal_json.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        kind = record.get("MESSAGE_ID")
        unit = record.get("USER_UNIT") or record.get("UNIT")
        if kind not in _LIFECYCLE or not unit:
            continue
        when = _when(record.get("__REALTIME_TIMESTAMP"))
        if kind == _STARTING:
            runs[unit] = Run(started=when, result="running")
            starting.add(unit)
            continue
        if kind in (_JOB_DONE, _JOB_FAILED):
            failed = kind == _JOB_FAILED or record.get("JOB_RESULT", "done") != "done"
            if unit in starting:
                starting.discard(unit)
                run = runs[unit]
                if failed and not run.failed:
                    run.result = record.get("JOB_RESULT") or "failed"
                elif not failed and run.result == "running":
                    run.result = "success"
            else:
                runs[unit] = Run(started=when, result=(record.get("JOB_RESULT") or "failed") if failed else "success")
            continue
        run = runs.setdefault(unit, Run())
        if kind == _PROCESS_EXIT:
            try:
                run.exit_status = int(record.get("EXIT_STATUS", ""))
            except ValueError:
                pass
        elif kind == _UNIT_FAILED:
            run.result = record.get("UNIT_RESULT") or "failed"
        elif kind == _UNIT_SUCCESS and not run.failed:
            run.result = "success"
    return runs


def _journal_runs(services: list[str], since: datetime | None, user: bool) -> tuple[dict[str, Run], str]:
    if not services or since is None:
        return {}, ""
    argv = ["journalctl", "--user"] if user else ["journalctl"]
    argv += ["-o", "json", "--no-pager", f"--since=@{int(since.timestamp()) - 60}",
             "--output-fields=MESSAGE_ID,UNIT,USER_UNIT,EXIT_STATUS,UNIT_RESULT,JOB_RESULT"]
    for service in services:
        argv += ["-u", service]
    result = run_unprivileged(argv, timeout=60)
    note = ""
    if "not seeing messages" in result.stderr.lower() or "no journal files" in result.stderr.lower():
        note = ("Your account can't read the system journal, so whether each run worked isn't shown. "
                "Members of the wheel or systemd-journal group can read it.")
    return parse_runs(result.stdout), note


def list_timers(user: bool = False) -> TimerList:
    """Every timer of the system manager (or yours, with user=True), with its schedule and last run."""
    result = run_unprivileged([*_systemctl(user), "list-timers", "--all", "--output=json"], timeout=30)
    if not result.ok:
        return TimerList(error=(result.stderr.strip() or "systemctl list-timers failed").splitlines()[-1])
    try:
        listed = json.loads(result.stdout or "[]")
    except ValueError:
        return TimerList(error="systemctl list-timers didn't return JSON (systemd older than 251?)")

    timers = [Timer(unit=item.get("unit", ""), service=item.get("activates") or "", user=user,
                    next=_when(item.get("next")), last=_when(item.get("last")))
              for item in listed if item.get("unit")]
    if not timers:
        return TimerList()

    units = [t.unit for t in timers] + [t.service for t in timers if t.service]
    shown = run_unprivileged([*_systemctl(user), "show", "--timestamp=unix",
                              "--property=Id,Description,TimersCalendar,TimersMonotonic,Persistent,"
                              "UnitFileState,ActiveState,LastTriggerUSec", "--", *units], timeout=30)
    props = parse_show(shown.stdout)
    for timer in timers:
        tp, sp = props.get(timer.unit, {}), props.get(timer.service, {})
        timer.description = sp.get("Description") or tp.get("Description", "")
        timer.schedule = parse_schedule(tp)
        timer.persistent = tp.get("Persistent") == "yes"
        timer.unit_file_state = tp.get("UnitFileState", "")
        timer.active = tp.get("ActiveState", "")
        timer.last = timer.last or _unix(tp.get("LastTriggerUSec", ""))
        if sp.get("ActiveState") in ("active", "activating", "reloading") and sp.get("Description"):
            timer.run = Run(result="running")

    oldest = min((t.last for t in timers if t.last), default=None)
    runs, note = _journal_runs(sorted({t.service for t in timers if t.service}), oldest, user)
    for timer in timers:
        if timer.run.result != "running" and timer.service in runs:
            timer.run = runs[timer.service]
    timers.sort(key=lambda t: (not t.run.failed, t.unit))
    return TimerList(timers=timers, journal_note=note)


def relative(when: datetime | None, now: datetime | None = None) -> str:
    """How far `when` is from now: "in 5 h", "12 min ago", "in 3 days"; "" when unknown."""
    if when is None:
        return ""
    now = now or datetime.now()
    seconds = int((when - now).total_seconds())
    future, seconds = seconds >= 0, abs(seconds)
    if seconds < 60:
        span = "under a minute"
    elif seconds < 3600:
        span = f"{seconds // 60} min"
    elif seconds < 2 * 86400:
        hours, minutes = divmod(seconds // 60, 60)
        span = f"{hours} h" + (f" {minutes} min" if hours < 6 and minutes else "")
    else:
        span = f"{seconds // 86400} days"
    return f"in {span}" if future else f"{span} ago"


# -- actions --------------------------------------------------------------------

def run_now(timer: Timer) -> CommandResult:
    """Start the timer's service once, now (the schedule is untouched)."""
    if timer.user:
        return run_unprivileged(["systemctl", "--user", "start", timer.service], timeout=120)
    return run_privileged(["systemctl", "start", timer.service])


def set_enabled(timer: Timer, on: bool) -> CommandResult:
    """Enable and start the timer, or disable and stop it."""
    argv = ["systemctl", "enable" if on else "disable", timer.unit, "--now"]
    if timer.user:
        return run_unprivileged(["systemctl", "--user", *argv[1:]], timeout=60)
    return run_privileged(argv)


def journal(timer: Timer, lines: int = 100) -> str:
    argv = ["journalctl", "--user"] if timer.user else ["journalctl"]
    result = run_unprivileged([*argv, "-u", timer.service, "-n", str(lines), "--no-pager"], timeout=30)
    notes = result.stderr.strip()
    return f"{result.stdout}\n{notes}\n" if notes else result.stdout


# -- cron -----------------------------------------------------------------------

CRON_FILES = (Path("/etc/crontab"), Path("/etc/cron.d"))
CRON_DIRS = {"hourly": Path("/etc/cron.hourly"), "daily": Path("/etc/cron.daily"),
             "weekly": Path("/etc/cron.weekly"), "monthly": Path("/etc/cron.monthly")}
_CRON_NICKNAMES = {"@reboot": "at boot", "@yearly": "yearly", "@annually": "yearly", "@monthly": "monthly",
                   "@weekly": "weekly", "@daily": "daily", "@midnight": "daily", "@hourly": "hourly"}
_CRON_DAEMONS = ("cronie.service", "cron.service", "crond.service", "fcron.service", "dcron.service")


@dataclass
class CronJob:
    schedule: str
    command: str
    source: str  # the file, "your crontab", or the run-parts directory
    user: str = ""


@dataclass
class CronState:
    installed: bool = False  # a crontab command or cron files exist
    daemon: str = ""  # the cron service found
    running: bool = False
    jobs: list = field(default_factory=list)
    unreadable: list = field(default_factory=list)


def parse_crontab(text: str, source: str, system: bool) -> list[CronJob]:
    """
    Jobs from a crontab: five time fields (or an @nickname), then - in
    /etc/crontab and /etc/cron.d - the user, then the command. Comments and
    VAR=value lines are skipped.
    """
    jobs = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            continue
        fields = line.split()
        if fields[0].startswith("@"):
            schedule, rest = _CRON_NICKNAMES.get(fields[0], fields[0]), fields[1:]
        elif len(fields) >= 6:
            schedule, rest = " ".join(fields[:5]), fields[5:]
        else:
            continue
        user = ""
        if system and rest:
            user, rest = rest[0], rest[1:]
        if rest:
            jobs.append(CronJob(schedule=schedule, command=" ".join(rest), source=source, user=user))
    return jobs


def cron_state() -> CronState:
    state = CronState()
    for path in CRON_FILES:
        files = sorted(p for p in path.iterdir() if p.is_file()) if path.is_dir() else [path]
        for file in files:
            if not file.exists():
                continue
            state.installed = True
            try:
                state.jobs += parse_crontab(file.read_text(errors="replace"), str(file), system=True)
            except OSError:
                state.unreadable.append(str(file))
    for name, directory in CRON_DIRS.items():
        try:
            scripts = sorted(p.name for p in directory.iterdir() if p.is_file() and not p.name.startswith("."))
        except OSError:
            continue
        state.installed = True
        state.jobs += [CronJob(schedule=name, command=str(directory / s), source=str(directory), user="root")
                       for s in scripts]
    try:
        mine = run_unprivileged(["crontab", "-l"], timeout=10)
        state.installed = True
        if mine.ok:
            state.jobs += parse_crontab(mine.stdout, "your crontab", system=False)
    except Exception:  # noqa: BLE001 - no crontab command: no cron implementation installed
        pass
    if state.installed:
        shown = run_unprivileged(["systemctl", "show", "--property=Id,LoadState,ActiveState", "--",
                                  *_CRON_DAEMONS], timeout=10)
        for unit, props in parse_show(shown.stdout).items():
            if props.get("LoadState") == "loaded":
                state.daemon = state.daemon or unit
                if props.get("ActiveState") == "active":
                    state.daemon, state.running = unit, True
    return state
