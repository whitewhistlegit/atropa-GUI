"""atropa.ui.pages.scheduled_tasks - Scheduled Tasks module: systemd timers and cron."""

from __future__ import annotations

from datetime import datetime

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gtk  # noqa: E402

from atropa.backend import timers
from atropa.ui.pages import BasePage, esc

JOURNAL_LINES = 100


def relative(when: datetime | None, now: datetime | None = None) -> str:
    """"in 5 h", "12 min ago", "in 3 days"; "" when unknown."""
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


def timer_subtitle(timer: timers.Timer, now: datetime | None = None) -> str:
    parts = []
    if timer.schedule:
        parts.append(", ".join(timer.schedule))
    if timer.last is None:
        parts.append("hasn't run yet")
    else:
        parts.append(f"last run {relative(timer.last, now)}, {timer.run.describe()}")
    if timer.next is not None:
        parts.append(f"next {relative(timer.next, now)}")
    elif timer.active != "active":
        parts.append("off")
    return " · ".join(parts)


def timer_tooltip(timer: timers.Timer) -> str:
    lines = [f"{timer.unit} starts {timer.service}"]
    if timer.last:
        lines.append(f"Last run: {timer.last:%Y-%m-%d %H:%M}")
    if timer.next:
        lines.append(f"Next run: {timer.next:%Y-%m-%d %H:%M}")
    if timer.persistent:
        lines.append("Persistent: a run missed while the machine was off happens at the next boot")
    if timer.unit_file_state == "static":
        lines.append("Static: started by another unit, so it can't be switched on or off here")
    return "\n".join(lines)


class ScheduledTasksPage(BasePage):
    def __init__(self) -> None:
        super().__init__()
        self.system_group = self.add_group(
            "This machine's timers", "What systemd runs on a schedule for the whole system. Failed runs are listed first.")
        refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic", valign=Gtk.Align.CENTER,
                                 css_classes=["flat"], tooltip_text="Read the timers again")
        refresh_btn.connect("clicked", lambda _b: self.refresh())
        self.system_group.set_header_suffix(refresh_btn)
        self.user_group = self.add_group("Your timers", "Run by your own service manager while you're logged in")
        self.cron_group = self.add_group("Cron", "Jobs in crontabs, if a cron daemon is installed")
        self._rows: dict = {self.system_group: [], self.user_group: [], self.cron_group: []}
        self.refresh()

    # -- loading ------------------------------------------------------------------

    def refresh(self) -> None:
        for group, user in ((self.system_group, False), (self.user_group, True)):
            self._reset(group, "Reading timers…")
            self.run_async(lambda user=user: timers.list_timers(user=user),
                           lambda result, error, group=group: self._on_timers(group, result, error))
        self._reset(self.cron_group, "Reading crontabs…")
        self.run_async(timers.cron_state, self._on_cron)

    def _reset(self, group: Adw.PreferencesGroup, message: str) -> None:
        self.clear_rows(group, self._rows[group])
        self._rows[group] = [self.start_loading(group, message)]

    def _add(self, group: Adw.PreferencesGroup, row: Gtk.Widget) -> None:
        group.add(row)
        self._rows[group].append(row)

    def _info(self, group: Adw.PreferencesGroup, title: str, subtitle: str = "", warning: bool = False) -> None:
        row = Adw.ActionRow(title=esc(title), subtitle=esc(subtitle))
        if warning:
            icon = Gtk.Image.new_from_icon_name("dialog-warning-symbolic")
            icon.add_css_class("warning")
            row.add_prefix(icon)
        self._add(group, row)

    def _on_timers(self, group: Adw.PreferencesGroup, result: timers.TimerList, error) -> bool:
        self.clear_rows(group, self._rows[group])
        self._rows[group] = []
        if error or result.error:
            self._info(group, "Couldn't read the timers", str(error or result.error), warning=True)
            return False
        if result.journal_note:
            self._info(group, "Run results unavailable", result.journal_note, warning=True)
        if not result.timers:
            self._info(group, "No timers")
            return False
        failed = sum(1 for t in result.timers if t.run.failed)
        if failed:
            self._info(group, f"{failed} timer{'s' if failed != 1 else ''} failed on the last run",
                       "Open the journal to see why", warning=True)
        for timer in result.timers:
            self._add(group, self._timer_row(timer))
        return False

    def _timer_row(self, timer: timers.Timer) -> Adw.ActionRow:
        title = timer.description or timer.unit.removesuffix(".timer")
        row = Adw.ActionRow(title=esc(title), subtitle=esc(timer_subtitle(timer)))
        row.set_subtitle_lines(3)
        row.set_tooltip_text(timer_tooltip(timer))
        icon = Gtk.Image.new_from_icon_name(
            "dialog-error-symbolic" if timer.run.failed else "alarm-symbolic")
        if timer.run.failed:
            icon.add_css_class("error")
        row.add_prefix(icon)

        journal_btn = Gtk.Button(icon_name="text-x-generic-symbolic", valign=Gtk.Align.CENTER,
                                 css_classes=["flat"], tooltip_text=f"Show the journal of {timer.service}")
        journal_btn.connect("clicked", lambda _b: self._show_journal(timer))
        row.add_suffix(journal_btn)

        run_btn = Gtk.Button(icon_name="media-playback-start-symbolic", valign=Gtk.Align.CENTER,
                             css_classes=["flat"], tooltip_text="Run it now, once")
        run_btn.set_sensitive(bool(timer.service) and timer.run.result != "running")
        run_btn.connect("clicked", lambda _b: self._on_run_now(timer))
        row.add_suffix(run_btn)

        if timer.can_toggle:
            switch = Gtk.Switch(active=timer.enabled, valign=Gtk.Align.CENTER,
                                tooltip_text="Switch the schedule on or off")
            switch.connect("state-set", self._on_toggle, timer)
            row.add_suffix(switch)
        return row

    def _on_cron(self, state: timers.CronState, error) -> bool:
        group = self.cron_group
        self.clear_rows(group, self._rows[group])
        self._rows[group] = []
        if error:
            self._info(group, "Couldn't read the crontabs", str(error), warning=True)
            return False
        if not state.installed:
            self._info(group, "No cron installed", "On Arch, systemd timers above do this job")
            return False
        if state.jobs and not state.running:
            daemon = state.daemon or "No cron daemon"
            self._info(group, f"{daemon} isn't running, so none of these jobs run",
                       "Start and enable it on the Services page if you want them to", warning=True)
        for path in state.unreadable:
            self._info(group, f"Couldn't read {path}")
        if not state.jobs:
            self._info(group, "No cron jobs")
        for job in state.jobs:
            details = [job.schedule]
            if job.user:
                details.append(f"as {job.user}")
            details.append(job.source)
            row = Adw.ActionRow(title=esc(job.command), subtitle=esc(" · ".join(details)))
            row.set_title_lines(2)
            self._add(group, row)
        return False

    # -- actions ------------------------------------------------------------------

    def _on_run_now(self, timer: timers.Timer) -> None:
        body = f"Starts {timer.service} once, outside its schedule."
        if not timer.user:
            body += " It runs as the system, so Atropa asks for your password."
        self.confirm(f"Run {timer.description or timer.service} now?", body, "Run Now",
                     lambda: self.run_action(lambda: timers.run_now(timer),
                                             lambda r, e: self.handle_command_result(r, e, f"Ran {timer.service}")),
                     destructive=False)

    def _on_toggle(self, switch: Gtk.Switch, requested: bool, timer: timers.Timer) -> bool:
        confirm = None
        if not requested:
            confirm = (f"Switch off {timer.unit}?",
                       f"{timer.service} stops running on its schedule until you switch it back on.",
                       "Switch Off")
        return self.apply_switch(switch, requested, lambda: timers.set_enabled(timer, requested), confirm=confirm,
                                 on_done=lambda r, e: self.handle_command_result(
                                     r, e, f"{timer.unit} {'on' if requested else 'off'}"))

    def _show_journal(self, timer: timers.Timer) -> None:
        buffer = Gtk.TextBuffer()
        buffer.set_text("Loading…")
        text_view = Gtk.TextView(buffer=buffer, editable=False, monospace=True, cursor_visible=False)
        text_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        scroller = Gtk.ScrolledWindow(min_content_height=360, min_content_width=560)
        scroller.set_child(text_view)
        dialog = Adw.AlertDialog(heading=f"Journal: {timer.service}",
                                 body=f"The last {JOURNAL_LINES} lines, newest at the bottom.")
        dialog.set_heading_use_markup(False)
        dialog.set_extra_child(scroller)
        dialog.add_response("close", "Close")

        def on_loaded(result, error) -> bool:
            buffer.set_text(f"Couldn't read the journal: {error}" if error
                            else (result.strip() or "No journal entries for this service."))
            buffer.place_cursor(buffer.get_end_iter())
            text_view.scroll_to_mark(buffer.get_insert(), 0.0, True, 0.0, 1.0)
            return False

        self.run_async(lambda: timers.journal(timer, JOURNAL_LINES), on_loaded)
        dialog.present(self.get_root())
