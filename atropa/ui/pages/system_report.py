"""atropa.ui.pages.system_report - System Report: a redacted diagnostic report to paste when asking for help."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gdk, Gio, Gtk  # noqa: E402

from atropa.backend import sysreport
from atropa.ui.pages import BasePage, esc


class SystemReportPage(BasePage):
    def __init__(self) -> None:
        super().__init__()
        self._topics = list(sysreport.TOPICS)

        ask = self.add_group(
            "What's the problem?",
            "Picks the sections that help with that kind of problem. A short, focused report gets better answers "
            "than everything at once.")
        self.topic_row = Adw.ComboRow(title="Problem area", model=Gtk.StringList.new(self._topics))
        self.topic_row.connect("notify::selected", self._on_topic_changed)
        ask.add(self.topic_row)

        self.sections_group = self.add_group("Include")
        self._switches: dict[str, Adw.SwitchRow] = {}
        for section in sysreport.SECTIONS:
            row = Adw.SwitchRow(title=section.title, subtitle=section.description)
            self.sections_group.add(row)
            self._switches[section.key] = row

        privacy = self.add_group(
            "Privacy",
            "Nothing is read as root, so building a report never asks for your password. Nothing is sent "
            "anywhere: you save or copy the text yourself.")
        self.redact_row = Adw.SwitchRow(
            title="Hide personal details",
            subtitle=esc("Host and user names, home paths, MAC and IP addresses, UUIDs, disk serials, Wi-Fi "
                         "network names and the machine ID become placeholders like <user1>"),
            active=True)
        self.redact_row.connect("notify::active", self._on_redact_toggled)
        privacy.add(self.redact_row)
        build_row = Adw.ActionRow(title="Build the report", subtitle="Takes a few seconds")
        self.build_btn = Gtk.Button(label="Build", valign=Gtk.Align.CENTER, css_classes=["suggested-action"])
        self.build_btn.connect("clicked", self._on_build)
        build_row.add_suffix(self.build_btn)
        privacy.add(build_row)

        self.preview_group = self.add_group(
            "Preview",
            "Read it before you share it, and edit anything you'd rather keep to yourself. What you see here is "
            "exactly what gets saved or copied.")
        self.copy_btn = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="Copy to the clipboard",
                                   css_classes=["flat"], valign=Gtk.Align.CENTER, sensitive=False)
        self.copy_btn.connect("clicked", self._on_copy)
        self.save_btn = Gtk.Button(label="Save…", css_classes=["flat"], valign=Gtk.Align.CENTER, sensitive=False)
        self.save_btn.connect("clicked", self._on_save)
        suffix = Gtk.Box(spacing=6)
        suffix.append(self.copy_btn)
        suffix.append(self.save_btn)
        self.preview_group.set_header_suffix(suffix)

        self.buffer = Gtk.TextBuffer()
        self.buffer.set_text("Pick a problem area and press Build.")
        self.view = view = Gtk.TextView(buffer=self.buffer, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR,
                            top_margin=10, bottom_margin=10, left_margin=10, right_margin=10)
        scroller = Gtk.ScrolledWindow(min_content_height=420, css_classes=["card"])
        scroller.set_child(view)
        self.preview_group.add(scroller)

        self._built = False
        self._built_redacted = True
        self._pending_redacted = True
        self._apply_topic()

    # -- choices ------------------------------------------------------------------

    def refresh(self) -> None:
        """Nothing to load: the report is only built when asked for."""

    def _topic(self) -> str:
        return self._topics[self.topic_row.get_selected()]

    def _apply_topic(self) -> None:
        keys = set(sysreport.TOPICS[self._topic()])
        for key, row in self._switches.items():
            row.set_active(key in keys)

    def _on_topic_changed(self, *_args) -> None:
        self._apply_topic()

    def _on_redact_toggled(self, *_args) -> None:
        if not self._built:
            return
        if self.redact_row.get_active() and not self._built_redacted:
            # The preview has the details in it: don't let it be shared as if it were hidden.
            self.buffer.set_text("The report was built with personal details shown. Build it again to hide them.")
            self._built = False
            self.copy_btn.set_sensitive(False)
            self.save_btn.set_sensitive(False)
        elif not self.redact_row.get_active():
            self.notify("Build again to include the details: the preview still has them hidden")

    # -- building -----------------------------------------------------------------

    def _on_build(self, _btn: Gtk.Button) -> None:
        keys = [key for key, row in self._switches.items() if row.get_active()]
        if not keys:
            self.notify("Turn on at least one section", is_error=True)
            return
        self.build_btn.set_sensitive(False)
        self.build_btn.set_label("Building…")
        redact, topic = self.redact_row.get_active(), self._topic()
        self._pending_redacted = redact
        self.copy_btn.set_sensitive(False)
        self.save_btn.set_sensitive(False)
        self.run_async(lambda: sysreport.build(keys, redact=redact, topic=topic), self._on_built)

    def _on_built(self, text, error) -> bool:
        self.build_btn.set_sensitive(True)
        self.build_btn.set_label("Build")
        if error:
            self.notify(f"Couldn't build the report: {error}", is_error=True)
            return False
        self.buffer.set_text(text)
        self.buffer.place_cursor(self.buffer.get_start_iter())
        self.view.grab_focus()  # scrolls the page down to the preview
        self._built = True
        self._built_redacted = self._pending_redacted
        self.copy_btn.set_sensitive(True)
        self.save_btn.set_sensitive(True)
        lines = text.count("\n") + 1
        self.notify(f"Report ready: {lines} lines. Check it before you share it.")
        if self._built_redacted != self.redact_row.get_active():
            self._on_redact_toggled()  # switched while it was building: last, so it can lock sharing again
        return False

    def _text(self) -> str:
        return self.buffer.get_text(self.buffer.get_start_iter(), self.buffer.get_end_iter(), False)

    # -- sharing ------------------------------------------------------------------

    def _on_copy(self, _btn: Gtk.Button) -> None:
        display = Gdk.Display.get_default()
        if display is None:
            self.notify("No display to copy to", is_error=True)
            return
        display.get_clipboard().set(self._text())
        self.notify("Copied to the clipboard")

    def _on_save(self, _btn: Gtk.Button) -> None:
        dialog = Gtk.FileDialog()
        dialog.set_initial_name(sysreport.default_filename())
        dialog.save(self.get_root(), None, self._on_save_chosen)

    def _on_save_chosen(self, dialog: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
        try:
            gfile = dialog.save_finish(result)
        except Exception:  # noqa: BLE001 - cancelled
            return
        path = gfile.get_path() if gfile else None
        if not path:
            return
        try:
            sysreport.save(self._text(), path)
        except OSError as exc:
            self.notify(f"Couldn't save the report: {exc}", is_error=True)
            return
        self.notify(f"Saved to {path}")
