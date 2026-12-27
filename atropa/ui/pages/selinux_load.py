"""
atropa.ui.pages.selinux_load - SELinux: Modules.

Every module Atropa knows about, linted: the ones it installed (active or
not), the ones waiting in Pending, and any .te loaded from disk or written
here. Opening one shows the same module view as the Denials page - category,
findings with safer options, editable source, gated Install - so a
hand-loaded .te gets the same checks as a draft. Everything loaded in the
policy, Atropa's or not, is listed at the bottom.
"""

from __future__ import annotations

from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gio, Gtk  # noqa: E402

from atropa.backend import policy_source, selinux, te_lint
from atropa.ui import selinux_lint
from atropa.ui.pages import BasePage, esc
from atropa.ui.selinux_module_view import ModuleView

TE_TEMPLATE = """module local_policy 1.0;

require {
    type unconfined_t;
    class file { read write };
}

# Example - replace with the rule(s) you actually need:
# allow unconfined_t self:file { read write };
"""


def _module_findings(directory: Path, name: str) -> tuple[str, str, list]:
    """(source text, category, findings) for a module's .te in `directory`."""
    source = directory / f"{name}.te"
    try:
        text = source.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "", "unsure", []
    category = te_lint.read_meta(directory, name)["category"]
    return text, category, te_lint.lint(text, category)


class SelinuxLoadPage(BasePage):
    def __init__(self) -> None:
        super().__init__()

        self.installed_group = self.add_group(
            "Installed by Atropa",
            "Every module installed here. Inactive means it was removed, or the policy store changed "
            "(each SELINUXTYPE has its own module list).",
        )
        self.reinstall_all_btn = Gtk.Button(label="Reinstall all inactive", valign=Gtk.Align.CENTER)
        self.reinstall_all_btn.connect("clicked", self._on_reinstall_all_clicked)
        self.installed_group.set_header_suffix(self.reinstall_all_btn)

        self.pending_group = self.add_group(
            "Pending", "Compiled, not installed: drafts saved for later, imports, earlier sessions.",
        )

        write_group = self.add_group("Write or load a module")
        new_row = Adw.ActionRow(title="New module", subtitle="Start from an empty template")
        new_btn = Gtk.Button(label="New…", valign=Gtk.Align.CENTER)
        new_btn.connect("clicked", lambda _b: self.load_te_text(TE_TEMPLATE, "local_policy"))
        new_row.add_suffix(new_btn)
        write_group.add(new_row)
        file_row = Adw.ActionRow(title="Load a .te file", subtitle="Opens it here to review and install")
        file_btn = Gtk.Button(label="Choose…", valign=Gtk.Align.CENTER)
        file_btn.connect("clicked", self._on_load_file)
        file_row.add_suffix(file_btn)
        write_group.add(file_row)
        import_row = Adw.ActionRow(title="Import several .te files",
                                   subtitle="Each is compiled into Pending for review; nothing is installed")
        import_btn = Gtk.Button(label="Choose…", valign=Gtk.Align.CENTER)
        import_btn.connect("clicked", self._on_import_files)
        import_row.add_suffix(import_btn)
        write_group.add(import_row)

        self.loaded_group = self.add_group("Loaded in the policy")
        # Listing them needs root (semodule -l): ask only on click, never on
        # open - each polkit prompt counts toward faillock, Cancel included.
        self.loaded_expander = Adw.ExpanderRow(title="Loaded modules",
                                               subtitle="Not checked - listing them needs your password")
        check_btn = Gtk.Button(label="Check", valign=Gtk.Align.CENTER,
                               tooltip_text="List the policy's modules and which installed ones are active")
        check_btn.connect("clicked", lambda _b: self._check_loaded())
        self.loaded_expander.add_suffix(check_btn)
        self.loaded_group.add(self.loaded_expander)
        self._loaded_rows: list = []
        self._loaded: set[str] | None = None  # semodule -l's names, once checked
        # Loaded modules the running policy's source tree doesn't install - what
        # a store install refuses to install over. Shown once the list is checked.
        self.foreign_row = Adw.ActionRow(title="Foreign modules", visible=False)
        self.foreign_row.set_subtitle_lines(4)
        self.foreign_btn = Gtk.Button(label="Remove for Next Boot", valign=Gtk.Align.CENTER,
                                      css_classes=["destructive-action"])
        self.foreign_btn.connect("clicked", self._on_remove_foreign)
        self.foreign_row.add_suffix(self.foreign_btn)
        self.loaded_group.add(self.foreign_row)
        self._foreign: tuple[str, list[str], str] | None = None  # (tree root, names, branch@commit)
        self._installed_rows: list = []
        self._pending_rows: list = []

        self.refresh()

    def refresh(self) -> None:
        self.clear_rows(self.installed_group, self._installed_rows)
        self._installed_rows = [self.start_loading(self.installed_group, "Loading…")]
        self.run_async(lambda: selinux.approved_module_files(self._loaded), self._on_approved_loaded)
        self.clear_rows(self.pending_group, self._pending_rows)
        self._pending_rows = [self.start_loading(self.pending_group, "Loading…")]
        loaded = self._loaded
        self.run_async(lambda: selinux.list_pending_modules(loaded), self._on_pending_loaded)
        if self._loaded is not None:
            self._check_loaded()  # checked once already: keep it current after a change

    def _check_loaded(self) -> None:
        self.loaded_expander.set_subtitle("Checking…")
        self.run_async(selinux.list_semodule_priorities, self._on_modules_loaded)

    # -- the module view -------------------------------------------------------

    def load_te_text(self, text: str, module_name: str, category: str = "unsure", allow_discard: bool = False) -> None:
        """Open a module in the module view (also what other pages call to hand one over)."""
        dialog = Adw.Dialog(title=module_name, content_width=760, content_height=720)
        view = ModuleView(self, module_name, text, category, editable_name=True, allow_discard=allow_discard,
                          on_done=lambda: (dialog.close(), self.refresh()))
        view.set_margin_top(12)
        view.set_margin_bottom(12)
        view.set_margin_start(12)
        view.set_margin_end(12)
        scroller = Gtk.ScrolledWindow(vexpand=True)
        scroller.set_child(view)
        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(Adw.HeaderBar())
        toolbar.set_content(scroller)
        dialog.set_child(toolbar)
        dialog.present(self.get_root())

    def _open_module(self, _btn, directory: Path, name: str, allow_discard: bool) -> None:
        text, category, _findings = _module_findings(directory, name)
        if not text:
            self.notify(f"{name} has no .te source to show", is_error=True)
            return
        self.load_te_text(text, name, category, allow_discard)

    # -- installed ---------------------------------------------------------------

    def _on_approved_loaded(self, result, error) -> bool:
        self.clear_rows(self.installed_group, self._installed_rows)
        self._installed_rows = []
        if error:
            self.notify(f"Couldn't list installed modules: {error}", is_error=True)
            return False
        if not result:
            self._add(self.installed_group, self._installed_rows, Adw.ActionRow(title="Nothing installed yet"))
            self.reinstall_all_btn.set_visible(False)
            return False
        self.reinstall_all_btn.set_visible(any(entry["active"] is False for entry in result))
        for entry in result:
            _text, category, findings = _module_findings(selinux.APPROVED_MODULES_DIR, entry["name"])
            state = {True: "Active", False: "Inactive", None: "Not checked"}[entry["active"]]
            row = Adw.ActionRow(title=esc(entry["name"]), subtitle=esc(
                f"{state} · {selinux_lint.badge(findings)} · {te_lint.CATEGORIES.get(category, '')}"))
            open_btn = Gtk.Button(label="Open", valign=Gtk.Align.CENTER, css_classes=["flat"])
            open_btn.connect("clicked", self._open_module, selinux.APPROVED_MODULES_DIR, entry["name"], False)
            row.add_suffix(open_btn)
            if entry["active"]:
                remove = Gtk.Button(label="Remove", valign=Gtk.Align.CENTER)
                remove.connect("clicked", self._on_remove_module, entry["name"])
                row.add_suffix(remove)
            elif entry["active"] is False:
                reinstall = Gtk.Button(label="Reinstall", valign=Gtk.Align.CENTER)
                reinstall.connect("clicked", self._on_install_pp, entry["name"], entry["path"], findings)
                row.add_suffix(reinstall)
            self._add(self.installed_group, self._installed_rows, row)
        return False

    def _on_remove_module(self, _btn: Gtk.Button, module_name: str) -> None:
        when = ("At the next boot or policy rebuild (this store is managed, so it isn't reloaded now), anything it "
                "allowed goes back to being denied." if selinux.store_marker() is not None
                else "Anything it allowed will go back to being denied.")
        self.confirm(
            f"Remove policy module '{module_name}'?",
            f"{when} Its files stay, so it can be reinstalled.",
            "Remove",
            lambda: self.run_action(lambda: selinux.remove_semodule(module_name), self.handle_command_result),
        )

    def _on_reinstall_all_clicked(self, _btn: Gtk.Button) -> None:
        self.confirm(
            "Reinstall every inactive module?",
            "One semodule call, one password prompt. Modules with dangerous findings you haven't "
            "acknowledged are held back - reinstall those one at a time.",
            "Reinstall all",
            lambda: self.run_action(selinux.reinstall_all_approved_modules, self.handle_command_result),
            destructive=False,
        )

    # -- pending -----------------------------------------------------------------

    def _on_pending_loaded(self, result, error) -> bool:
        self.clear_rows(self.pending_group, self._pending_rows)
        self._pending_rows = []
        if error:
            self.notify(f"Couldn't list pending modules: {error}", is_error=True)
            return False
        if not result:
            self._add(self.pending_group, self._pending_rows, Adw.ActionRow(title="Nothing pending"))
            return False
        for name, pp_path in result:
            _text, category, findings = _module_findings(Path(pp_path).parent, name)
            row = Adw.ActionRow(title=esc(name), subtitle=esc(
                f"{selinux_lint.badge(findings)} · {te_lint.CATEGORIES.get(category, '')}"))
            open_btn = Gtk.Button(label="Open", valign=Gtk.Align.CENTER, css_classes=["flat"])
            open_btn.connect("clicked", self._open_module, Path(pp_path).parent, name, True)
            row.add_suffix(open_btn)
            install = Gtk.Button(label="Install", valign=Gtk.Align.CENTER)
            install.connect("clicked", self._on_install_pp, name, pp_path, findings)
            row.add_suffix(install)
            discard = Gtk.Button(icon_name="user-trash-symbolic", valign=Gtk.Align.CENTER, css_classes=["flat"],
                                 tooltip_text="Discard")
            discard.connect("clicked", self._on_discard_pending, name)
            row.add_suffix(discard)
            self._add(self.pending_group, self._pending_rows, row)
        return False

    def _on_install_pp(self, _btn: Gtk.Button, module_name: str, pp_path: str, findings: list) -> None:
        selinux_lint.install(
            self, f"Install {module_name}?",
            f"Loads {pp_path} into the running SELinux policy with semodule -i.",
            findings,
            lambda acks: selinux.install_pp_file(pp_path, acks),
        )

    def _on_discard_pending(self, _btn: Gtk.Button, module_name: str) -> None:
        try:
            selinux.discard_draft(module_name)
        except (ValueError, OSError) as exc:
            self.notify(f"Couldn't discard: {exc}", is_error=True)
            return
        self.refresh()

    # -- loaded ------------------------------------------------------------------

    def _on_modules_loaded(self, result, error) -> bool:
        for row in self._loaded_rows:
            self.loaded_expander.remove(row)
        self._loaded_rows = []
        if error:
            self.loaded_expander.set_subtitle(esc(f"Couldn't list them: {error}"))
            return False
        self._priorities = result  # {module: [priorities, highest first]}
        result = sorted(result)
        self._loaded = set(result)
        loaded = self._loaded  # now the installed and pending lists can say which are loaded
        self.run_async(lambda: selinux.approved_module_files(loaded), self._on_approved_loaded)
        self.run_async(lambda: selinux.list_pending_modules(loaded), self._on_pending_loaded)
        self.loaded_expander.set_subtitle(f"{len(result)} module(s)")
        self.run_async(lambda: self._find_foreign(loaded), self._on_foreign_found)
        for name in result:
            prios = self._priorities.get(name, [])
            row = Adw.ActionRow(title=esc(name), subtitle=esc("priority " + ", ".join(map(str, prios))))
            if name != "base":
                remove = Gtk.Button(icon_name="user-trash-symbolic", valign=Gtk.Align.CENTER, css_classes=["flat"],
                                    tooltip_text="Remove from the policy")
                remove.connect("clicked", self._on_remove_module, name)
                row.add_suffix(remove)
            self.loaded_expander.add_row(row)
            self._loaded_rows.append(row)
        return False

    # -- foreign modules ---------------------------------------------------------

    @staticmethod
    def _find_foreign(loaded: set[str]):
        source = policy_source.find_source()
        if source.kind != "tree":
            return None  # only a tree has a modules.conf to tell its modules from others
        try:
            return source.root, selinux.foreign_modules(source.root, loaded), selinux.tree_checkout(source.root)
        except ValueError:
            return None

    def _on_foreign_found(self, result, error) -> bool:
        self._foreign = None if error else result
        if not self._foreign or not self._foreign[1]:
            self.foreign_row.set_visible(bool(self._foreign))
            if self._foreign:
                self.foreign_row.set_title("No foreign modules")
                self.foreign_row.set_subtitle(esc(f"Every loaded module comes from {self._foreign[0]}"))
                self.foreign_btn.set_visible(False)
            return False
        root, names, checkout = self._foreign
        prios = getattr(self, "_priorities", {})
        default = selinux.DEFAULT_PRIORITY
        self._removable = [n for n in names if default in prios.get(n, [default])]
        stuck = [n for n in names if n not in self._removable]

        def label(name: str) -> str:
            at = prios.get(name, [])
            return f"{name} ({', '.join(map(str, at))})" if at else name

        self.foreign_row.set_visible(True)
        self.foreign_btn.set_visible(bool(self._removable))
        self.foreign_row.set_title(f"{len(names)} foreign module(s)")
        where = f"{root} ({checkout})" if checkout else root
        text = f"Loaded, but not in {where} - name (priorities): {', '.join(label(n) for n in names)}"
        lower = [n for n in self._removable if len(prios.get(n, [])) > 1]
        if lower:
            text += (f". Also installed at a lower priority: {', '.join(lower)} - removing the {default} copy "
                     "uncovers that one, which stays loaded")
        if stuck:
            text += f". Not at priority {default}, so not removable here: {', '.join(stuck)}"
        self.foreign_row.set_subtitle(esc(text))
        return False

    def _on_remove_foreign(self, _btn) -> None:
        if not self._foreign or not getattr(self, "_removable", None):
            return
        root, _all, checkout = self._foreign
        names = list(self._removable)
        basis = f"{root} at {checkout}" if checkout else f"{root} (not a git checkout)"
        self.confirm(
            f"Remove {len(names)} foreign module(s)?",
            f"Removes {', '.join(names)} from the policy store in one transaction. They stay loaded until the next "
            "boot or the next policy rebuild (a boolean change made here included).\n\n"
            f"Foreign means: not listed in {basis}. If that checkout isn't the one the store was installed from - "
            "another branch, an older commit - a module listed here may be one the store needs. Files labeled with "
            "these modules' types become unlabeled_t after the next boot. Back up the store first if you can.",
            "Remove for Next Boot",
            lambda: self.run_action(lambda: selinux.remove_foreign_modules(names, root), self.handle_command_result),
        )

    # -- files -------------------------------------------------------------------

    def _te_dialog(self) -> Gtk.FileDialog:
        dialog = Gtk.FileDialog()
        filt = Gtk.FileFilter()
        filt.set_name("SELinux policy source (.te)")
        filt.add_pattern("*.te")
        filters = Gio.ListStore.new(Gtk.FileFilter)
        filters.append(filt)
        dialog.set_filters(filters)
        return dialog

    def _on_load_file(self, _btn: Gtk.Button) -> None:
        self._te_dialog().open(self.get_root(), None, self._on_file_chosen)

    def _on_file_chosen(self, dialog: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
        try:
            gfile = dialog.open_finish(result)
        except Exception:  # noqa: BLE001 - cancelled
            return
        path = gfile.get_path() if gfile else None
        if not path:
            return
        try:
            content = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self.notify(f"Couldn't read file: {exc}", is_error=True)
            return
        self.load_te_text(content, selinux._module_name_from_te(content, Path(path).stem))

    def _on_import_files(self, _btn: Gtk.Button) -> None:
        self._te_dialog().open_multiple(self.get_root(), None, self._on_import_files_chosen)

    def _on_import_files_chosen(self, dialog: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
        try:
            gfiles = dialog.open_multiple_finish(result)
        except Exception:  # noqa: BLE001 - cancelled
            return
        paths = [gfiles.get_item(i).get_path() for i in range(gfiles.get_n_items())] if gfiles else []
        paths = [p for p in paths if p]
        if not paths:
            return
        self.confirm(
            f"Import {len(paths)} .te file(s)?",
            "Each one is compiled into Pending for review - nothing is installed. A file that fails to "
            "compile is reported and skipped.",
            "Import",
            lambda: self.run_async(lambda: selinux.import_te_files(paths), self._on_import_done),
            destructive=False,
        )

    def _on_import_done(self, result, error) -> bool:
        if error:
            self.notify(f"Import failed: {error}", is_error=True)
            return False
        failed = [r for r in result if r.error is not None]
        ok = len(result) - len(failed)
        if failed:
            detail = "; ".join(f"{Path(r.source_path).name}: {r.error}" for r in failed[:3])
            self.notify(f"{ok} imported, {len(failed)} failed - {detail}", is_error=not ok)
        else:
            self.notify(f"{ok} module(s) imported into Pending")
        self.refresh()
        return False

    def _add(self, group, rows: list, row) -> None:
        group.add(row)
        rows.append(row)
