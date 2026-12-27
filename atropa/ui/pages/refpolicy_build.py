"""
atropa.ui.pages.refpolicy_build
---------------------------------
Build, install, and activate a custom SELinux Reference Policy source
tree (e.g. atropa-refpolicy). See backend/refpolicy_build.py's docstring
for the full risk-tier rationale behind keeping Build/Install/Activate as
three separate, separately-confirmed actions rather than one button.
"""

from __future__ import annotations

import os

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gio, Gtk  # noqa: E402

from atropa.backend import policy_compare, refpolicy_build, selinux
from atropa.ui.pages import BasePage, esc


class RefpolicyBuildPage(BasePage):
    def __init__(self) -> None:
        super().__init__()

        self._source_dir: str | None = None

        intro_group = self.add_group(
            "Build a Custom Policy Source Tree",
            "For a refpolicy fork/source tree you maintain yourself (e.g. one with Arch-specific paths and "
            "contexts already fixed) - not for installing a prebuilt AUR package, which stays a manual "
            "'install it with your AUR helper first' step everywhere else in Atropa. Three separate stages, "
            "each with its own confirmation: Build only compiles (no root, no effect on this system at all). "
            "Install writes the compiled policy to disk but does not make it active. Activate is the "
            "consequential one - it's what actually switches the system to boot into this policy.",
        )

        fetch_row = Adw.ActionRow(
            title="Atropa's reference policy",
            subtitle=esc(f"A targeted-style refpolicy tree for Arch - {refpolicy_build.ATROPA_POLICY_URL}"),
        )
        fetch_btn = Gtk.Button(label="Get or update", valign=Gtk.Align.CENTER)
        fetch_btn.connect("clicked", lambda _b: self._on_fetch_clicked())
        fetch_row.add_suffix(fetch_btn)
        intro_group.add(fetch_row)

        self.source_row = Adw.ActionRow(title="Source directory", subtitle="Not selected")
        pick_btn = Gtk.Button(label="Choose…", valign=Gtk.Align.CENTER)
        pick_btn.connect("clicked", lambda _b: self._on_pick_source_dir())
        self.source_row.add_suffix(pick_btn)
        intro_group.add(self.source_row)

        self.build_btn = Gtk.Button(label="Build (make conf all)", valign=Gtk.Align.CENTER, sensitive=False)
        self.build_btn.connect("clicked", lambda _b: self._on_build_clicked())
        build_row = Adw.ActionRow(title="1. Build", subtitle="Compiles everything - unprivileged, no system effect")
        build_row.add_suffix(self.build_btn)
        intro_group.add(build_row)

        self.install_btn = Gtk.Button(label="Install (make install load)", valign=Gtk.Align.CENTER, sensitive=False)
        self.install_btn.connect("clicked", lambda _b: self._on_install_clicked())
        install_row = Adw.ActionRow(
            title="2. Install",
            subtitle="Installs the modules and builds the policy into its own store - does not activate it",
        )
        install_row.add_suffix(self.install_btn)
        intro_group.add(install_row)

        # What installing the build would add, linted - not the whole tree's
        # .te files, which are mostly interface calls and hold upstream access
        # te_lint would call dangerous. Unprivileged, niced, on demand.
        self.compare_btn = Gtk.Button(label="Compare", valign=Gtk.Align.CENTER, sensitive=False)
        self.compare_btn.connect("clicked", lambda _b: self._on_compare_clicked())
        compare_row = Adw.ActionRow(
            title="Compare with the running policy",
            subtitle="Diffs the build against the loaded policy (sediff) and lints the allow rules it would add "
                     "- takes a while, needs no password",
        )
        compare_row.set_subtitle_lines(3)
        compare_row.add_suffix(self.compare_btn)
        intro_group.add(compare_row)

        activate_group = self.add_group(
            "3. Activate — switches the system to boot into this policy",
            "This is the consequential step. It edits /etc/selinux/config (backed up first), maps the "
            "default login to the SELinux user below so an interactive session lands in the right domain "
            "for a targeted-style policy, and schedules a full filesystem relabel. It does NOT reboot and "
            "does NOT touch any kernel boot parameter or bootloader config, ever - the switch only fully "
            "takes effect after you reboot yourself, on your own schedule.",
        )
        self.policy_name_entry = Adw.EntryRow(title="Policy name (matches build.conf's NAME)")
        activate_group.add(self.policy_name_entry)
        self.login_seuser_entry = Adw.EntryRow(title="Default login SELinux user")
        self.login_seuser_entry.set_text("unconfined_u")
        activate_group.add(self.login_seuser_entry)
        self.activate_btn = Gtk.Button(
            label="Activate…", valign=Gtk.Align.CENTER, css_classes=["destructive-action"]
        )
        self.activate_btn.connect("clicked", lambda _b: self._on_activate_clicked())
        activate_row = Adw.ActionRow(title="Switch active policy")
        activate_row.add_suffix(self.activate_btn)
        activate_group.add(activate_row)

    def refresh(self) -> None:
        pass  # nothing to auto-load - everything here starts from an explicit user action

    # -- source directory -----------------------------------------------------

    def _on_pick_source_dir(self) -> None:
        dialog = Gtk.FileDialog()
        dialog.select_folder(self.get_root(), None, self._on_source_dir_chosen)

    def _on_source_dir_chosen(self, dialog: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
        try:
            gfile = dialog.select_folder_finish(result)
        except Exception:  # noqa: BLE001 - user cancelled or dialog error
            return
        path = gfile.get_path() if gfile else None
        if not path:
            return
        self._use_source_dir(path)

    def _use_source_dir(self, path: str) -> None:
        self._source_dir = path
        self.source_row.set_subtitle(esc(path))
        self.build_btn.set_sensitive(True)
        self.compare_btn.set_sensitive(os.path.isfile(os.path.join(path, "base.pp")))  # built before
        # Activate needs build.conf's NAME exactly - fill it in rather than leave it to be retyped.
        name = refpolicy_build.policy_name_of(path)
        if name and not self.policy_name_entry.get_text().strip():
            self.policy_name_entry.set_text(name)

    def _on_fetch_clicked(self) -> None:
        self.confirm(
            "Download Atropa's reference policy?",
            f"Uses git to clone {refpolicy_build.ATROPA_POLICY_URL} into "
            f"{refpolicy_build.ATROPA_POLICY_DIR}, or to bring the copy already there up to date. "
            "Unprivileged, and nothing is built or installed: it only becomes the source directory "
            "below. Build, Install and Activate stay separate steps, each with its own confirmation.\n\n"
            "Its build.conf says TYPE = standard, but it is a targeted-style policy: logins are meant to "
            "run in unconfined_t. Activate's default login mapping (unconfined_u) does that - leave it "
            "as it is.",
            "Download",
            lambda: self.run_streaming_operation(
                "Getting the policy source", refpolicy_build.fetch_atropa_policy, self._on_fetch_done
            ),
        )

    def _on_fetch_done(self, result, error) -> bool:
        handled = self.handle_command_result(result, error, success_message="Policy source is ready")
        if not error and getattr(result, "ok", False):
            self._use_source_dir(str(refpolicy_build.ATROPA_POLICY_DIR))
        return handled

    # -- build (unprivileged) --------------------------------------------------

    def _on_build_clicked(self) -> None:
        if not self._source_dir:
            return
        source_dir = self._source_dir
        self.confirm(
            "Build this policy source tree?",
            f"Runs 'make conf all' in {source_dir}. Unprivileged - compiles into the source tree's own "
            "build output only, no effect anywhere else on this system.",
            "Build",
            lambda: self.run_streaming_operation(
                "Building policy", lambda on_line: refpolicy_build.build(source_dir, on_line), self._on_build_done
            ),
        )

    def _on_build_done(self, result, error) -> bool:
        handled = self.handle_command_result(result, error, success_message="Build finished")
        if not error and getattr(result, "ok", True):
            self.install_btn.set_sensitive(True)
            self.compare_btn.set_sensitive(True)
        return handled

    # -- compare (unprivileged) ---------------------------------------------------

    def _on_compare_clicked(self) -> None:
        if not self._source_dir:
            return
        source_dir = self._source_dir
        self.run_streaming_operation(
            "Comparing the build with the running policy",
            lambda on_line: policy_compare.compare_build(source_dir, on_line),
            self._on_compared,
        )

    def _on_compared(self, result, error) -> bool:
        if error or not result.ok:
            self.notify(f"Compare failed: {error or result.error}", is_error=True)
            return False
        grouped: dict[str, list] = {}
        for finding in result.findings:
            grouped.setdefault(finding.message, []).append(finding)
        parts = []
        for name, (added, removed, modified) in sorted(result.sections.items()):
            parts.append(f"{name} +{added} -{removed}" + (f" ~{modified}" if modified else ""))
        changed = ", ".join(parts) or "no differences"
        heading = (f"{len(result.added_rules)} allow rule(s) added, "
                   f"{len(result.findings)} dangerous" if result.added_rules else "The build adds no allow rules")
        if result.permissive:
            heading = f"The build makes {len(result.permissive)} type(s) permissive - " + heading
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.append(Gtk.Label(label=f"Changed: {changed}", wrap=True, xalign=0, css_classes=["dim-label"]))
        domain_entries = [t for t in result.added_transitions if ":process " in t]
        if result.added_transitions:
            box.append(Gtk.Label(
                label=f"Type transitions added: {len(result.added_transitions)}, of which {len(domain_entries)} "
                      "start processes in a domain" + (": " + "; ".join(t.removeprefix("type_transition ").rstrip(";")
                                                                        for t in domain_entries[:6]) if domain_entries else "")
                      + (" …" if len(domain_entries) > 6 else ""),
                wrap=True, xalign=0, max_width_chars=70, css_classes=["dim-label"]))
        if result.role_changes:
            box.append(Gtk.Label(
                label=f"New ways into roles: {len(result.role_changes)} - " + "; ".join(result.role_changes[:8])
                      + (" …" if len(result.role_changes) > 8 else ""),
                wrap=True, xalign=0, max_width_chars=70))
        if result.left_out:
            box.append(Gtk.Label(
                label=f"Not compared - built, but not enabled in modules.conf: {', '.join(result.left_out[:12])}"
                      + (" …" if len(result.left_out) > 12 else ""),
                wrap=True, xalign=0, max_width_chars=70, css_classes=["dim-label"]))
        if result.permissive:
            box.append(Gtk.Label(
                label=f"• Made permissive: {', '.join(result.permissive)}\n  A permissive domain is denied nothing - "
                      "SELinux only logs what it would have denied.",
                wrap=True, xalign=0, max_width_chars=70, css_classes=["error"]))
        for message, items in sorted(grouped.items(), key=lambda kv: -len(kv[1]))[:40]:
            box.append(Gtk.Label(label=f"• {message} ({len(items)}×)\n  {items[0].why}", wrap=True, xalign=0,
                                 max_width_chars=70))
        if len(grouped) > 40:
            box.append(Gtk.Label(label=f"… {len(grouped) - 40} more kinds", xalign=0))
        scroller = Gtk.ScrolledWindow(child=box, min_content_height=min(400, 60 + 50 * len(grouped)),
                                      propagate_natural_height=True)
        dialog = Adw.AlertDialog(heading=heading, body="te_lint's dangerous checks on what installing this build "
                                                       "would add to the running policy.")
        dialog.set_body_use_markup(False)
        dialog.set_extra_child(scroller)
        dialog.add_response("close", "Close")
        dialog.present(self.get_root())
        return False

    # -- install (privileged, not active yet) -----------------------------------

    def _on_install_clicked(self) -> None:
        if not self._source_dir:
            return
        if selinux.store_marker() is not None:
            self.inform(selinux.STORE_MANAGED_HEADING, selinux.store_managed_reason("'make install load'"))
            return
        source_dir = self._source_dir
        self.confirm(
            "Install this policy?",
            f"Runs 'make install load' in {source_dir} as root, so the tree's Makefile runs as root: only "
            "install a tree you trust, since anything that can write to it can run commands as root through "
            "this step. Installs the modules under /usr/share/selinux and /etc/selinux and builds the policy "
            "into its own store, but does NOT make it the active policy - the system keeps running whatever "
            "it's running now until you use Activate below.",
            "Install",
            lambda: self.run_streaming_operation(
                "Installing policy",
                lambda on_line: refpolicy_build.install(source_dir, on_line),
                lambda result, error: self.handle_command_result(result, error, success_message="Install finished"),
            ),
        )

    # -- activate (privileged, consequential) ------------------------------------

    def _on_activate_clicked(self) -> None:
        policy_name = self.policy_name_entry.get_text().strip()
        login_seuser = self.login_seuser_entry.get_text().strip() or "unconfined_u"
        if not policy_name:
            self.notify("Enter the policy name first (matches build.conf's NAME)", is_error=True)
            return
        if login_seuser.endswith(("_t", "_r")):
            # Easy to mix up: the domain a session ends up in is unconfined_t,
            # but the login mapping names the SELinux user that leads there.
            self.notify(
                f"'{login_seuser}' is a type or role - the login mapping takes a SELinux user, "
                "e.g. unconfined_u (its sessions run in unconfined_t)",
                is_error=True,
            )
            return

        self.confirm(
            f"Switch the active policy to '{policy_name}'?",
            f"Sets SELINUXTYPE={policy_name} in /etc/selinux/config, maps the default login to "
            f"{login_seuser}, and schedules a full filesystem relabel. This does NOT reboot and does NOT "
            "touch kernel boot parameters or bootloader config - you still need to reboot yourself for "
            "the switch and relabel to actually take effect. Make sure Install has already succeeded for "
            "this exact policy name before doing this.",
            "Activate",
            lambda: self.run_action(
                lambda: refpolicy_build.activate(policy_name, login_seuser), self._on_activate_done
            ),
        )

    def _on_activate_done(self, results, error) -> bool:
        if error:
            self.notify(f"Error: {error}", is_error=True)
            return False
        if not results:
            return False
        if not results[-1].ok:
            self.notify(f"Activate failed: {results[-1].stderr.strip()[:150]}", is_error=True)
            return False
        self.notify("Policy switch scheduled - reboot to complete it (relabel will run automatically on boot)")
        return False
