"""atropa.ui.pages.hardening - Hardening module: kernel/service hardening + audit rollup."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gtk  # noqa: E402

from atropa.backend import audit_rules, faillock, hardening
from atropa.ui.pages import BasePage, esc

STATUS_ICON = {
    "pass": "object-select-symbolic",
    "warn": "dialog-warning-symbolic",
    "fail": "dialog-error-symbolic",
    "info": "dialog-information-symbolic",
}


class HardeningPage(BasePage):
    def __init__(self) -> None:
        super().__init__()

        # --- Audit rollup -----------------------------------------------------
        self.audit_group = self.add_group(
            "Security Audit", "A rollup of the checks below - re-run any time after making changes"
        )
        self.audit_summary_row = Adw.ActionRow(title="Running audit…")
        rerun_btn = Gtk.Button(label="Re-run audit", valign=Gtk.Align.CENTER)
        rerun_btn.connect("clicked", lambda _b: self._run_audit())
        self.audit_summary_row.add_suffix(rerun_btn)
        self.audit_group.add(self.audit_summary_row)

        # --- Kernel hardening (sysctl) -----------------------------------------
        sysctl_group = self.add_group(
            "Kernel Hardening (sysctl)",
            "Curated set of kernel/network settings. Applying writes "
            f"{hardening.SYSCTL_HARDENING_FILE} and reloads sysctl live.",
        )
        self._sysctl_checks: dict[str, Gtk.CheckButton] = {}
        for key, recommended, desc in hardening.SYSCTL_RECOMMENDATIONS:
            row = Adw.ActionRow(title=key, subtitle=desc)
            check = Gtk.CheckButton(valign=Gtk.Align.CENTER)
            row.add_prefix(check)
            row.set_activatable_widget(check)
            self._sysctl_checks[key] = check
            sysctl_group.add(row)

        apply_sysctl_btn = Gtk.Button(label="Apply selected settings", css_classes=["suggested-action"])
        apply_sysctl_btn.set_margin_top(8)
        apply_sysctl_btn.connect("clicked", self._on_apply_sysctl)
        select_all_btn = Gtk.Button(label="Select all recommended")
        select_all_btn.set_margin_top(8)
        select_all_btn.connect("clicked", self._on_select_all_sysctl)
        btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        btn_box.append(select_all_btn)
        btn_box.append(apply_sysctl_btn)
        sysctl_group.add(btn_box)

        # --- fail2ban -----------------------------------------------------
        f2b_group = self.add_group("fail2ban", "Bans IPs after repeated failed login attempts")
        self.f2b_row = Adw.ActionRow(title="Checking fail2ban…")
        self.f2b_toggle = Gtk.Switch(valign=Gtk.Align.CENTER)
        self.f2b_toggle.connect("state-set", self._on_f2b_toggle)
        self.f2b_row.add_suffix(self.f2b_toggle)
        f2b_group.add(self.f2b_row)
        protect_ssh_btn = Gtk.Button(label="Protect SSH (enable sshd jail)", valign=Gtk.Align.CENTER)
        protect_ssh_btn.connect("clicked", lambda _b: self.run_action(hardening.fail2ban_protect_ssh, self.handle_command_result))
        f2b_group.add(protect_ssh_btn)

        # --- AppArmor -----------------------------------------------------
        aa_group = self.add_group("AppArmor", "Mandatory access control confining what programs can do")
        self.aa_row = Adw.ActionRow(title="Checking AppArmor…")
        aa_enable_btn = Gtk.Button(label="Enable service", valign=Gtk.Align.CENTER)
        aa_enable_btn.connect(
            "clicked", lambda _b: self.run_action(hardening.apparmor_enable_service, self.handle_command_result)
        )
        self.aa_row.add_suffix(aa_enable_btn)
        aa_group.add(self.aa_row)
        aa_note = Adw.ActionRow(
            title="Kernel parameter required",
            subtitle=f"Turn on AppArmor under Bootloader > Kernel parameters ({hardening.APPARMOR_KERNEL_PARAMETER}), "
            "then reboot. The current boot entry is kept with its old parameters, in case the new ones don't boot.",
        )
        aa_group.add(aa_note)

        # --- USBGuard -----------------------------------------------------
        ug_group = self.add_group("USBGuard", "Blocks unauthorized USB devices (BadUSB protection)")
        self.ug_row = Adw.ActionRow(title="Checking USBGuard…")
        ug_generate_btn = Gtk.Button(label="Generate policy & enable", valign=Gtk.Align.CENTER)
        ug_generate_btn.connect("clicked", self._on_usbguard_enable)
        self.ug_row.add_suffix(ug_generate_btn)
        # The way back: shown while the daemon runs or is set to start at boot.
        self.ug_disable_btn = Gtk.Button(label="Turn off", valign=Gtk.Align.CENTER, visible=False)
        self.ug_disable_btn.connect("clicked", self._on_usbguard_disable)
        self.ug_row.add_suffix(self.ug_disable_btn)
        ug_group.add(self.ug_row)
        ug_note = Adw.ActionRow(
            title="Heads up",
            subtitle="This allow-lists devices plugged in right now. Anything plugged in later needs approval "
            "(e.g. 'usbguard allow-device') or it will be blocked - including USB keyboards/drives.",
        )
        ug_group.add(ug_note)

        # --- auditd -----------------------------------------------------
        ad_group = self.add_group("auditd", "Kernel-level audit logging (who did what, when)")
        self.ad_row = Adw.ActionRow(title="Checking auditd…")
        self.ad_toggle = Gtk.Switch(valign=Gtk.Align.CENTER)
        self.ad_toggle.connect("state-set", self._on_auditd_toggle)
        self.ad_row.add_suffix(self.ad_toggle)
        ad_group.add(self.ad_row)

        # --- Vulnerability scan -----------------------------------------------------
        cve_group = self.add_group("Known Vulnerabilities (arch-audit)", "Checks installed packages against the Arch Security Team's CVE feed")
        self.cve_row = Adw.ActionRow(title="Not yet scanned")
        scan_btn = Gtk.Button(label="Scan now", valign=Gtk.Align.CENTER)
        scan_btn.connect("clicked", self._on_scan_cve_clicked)
        self.cve_row.add_suffix(scan_btn)
        cve_group.add(self.cve_row)
        self.cve_results_group = self.add_group("Advisories")
        self.cve_results_group.set_visible(False)

        # --- Login lockout policy -----------------------------------------------------
        lock_group = self.add_group("Login Lockout Policy (pam_faillock)", "Lock an account out after repeated failed logins")
        self.faillock_status_row = Adw.ActionRow(title="Checking…")
        lock_group.add(self.faillock_status_row)
        # Your own tally reads without root. Once locked, the password prompt
        # that would clear it is refused too - so it's shown, with how to
        # recover, and Atropa itself won't prompt into the lock (privilege.py).
        self.own_tally_row = Adw.ActionRow(title="Your account", subtitle="Checking…")
        self.own_tally_row.set_subtitle_lines(4)
        self.own_clear_btn = Gtk.Button(label="Clear", valign=Gtk.Align.CENTER, visible=False,
                                        tooltip_text="Reset your failure count - asks for your password")
        self.own_clear_btn.connect("clicked", lambda _b: self._on_reset_tally(faillock.current_user()))
        self.own_tally_row.add_suffix(self.own_clear_btn)
        lock_group.add(self.own_tally_row)
        self.others_row = Adw.ExpanderRow(title="Other accounts",
                                          subtitle="Reading their failure records needs your password")
        check_others = Gtk.Button(label="Check", valign=Gtk.Align.CENTER)
        check_others.connect("clicked", lambda _b: self._check_other_tallies())
        self.others_row.add_suffix(check_others)
        lock_group.add(self.others_row)
        self._other_rows: list = []
        self.deny_row = Adw.SpinRow.new_with_range(1, 20, 1)
        self.deny_row.set_title("Failed attempts before lockout")
        self.deny_row.set_value(5)
        lock_group.add(self.deny_row)
        self.unlock_row = Adw.SpinRow.new_with_range(30, 3600, 30)
        self.unlock_row.set_title("Lockout duration (seconds)")
        self.unlock_row.set_value(600)
        lock_group.add(self.unlock_row)
        apply_lock_btn = Gtk.Button(label="Apply lockout policy", css_classes=["suggested-action"])
        apply_lock_btn.set_margin_top(8)
        apply_lock_btn.connect("clicked", self._on_apply_faillock)
        lock_group.add(apply_lock_btn)

        # --- Password complexity policy -----------------------------------------------------
        pwq_group = self.add_group(
            "Password Complexity Policy (pam_pwquality)",
            "CIS recommends a 14+ character minimum, plus at least one digit/uppercase/lowercase/special character",
        )
        self.pwquality_status_row = Adw.ActionRow(title="Checking…")
        self.pwquality_wire_btn = Gtk.Button(valign=Gtk.Align.CENTER, visible=False)
        self.pwquality_wire_btn.connect("clicked", self._on_pwquality_wire_clicked)
        self.pwquality_status_row.add_suffix(self.pwquality_wire_btn)
        pwq_group.add(self.pwquality_status_row)
        self.minlen_row = Adw.SpinRow.new_with_range(1, 128, 1)
        self.minlen_row.set_title("Minimum password length")
        self.minlen_row.set_value(14)
        pwq_group.add(self.minlen_row)
        apply_pwq_btn = Gtk.Button(
            label="Apply CIS-recommended complexity policy", css_classes=["suggested-action"]
        )
        apply_pwq_btn.set_margin_top(8)
        apply_pwq_btn.connect("clicked", self._on_apply_password_complexity)
        pwq_group.add(apply_pwq_btn)

        # --- su restriction -----------------------------------------------------
        su_group = self.add_group(
            "Restrict su (pam_wheel)",
            "Only members of the wheel group may use su - others can't become root even with root's password",
        )
        self.su_row = Adw.ActionRow(title="Checking…")
        self.su_button = Gtk.Button(valign=Gtk.Align.CENTER, sensitive=False)
        self.su_button.connect("clicked", self._on_su_button_clicked)
        self.su_row.add_suffix(self.su_button)
        su_group.add(self.su_row)
        self._su_restricted = False

        # --- Audit rules (CIS) -----------------------------------------------------
        self.audit_rules_group = self.add_group(
            "Audit Rules (CIS)",
            "Actual auditd rule content - who changed identity files, sudoers, the system clock, or "
            "network identity - not just whether auditd is running. A watch rule for a path that "
            "doesn't exist on this system (some come from RHEL/Debian-era conventions Arch doesn't "
            "have) is skipped automatically rather than failing the whole set.",
        )
        apply_all_audit_btn = Gtk.Button(label="Apply All", valign=Gtk.Align.CENTER, css_classes=["suggested-action"])
        apply_all_audit_btn.connect("clicked", self._on_apply_all_audit_rules)
        apply_all_row = Adw.ActionRow(title="Apply every rule set in one pass")
        apply_all_row.add_suffix(apply_all_audit_btn)
        self.audit_rules_group.add(apply_all_row)
        # auditctl -l needs root: which sets are loaded is read only once
        # asked, never on open - each polkit prompt counts toward faillock.
        self._audit_rules_checked = False
        self.audit_rules_state_row = Adw.ActionRow(
            title="Loaded rule sets not checked", subtitle="Reading the loaded audit rules needs your password")
        check_rules_btn = Gtk.Button(label="Check", valign=Gtk.Align.CENTER)
        check_rules_btn.connect("clicked", lambda _b: self._check_audit_rules())
        self.audit_rules_state_row.add_suffix(check_rules_btn)
        self.audit_rules_group.add(self.audit_rules_state_row)
        self._audit_rule_rows: dict[str, Adw.ActionRow] = {}
        self._audit_rule_status_icons: dict[str, Gtk.Image] = {}
        for rule_set in audit_rules.RULE_SETS:
            row = Adw.ActionRow(title=esc(rule_set.title), subtitle=esc(rule_set.description))
            status_icon = Gtk.Image.new_from_icon_name("object-select-symbolic")
            status_icon.set_visible(False)
            row.add_prefix(status_icon)
            apply_btn = Gtk.Button(label="Apply", valign=Gtk.Align.CENTER)
            apply_btn.connect("clicked", self._on_apply_one_audit_rule_set, rule_set.key)
            row.add_suffix(apply_btn)
            self.audit_rules_group.add(row)
            self._audit_rule_rows[rule_set.key] = row
            self._audit_rule_status_icons[rule_set.key] = status_icon

        self._suppress_signals = False
        self.refresh()

    # -- loading -----------------------------------------------------------

    def refresh(self) -> None:
        self.run_async(hardening.get_sysctl_status, self._on_sysctl_loaded)
        self.run_async(hardening.fail2ban_status, self._on_f2b_loaded)
        self.run_async(hardening.apparmor_status, self._on_aa_loaded)
        self.run_async(hardening.usbguard_status, self._on_ug_loaded)
        self.run_async(hardening.auditd_status, self._on_ad_loaded)
        self.run_async(hardening.faillock_status, self._on_faillock_loaded)
        self.run_async(faillock.own_tally, self._on_own_tally)
        self.run_async(hardening.pwquality_status, self._on_pwquality_loaded)
        self.run_async(hardening.su_restriction_status, self._on_su_loaded)
        if self._audit_rules_checked:
            self._refresh_audit_rule_statuses()
        self._run_audit()

    def _check_audit_rules(self) -> None:
        self._audit_rules_checked = True
        self.audit_rules_state_row.set_title("Checking loaded rule sets…")
        self._refresh_audit_rule_statuses()

    def _refresh_audit_rule_statuses(self) -> None:
        # One auditctl -l (one password prompt) for every rule set, not one each.
        self.run_async(audit_rules.active_rule_set_keys, self._on_audit_rule_statuses_loaded)

    def _on_audit_rule_statuses_loaded(self, active_keys, error) -> bool:
        for key, icon in self._audit_rule_status_icons.items():
            icon.set_visible(not error and active_keys is not None and key in active_keys)
        if error or active_keys is None:
            self.audit_rules_state_row.set_title("Couldn't read the loaded rules")
            self.audit_rules_state_row.set_subtitle(esc(str(error or "auditctl -l failed")))
        else:
            self.audit_rules_state_row.set_title(f"{len(active_keys)} of {len(self._audit_rule_rows)} rule sets loaded")
            self.audit_rules_state_row.set_subtitle("Ticked below")
        return False

    def _run_audit(self) -> None:
        self.audit_summary_row.set_title("Running audit…")
        self.clear_rows(self.audit_group, getattr(self, "_audit_rows", []))
        self._audit_rows = [self.start_loading(self.audit_group, "Running checks…")]
        self.run_async(hardening.run_audit, self._on_audit_loaded)

    def _on_audit_loaded(self, result, error) -> bool:
        for row in list(getattr(self, "_audit_rows", [])):
            self.audit_group.remove(row)
        self._audit_rows = []

        if error:
            self.audit_summary_row.set_title("Audit failed")
            self.audit_summary_row.set_subtitle(esc(error))
            return False

        passed = sum(1 for c in result if c.status == "pass")
        total = sum(1 for c in result if c.status in ("pass", "warn", "fail"))
        self.audit_summary_row.set_title(f"{passed}/{total} checks passed")

        for check in result:
            row = Adw.ActionRow(title=esc(check.name), subtitle=esc(check.detail))
            row.add_prefix(Gtk.Image.new_from_icon_name(STATUS_ICON.get(check.status, "dialog-information-symbolic")))
            self.audit_group.add(row)
            self._audit_rows.append(row)
        return False

    def _on_sysctl_loaded(self, result, error) -> bool:
        if error:
            self.notify(f"Couldn't read sysctl status: {error}", is_error=True)
            return False
        for setting in result:
            check = self._sysctl_checks.get(setting.key)
            if check:
                check.set_active(setting.is_hardened)
        return False

    def _on_f2b_loaded(self, result, error) -> bool:
        self._suppress_signals = True
        if error or not result.installed:
            self.f2b_row.set_title("fail2ban not installed")
            self.f2b_row.set_subtitle("pacman -S fail2ban")
            self.f2b_toggle.set_sensitive(False)
        else:
            jails = ", ".join(result.extra.get("jails", [])) or "no jails active"
            self.f2b_row.set_title(f"fail2ban is {'active' if result.active else 'inactive'}")
            self.f2b_row.set_subtitle(jails)
            self.f2b_toggle.set_sensitive(True)
            self.f2b_toggle.set_active(result.active)
        self._suppress_signals = False
        return False

    def _on_aa_loaded(self, result, error) -> bool:
        if error or not result.installed:
            self.aa_row.set_title("AppArmor not installed")
            self.aa_row.set_subtitle("pacman -S apparmor")
        else:
            kernel = "enabled in the kernel" if result.extra.get("kernel_enabled") else "not enabled in the kernel"
            self.aa_row.set_title(f"Service {'active' if result.active else 'inactive'}")
            self.aa_row.set_subtitle(kernel)
        return False

    def _on_ug_loaded(self, result, error) -> bool:
        self.ug_disable_btn.set_visible(
            not error and bool(result.installed) and bool(result.active or result.enabled)
        )
        if error or not result.installed:
            self.ug_row.set_title("USBGuard not installed")
            self.ug_row.set_subtitle("pacman -S usbguard")
        else:
            has_policy = result.extra.get("has_policy")
            policy = (
                "has device policy" if has_policy
                else "couldn't check the policy file" if has_policy is None
                else "no policy generated yet"
            )
            self.ug_row.set_title(f"USBGuard is {'active' if result.active else 'inactive'}")
            self.ug_row.set_subtitle(policy)
        return False

    def _on_ad_loaded(self, result, error) -> bool:
        self._suppress_signals = True
        if error or not result.installed:
            self.ad_row.set_title("auditd not installed")
            self.ad_row.set_subtitle("pacman -S audit")
            self.ad_toggle.set_sensitive(False)
        else:
            self.ad_row.set_title(f"auditd is {'active' if result.active else 'inactive'}")
            self.ad_toggle.set_sensitive(True)
            self.ad_toggle.set_active(result.active)
        self._suppress_signals = False
        return False

    def _on_faillock_loaded(self, result, error) -> bool:
        if error:
            self.faillock_status_row.set_title("Couldn't read faillock status")
            self.faillock_status_row.set_subtitle(esc(error))
            return False
        if not result["wired"]:
            self.faillock_status_row.set_title("pam_faillock isn't wired into the login stack")
            self.faillock_status_row.set_subtitle(
                "Stock Arch loads it from /etc/pam.d/system-auth (three pam_faillock.so lines: preauth, "
                "authfail, authsucc) - compare yours with the pambase package's copy. Atropa won't edit PAM "
                "itself: a mistake there can lock everyone out"
            )
        else:
            self.faillock_status_row.set_title("pam_faillock is active")
            self.faillock_status_row.set_subtitle(esc(hardening.faillock_summary(result)))
        # Start the spin rows from what's in effect, not fixed numbers.
        if str(result.get("deny", "")).isdigit():
            self.deny_row.set_value(int(result["deny"]))
        if str(result.get("unlock_time", "")).isdigit() and int(result["unlock_time"]) >= 30:
            self.unlock_row.set_value(int(result["unlock_time"]))
        return False

    def _on_own_tally(self, tally, error) -> bool:
        if error or tally is None:
            self.own_tally_row.set_subtitle("Couldn't read your failure records (faillock isn't available)")
            self.own_clear_btn.set_visible(False)
            return False
        text = tally.describe()
        if tally.locked:
            text += (". A password prompt is refused while it lasts, so Atropa won't ask - wait for it to lift, "
                     "or use a root shell or another admin account to run 'faillock --user "
                     f"{tally.user} --reset'.")
        elif tally.last_try:
            text += ". Atropa asks before starting a password prompt until this clears."
        self.own_tally_row.set_subtitle(esc(text))
        self.own_clear_btn.set_visible(bool(tally.failures) and not tally.locked)
        return False

    def _check_other_tallies(self) -> None:
        self.others_row.set_subtitle("Checking…")
        me = faillock.current_user()

        def work():
            return [faillock.tally(user) for user in faillock.tallied_users() if user != me]

        self.run_async(work, self._on_other_tallies)

    def _on_other_tallies(self, tallies, error) -> bool:
        for row in self._other_rows:
            self.others_row.remove(row)
        self._other_rows = []
        if error:
            self.others_row.set_subtitle(esc(f"Couldn't read them: {error}"))
            return False
        failing = [t for t in tallies if t.failures or not t.readable]
        self.others_row.set_subtitle(f"{len(failing)} account(s) with recent failures" if failing
                                     else "No other account has recent failures")
        for t in failing:
            row = Adw.ActionRow(title=esc(t.user), subtitle=esc(t.describe()))
            if t.readable and t.failures:
                reset = Gtk.Button(label="Unlock" if t.locked else "Reset", valign=Gtk.Align.CENTER)
                reset.connect("clicked", lambda _b, user=t.user: self._on_reset_tally(user))
                row.add_suffix(reset)
            self.others_row.add_row(row)
            self._other_rows.append(row)
        return False

    def _on_reset_tally(self, user: str) -> None:
        own = user == faillock.current_user()

        def done(result, error):
            self.handle_command_result(result, error, success_message=f"Cleared {user}'s failed attempts")
            self.run_async(faillock.own_tally, self._on_own_tally)
            if not own:
                self._check_other_tallies()

        self.confirm(
            f"Clear {user}'s failed attempts?" if not own else "Clear your failed attempts?",
            ("Resets the failure count, unlocking the account if it's locked. Asks for your password."
             if not own else "Resets your failure count. Asks for your password - type it carefully: "
                             "a failed prompt counts too."),
            "Clear", lambda: self.run_action(lambda: faillock.reset(user), done), destructive=False)

    def _on_pwquality_loaded(self, result, error) -> bool:
        if error:
            self.pwquality_status_row.set_title("Couldn't read password policy")
            self.pwquality_status_row.set_subtitle(esc(error))
            return False
        if not result["wired"]:
            self.pwquality_status_row.set_title("pam_pwquality isn't wired into the login stack")
            self.pwquality_status_row.set_subtitle(
                "Arch doesn't load it by default. Atropa can add it to the password section of "
                "/etc/pam.d/system-auth (only when that file is laid out the way pambase ships it)"
            )
            self.pwquality_wire_btn.set_label("Wire it in")
            self.pwquality_wire_btn.set_visible(True)
            self._pwquality_wired = False
        else:
            self.pwquality_wire_btn.set_label("Unwire")
            self.pwquality_wire_btn.set_visible(True)
            self._pwquality_wired = True
            self.pwquality_status_row.set_title("pam_pwquality is active")
            self.pwquality_status_row.set_subtitle(esc(hardening.pwquality_summary(result)))
        return False

    # -- actions -----------------------------------------------------------

    def _on_pwquality_wire_clicked(self, _btn: Gtk.Button) -> None:
        if getattr(self, "_pwquality_wired", False):
            self.run_action(hardening.unwire_pwquality, self.handle_command_result)
            return
        self.confirm(
            "Check new passwords with pam_pwquality?",
            "Adds 'password required pam_pwquality.so' to /etc/pam.d/system-auth, above the "
            "systemd-homed line, and use_authtok to pam_unix's, so passwd checks a new password against "
            "pwquality.conf. Logins aren't affected. The file is backed up first.",
            "Wire it in",
            lambda: self.run_action(hardening.wire_pwquality, self.handle_command_result),
            destructive=False,
        )

    def _on_select_all_sysctl(self, _btn: Gtk.Button) -> None:
        for check in self._sysctl_checks.values():
            check.set_active(True)

    def _on_apply_sysctl(self, _btn: Gtk.Button) -> None:
        selected = [key for key, check in self._sysctl_checks.items() if check.get_active()]
        if not selected:
            self.notify("Select at least one setting first")
            return
        self.confirm(
            "Apply kernel hardening settings?",
            f"This writes {len(selected)} setting(s) to {hardening.SYSCTL_HARDENING_FILE} and reloads sysctl.",
            "Apply",
            lambda: self.run_action(lambda: hardening.apply_sysctl_hardening(selected), self.handle_command_result),
        )

    def _on_f2b_toggle(self, switch: Gtk.Switch, state: bool) -> bool:
        if self._suppress_signals:
            return False
        confirm = None
        if not state:
            confirm = (
                "Turn off fail2ban?",
                "Addresses that keep failing to log in are no longer banned, and it won't start at boot.",
                "Turn Off",
            )
        fn = hardening.fail2ban_enable if state else hardening.fail2ban_disable
        return self.apply_switch(switch, state, fn, confirm=confirm)

    def _on_usbguard_enable(self, _btn: Gtk.Button) -> None:
        self.confirm(
            "Generate USB policy and enable enforcement?",
            "Devices connected right now will be allow-listed. Anything plugged in "
            "afterward (including a USB keyboard) will be blocked until approved. "
            "Make sure you have another way to control this machine before continuing.",
            "Enable USBGuard",
            lambda: self.run_action(hardening.usbguard_generate_and_enable, self.handle_command_result),
        )

    def _on_usbguard_disable(self, _btn: Gtk.Button) -> None:
        self.confirm(
            "Turn off USBGuard?",
            "USB devices are no longer checked: anything plugged in works straight away, and USBGuard "
            "won't start at boot. The device policy stays where it is, for turning it back on.",
            "Turn Off",
            lambda: self.run_action(
                hardening.usbguard_disable,
                lambda result, error: self.handle_command_result(result, error, "USBGuard turned off"),
            ),
        )

    def _on_auditd_toggle(self, switch: Gtk.Switch, state: bool) -> bool:
        if self._suppress_signals:
            return False
        confirm = None
        if not state:
            confirm = (
                "Turn off auditd?",
                "Audit events stop being recorded - including the SELinux/AppArmor denials the review "
                "pages read from the audit log - and it won't start at boot.",
                "Turn Off",
            )
        fn = hardening.auditd_enable if state else hardening.auditd_disable
        return self.apply_switch(switch, state, fn, confirm=confirm)

    def _on_scan_cve_clicked(self, _btn: Gtk.Button) -> None:
        self.cve_row.set_title("Scanning…")
        self.cve_results_group.set_visible(True)
        self.clear_rows(self.cve_results_group, getattr(self, "_cve_rows", []))
        self._cve_rows = [self.start_loading(self.cve_results_group, "Scanning installed packages…")]
        self.run_async(hardening.vulnerability_scan, self._on_cve_scan_done)

    def _on_cve_scan_done(self, result, error) -> bool:
        for row in list(getattr(self, "_cve_rows", [])):
            self.cve_results_group.remove(row)
        self._cve_rows = []

        if error:
            self.cve_row.set_title("Scan failed")
            self.cve_row.set_subtitle(esc(error))
            return False

        self.cve_results_group.set_visible(bool(result))
        if not result:
            self.cve_row.set_title("No known vulnerabilities found")
            self.cve_row.set_subtitle("")
        else:
            self.cve_row.set_title(f"{len(result)} advisory line(s) found")
            for line in result[:100]:
                row = Adw.ActionRow(title=esc(line))
                self.cve_results_group.add(row)
                self._cve_rows.append(row)
        return False

    def _on_su_loaded(self, result, error) -> bool:
        if error:
            self.su_row.set_title("Couldn't read su's PAM configuration")
            self.su_row.set_subtitle(esc(error))
            self.su_button.set_visible(False)
            return False
        self._su_restricted = result.restricted
        custom = [path for path, state in result.files.items() if state == "custom"]
        self.su_button.set_visible(True)
        self.su_button.set_sensitive(True)
        self.su_button.set_tooltip_text(None)
        if not result.files:
            self.su_row.set_title("su isn't installed")
            self.su_row.set_subtitle("")
            self.su_button.set_visible(False)
            return False
        if result.restricted:
            self.su_row.set_title("Only wheel members can use su")
            self.su_button.set_label("Allow everyone")
        else:
            self.su_row.set_title("Anyone who knows root's password can use su")
            self.su_button.set_label("Restrict to wheel")
        subtitle = ", ".join(f"{path}: {state}" for path, state in result.files.items())
        if result.trusting:
            subtitle += " · a pam_wheel 'trust' line lets wheel use su with no password - check it by hand"
        self.su_row.set_subtitle(esc(subtitle))
        if custom and not result.restricted:
            self.su_button.set_sensitive(False)
            self.su_button.set_tooltip_text("Edited by hand - Atropa only changes the stock pam_wheel line")
        elif not result.restricted and not result.user_in_wheel:
            self.su_button.set_sensitive(False)
            self.su_button.set_tooltip_text("You aren't in wheel, so this would lock you out of su")
        return False

    def _on_su_button_clicked(self, _btn: Gtk.Button) -> None:
        if self._su_restricted:
            self.run_action(hardening.allow_su_for_everyone, self.handle_command_result)
            return
        self.confirm(
            "Restrict su to the wheel group?",
            "Uncomments the stock 'auth required pam_wheel.so use_uid' line in /etc/pam.d/su and su-l "
            "(backed up first). Users outside wheel can then no longer use su, even with root's password. "
            "sudo and Atropa's own prompts aren't affected.",
            "Restrict",
            lambda: self.run_action(hardening.restrict_su_to_wheel, self.handle_command_result),
            destructive=False,
        )

    def _on_apply_faillock(self, _btn: Gtk.Button) -> None:
        deny = int(self.deny_row.get_value())
        unlock_time = int(self.unlock_row.get_value())
        self.run_action(lambda: hardening.set_faillock_policy(deny, unlock_time), self.handle_command_result)

    def _on_apply_password_complexity(self, _btn: Gtk.Button) -> None:
        minlen = int(self.minlen_row.get_value())
        self.confirm(
            "Apply CIS-recommended password complexity?",
            f"Sets minlen={minlen} plus dcredit/ucredit/lcredit/ocredit=-1 and retry=3 in pwquality.conf "
            "(at least one digit/uppercase/lowercase/special character required, 3 tries before rejection). "
            "Only takes effect if pam_pwquality is already wired into the login stack.",
            "Apply",
            lambda: self.run_action(
                lambda: hardening.set_password_complexity_policy(minlen=minlen), self.handle_command_result
            ),
        )

    def _on_apply_one_audit_rule_set(self, _btn: Gtk.Button, key: str) -> None:
        self.run_action(lambda: audit_rules.apply_audit_rule_set(key), self.handle_command_result)

    def _on_apply_all_audit_rules(self, _btn: Gtk.Button) -> None:
        self.confirm(
            "Apply all CIS audit rule sets?",
            "Writes each applicable rule set to its own file under /etc/audit/rules.d/, then reloads "
            "auditd's rules once at the end. A rule set with nothing applicable on this system "
            "(e.g. a watch path Arch doesn't have) is skipped rather than failing.",
            "Apply All",
            lambda: self.run_action(audit_rules.apply_all_rule_sets, self._on_apply_all_audit_done),
        )

    def _on_apply_all_audit_done(self, result, error) -> bool:
        if error:
            self.notify(f"Error: {error}", is_error=True)
        elif result is not None:
            failed = [key for key, res in result.items() if not res.ok]
            if failed:
                self.notify(f"Finished with issues: {', '.join(failed)}", is_error=True)
            else:
                self.notify("Audit rules applied")
        self.refresh()
        return False
