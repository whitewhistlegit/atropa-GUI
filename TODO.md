# Atropa TODO

The target is a single-user Arch desktop or laptop. How things work now is
in [`DOCUMENTATION.md`](DOCUMENTATION.md); the reasoning behind past work,
including the design specs for what was built, is in
[`docs/HISTORY.md`](docs/HISTORY.md).

## Open

### Checks only a real machine can do

- [ ] Boot a grub-btrfs snapshot entry once by hand (the menu entries were
      checked in a VM's `grub-btrfs.cfg`, not booted).
- [ ] Boot the fallback kernel once on real hardware with DKMS (checked in
      a VM's GRUB menu, not booted).
- [ ] Check the two password prompts in a desktop session: two service
      restarts in a row ask once, two group changes ask twice. (Over SSH,
      pkexec's text agent can't authenticate with polkit's socket-activated
      helper, so the tiers were checked by running both helpers via sudo.)
- [ ] Run the SELinux path once on x86_64 through Atropa: Quick Setup's
      SELinux step through to installed tools, then Get, Build and Install
      on the Build Policy page.
- [ ] Run SELinux: Denials "Review now" on an enforcing desktop and check
      the detected program categories (the VM had too few denials).
- [ ] Check Restart, the journal dialog and USBGuard's "Turn off" on a
      machine with systemd.
- [ ] Try the systemd-boot paths on a machine that boots it: kernel
      parameters with the kept `atropa-previous-*.conf` entry, and "Add
      boot entry" for a new kernel (unit-tested only).
- [ ] Lid and power-button settings on a laptop (the VM has no lid).
- [ ] Lockdown on a desktop with NetworkManager and Bluetooth: turn it on
      and off, and once across a reboot (NetworkManager keeps networking
      off; Bluetooth comes back if its unit is enabled).
- [ ] As a confined staff user (VM), leave a password prompt unanswered:
      the Cancel banner appears after 2 s, Cancel gives a dismissed-dialog
      result (126), and with no polkit agent the 2-minute timeout fires.

### Policy side (refpolicy-atropa, after the policy hold)

- [ ] smartctl run through the helper can't write Atropa's pipe as a
      confined staff user (`fsadm_t -> staff_t:fifo_file write`), so SMART
      output may come back empty there.
- [ ] Starting Atropa from a terminal logs harmless pkexec denials on the
      inherited tty and cwd (`policykit_pkexec_t -> user_devpts_t/user_home_t`).

### Out of scope (decided)

- Disk and partition management.
- Timeshift integration (Snapper covers it).
- Editing `mkinitcpio.conf`, and unified kernel images' `/etc/kernel/cmdline`.
- GRUB reinstall (picking the wrong disk is destructive).

## Done

Single-user desktop features:

- [x] `.pacnew` / `.pacsave` handling (Config Changes)
- [x] Package rollback from the pacman cache (Package History)
- [x] Btrfs snapshots: snapper + snap-pac + grub-btrfs (Snapshots)
- [x] Upgrade checks: Arch news before, failed units / reboot needed /
      microcode after
- [x] pacman.conf toggles, mirror ranking, Flatpak
- [x] Boot Report (errors, failed units, crashes from this boot)
- [x] Firmware updates (fwupd), Disk Health, Encryption & Secure Boot
- [x] Power: profiles, charge limits, zram; lid, power button and
      hibernate delay through logind/sleep drop-ins
- [x] Kernels: installed kernels, fallback kernel, headers for DKMS, boot
      entries, leftover module folders
- [x] Kernel parameters with a kept boot entry (GRUB `custom.cfg`,
      systemd-boot `atropa-previous-*.conf`)
- [x] Bootloader detection on a real UEFI machine that boots GRUB (GRUB 2.16
      writes "GRUB 2.16" to `LoaderInfo`; the Bootloader page says "Using grub")
- [x] Desktop profile in Security Quick Setup; exposure-framed audit score

Security:

- [x] `su` restricted to wheel; pam_pwquality wiring
- [x] Privileged helper: validator per command, two tiers (keep / ask),
      helper-performed file writes, root-owned backups made on write
- [x] SELinux: Denials by program with the best next step, judged denials
      (loaded policy, booleans, noise, label hints), per-domain drafts
- [x] SELinux module linter with program categories and an
      acknowledge-to-install gate; fails closed on anything it can't read
- [x] SELinux pages redesign: Denials, Modules, one module view
- [x] No page asks for a password just by opening (faillock counts every
      prompt); a waiting prompt can be cancelled and times out after 2 min
- [x] SELinux Dev: draft with the policy source's interfaces; denial text
      kept out of m4; coverage against the running policy; off-boolean and
      dontaudit rules skipped; drafts linted; tree patch export
- [x] Managed store mode (store-synced marker, or the locked system-wide
      switch), enforced by the helper too; foreign-module removal with
      priorities, checked against the tree checkout
- [x] Build Policy Compare: the build against the running policy -
      permissive types, added allow and type_transition rules linted,
      entries into privileged domains (from the build's own attributes),
      new ways into roles
- [x] Firewall state read without root; helper misconfigurations reported
      instead of falling back

Tests and packaging:

- [x] CI on Python 3.11-3.14 plus a GTK smoke test under Xvfb
- [x] Parser tests against Arch's stock config files
- [x] `atropa-git` and tagged-release PKGBUILDs, tested with a full
      `makepkg -si` in a fresh Arch VM
- [x] Update check and build for Atropa itself (installing stays a
      `sudo pacman -U`)
- [x] Lockdown & Scans: reversible radio lockdown, on-demand rkhunter
      (three fixed helper shapes; the baseline asks every time), AIDE and
      arch-audit
- [x] Works without SELinux: checked on an Arch VM with no SELinux at all,
      as an ordinary user (every page, full suite under Xvfb)
