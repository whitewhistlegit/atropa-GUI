"""
atropa.backend.sysreport
--------------------------
A diagnostic report to paste when asking someone for help: the System
Report page.

The report is Markdown, one section per subsystem. A topic ("Graphics",
"Boot", ...) picks the sections that matter for that kind of problem, since
a focused report gets better answers than a dump of everything.

Two rules:
- Nothing here runs as root. Building a report must never raise a password
  prompt (each one counts toward faillock), so what only root can read is
  left out and the report says so.
- Personal details are replaced before anyone sees the text, when redaction
  is on (the default): hostname, user names, home paths, MAC and IP
  addresses, UUIDs, disk serials, Wi-Fi network names and the machine ID.
  Each distinct value gets its own stable placeholder (<user1>, <mac2>), so
  the report still reads correctly. The page then shows the full text to
  check and edit before it's saved or copied.
"""

from __future__ import annotations

import ipaddress
import os
import platform
import pwd
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .privilege import run_unprivileged

JOURNAL_LINES = 50  # cap on any one block of journal lines
MAX_SECTION_LINES = 400


# -- running things -------------------------------------------------------------

def _run(argv: list[str], timeout: int = 15) -> tuple[bool, str]:
    """(ok, stdout or why not) - a missing tool is a normal state, not an error."""
    try:
        result = run_unprivileged(argv, timeout=timeout)
    except Exception as exc:  # noqa: BLE001 - FileNotFoundError, timeouts: reported in the section
        return False, f"({argv[0]} unavailable: {exc})"
    if not result.ok and not result.stdout.strip():
        reason = (result.stderr.strip().splitlines() or [f"exit status {result.returncode}"])[-1]
        return False, f"({' '.join(argv[:2])} failed: {reason})"
    return True, result.stdout


def _lines(argv: list[str], timeout: int = 15, limit: int = MAX_SECTION_LINES) -> list[str]:
    ok, text = _run(argv, timeout)
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    if len(lines) > limit:
        lines = lines[:limit] + [f"... ({len(lines) - limit} more lines left out)"]
    return lines


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


# -- sections -------------------------------------------------------------------

@dataclass
class Section:
    key: str
    title: str
    description: str
    collect: Callable[[], list[str]]


def kernel_taint(value: int) -> list[str]:
    """The kernel's taint bits in words (Documentation/admin-guide/tainted-kernels)."""
    names = {
        0: "proprietary module loaded", 1: "module force-loaded", 2: "SMP with CPUs not designed for it",
        3: "module force-unloaded", 4: "machine check exception", 5: "bad page", 6: "taint requested by user",
        7: "kernel died recently (oops/BUG)", 8: "ACPI table overridden", 9: "kernel warning",
        10: "staging driver loaded", 11: "firmware workaround applied", 12: "out-of-tree module loaded",
        13: "unsigned module loaded", 14: "soft lockup occurred", 15: "kernel live-patched",
        16: "auxiliary taint", 17: "built with struct randomization", 18: "in-kernel test",
    }
    return [names.get(bit, f"bit {bit}") for bit in range(32) if value >> bit & 1]


def _system() -> list[str]:
    from atropa import __version__

    out = [f"Atropa: {__version__}", f"Kernel: {platform.release()} ({platform.machine()})"]
    cmdline = _read("/proc/cmdline")
    if cmdline:
        out.append(f"Command line: {cmdline.strip()}")
    out.append(f"Boot mode: {'UEFI' if Path('/sys/firmware/efi').is_dir() else 'BIOS (legacy)'}")
    try:
        from . import bootloader

        out.append(f"Bootloader: {bootloader.detect()}")
    except Exception:  # noqa: BLE001
        pass
    cpu = next((line.split(":", 1)[1].strip() for line in (_read("/proc/cpuinfo") or "").splitlines()
                if line.startswith("model name")), "")
    if cpu:
        out.append(f"CPU: {cpu} ({os.cpu_count()} threads)")
    mem = re.search(r"MemTotal:\s+(\d+)", _read("/proc/meminfo") or "")
    if mem:
        out.append(f"Memory: {int(mem.group(1)) / 1024 / 1024:.1f} GiB")
    ok, virt = _run(["systemd-detect-virt"], timeout=5)
    out.append(f"Virtualization: {virt.strip() or 'none'}")
    taint = (_read("/proc/sys/kernel/tainted") or "").strip()
    if taint.isdigit():
        reasons = kernel_taint(int(taint))
        out.append(f"Kernel taint: {taint}" + (f" ({'; '.join(reasons)})" if reasons else " (not tainted)"))
    uptime = (_read("/proc/uptime") or "").split()
    if uptime:
        hours = float(uptime[0]) / 3600
        out.append(f"Uptime: {hours:.1f} h")
    running = platform.release()
    if not Path(f"/usr/lib/modules/{running}").is_dir():
        out.append(f"Reboot needed: the running kernel's modules ({running}) are gone - the kernel was updated")
    return out


def _desktop() -> list[str]:
    out = [
        f"Desktop: {os.environ.get('XDG_CURRENT_DESKTOP') or 'unknown'}",
        f"Session type: {os.environ.get('XDG_SESSION_TYPE') or 'unknown'}",
    ]
    ok, dm = _run(["systemctl", "show", "-p", "Id", "--value", "display-manager.service"], timeout=5)
    out.append(f"Display manager: {dm.strip() if ok and dm.strip() else 'none found'}")
    out.append("")
    out.append("Graphics devices (lspci -k):")
    out += gpu_lines(_run(["lspci", "-k"])[1])
    modules = {line.split()[0] for line in (_read("/proc/modules") or "").splitlines() if line.strip()}
    gpu_modules = sorted(modules & {"nvidia", "nvidia_drm", "nouveau", "amdgpu", "radeon", "i915", "xe"})
    out.append(f"GPU kernel modules loaded: {', '.join(gpu_modules) or 'none of the usual ones'}")
    ok, mesa = _run(["pacman", "-Q", "mesa", "vulkan-icd-loader", "nvidia-utils", "lib32-mesa"], timeout=10)
    out += [f"  {line}" for line in mesa.splitlines() if line.strip() and "was not found" not in line]
    out.append("")
    audio = []
    for unit in ("pipewire.service", "pipewire-pulse.service", "wireplumber.service", "pulseaudio.service"):
        ok, state = _run(["systemctl", "--user", "is-active", unit], timeout=5)
        state = state.strip().splitlines()[0] if state.strip() else "unknown"
        if state != "inactive" or unit.startswith("pipewire.service"):
            audio.append(f"{unit.removesuffix('.service')} {state}")
    out.append(f"Audio: {', '.join(audio)}")
    return out


def gpu_lines(lspci_k: str) -> list[str]:
    """The VGA/3D/Display entries of `lspci -k` with their driver lines."""
    out, keep = [], False
    for line in lspci_k.splitlines():
        if line and not line[0].isspace():
            keep = bool(re.search(r"VGA compatible|3D controller|Display controller", line))
        if keep and line.strip():
            out.append(f"  {line.strip()}")
    return out or ["  (no graphics device listed - lspci missing?)"]


def _hardware() -> list[str]:
    out = ["PCI devices (lspci -k):"]
    out += [f"  {line}" for line in _lines(["lspci", "-k"], limit=200)]
    out.append("USB devices (lsusb):")
    out += [f"  {line}" for line in _lines(["lsusb"], limit=80)]
    try:
        from . import power

        for battery in power.batteries():
            details = [f"{battery.capacity}%" if battery.capacity is not None else "charge unknown", battery.status]
            if battery.charge_limit:
                details.append(f"charge limit {battery.charge_limit}%")
            out.append(f"Battery {battery.name}: {', '.join(details)}")
    except Exception:  # noqa: BLE001
        pass
    return out


# Mount options whose values are safe to show; any other key=value option
# (password=, username=, credentials=, domain=, ...) keeps its key only.
_SAFE_OPTION_VALUES = frozenset({
    "fmask", "dmask", "umask", "mode", "uid", "gid", "codepage", "iocharset", "shortname", "errors", "pri",
    "size", "nr_inodes", "subvol", "subvolid", "compress", "compress-force", "commit", "space_cache",
    "discard", "data", "barrier", "x-systemd.device-timeout", "x-systemd.mount-timeout", "x-systemd.idle-timeout",
    "x-systemd.automount", "x-systemd.requires", "vers", "sec", "proto", "timeo", "retrans", "rsize", "wsize",
})
_PSEUDO_SOURCES = frozenset({"tmpfs", "none", "proc", "sysfs", "devpts", "efivarfs", "overlay", "zram", "swap"})


def mount_options(options: str) -> str:
    """Mount options with every value that could be a secret hidden - whether or not the report is redacted."""
    out = []
    for option in options.split(","):
        key, sep, value = option.partition("=")
        out.append(option if not sep or key in _SAFE_OPTION_VALUES else f"{key}=<hidden>")
    return ",".join(out)


def _source_kind(source: str) -> str:
    tag = source.split("=", 1)[0]
    if "=" in source and tag in ("UUID", "LABEL", "PARTUUID", "PARTLABEL", "ID"):
        return tag
    if source.startswith("/dev/"):
        return "device"
    if source.startswith("//") or ":" in source or "@" in source:
        return "network"
    return source if source in _PSEUDO_SOURCES else "other"


def fstab_lines(text: str) -> list[str]:
    """fstab entries as 'MOUNTPOINT  TYPE  OPTIONS  (source kind)': what's mounted how, without the devices or secrets."""
    out = []
    for raw in text.splitlines():
        fields = raw.split()
        if len(fields) < 4 or fields[0].startswith("#"):
            continue
        out.append(f"{fields[1]}  {fields[2]}  {mount_options(fields[3])}  (by {_source_kind(fields[0])})")
    return out


def mkinitcpio_lines(text: str) -> list[str]:
    out = []
    for key in ("MODULES", "HOOKS"):
        m = re.search(rf"^\s*{key}=\((.*?)\)", text, re.MULTILINE | re.DOTALL)
        if m:
            out.append(f"{key}: {' '.join(m.group(1).split())}")
    return out


def _storage() -> list[str]:
    out = ["Block devices (lsblk -f):"]
    out += [f"  {line}" for line in _lines(["lsblk", "-o", "NAME,FSTYPE,SIZE,FSUSE%,MOUNTPOINTS"], limit=80)]
    out.append("Filesystem space (df -h):")
    out += [f"  {line}" for line in _lines(["df", "-h", "--output=fstype,size,used,avail,pcent,target",
                                            "-x", "tmpfs", "-x", "devtmpfs", "-x", "efivarfs"], limit=60)]
    fstab = _read("/etc/fstab")
    if fstab is not None:
        out.append("fstab (sources left out):")
        out += [f"  {line}" for line in fstab_lines(fstab)]
    swaps = [line for line in (_read("/proc/swaps") or "").splitlines()[1:] if line.strip()]
    out.append("Swap: " + ("; ".join(" ".join(s.split()[:4]) for s in swaps) if swaps else "none"))
    mk = _read("/etc/mkinitcpio.conf")
    if mk is not None:
        out += mkinitcpio_lines(mk)
    images = sorted(p.name for p in Path("/boot").glob("initramfs-*.img")) if Path("/boot").is_dir() else []
    if images:
        out.append(f"Initramfs images: {', '.join(images)}")
    try:
        from . import boot_security

        enc = boot_security.encryption_status()
        state = {True: "encrypted", False: "not encrypted", None: "couldn't tell"}[enc.encrypted]
        out.append(f"Root filesystem: {state}" + (f" ({enc.detail})" if enc.detail else ""))
    except Exception:  # noqa: BLE001
        pass
    return out


def last_full_upgrade(pacman_log: str) -> str:
    stamps = re.findall(r"^\[([^\]]+)\] \[PACMAN\] starting full system upgrade", pacman_log, re.MULTILINE)
    return stamps[-1] if stamps else ""


def _packages() -> list[str]:
    out = []
    ok, everything = _run(["pacman", "-Qq"])
    if ok:
        out.append(f"Installed packages: {len(everything.split())}")
    foreign = _lines(["pacman", "-Qm"], limit=150)
    out.append(f"Foreign (AUR or local) packages: {len(foreign) if foreign and not foreign[0].startswith('(') else 0}")
    out += [f"  {line}" for line in foreign if not line.startswith("(")]
    ok, repos = _run(["pacman-conf", "--repo-list"])
    if ok:
        out.append(f"Repositories, in order: {', '.join(repos.split())}")
    for key in ("IgnorePkg", "IgnoreGroup"):
        ok, value = _run(["pacman-conf", key])
        if ok and value.strip():
            out.append(f"{key}: {' '.join(value.split())}  (ignored packages can leave a partial upgrade)")
    log = _read("/var/log/pacman.log")
    if log:
        last = last_full_upgrade(log)
        out.append(f"Last full upgrade (pacman -Syu): {last or 'not in pacman.log'}")
    try:
        from . import pacnew

        entries = pacnew.scan()
        out.append(f"Unmerged .pacnew/.pacsave files: {len(entries)}")
        out += [f"  {e.candidate}" for e in entries[:40]]
    except Exception:  # noqa: BLE001
        pass
    return out


def _services() -> list[str]:
    out = ["Failed system units:"]
    failed = _lines(["systemctl", "--failed", "--no-legend", "--plain"], limit=60)
    out += [f"  {line}" for line in failed] or ["  none"]
    out.append("Failed user units:")
    failed = _lines(["systemctl", "--user", "--failed", "--no-legend", "--plain"], limit=60)
    out += [f"  {line}" for line in failed] or ["  none"]
    try:
        from . import timers

        bad = [t for user in (False, True) for t in timers.list_timers(user=user).timers if t.run.failed]
        out.append("Timers whose last run failed:")
        out += [f"  {t.unit}: {t.run.describe()}" for t in bad] or ["  none"]
    except Exception:  # noqa: BLE001
        pass
    return out


def _boot() -> list[str]:
    out = []
    ok, analyze = _run(["systemd-analyze"], timeout=10)
    if ok and analyze.strip():
        out.append(analyze.strip().splitlines()[0])
    out.append(f"Errors in this boot's journal (priority err and worse, last {JOURNAL_LINES}):")
    errors = _lines(["journalctl", "-b", "-p", "err", "--no-pager", "-o", "short-monotonic", "-q"], timeout=30)
    out += [f"  {line}" for line in errors[-JOURNAL_LINES:]] or ["  none"]
    out.append("Kernel trouble this boot (oops, BUG, segfault, OOM killer):")
    ok, kernel = _run(["journalctl", "-k", "-b", "--no-pager", "-o", "short-monotonic", "-q"], timeout=30)
    trouble = [line for line in kernel.splitlines()
               if re.search(r"Oops|BUG:|segfault at|Out of memory|oom-kill|Call Trace|WARNING: CPU", line)]
    out += [f"  {line}" for line in trouble[-JOURNAL_LINES:]] or ["  none"]
    if not ok:
        out.append(f"  {kernel.strip()}")
    return out


def ip_families(ip_brief: str) -> list[str]:
    """'wlan0 UP: IPv4, IPv6' from `ip -brief address` - which families an interface has, not the addresses."""
    out = []
    for line in ip_brief.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] == "lo":
            continue
        families = sorted({"IPv6" if ":" in a else "IPv4" for a in fields[2:]})
        out.append(f"{fields[0]} {fields[1]}" + (f": {', '.join(families)}" if families else ": no address"))
    return out


def _network() -> list[str]:
    out = ["Interfaces:"]
    ok, brief = _run(["ip", "-brief", "address"])
    out += [f"  {line}" for line in ip_families(brief)] if ok else [f"  {brief}"]
    ok, nm = _run(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device"], timeout=10)
    if ok:
        out.append("NetworkManager devices:")
        out += [f"  {line.replace(':', ' ')}" for line in nm.splitlines() if line.strip() and ":loopback:" not in line]
    resolv = Path("/etc/resolv.conf")
    try:
        target = os.readlink(resolv) if resolv.is_symlink() else ""
    except OSError:
        target = ""
    text = _read(str(resolv)) or ""
    servers = len(re.findall(r"^nameserver\s", text, re.MULTILINE))
    mode = "systemd-resolved" if "systemd/resolve" in target else ("NetworkManager" if "NetworkManager" in text else "static file")
    out.append(f"DNS: {mode}, {servers} nameserver line(s)")
    try:
        from . import security

        fw = security.firewall_status()
        state = "active" if fw.active else ("enabled, not confirmed without root" if fw.unconfirmed else "inactive")
        out.append(f"Firewall: {fw.backend}, {state}" + (f" ({fw.note})" if fw.note else ""))
    except Exception:  # noqa: BLE001
        pass
    return out


def _security() -> list[str]:
    out = []
    try:
        from . import selinux

        status = selinux.get_status()
        out.append(f"SELinux: {status.mode}" + (f", policy {status.policy}" if getattr(status, "policy", "") else ""))
    except Exception:  # noqa: BLE001
        out.append("SELinux: unknown")
    enabled = _read("/sys/module/apparmor/parameters/enabled")
    out.append(f"AppArmor: {'enabled' if enabled and enabled.strip() == 'Y' else 'not enabled'}")
    lsm = _read("/sys/kernel/security/lsm")
    if lsm:
        out.append(f"Active LSMs: {lsm.strip()}")
    out.append(denial_line(_run(["journalctl", "-b", "-k", "--no-pager", "-q", "-o", "cat",
                                 "--grep", 'avc:  denied|apparmor="DENIED"'], timeout=30)[1],
                           _run(["systemctl", "is-active", "auditd.service"], timeout=5)[1].strip() == "active"))
    try:
        from . import boot_security

        sb = boot_security.secure_boot_status()
        state = {True: "on", False: "off", None: "couldn't tell"}[sb.enabled]
        out.append(f"Secure Boot: {state}" + ("" if sb.supported is not False else " (not supported: BIOS boot)"))
    except Exception:  # noqa: BLE001
        pass
    try:
        from . import hardening

        out.append(f"Login lockout (faillock): {hardening.faillock_summary(hardening.faillock_status())}")
        out.append(f"Password rules (pwquality): {hardening.pwquality_summary(hardening.pwquality_status())}")
    except Exception:  # noqa: BLE001
        pass
    ok, sshd = _run(["systemctl", "is-active", "sshd.service"], timeout=5)
    out.append(f"sshd: {sshd.strip() or 'unknown'}")
    return out


def denial_line(journal_text: str, auditd_running: bool) -> str:
    """Denials in this boot's kernel log, counted per program."""
    counts: dict[str, int] = {}
    for line in journal_text.splitlines():
        m = re.search(r'comm="([^"]+)"', line)
        if m:
            counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    top = sorted(counts.items(), key=lambda item: -item[1])[:15]
    text = "Denials this boot in the journal, by program: " + (", ".join(f"{n} {c}" for n, c in top) or "none")
    if auditd_running:
        # With auditd running, denials go to /var/log/audit/audit.log (root-only), not the journal.
        text += " (auditd is running: denials go to its root-only log; SELinux: Denials shows them)"
    return text


_SUBCOMMAND_PROGRAMS = frozenset({
    "nmcli", "systemctl", "pacman", "ufw", "firewall-cmd", "hostnamectl", "timedatectl", "localectl",
    "fwupdmgr", "flatpak", "snapper", "sbctl", "bootctl", "semanage", "faillock", "usbguard", "make",
})


def _command_shape(command: str) -> str:
    """
    The program and its first argument when that's an option or a plain
    subcommand, then "..." - the rest can be a network name, a user, a
    password file's path. "nmcli device wifi connect Cafe" -> "nmcli device ...".
    """
    words = command.split()
    shape = words[:1]
    if len(words) > 1:
        option = re.fullmatch(r"-{1,2}[A-Za-z][\w-]*", words[1])
        # A bare word is a subcommand only for programs that have them; for
        # userdel, groupadd and the like it's the name being changed.
        subcommand = words[0] in _SUBCOMMAND_PROGRAMS and re.fullmatch(r"[a-z][a-z-]{0,24}", words[1])
        if option or subcommand:
            shape.append(words[1])
    if len(words) > len(shape):
        shape.append("...")
    return " ".join(shape)


def failed_actions(log_text: str, limit: int = 20) -> list[str]:
    """
    The last `limit` failed privileged commands from Atropa's activity log:
    each FAILED line paired with the RUN line before it - command and exit
    status, not the output.
    """
    out, last_run = [], ""
    for line in log_text.splitlines():
        m = re.match(r"^(\S+ \S+?)(?:,\d+)? \w+ (RUN(?: \([^)]*\))?: (.*)|FAILED \((-?\d+)\))", line)
        if not m:
            continue
        if m.group(3) is not None:
            # Only privileged commands: the log records every command, and most
            # unprivileged "failures" are normal answers (no crontab, unit not found).
            privileged = "privileged" in m.group(2) or m.group(3).startswith(("pkexec ", "sudo "))
            last_run = re.sub(r"^(?:pkexec|sudo -A) (?:/usr/lib/atropa/atropa-helper(?:-ask)? )?", "", m.group(3)) if privileged else ""
        elif last_run:
            out.append(f"{m.group(1)}  exit {m.group(4)}: {_command_shape(last_run)}")
            last_run = ""
    return out[-limit:]


def _atropa() -> list[str]:
    from . import privilege

    out = [f"Root helper: {'installed' if privilege.helper_available() else 'not installed (commands fall back to pkexec)'}"]
    agents = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        name = (_read(str(proc / "comm")) or "").strip()
        if "polkit" in name and name != "polkitd":
            agents.append(name)
    out.append(f"Polkit agent: {', '.join(sorted(set(agents))) or 'none running (password prompts will fail)'}")
    try:
        from . import selinux

        managed = selinux.system_store_mode() or selinux.store_marker() is not None
        out.append(f"Managed policy store mode: {'on' if managed else 'off'}")
    except Exception:  # noqa: BLE001
        pass
    log = _read(str(privilege.LOG_PATH))
    out.append("Recent failed privileged commands:")
    out += [f"  {line}" for line in failed_actions(log or "")] or ["  none"]
    return out


SECTIONS = [
    Section("system", "System", "Kernel, command line, boot mode, CPU, memory, kernel taint", _system),
    Section("desktop", "Desktop and graphics", "Desktop, Wayland or X11, GPU and its driver, audio", _desktop),
    Section("hardware", "Hardware", "PCI and USB devices with drivers, batteries", _hardware),
    Section("storage", "Storage and boot setup", "Disks, free space, fstab, swap, initramfs hooks, encryption", _storage),
    Section("packages", "Packages", "Counts, AUR packages, repositories, ignored packages, last upgrade, .pacnew", _packages),
    Section("services", "Services", "Failed system and user units, timers that failed", _services),
    Section("boot", "This boot's errors", "Journal errors, kernel oops/OOM/segfaults, boot time", _boot),
    Section("network", "Network", "Interfaces (no addresses), NetworkManager, DNS mode, firewall", _network),
    Section("security", "Security", "SELinux/AppArmor and denials, Secure Boot, login lockout, sshd", _security),
    Section("atropa", "Atropa", "Root helper, polkit agent, store mode, recent failed commands", _atropa),
]
SECTION_KEYS = [s.key for s in SECTIONS]

TOPICS = {
    "Everything": SECTION_KEYS,
    "Boot or startup": ["system", "storage", "services", "boot"],
    "Graphics or display": ["system", "desktop", "hardware", "boot"],
    "Sound": ["system", "desktop", "hardware", "services"],
    "Network": ["system", "network", "services", "boot"],
    "Packages or updates": ["system", "packages", "services"],
    "Disks or storage": ["system", "storage", "hardware", "boot"],
    "SELinux or AppArmor": ["system", "security", "boot", "services"],
    "Atropa itself": ["system", "atropa", "packages", "services"],
}


# -- redaction ------------------------------------------------------------------

_MAC = re.compile(r"\b[0-9a-fA-F]{2}(?:([:-])[0-9a-fA-F]{2})(?:\1[0-9a-fA-F]{2}){4}\b")
# Interface names built from the MAC (systemd's enx/wlx/wwx naming): the same placeholder as the MAC itself.
_MAC_IFNAME = re.compile(r"\b(enx|wlx|wwx)([0-9a-fA-F]{12})\b")
_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_IPV4 = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
# A trailing ":" may be punctuation ("fe80::1: error"); _address() gives it back.
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:/\d{1,3})?(?![\w])")
def _top_level_dirs() -> set[str]:
    try:
        return {p.name for p in Path("/").iterdir()}
    except OSError:
        return set()


_KEEP_ADDRESSES = {"127.0.0.1", "0.0.0.0", "255.255.255.255", "::1", "::"}


@dataclass
class Redactor:
    """Replaces personal details with stable placeholders: the same value always gets the same one."""
    names: dict = field(default_factory=dict)  # literal secret -> category
    unhidden: set = field(default_factory=set)  # categories with a value too short to hide
    _seen: dict = field(default_factory=dict)  # (category, value) -> placeholder
    _counts: dict = field(default_factory=dict)

    def add(self, value: str, category: str) -> None:
        value = (value or "").strip()
        # Two-letter user and host names are still hidden (as whole words); a
        # one-letter one can't be without mangling the text, and the report says so.
        shortest = 2 if category in ("user", "host") else 3
        if len(value) < shortest:
            if value and category in ("user", "host"):
                self.unhidden.add(category)
            return
        self.names.setdefault(value, category)

    def _placeholder(self, category: str, value: str) -> str:
        key = (category, value)
        if key not in self._seen:
            self._counts[category] = self._counts.get(category, 0) + 1
            self._seen[key] = f"<{category}{self._counts[category]}>"
        return self._seen[key]

    def redact(self, text: str) -> str:
        # Home paths first, so /home/<user1> keeps its shape.
        for value, category in sorted(self.names.items(), key=lambda item: -len(item[0])):
            pattern = re.escape(value) if category in ("home", "id") else rf"(?<![\w.-]){re.escape(value)}(?![\w-])"
            text = re.sub(pattern, lambda m, v=value, c=category: self._literal(m, v, c), text)
        text = _MAC.sub(lambda m: self._placeholder("mac", m.group(0).lower().replace("-", ":")), text)
        text = _MAC_IFNAME.sub(lambda m: m.group(1) + self._placeholder("mac", ":".join(
            m.group(2).lower()[i:i + 2] for i in range(0, 12, 2))), text)
        text = _UUID.sub(lambda m: self._placeholder("uuid", m.group(0).lower()), text)
        text = _IPV4.sub(lambda m: self._address(m.group(0), "ip"), text)
        return _IPV6.sub(lambda m: self._address(m.group(0), "ip6_"), text)

    def _literal(self, match: re.Match, value: str, category: str) -> str:
        # A user called "dev" mustn't turn /dev/sda into /<user1>/sda: a top-level
        # directory's name at the start of a path stays.
        start, text = match.start(), match.string
        at_path_root = start > 0 and text[start - 1] == "/" and (start == 1 or text[start - 2] in " \t\n\"'=(:,")
        if at_path_root and value in _top_level_dirs():
            return value
        return self._placeholder(category, value)

    def _address(self, candidate: str, category: str) -> str:
        """A real, non-loopback address becomes a placeholder; look-alikes (times, versions) stay."""
        tail = ""
        if candidate.endswith(":") and not candidate.endswith("::"):
            candidate, tail = candidate[:-1], ":"
        try:
            address = ipaddress.ip_address(candidate.split("/")[0])
        except ValueError:
            return candidate + tail
        if candidate in _KEEP_ADDRESSES or address.is_loopback or address.is_unspecified:
            return candidate + tail
        return self._placeholder(category, candidate.lower()) + tail


def default_redactor() -> Redactor:
    """Everything this machine knows that identifies it or its people."""
    r = Redactor()
    r.add(socket.gethostname(), "host")
    r.add((_read("/etc/hostname") or "").strip(), "host")
    r.add((_read("/etc/machine-id") or "").strip(), "id")
    try:  # you, whatever your UID (getpwall() may also miss directory-service accounts)
        me = pwd.getpwuid(os.getuid())
        r.add(me.pw_dir, "home")
        r.add(me.pw_name, "user")
    except KeyError:
        pass
    r.add(str(Path.home()), "home")
    r.add(os.environ.get("USER", ""), "user")
    for entry in pwd.getpwall():
        if entry.pw_uid >= 1000 and entry.pw_uid != 65534:
            r.add(entry.pw_dir, "home")
            r.add(entry.pw_name, "user")
            for part in (entry.pw_gecos or "").split(",")[0].split():
                r.add(part, "name")
    ok, serials = _run(["lsblk", "-dno", "SERIAL"], timeout=10)
    for serial in serials.split() if ok else []:
        r.add(serial, "serial")
    # Wi-Fi and VPN connection names (usually the network's own name); wired
    # and bridge ones are generic ("Wired connection 1", "virbr0").
    ok, connections = _run(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"], timeout=10)
    for line in connections.splitlines() if ok else []:
        name, _, kind = line.rpartition(":")
        if kind in ("802-11-wireless", "vpn", "wireguard") and name:
            r.add(name.replace("\\:", ":"), "net")
    return r


# -- the report -----------------------------------------------------------------

def build(keys: list[str], redact: bool = True, topic: str = "",
          redactor: Redactor | None = None, now: datetime | None = None) -> str:
    """The Markdown report for the chosen sections; each section is read on its own, so one failing doesn't stop the rest."""
    chosen = [s for s in SECTIONS if s.key in keys]
    when = (now or datetime.now()).strftime("%Y-%m-%d %H:%M")
    parts = ["# System report", "",
             f"Made by Atropa on {when}" + (f" for: {topic}" if topic else "") + ".",
             "Personal details (host and user names, addresses, serials, network names) are replaced with "
             "placeholders like <user1>." if redact else "Not redacted: this report contains personal details.",
             "Nothing in it was read as root, so root-only details aren't included.", ""]
    for section in chosen:
        try:
            lines = section.collect()
        except Exception as exc:  # noqa: BLE001 - one section must not sink the report
            lines = [f"(couldn't read this section: {exc})"]
        parts += [f"## {section.title}", "", "```", *lines, "```", ""]
    text = "\n".join(parts)
    if redact:
        redactor = redactor or default_redactor()
        text = redactor.redact(text)
        if redactor.unhidden:
            text = text.replace("\n## ", f"\nNot hidden (one letter long): {', '.join(sorted(redactor.unhidden))} name.\n\n## ", 1)
    return text


def default_filename(now: datetime | None = None) -> str:
    return f"atropa-report-{(now or datetime.now()):%Y%m%d-%H%M}.md"


def save(text: str, path: str) -> None:
    Path(path).write_text(text, encoding="utf-8")
