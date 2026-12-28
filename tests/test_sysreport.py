"""System Report: redaction, the parsers behind each section, and that nothing runs as root."""

from __future__ import annotations

from datetime import datetime

import pytest

from atropa.backend import privilege, sysreport


# -- redaction ------------------------------------------------------------------

def _redactor():
    r = sysreport.Redactor()
    r.add("forge", "host")
    r.add("/home/alice", "home")
    r.add("alice", "user")
    r.add("Alice", "name")
    r.add("S4EVNX0R123456", "serial")
    r.add("Cafe Wifi", "net")
    r.add("0123456789abcdef0123456789abcdef", "id")
    return r


def test_known_values_become_stable_placeholders():
    text = _redactor().redact(
        "forge kernel: user alice logged in\n/home/alice/.config/x\nforge again, serial S4EVNX0R123456 on Cafe Wifi\n"
        "machine 0123456789abcdef0123456789abcdef")
    assert "alice" not in text and "forge" not in text and "S4EVNX0R" not in text and "Cafe" not in text
    assert text.count("<host1>") == 2
    assert "<home1>/.config/x" in text
    assert "0123456789abcdef" not in text


def test_user_names_are_replaced_as_whole_words_only():
    r = sysreport.Redactor()
    r.add("dev", "user")
    assert r.redact("dev logged in; /dev/sda and device and devtools") == \
        "<user1> logged in; /dev/sda and device and devtools"


def test_addresses_macs_and_uuids():
    text = sysreport.Redactor().redact(
        "inet 192.168.1.20/24 and 192.168.1.20 again, gw 192.168.1.1, lo 127.0.0.1\n"
        "link aa:BB:cc:dd:ee:ff, root=UUID=9e3513f7-8909-451b-81d7-759b47d0f265\n"
        "v6 2a02:a46:1234:5678::1/64 and fe80::1ff:fe23:4567:890a, loopback ::1")
    assert "192.168" not in text and "aa:bb" not in text.lower() and "9e3513f7" not in text
    assert "<ip1>/24 and <ip1> again, gw <ip2>, lo 127.0.0.1" in text
    assert "2a02" not in text and "fe80" not in text and "::1" in text


@pytest.mark.parametrize("looks_like_an_address", [
    "2026-12-28 14:22:00", "[44244.420870]", "vulkan-icd-loader 1.4.370.0-1", "mesa 1:26.3.2-1", "12:34",
])
def test_times_and_versions_are_left_alone(looks_like_an_address):
    assert sysreport.Redactor().redact(looks_like_an_address) == looks_like_an_address


def test_the_default_redactor_knows_this_machine(fake_run, monkeypatch):
    fake_run.set_response(["lsblk"], stdout="S4EVNX0R123456\n")
    fake_run.set_response(["nmcli"], stdout="Cafe\\:Wifi:802-11-wireless\nWired connection 1:802-3-ethernet\nvirbr0:bridge\n")
    monkeypatch.setattr(sysreport.socket, "gethostname", lambda: "forge")
    r = sysreport.default_redactor()
    assert r.names["forge"] == "host" and r.names["S4EVNX0R123456"] == "serial"
    assert r.names.get("Cafe:Wifi") == "net"
    assert "virbr0" not in r.names and "Wired connection 1" not in r.names


# -- parsers --------------------------------------------------------------------

def test_kernel_taint_in_words():
    assert sysreport.kernel_taint(12288) == ["out-of-tree module loaded", "unsigned module loaded"]
    assert sysreport.kernel_taint(0) == []


def test_gpu_lines_keep_only_display_devices():
    lspci = ("00:14.0 USB controller: Intel\n\tKernel driver in use: xhci_hcd\n"
             "01:00.0 VGA compatible controller: NVIDIA GB203\n\tKernel driver in use: nvidia\n"
             "02:00.0 3D controller: AMD\n\tKernel driver in use: amdgpu\n")
    lines = sysreport.gpu_lines(lspci)
    assert lines == ["  01:00.0 VGA compatible controller: NVIDIA GB203", "  Kernel driver in use: nvidia",
                     "  02:00.0 3D controller: AMD", "  Kernel driver in use: amdgpu"]


def test_fstab_keeps_how_things_mount_not_what():
    lines = sysreport.fstab_lines(
        "# comment\nUUID=9e35-x / ext4 rw,relatime 0 1\n/dev/sdb1 /backup ext4 nofail 0 2\ntmpfs /tmp tmpfs defaults 0 0\n")
    assert lines == ["/  ext4  rw,relatime  (by UUID)", "/backup  ext4  nofail  (by device)",
                     "/tmp  tmpfs  defaults  (by tmpfs)"]


def test_mkinitcpio_hooks_and_modules():
    text = "MODULES=(nvidia nvidia_drm)\n#HOOKS=(old)\nHOOKS=(base systemd\n  autodetect sd-encrypt filesystems)\n"
    assert sysreport.mkinitcpio_lines(text) == ["MODULES: nvidia nvidia_drm",
                                                "HOOKS: base systemd autodetect sd-encrypt filesystems"]


def test_last_full_upgrade_from_pacman_log():
    log = ("[2026-12-20T10:00:00+0100] [PACMAN] starting full system upgrade\n"
           "[2026-12-21T10:00:00+0100] [PACMAN] Running 'pacman -S foo'\n"
           "[2026-12-24T00:27:25+0100] [PACMAN] starting full system upgrade\n")
    assert sysreport.last_full_upgrade(log) == "2026-12-24T00:27:25+0100"
    assert sysreport.last_full_upgrade("") == ""


def test_ip_families_hide_the_addresses():
    brief = "lo UNKNOWN 127.0.0.1/8 ::1/128\nwlan0 UP 192.168.1.20/24 fe80::1/64\nvirbr0 DOWN\n"
    assert sysreport.ip_families(brief) == ["wlan0 UP: IPv4, IPv6", "virbr0 DOWN: no address"]


def test_denials_are_counted_per_program():
    journal = ('audit: avc:  denied { read } comm="smartctl" x\naudit: avc:  denied { write } comm="smartctl"\n'
               'apparmor="DENIED" comm="firefox"\n')
    assert sysreport.denial_line(journal, False) == "Denials this boot in the journal, by program: smartctl 2, firefox 1"
    assert "root-only log" in sysreport.denial_line("", True)


def test_failed_actions_are_privileged_commands_only():
    log = (
        "2026-12-28 14:21:46,314 INFO RUN: crontab -l\n"
        "2026-12-28 14:21:46,315 WARNING FAILED (1): no crontab for you\n"
        "2026-12-28 14:21:58,823 INFO RUN (streaming, privileged): pkexec /usr/lib/atropa/atropa-helper "
        "rkhunter --check --sk --nocolors --rwo\n"
        "2026-12-28 14:22:00,940 WARNING FAILED (127): Error executing command as another user: Not authorized\n"
        "\nThis incident has been reported.\n"
        "2026-12-28 14:30:00,000 INFO RUN: pkexec /usr/lib/atropa/atropa-helper-ask setenforce 0\n"
        "2026-12-28 14:30:01,000 INFO RUN: pkexec /usr/lib/atropa/atropa-helper systemctl restart sshd\n"
    )
    assert sysreport.failed_actions(log) == ["2026-12-28 14:22:00  exit 127: rkhunter --check ..."]


# -- the whole report -----------------------------------------------------------

def test_building_every_section_never_runs_anything_as_root(fake_run, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("the report ran a privileged command")

    monkeypatch.setattr(privilege, "run_privileged", refuse)
    monkeypatch.setattr(privilege, "run_privileged_streaming", refuse)
    for module in ("bootloader", "security", "selinux", "boot_security", "hardening", "pacnew", "timers", "power"):
        mod = __import__(f"atropa.backend.{module}", fromlist=["x"])
        for name in ("run_privileged", "run_privileged_streaming"):
            if hasattr(mod, name):
                monkeypatch.setattr(mod, name, refuse)
    text = sysreport.build(sysreport.SECTION_KEYS, redact=True, redactor=sysreport.Redactor(),
                           now=datetime(2026, 12, 28, 12, 0))
    assert text.startswith("# System report")
    for section in sysreport.SECTIONS:
        assert f"## {section.title}" in text
    assert "couldn't read this section" not in text
    assert not any(call[0] in ("pkexec", "sudo") for call in fake_run.calls)


def test_a_broken_section_does_not_sink_the_report(monkeypatch):
    def boom():
        raise RuntimeError("no /proc here")

    monkeypatch.setattr(sysreport, "SECTIONS", [sysreport.Section("x", "Broken", "", boom),
                                                sysreport.Section("y", "Fine", "", lambda: ["ok"])])
    text = sysreport.build(["x", "y"], redact=False)
    assert "(couldn't read this section: no /proc here)" in text and "## Fine" in text and "\nok\n" in text
    assert "Not redacted" in text


def test_every_topic_names_real_sections():
    keys = set(sysreport.SECTION_KEYS)
    for topic, chosen in sysreport.TOPICS.items():
        assert chosen and set(chosen) <= keys, topic
    assert sysreport.TOPICS["Everything"] == sysreport.SECTION_KEYS


def test_default_filename():
    assert sysreport.default_filename(datetime(2026, 12, 28, 9, 5)) == "atropa-report-20261228-0905.md"


# -- review fixes ---------------------------------------------------------------

def test_mount_option_values_that_could_be_secrets_are_hidden():
    lines = sysreport.fstab_lines(
        "//nas/share /mnt/nas cifs username=alice,password=hunter2,credentials=/root/.smb,uid=1000,vers=3.0 0 0\n"
        "nas:/export /mnt/nfs nfs rw,sec=sys 0 0\n"
        "/srv/secret-name.img /mnt/img ext4 loop 0 0\n")
    assert lines[0] == "/mnt/nas  cifs  username=<hidden>,password=<hidden>,credentials=<hidden>,uid=1000,vers=3.0  (by network)"
    assert lines[1] == "/mnt/nfs  nfs  rw,sec=sys  (by network)"
    assert "secret-name" not in lines[2] and "(by other)" in lines[2]
    assert "hunter2" not in sysreport.build.__doc__ + "".join(lines)


def test_failed_actions_keep_only_the_command_shape():
    log = ("2026-12-28 14:30:00,000 INFO RUN: pkexec /usr/lib/atropa/atropa-helper nmcli device wifi connect Cafe Wifi\n"
           "2026-12-28 14:30:01,000 WARNING FAILED (10): no network\n"
           "2026-12-28 14:31:00,000 INFO RUN: pkexec /usr/lib/atropa/atropa-helper-ask usermod -aG wheel alice\n"
           "2026-12-28 14:31:01,000 WARNING FAILED (6): no such user\n"
           "2026-12-28 14:32:00,000 INFO RUN: pkexec /usr/lib/atropa/atropa-helper semodule -l\n"
           "2026-12-28 14:32:01,000 WARNING FAILED (127): Not authorized\n")
    assert sysreport.failed_actions(log) == [
        "2026-12-28 14:30:01  exit 10: nmcli device ...",
        "2026-12-28 14:31:01  exit 6: usermod -aG ...",
        "2026-12-28 14:32:01  exit 127: semodule -l",
    ]


@pytest.mark.parametrize("text", [
    "addr 2a02:a46::1: error", "full 2a02:0a46:1234:5678:9abc:def0:1234:5678: down",
    "bridge fe80::1ff:fe23:4567:890a dev x",
])
def test_ipv6_followed_by_a_colon_is_still_hidden(text):
    redacted = sysreport.Redactor().redact(text)
    assert "2a02" not in redacted and "fe80" not in redacted
    assert redacted.count("<ip6_1>") == 1


def test_mac_forms_share_one_placeholder():
    text = sysreport.Redactor().redact("aa:bb:cc:dd:ee:ff and AA-BB-CC-DD-EE-FF and enxaabbccddeeff up")
    assert text == "<mac1> and <mac1> and enx<mac1> up"


def test_the_current_user_is_always_hidden_and_short_names_are_flagged(fake_run, monkeypatch):
    me = sysreport.pwd.struct_passwd(("jo", "x", 500, 500, "", "/home/jo", "/bin/bash"))
    monkeypatch.setattr(sysreport.pwd, "getpwuid", lambda _uid: me)
    monkeypatch.setattr(sysreport.pwd, "getpwall", lambda: [])
    monkeypatch.setattr(sysreport.Path, "home", classmethod(lambda cls: sysreport.Path("/home/jo")))
    monkeypatch.setenv("USER", "jo")
    monkeypatch.setattr(sysreport.socket, "gethostname", lambda: "x")
    r = sysreport.default_redactor()
    assert r.names["jo"] == "user" and r.names["/home/jo"] == "home"
    assert r.redact("jo at /home/jo/x, joke") == "<user1> at <home1>/x, joke"
    assert r.unhidden == {"host"}
    monkeypatch.setattr(sysreport, "SECTIONS", [sysreport.Section("s", "S", "", lambda: ["x"])])
    assert "Not hidden (one letter long): host name." in sysreport.build(["s"], redactor=r)


@pytest.mark.parametrize("command, shape", [
    ("userdel alice", "userdel ..."), ("groupadd project", "groupadd ..."), ("chpasswd", "chpasswd"),
    ("systemctl restart sshd.service", "systemctl restart ..."), ("usermod -aG wheel alice", "usermod -aG ..."),
])
def test_bare_words_are_kept_only_as_subcommands(command, shape):
    assert sysreport._command_shape(command) == shape


@pytest.mark.parametrize("source, kind", [
    ("UUID=9e35", "UUID"), ("PARTLABEL=root", "PARTLABEL"), ("alice@host:/x=y", "network"),
    ("secret=thing", "other"), ("sshfs#alice@host:/", "network"), ("/dev/sda1", "device"), ("tmpfs", "tmpfs"),
])
def test_fstab_sources_never_echo_anything_but_a_known_tag(source, kind):
    assert sysreport._source_kind(source) == kind
