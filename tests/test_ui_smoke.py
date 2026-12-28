"""
Construct every built-in page under a real (virtual) display.

This is the one thing the backend suite cannot check: whether the GTK code
actually builds. Run it under `xvfb-run` in CI (see ci.yml); locally any
desktop session works. Pages normally start backend calls from __init__, so
the smoke mode in atropa.ui.pages makes run_async a no-op - this test is
about widget construction, not about shelling out to pkexec on a build host.
"""

from __future__ import annotations

import os

os.environ.setdefault("ATROPA_UI_SMOKE", "1")

import pytest

try:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gtk
except (ImportError, ValueError) as exc:  # pragma: no cover - backend CI has no GTK
    pytest.skip(f"GTK4/libadwaita isn't available: {exc}", allow_module_level=True)

if not os.environ.get("DISPLAY"):
    pytest.skip("needs a display; CI runs this file under xvfb-run", allow_module_level=True)


def _built_in_modules():
    from atropa.ui.main_window import MODULES

    # Plugin pages are built from manifests on the host and are deliberately
    # not part of the built-in surface this test covers.
    return [module for module in MODULES if not module.key.startswith("plugin_")]


@pytest.fixture(scope="module", autouse=True)
def display():
    from unittest.mock import patch

    from atropa.backend.privilege import PrivilegeError

    def no_privileged_command(*_argv):
        # Belt and braces: construction must never raise a polkit dialog on
        # a developer's desktop (or hang on a CI runner).
        raise PrivilegeError("privileged commands are disabled in the UI smoke test")

    with patch("atropa.backend.privilege._resolve_privileged_prefix", no_privileged_command):
        Adw.init()
        Gtk.init()
        yield


@pytest.mark.parametrize("module", _built_in_modules(), ids=lambda module: module.key)
def test_every_page_constructs(module):
    page = module.page()

    assert page.get_first_child() is not None, "page has no toast overlay content"
    assert page.preferences_page.get_first_child() is not None, "page has no groups"


def test_the_module_list_has_no_duplicate_keys():
    keys = [module.key for module in _built_in_modules()]
    assert len(keys) == len(set(keys))


def test_smoke_mode_is_on():
    from atropa.ui.pages import smoke_mode

    assert smoke_mode() is True


def test_selinux_module_view_lints_and_fixes_in_place():
    """The module view used by Denials and Modules: lint, tint, and a one-click drop."""
    from atropa.backend import te_lint
    from atropa.ui.pages.selinux_load import SelinuxLoadPage
    from atropa.ui.selinux_module_view import ModuleView

    page = SelinuxLoadPage()
    text = "module m 1.0;\nallow a_t self:capability { sys_admin chown };\nallow a_t shadow_t:file read;\n"
    view = ModuleView(page, "atropa_m", text, "desktop_app", "a test")
    assert te_lint.verdict(view.findings) == te_lint.DANGEROUS
    shadow = next(f for f in view.findings if f.rule_id == "shadow")
    view._on_fix_clicked(None, shadow)
    assert "shadow_t" not in view.text().split("\n", 1)[1]
    assert all(f.rule_id != "shadow" for f in view.findings)


def test_selinux_denials_page_shows_a_program():
    from types import SimpleNamespace

    from atropa.backend import selinux, selinux_programs, te_lint
    from atropa.ui.pages.selinux_review import SelinuxReviewPage

    denial = selinux.GroupedDenial(key="k", scontext_type="a_t", tcontext_type="shadow_t", tclass="file",
                                   permissions=["read"], program="a", sample_line="avc", sample_path="/x", count=3,
                                   hint="label?", booleans=["a_bool"])
    review = SimpleNamespace(new=[denial], needs_boolean=[], noise=[], already_allowed=[], undefined_in_policy=[],
                             resolved=[], boolean_rules={"a_bool": 2}, since=None, total_raw_lines=3,
                             policy_checked=True)
    te = "module atropa_a_t 1.0;\nallow a_t shadow_t:file read;\n"
    draft = selinux.ProgramPolicyReview(program="a", safe_name="atropa_a_t", denial_count=3, domain="a_t",
                                        te_content=te, findings=te_lint.lint(te))
    programs = selinux_programs.overview(review, [draft])
    page = SelinuxReviewPage()
    page._on_review_loaded((review, programs), None)
    page._on_program_activated(None, programs[0])
    assert page.content_stack.get_visible_child_name() == "detail"


def test_selinux_dev_page_drafts_with_interfaces(tmp_path):
    from atropa.backend import policy_draft, policy_source
    from atropa.ui.pages.selinux_dev import SelinuxDevPage
    from tests.test_policy_draft import LINES
    from tests.test_policy_source import make_tree

    tree = make_tree(tmp_path / "tree")
    source = policy_source.find_source([str(tree)], running="atropa-refpolicy", share_dir=tmp_path)
    page = SelinuxDevPage()
    page._on_source_loaded((source, policy_source.load(source), None, None), None)
    assert "atropa-refpolicy" in page.source_row.get_title()
    page._on_denials_read((len(LINES), policy_draft.rules_from_denials(LINES), ""), None)
    page._on_domain_activated(None, "sshd_t")
    assert page.content_stack.get_visible_child_name() == "detail"
    page._on_use_tight(None)

    def te():
        buffer = page._buffers["te"]
        start, end = buffer.get_bounds()
        return buffer.get_text(start, end, True)

    assert "files_read_etc_files(sshd_t)" in te()

    from atropa.backend import policy_fc

    conf = policy_fc.FcGroup("/etc/ssh/sshd_config", "--", "/etc/ssh/sshd_config", "f", current="etc_t",
                             type="sshd_conf_t", include=True)
    page._labels["sshd_t"] = policy_fc.Program("sshd", "/usr/bin/sshd", "openssh", [conf])
    page._show_domain("sshd_t")
    assert "type sshd_conf_t;" in te() and "allow sshd_t sshd_conf_t:file read_file_perms;" in te()
    start, end = page._buffers["fc"].get_bounds()
    assert "sshd_conf_t" in page._buffers["fc"].get_text(start, end, True)
    page._on_source_loaded((policy_source.PolicySource("none", note="No source"), None, None, None), None)
    assert page.source_row.get_title() == "No policy source"


def test_selinux_dev_page_shows_coverage_and_adds_picked_paths(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from atropa.backend import policy_draft, policy_source
    from atropa.ui.pages.selinux_dev import SelinuxDevPage
    from atropa.ui.selinux_explorer import PathExplorer
    from tests.test_policy_draft import LINES
    from tests.test_policy_source import make_tree

    tree = make_tree(tmp_path / "tree")
    source = policy_source.find_source([str(tree)], running="atropa-refpolicy", share_dir=tmp_path)
    checker = SimpleNamespace(check=lambda s, t, c, p, ruletype="allow": SimpleNamespace(
        status="allowed" if t == "proc_t" and ruletype == "allow" else "none", booleans=[]))
    page = SelinuxDevPage()
    page._on_source_loaded((source, policy_source.load(source), checker, None), None)
    page._on_denials_read((len(LINES), policy_draft.rules_from_denials(LINES), ""), None)
    rules = page._by_domain["sshd_t"]
    policy_draft.check_coverage(rules, checker)  # what the page runs in the background
    proc = next(r for r in rules if r.tgt == "proc_t")
    assert page._coverage_note(proc) == "Your tree already allows this"
    page._on_domain_activated(None, "sshd_t")
    page._on_use_tight(None)
    assert proc.decision == policy_draft.SKIP
    assert page._lint_row is not None and page._lint_row.get_subtitle()  # drafts are linted, as at Install

    picked = tmp_path / "data.conf"
    picked.write_text("x")
    monkeypatch.setattr(policy_draft, "actual_label", lambda path: "etc_t")
    before = len(rules)
    page._on_paths_picked("sshd_t", [str(picked), str(tmp_path)])
    assert len(rules) == before + 1  # etc_t:file merged into the denial's rule; etc_t:dir is new
    assert any(r.declared and r.tclass == "dir" for r in rules)

    explorer = PathExplorer([f"{tree}/", f"{tree}/build.conf"], lambda paths: None)
    explorer.go(str(tree))
    row = explorer.list.get_row_at_index(0)
    explorer.toggle(row)
    assert explorer.picked == [row.path]


class _AskedForRoot(Exception):
    pass


def test_no_page_asks_for_a_password_just_by_opening(monkeypatch):
    """
    Every polkit prompt counts toward faillock and Cancel counts as a
    failure, so a page that prompts on open can lock every login after a
    few visits. Run each page's load-time work and fail on any privileged
    call: those belong behind a click (Show Rules, Check, Show Profiles).
    """
    from atropa.backend import privilege
    from atropa.ui.pages import BasePage

    started = []
    monkeypatch.setattr(BasePage, "run_async", lambda self, work, _done: started.append((type(self).__name__, work)))

    def asked(argv):
        raise _AskedForRoot(" ".join(argv))

    # Make the root-only files unreadable whatever the host: the GRUB menu
    # otherwise reads without root on a machine where grub.cfg isn't 0600.
    from atropa.backend import bootloader

    real_read = bootloader.GRUB_CFG_PATH.__class__.read_text

    def no_grub_cfg(path, *a, **k):
        if path == bootloader.GRUB_CFG_PATH:
            raise PermissionError(13, "Permission denied")
        return real_read(path, *a, **k)

    monkeypatch.setattr(bootloader.GRUB_CFG_PATH.__class__, "read_text", no_grub_cfg)
    monkeypatch.setattr(bootloader, "detect", lambda: "grub")

    monkeypatch.setattr(privilege, "_resolve_privileged_prefix", asked)
    for module in _built_in_modules():
        module.page()

    prompting = {}
    for page, work in started:
        try:
            work()
        except _AskedForRoot as exc:
            prompting.setdefault(page, str(exc))
        except Exception:  # noqa: BLE001 - other failures on a test host aren't this test's business
            pass
    assert prompting == {}


# ------------------------------------------------------------- sidebar groups --

def test_every_module_sits_in_a_known_group():
    from atropa.ui.main_window import MODULES, SECTIONS

    assert {module.section for module in MODULES} <= set(SECTIONS)
    assert MODULES[0].key == "packages"  # the page Atropa opens on


@pytest.fixture
def window(tmp_path, monkeypatch):
    from atropa.ui import main_window

    monkeypatch.setattr(main_window, "SIDEBAR_STATE", tmp_path / "sidebar.json")
    win = main_window.AtropaWindow()
    yield win
    win.destroy()


def _shown(win):
    return {key for key, row in win._module_rows.items() if row.get_visible()}


def test_folding_a_group_hides_its_pages_and_is_remembered(window, tmp_path):
    from atropa.ui import main_window

    everything = _shown(window)
    window._toggle_section("mac")
    assert "selinux" not in _shown(window) and "apparmor" not in _shown(window)
    assert main_window._load_collapsed() == {"mac"}
    window._toggle_section("mac")
    assert _shown(window) == everything


def test_the_open_page_stays_listed_in_a_folded_group(window):
    window._activate_module("hardening", collapse=False)
    window._toggle_section("security")
    shown = _shown(window)
    assert "hardening" in shown and "compliance" not in shown


def test_search_looks_inside_folded_groups(window):
    window._toggle_section("mac")
    window.search_entry.set_text("denials")
    window._update_nav_visibility()
    assert _shown(window) == {"selinux_review", "apparmor"}
    window._toggle_section("mac")  # folding is ignored while searching
    assert _shown(window) == {"selinux_review", "apparmor"}


def test_an_unreadable_sidebar_state_opens_every_group(tmp_path, monkeypatch):
    from atropa.ui import main_window

    state = tmp_path / "sidebar.json"
    monkeypatch.setattr(main_window, "SIDEBAR_STATE", state)
    state.write_text("not json")
    assert main_window._load_collapsed() == set()
    state.write_text('{"collapsed": ["mac", "no-such-group"]}')
    assert main_window._load_collapsed() == {"mac"}
