"""atropa.backend.policy_compare: what a build adds, from sediff's output, linted."""
from __future__ import annotations

from atropa.backend import policy_compare

SEDIFF = """Booleans (0 Added, 0 Removed, 1 Modified)
   Modified Booleans: 1
      * allow_execheap (Modified default state)

Allow Rules (3 Added, 1 Removed, 2 Modified)
   Added Allow Rules: 3
      + allow a_t b_t:file read;
      + allow a_t shadow_t:file { getattr open read };
      + allow adb_t c_t:file getattr; [ adb_extended ]:True
   Removed Allow Rules: 1
      - allow a_t d_t:dir search;
   Modified Allow Rules: 2
      * allow NetworkManager_t proc_t:filesystem { getattr +associate };
      * allow x_t y_t:file { read -write };

Dontaudit Rules (1 Added, 0 Removed, 0 Modified)
   Added Dontaudit Rules: 1
      + dontaudit a_t e_t:file read;
"""


def test_added_allow_rules_include_new_permissions_of_modified_rules_only():
    rules = policy_compare.added_allow_rules(SEDIFF)
    assert rules == [
        "allow a_t b_t:file read;",
        "allow a_t shadow_t:file { getattr open read };",
        "allow adb_t c_t:file getattr;",
        "allow NetworkManager_t proc_t:filesystem { associate };",
    ]


def test_section_counts():
    counts = policy_compare.section_counts(SEDIFF)
    assert counts["Allow Rules"] == (3, 1, 2) and counts["Booleans"] == (0, 0, 1)


def test_compare_needs_a_built_tree(tmp_path, fake_which):
    fake_which.update({"semodule_link", "semodule_expand", "sediff", "seinfo"})
    result = policy_compare.compare_build(str(tmp_path), lambda _l: None)
    assert not result.ok and "base.pp" in result.error


def test_permissive_types_from_seinfo():
    assert policy_compare.permissive_types("\nPermissive Types: 0\n") == set()
    assert policy_compare.permissive_types("\nPermissive Types: 2\n   newapp_t\n   sshd_t\n") == {"newapp_t", "sshd_t"}


def test_compare_reports_types_permissive_in_the_build_but_not_running(tmp_path, fake_which, monkeypatch):
    """A brand-new permissive type included: sediff only marks modified ones."""
    from atropa.backend.privilege import CommandResult

    fake_which.update({"semodule_link", "semodule_expand", "sediff", "seinfo"})
    tree = _built_tree(tmp_path)

    def run(argv, on_line, timeout=0):
        if "seinfo" in argv:
            names = ["newapp_t", "sshd_t"] if argv[-1].endswith("build.policy") else ["sshd_t"]
            for line in ["", f"Permissive Types: {len(names)}", *(f"   {n}" for n in names)]:
                on_line(line)
        return CommandResult(0, "", "")

    monkeypatch.setattr(policy_compare, "run_unprivileged_streaming", run)
    result = policy_compare.compare_build(str(tree), lambda _l: None)
    assert result.ok and result.permissive == ["newapp_t"]


def _built_tree(tmp_path):
    (tmp_path / "policy").mkdir()
    (tmp_path / "policy/modules.conf").write_text("a = module\nb = module\nc = off\n")
    for name in ("base", "a", "b", "c"):
        (tmp_path / f"{name}.pp").write_bytes(b"x")
    return tmp_path


def test_compare_links_exactly_the_modules_the_tree_installs(tmp_path, fake_which, monkeypatch):
    from atropa.backend.privilege import CommandResult

    fake_which.update({"semodule_link", "semodule_expand", "sediff", "seinfo"})
    tree = _built_tree(tmp_path)
    calls = []
    monkeypatch.setattr(policy_compare, "run_unprivileged_streaming",
                        lambda argv, on_line, timeout=0: calls.append(argv) or CommandResult(0, "", ""))
    result = policy_compare.compare_build(str(tree), lambda _l: None)
    assert result.left_out == ["c"]  # said, not silently dropped
    link = next(c for c in calls if "semodule_link" in c)
    linked = [p.rsplit("/", 1)[-1] for p in link if p.endswith(".pp") and "linked" not in p]
    assert linked == ["base.pp", "a.pp", "b.pp"]  # c is off: its leftover .pp isn't "added"


def test_compare_refuses_when_an_enabled_module_wasnt_built(tmp_path, fake_which):
    fake_which.update({"semodule_link", "semodule_expand", "sediff", "seinfo"})
    tree = _built_tree(tmp_path)
    (tree / "b.pp").unlink()
    result = policy_compare.compare_build(str(tree), lambda _l: None)
    assert not result.ok and "b" in result.error


TRANSITIONS = """Type_transition Rules (3 Added, 1 Removed, 0 Modified)
   Added Type_transition Rules: 3
      + type_transition belladonna_t belladonna_var_lib_t:dir belladonna_aide_var_lib_t aide;
      + type_transition foo_t foo_exec_t:process unconfined_t;
      + type_transition bar_t bar_exec_t:process bar_child_t; [ bar_bool ]:True
   Removed Type_transition Rules: 1
      - type_transition a_t b_t:process c_t;
"""


def test_added_transitions_drop_the_object_name_te_lint_cant_read():
    assert policy_compare.added_transitions(TRANSITIONS) == [
        "type_transition belladonna_t belladonna_var_lib_t:dir belladonna_aide_var_lib_t;",
        "type_transition foo_t foo_exec_t:process unconfined_t;",
        "type_transition bar_t bar_exec_t:process bar_child_t;",
    ]


def test_a_transition_into_unconfined_is_dangerous_and_names_parse_cleanly():
    from atropa.backend import te_lint

    findings = te_lint.lint("\n".join(policy_compare.added_transitions(TRANSITIONS)) + "\n")
    dangerous = [f.message for f in findings if f.severity == te_lint.DANGEROUS]
    assert any("unconfined_t" in m for m in dangerous)
    assert not any("Couldn't read" in m for m in dangerous)  # the named transition parsed


def test_a_modified_transition_now_leading_to_unconfined_is_caught():
    from atropa.backend import te_lint

    text = ("Type_transition Rules (0 Added, 0 Removed, 1 Modified)\n   Modified Type_transition Rules: 1\n"
            "      * type_transition foo_t foo_exec_t:process +unconfined_t -foo_child_t;\n"
            "      * type_transition foo_t foo_conf_t:file +foo_rw_t -foo_ro_t foo.conf;\n")
    assert policy_compare.added_transitions(text) == ["type_transition foo_t foo_exec_t:process unconfined_t;",
                                                      "type_transition foo_t foo_conf_t:file foo_rw_t;"]
    dangerous = [f.message for f in te_lint.lint(policy_compare.added_transitions(text)[0] + "\n")
                 if f.severity == te_lint.DANGEROUS]
    assert any("unconfined_t" in m for m in dangerous)


def test_an_unreadable_transition_is_flagged_not_skipped():
    from atropa.backend import te_lint

    text = ("Type_transition Rules (1 Added, 0 Removed, 0 Modified)\n"
            "      + type_transition some odd ::: shape\n")
    lines = policy_compare.added_transitions(text)
    assert lines and any(f.severity == te_lint.DANGEROUS for f in te_lint.lint("\n".join(lines) + "\n"))


def test_te_lint_refuses_a_transition_whose_new_type_isnt_a_name():
    from atropa.backend import te_lint

    findings = te_lint.lint("type_transition foo_t foo_exec_t:process +unconfined_t;\n")
    assert any(f.severity == te_lint.DANGEROUS and "Couldn't read" in f.message for f in findings)


def test_attribute_members_from_seinfo():
    out = "\nType Attributes: 1\n   attribute can_setenforce;\n\tbelladonna_t\n\tsecadm_t\n"
    assert policy_compare.attribute_members(out) == {"belladonna_t", "secadm_t"}


def test_entering_a_privileged_domain_is_dangerous_by_allow_or_transition():
    sensitive = {"sysadm_t", "setfiles_t"}
    rules = ["allow pk_t sysadm_t:process { transition sigchld };", "allow pk_t other_t:process transition;",
             "allow pk_t sysadm_t:file read;"]
    transitions = ["type_transition pk_t setfiles_exec_t:process setfiles_t;",
                   "type_transition pk_t x_exec_t:process x_t;", "type_transition pk_t d_t:dir setfiles_t;"]
    found = [f.message for f in policy_compare.privileged_entries(rules, transitions, sensitive)]
    assert found == ["pk_t may enter the privileged domain sysadm_t",
                     "pk_t running setfiles_exec_t becomes the privileged domain setfiles_t"]


def test_role_changes_list_new_ways_into_roles():
    text = """Roles (0 Added, 0 Removed, 1 Modified)
   Modified Roles: 1
      * staff_r (2 Added types)
          + brave_t
          + sysadm_t
Users (1 Added, 0 Removed, 1 Modified)
   Added Users: 1
      + test_u
   Modified Users: 1
      * staff_u (1 Added roles)
          Roles:
          + sysadm_r
Role allow Rules (1 Added, 0 Removed)
   Added Role Allow Rules: 1
      + allow staff_r sysadm_r;
Role_transition Rules (1 Added, 0 Removed, 0 Modified)
   Added Role_transition Rules: 1
      + role_transition staff_r atropa_helper_exec_t:process sysadm_r;
"""
    assert policy_compare.role_changes(text, {"sysadm_t"}) == [
        "role staff_r gains the privileged domain sysadm_t",
        "new user test_u",
        "user staff_u gains role sysadm_r",
        "allow staff_r sysadm_r;",
        "role_transition staff_r atropa_helper_exec_t:process sysadm_r;",
    ]


def test_an_attribute_target_with_privileged_members_is_flagged():
    sensitive = {"sysadm_t", "unconfined_t"}
    groups = {"userdomain": {"user_t", "sysadm_t", "unconfined_t"}, "plain_domains": {"user_t"}}
    rules = ["allow staff_sudo_t userdomain:process { signal transition };",
             "allow foo_t plain_domains:process transition;"]
    found = [f.message for f in policy_compare.privileged_entries(rules, [], sensitive, lambda n: groups.get(n, set()))]
    assert found == ["staff_sudo_t may enter userdomain, which includes privileged domains: sysadm_t, unconfined_t"]


def test_a_modified_users_level_and_range_arent_roles():
    text = """Users (0 Added, 0 Removed, 1 Modified)
   Modified Users: 1
      * staff_u (1 Added roles, Modified default level, Modified range)
          Roles:
          + sysadm_r
          Default level:
          + s0
          - s0:c0
          Range:
          + s0 - s0:c0.c1023
          - s0
"""
    assert policy_compare.role_changes(text) == ["user staff_u gains role sysadm_r"]


def test_an_attribute_that_cant_be_expanded_fails_closed():
    found = policy_compare.privileged_entries(["allow foo_t some_attr:process transition;"], [], {"sysadm_t"},
                                              lambda n: None)
    assert [f.message for f in found] == ["foo_t may enter some_attr, which couldn't be expanded to check"]
