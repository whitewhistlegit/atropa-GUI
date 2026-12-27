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
    fake_which.update({"semodule_link", "semodule_expand", "sediff"})
    result = policy_compare.compare_build(str(tmp_path), lambda _l: None)
    assert not result.ok and "base.pp" in result.error
