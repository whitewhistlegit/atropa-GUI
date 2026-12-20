import os

import pytest

from atropa.backend import policy_draft, policy_source
from tests.test_policy_source import FILES_TE as FILES_TE_TEXT, make_tree


def avc(perms, tcontext="etc_t", tclass="file", scontext="sshd_t", comm="sshd", extra=""):
    return (f'type=AVC msg=audit(1.0:1): avc:  denied  {{ {perms} }} for  pid=1 comm="{comm}" {extra}'
            f'scontext=system_u:system_r:{scontext}:s0 tcontext=system_u:object_r:{tcontext}:s0 '
            f'tclass={tclass} permissive=0')


LINES = [
    avc("read", extra='name="sshd_config" '),
    avc("open getattr", extra='path="/etc/ssh/sshd_config" '),
    avc("signal", tcontext="sshd_t", tclass="process"),
    avc("search", tcontext="proc_t", tclass="dir"),
    avc("read", scontext="user_t", tcontext="shadow_t", comm="cat"),
    "type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=2",
    'avc:  denied  { read } for scontext=bad tcontext=also:bad tclass=file',
]


@pytest.fixture
def kb(tmp_path):
    tree = make_tree(tmp_path / "tree")
    return policy_source.load(policy_source.find_source([str(tree)], running="atropa-refpolicy", share_dir=tmp_path))


def test_denials_merge_per_target_and_class_by_domain():
    by = policy_draft.rules_from_denials(LINES)
    assert set(by) == {"sshd_t", "user_t"}
    etc = next(r for r in by["sshd_t"] if r.tgt == "etc_t")
    assert etc.perms == {"read", "open", "getattr"}
    assert (etc.count, etc.programs, etc.path) == (2, ["sshd"], "sshd_config")
    assert any(r.key == ("sshd_t", "self", "process") for r in by["sshd_t"])


def test_annotate_and_tight_interfaces(kb):
    rules = policy_draft.rules_from_denials(LINES)["sshd_t"]
    policy_draft.annotate(rules, kb)
    etc = next(r for r in rules if r.tgt == "etc_t")
    assert etc.choices[0][0] == "files_read_etc_files"
    assert policy_draft.use_tight_interfaces(rules) == 1
    assert (etc.decision, etc.iface) == (policy_draft.IFACE, "files_read_etc_files")


def test_annotate_drops_an_interface_the_source_no_longer_offers(kb):
    rule = policy_draft.Rule("sshd_t", "etc_t", "file", frozenset({"read"}), decision=policy_draft.IFACE, iface="gone")
    policy_draft.annotate([rule], kb)
    assert (rule.decision, rule.iface) == (policy_draft.ALLOW, "")


def test_te_is_refpolicy_style_with_requires_sets_and_calls():
    rules = [
        policy_draft.Rule("sshd_t", "etc_t", "file", frozenset({"read", "open"}), decision=policy_draft.IFACE,
                          iface="files_read_etc_files"),
        policy_draft.Rule("sshd_t", "proc_t", "dir", frozenset({"search"}), decision=policy_draft.DONTAUDIT),
        policy_draft.Rule("sshd_t", "var_t", "file", frozenset({"getattr", "open", "read", "lock", "ioctl"}),
                          perm_set="read_file_perms"),
        policy_draft.Rule("sshd_t", "self", "process", frozenset({"signal"})),
        policy_draft.Rule("sshd_t", "shadow_t", "file", frozenset({"read"}), decision=policy_draft.SKIP),
    ]
    te = policy_draft.gen_te("atropa_dev_sshd", rules)
    assert te == (
        "policy_module(atropa_dev_sshd, 1.0.0)\n\n"
        "gen_require(`\n\ttype proc_t, sshd_t, var_t;\n')\n\n"
        "allow sshd_t self:process signal;\n"
        "allow sshd_t var_t:file read_file_perms;\n"
        "dontaudit sshd_t proc_t:dir search;\n\n"
        "files_read_etc_files(sshd_t)\n"
    )


def test_module_names_are_valid_and_avoid_the_policys_own(kb):
    assert policy_draft.module_name_for("sshd_t") == "atropa_dev_sshd"
    kb.module_names.add("atropa_dev_sshd")
    assert policy_draft.module_name_for("sshd_t", kb) == "atropa_dev_sshd_local"
    with pytest.raises(ValueError):
        policy_draft.gen_te("Bad Name", [])


def test_tree_build_needs_the_tree_built_first(kb, tmp_path):
    result = policy_draft.build("atropa_dev_sshd", "policy_module(atropa_dev_sshd, 1.0.0)\n", kb, str(tmp_path))
    assert not result.ok
    assert "Build Policy" in result.summary
    assert (tmp_path / "atropa_dev_sshd.te").is_file()


def test_tree_build_runs_the_trees_own_steps_then_links(kb, tmp_path, monkeypatch):
    root = kb.source.root
    os.makedirs(os.path.join(root, "tmp"))
    for name in ("tmp/generated_definitions.conf", "tmp/all_interfaces.conf", "base.pp", "files.pp"):
        open(os.path.join(root, name), "w").close()
    calls = []

    def fake_run(argv, cwd, stdout_path=None, timeout=300):
        calls.append(argv)
        if argv[0] == "semodule_package":
            open(os.path.join(cwd, "atropa_dev_sshd.pp"), "w").close()
        return True, ""

    monkeypatch.setattr(policy_draft, "_run", fake_run)
    result = policy_draft.build("atropa_dev_sshd", "x", kb, str(tmp_path))
    assert result.ok, result.log()
    assert [c[0] for c in calls] == ["m4", "checkmodule", "m4", "semodule_package", "semodule_link", "semodule_expand"]
    assert "-Dinit_systemd=true" in calls[0] and "-Ddistro_arch=true" in calls[0]
    assert os.path.join(root, "files.pp") in calls[4]
    assert result.steps[-1].name == "link against 2 tree modules"


def test_headers_build_names_its_own_headers(tmp_path, monkeypatch):
    source = policy_source.PolicySource("headers", "/usr/share/selinux/devel/include", "targeted", "targeted")
    kb = policy_source.PolicyKB(source=source)
    calls = []
    monkeypatch.setattr(policy_draft, "_run", lambda argv, cwd, **k: (calls.append(argv), (False, "boom"))[1])
    result = policy_draft.build("atropa_dev_x", "x", kb, str(tmp_path))
    assert not result.ok and result.summary.endswith("failed: boom")
    assert "HEADERDIR=/usr/share/selinux/devel/include" in calls[0] and "NAME=targeted" in calls[0]


TREE = os.environ.get("ATROPA_TREE", os.path.expanduser("~/Atropa-Full/atropa-addons/refpolicy-atropa"))


@pytest.mark.skipif(not os.path.isfile(os.path.join(TREE, "tmp/all_interfaces.conf")),
                    reason="no built refpolicy tree (set ATROPA_TREE)")
def test_against_a_real_built_tree(tmp_path):
    source = policy_source.PolicySource("tree", TREE, "real", "real")
    kb = policy_source.load(source)
    rules = policy_draft.rules_from_denials([avc("getattr open read"), avc("search", tcontext="proc_t", tclass="dir")])
    rules = rules["sshd_t"]
    policy_draft.annotate(rules, kb)
    policy_draft.use_tight_interfaces(rules)
    assert any(r.iface == "files_read_etc_files" for r in rules)
    result = policy_draft.build("atropa_dev_test", policy_draft.gen_te("atropa_dev_test", rules), kb, str(tmp_path))
    assert result.ok, result.log()
    rules[0].perms = frozenset({"bogusperm"})
    rules[0].decision = policy_draft.ALLOW
    result = policy_draft.build("atropa_dev_test", policy_draft.gen_te("atropa_dev_test", rules), kb,
                                str(tmp_path / "bad"))
    assert not result.ok and "bogusperm" in result.log()


def test_coverage_is_checked_once_and_the_policy_source_skips_what_it_allows():
    from types import SimpleNamespace

    calls = []

    def check(src, tgt, cls, perms, ruletype="allow"):
        if ruletype != "allow":
            return SimpleNamespace(status="none", booleans=[])
        calls.append((src, tgt, cls))
        status = {"proc_t": "allowed", "etc_t": "boolean"}.get(tgt, "none")
        return SimpleNamespace(status=status, booleans=["ssh_sysadm_login"] if status == "boolean" else [])

    rules = policy_draft.rules_from_denials(LINES)["sshd_t"]
    policy_draft.check_coverage(rules, SimpleNamespace(check=check))
    policy_draft.check_coverage(rules, SimpleNamespace(check=check))
    assert len(calls) == len(rules)
    assert ("sshd_t", "sshd_t", "process") in calls  # "self" asked as the domain itself
    by_tgt = {r.tgt: r for r in rules}
    assert (by_tgt["proc_t"].coverage, by_tgt["etc_t"].coverage, by_tgt["self"].coverage) == \
        ("allowed", "boolean:ssh_sysadm_login", "")
    assert policy_draft.use_tight_interfaces(rules) == 1
    assert by_tgt["proc_t"].decision == policy_draft.SKIP


def test_compiled_policy_of_a_source(tmp_path):
    tree = make_tree(tmp_path / "tree")
    source = policy_source.PolicySource("tree", str(tree), "x", "x")
    assert policy_source.compiled_policy(source) is None  # not built
    (tree / "policy.33").write_text("")
    os.utime(tree / "policy.33", (1, 1))
    (tree / "policy.35").write_text("")
    assert policy_source.compiled_policy(source) == str(tree / "policy.35")
    assert policy_source.compiled_policy(policy_source.PolicySource("headers", "/h", "x", "x")) == ""
    assert policy_source.compiled_policy(policy_source.PolicySource("none")) is None


def test_a_picked_path_becomes_a_read_rule_on_its_label(tmp_path, monkeypatch):
    monkeypatch.setattr(policy_draft, "actual_label", lambda path: "etc_t")
    f = tmp_path / "sshd_config"
    f.write_text("x")
    rule = policy_draft.rule_for_path(str(f), "sshd_t")
    assert (rule.tgt, rule.tclass, rule.perms, rule.declared) == ("etc_t", "file", {"getattr", "open", "read"}, True)
    assert policy_draft.rule_for_path(str(tmp_path), "sshd_t").tclass == "dir"
    assert policy_draft.rule_for_path(str(tmp_path / "missing"), "sshd_t") is None
    monkeypatch.setattr(policy_draft, "actual_label", lambda path: "sshd_t")
    assert policy_draft.rule_for_path(str(f), "sshd_t").tgt == "self"


def test_merging_unions_permissions_and_forgets_stale_coverage():
    rules = policy_draft.rules_from_denials(LINES)["sshd_t"]
    etc = next(r for r in rules if r.tgt == "etc_t")
    etc.coverage = "allowed"
    new = [policy_draft.Rule("sshd_t", "etc_t", "file", frozenset({"lock"}), declared=True),
           policy_draft.Rule("sshd_t", "etc_t", "dir", frozenset({"search"}), declared=True)]
    assert policy_draft.merge_rules(rules, new) == 1
    assert "lock" in etc.perms and etc.coverage is None


# -- denial text is untrusted -----------------------------------------------

MARKER_LINE = avc("read esyscmd(touch /tmp/atropa-pwned) `dnl'")


def test_permission_names_that_arent_identifiers_never_reach_the_te():
    rule = policy_draft.rules_from_denials([MARKER_LINE])["sshd_t"][0]
    assert rule.perms == {"read"}
    assert rule.malformed == 3
    te = policy_draft.gen_te("atropa_dev_sshd", [rule])
    assert "esyscmd" not in te and "dnl" not in te and "pwned" not in te
    assert "allow sshd_t etc_t:file read;" in te.splitlines()


def test_a_denial_with_no_valid_permission_names_is_ignored():
    assert policy_draft.rules_from_denials([avc("esyscmd(id)")]) == {}


def test_annotate_drops_permissions_the_class_lacks_and_skips_unknown_classes(kb):
    rules = policy_draft.rules_from_denials([avc("read frobnicate"), avc("read", tclass="nosuchclass")])["sshd_t"]
    policy_draft.annotate(rules, kb)
    file_rule = next(r for r in rules if r.tclass == "file")
    assert (file_rule.perms, file_rule.dropped) == ({"read"}, {"frobnicate"})
    odd = next(r for r in rules if r.tclass == "nosuchclass")
    assert odd.unknown_class and odd.decision == policy_draft.SKIP and not odd.perms
    te = policy_draft.gen_te("atropa_dev_sshd", rules)
    assert "frobnicate" not in te and "nosuchclass" not in te


def test_gen_te_refuses_a_rule_with_a_name_m4_could_run():
    bad = policy_draft.Rule("sshd_t", "etc_t", "file", frozenset({"read", "esyscmd(id)"}))
    iface = policy_draft.Rule("sshd_t", "etc_t", "dir", frozenset({"search"}),
                              decision=policy_draft.IFACE, iface="x')esyscmd(id")
    te = policy_draft.gen_te("atropa_dev_sshd", [bad, iface])
    assert "esyscmd" not in te and "allow" not in te


# -- safeguards: off booleans, dontaudit, which policy, lint, tree patch ----

def _checker(verdicts):
    """verdicts: {(target, ruletype): status}; booleans name the gate."""
    from types import SimpleNamespace

    def check(src, tgt, cls, perms, ruletype="allow"):
        status = verdicts.get((tgt, ruletype), "none")
        return SimpleNamespace(status=status, booleans=["some_bool"] if status == "boolean" else [])
    return SimpleNamespace(check=check)


def test_rules_behind_an_off_boolean_or_dontaudit_default_to_skip():
    rules = [policy_draft.Rule("a_t", "b_t", "file", frozenset({"read"})),
             policy_draft.Rule("a_t", "c_t", "file", frozenset({"read"})),
             policy_draft.Rule("a_t", "d_t", "file", frozenset({"read"})),
             policy_draft.Rule("a_t", "e_t", "file", frozenset({"read"}), decision=policy_draft.DONTAUDIT),
             policy_draft.Rule("a_t", "f_t", "file", frozenset({"read"}), declared=True)]
    policy_draft.check_coverage(rules, _checker({("b_t", "allow"): "boolean", ("c_t", "dontaudit"): "allowed",
                                                 ("e_t", "allow"): "boolean", ("f_t", "allow"): "boolean"}))
    b, c, d, e, f = rules
    assert (b.coverage, b.decision, b.auto_skipped) == ("boolean:some_bool", policy_draft.SKIP, True)
    assert (c.coverage, c.decision, c.auto_skipped) == ("dontaudit", policy_draft.SKIP, True)
    assert (d.coverage, d.decision) == ("", policy_draft.ALLOW)
    assert e.decision == policy_draft.DONTAUDIT  # the user's choice stands
    assert f.decision == policy_draft.ALLOW  # a picked path is meant to be allowed


def test_coverage_source_names_the_build_and_flags_a_stale_one(kb, fake_run):
    import os
    import pathlib

    root = pathlib.Path(kb.source.root)
    (root / "policy.35").write_bytes(b"x")
    os.utime(root / "policy.35", (1000, 1000))
    fake_run.set_response(["git", "-C", str(root), "rev-parse", "--short"], stdout="abc1234\n")
    fake_run.set_response(["git", "-C", str(root), "rev-parse", "--abbrev-ref"], stdout="master\n")
    fake_run.set_response(["git", "-C", str(root), "status"], stdout=" M policy/modules/x.te\n")
    fake_run.set_response(["git", "-C", str(root), "log"], stdout="2000\n")
    cov = policy_draft.coverage_source(kb.source)
    assert (cov.commit, cov.branch, cov.dirty, cov.stale) == ("abc1234", "master", True, True)
    assert "policy.35" in cov.describe() and "master@abc1234 with uncommitted changes" in cov.describe()


def test_last_policy_load_is_the_boot_on_a_store_managed_system():
    loaded, how = policy_draft.last_policy_load(store_managed=True)
    assert loaded > 0 and "boot" in how
    loaded, how = policy_draft.last_policy_load(selinux_type="no-such-policy")
    assert "boot" in how


def test_lint_text_expands_interface_calls_into_what_they_grant(kb):
    rules = [policy_draft.Rule("sshd_t", "etc_t", "file", frozenset({"read"}), decision=policy_draft.IFACE,
                               iface="files_read_etc_files"),
             policy_draft.Rule("sshd_t", "x_t", "file", frozenset({"write"}), decision=policy_draft.SKIP)]
    text = policy_draft.lint_text(rules, kb)
    assert "allow sshd_t etc_t:file" in text and "files_read_etc_files" not in text and "x_t" not in text


def test_tree_patch_appends_to_the_module_that_declares_the_domain(kb, tmp_path):
    import pathlib

    root = pathlib.Path(kb.source.root)
    te = root / "policy/modules/kernel/files.te"
    rules = [policy_draft.Rule("etc_t", "proc_t", "dir", frozenset({"search"})),
             policy_draft.Rule("etc_t", "self", "file", frozenset({"read"})),
             policy_draft.Rule("etc_t", "z_t", "file", frozenset({"read"}), decision=policy_draft.SKIP)]
    rel, patch = policy_draft.tree_patch("etc_t", rules, kb)
    assert rel == "policy/modules/kernel/files.te"
    assert patch.startswith("--- a/policy/modules/kernel/files.te\n+++ b/policy/modules/kernel/files.te")
    added = [line[1:] for line in patch.splitlines() if line.startswith("+") and not line.startswith("+++")]
    assert "\ttype proc_t;" in added  # foreign types are required, the file's own aren't
    assert "allow etc_t proc_t:dir search;" in added and "allow etc_t self:file read;" in added
    assert not any("z_t" in line for line in added)
    assert te.read_text() == FILES_TE_TEXT


def test_tree_patch_needs_a_declared_domain_and_something_to_add(kb):
    with pytest.raises(ValueError, match="doesn't declare"):
        policy_draft.tree_patch("nope_t", [policy_draft.Rule("nope_t", "etc_t", "file", frozenset({"read"}))], kb)
    with pytest.raises(ValueError, match="No rules"):
        policy_draft.tree_patch("etc_t", [policy_draft.Rule("etc_t", "x_t", "file", frozenset({"read"}),
                                                           decision=policy_draft.SKIP)], kb)
