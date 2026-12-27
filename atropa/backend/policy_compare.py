"""
atropa.backend.policy_compare
-------------------------------
What a policy build would change, linted: Build Policy's "Compare with the
running policy".

Linting a whole policy tree's .te files is noise - they're mostly interface
calls te_lint can't expand, and upstream modules legitimately hold access
it calls dangerous. The useful question is what installing the build would
*add*. So the tree's built modules are linked and expanded into a binary
policy (semodule_link/semodule_expand, as the user, in a private temp dir),
sediff compares it with the running policy, and the allow and
type_transition rules the build adds - already expanded, raw statements -
go through te_lint's dangerous checks only. Everything runs niced and unprivileged: it's slow on whole
policies, and none of it needs root.
"""

from __future__ import annotations

import glob
import os
import re
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field

from . import te_lint
from .privilege import CommandResult, run_unprivileged_streaming

RUNNING_POLICY = "/sys/fs/selinux/policy"

_HEADER = re.compile(r"^(?P<name>[A-Za-z][A-Za-z_ ]*?)\s*\((?P<added>\d+)\s*Added,\s*(?P<removed>\d+)\s*Removed"
                     r"(?:,\s*(?P<modified>\d+)\s*Modified)?\)\s*$")
_RULE = re.compile(r"^\s*([+*])\s*(allow\s+\S+\s+\S+\s*:\s*\S+\s+(?:\{[^}]*\}|\S+))\s*;?")


@dataclass
class Comparison:
    ok: bool
    error: str = ""
    sections: dict = field(default_factory=dict)  # section name -> (added, removed, modified)
    added_rules: list = field(default_factory=list)  # "allow a b:c { p };" the build adds
    findings: list = field(default_factory=list)  # te_lint dangerous findings for added_rules
    # Types permissive in the build but not in the running policy - the
    # widest change a build can add. Compared with seinfo, not read from
    # sediff: sediff marks only *modified* types ("Added permissive"), and a
    # new module declaring `permissive newapp_t;` shows as a bare "+ newapp_t".
    permissive: list = field(default_factory=list)
    # type_transition rules the build adds; the process ones are new ways into a domain
    added_transitions: list = field(default_factory=list)
    # New ways into roles: added role allows / role transitions, users gaining roles
    role_changes: list = field(default_factory=list)
    sensitive: int = 0  # how many privileged domains the build defines (for "into a privileged domain")
    built_from: int = 0  # modules linked
    left_out: list = field(default_factory=list)  # built .pp files modules.conf doesn't enable, not compared


def added_allow_rules(sediff_text: str) -> list[str]:
    """
    Allow rules the second policy adds: "+" entries of sediff's Allow Rules
    section, and for "*" (modified) entries only the permissions marked
    "+" - a permission the build drops isn't something it grants.
    """
    rules, in_allow = [], False
    for line in sediff_text.splitlines():
        header = _HEADER.match(line.strip())
        if header:
            in_allow = header.group("name") == "Allow Rules"
            continue
        if not in_allow:
            continue
        m = _RULE.match(line)
        if not m:
            continue
        mark, rule = m.groups()
        if mark == "+":
            rules.append(_normal_rule(rule))
            continue
        head, _, perms = rule.partition("{")
        added = [p[1:] for p in perms.rstrip("}").split() if p.startswith("+") and len(p) > 1]
        if added:
            rules.append(f"{head.strip()} {{ {' '.join(added)} }};")
    return rules


def _normal_rule(rule: str) -> str:
    rule = re.sub(r"\[[^\]]*\]", "", rule)  # conditional markers sediff appends
    return rule.strip().rstrip(";") + ";"


def permissive_types(seinfo_output: str) -> set[str]:
    """Type names from `seinfo --permissive` (a "Permissive Types: N" header, then one per line)."""
    names, listing = set(), False
    for line in seinfo_output.splitlines():
        if line.strip().startswith("Permissive Types:"):
            listing = True
            continue
        if listing and line.strip():
            names.add(line.split()[0])
    return names


def _permissive(policy: str) -> set[str] | None:
    lines: list[str] = []
    result = run_unprivileged_streaming(_nice(["seinfo", "--permissive", policy]), lines.append, timeout=600)
    return permissive_types("\n".join(lines)) if result.ok else None


# sediff 4.7.1: added "+ type_transition S T:C NEW [name];", modified
# "* type_transition S T:C +NEW -OLD [name];".
_IDENT = r"[A-Za-z_][\w.]*"
_ADDED_TRANSITION = re.compile(rf"^\s*\+\s*type_transition\s+({_IDENT})\s+({_IDENT})\s*:\s*({_IDENT})\s+({_IDENT})"
                               rf"(?:\s+\S+)?\s*;")
_MODIFIED_TRANSITION = re.compile(rf"^\s*\*\s*type_transition\s+({_IDENT})\s+({_IDENT})\s*:\s*({_IDENT})"
                                  rf"\s+\+({_IDENT})\s+-({_IDENT})(?:\s+\S+)?\s*;")
_MARKED_TRANSITION = re.compile(r"^\s*[+*]\s*type_transition\b")


def added_transitions(sediff_text: str) -> list[str]:
    """
    type_transition rules the second policy adds, as te_lint reads them.
    sediff writes a named (file name) transition with a bare trailing name,
    which te_lint's syntax doesn't take - the name doesn't change what a
    process becomes, so it's left off.
    """
    rules, inside = [], False
    for line in sediff_text.splitlines():
        header = _HEADER.match(line.strip())
        if header:
            inside = header.group("name") == "Type_transition Rules"
            continue
        if not inside or not _MARKED_TRANSITION.match(line):
            continue
        m = _ADDED_TRANSITION.match(line) or _MODIFIED_TRANSITION.match(line)
        if not m:
            # Fail closed: an added or modified transition we can't read goes
            # to te_lint as-is, which reports it as unreadable (dangerous).
            rules.append(line.strip().lstrip("+*").strip())
            continue
        src, tgt, cls, new = m.groups()[:4]  # modified: NEW is what it leads to now
        rules.append(f"type_transition {src} {tgt}:{cls} {new};")
    return rules


# Domains whose entry is itself a widening: unconfined ones and those that
# can load policy, switch enforcement, load kernel modules, relabel to the
# binary policy or write shadow passwords. Read from the build's own
# attributes, so it holds for any tree - te_lint's four hard-coded names
# (unconfined_t, initrc_t, kernel_t, init_t) miss most of them.
SENSITIVE_ATTRIBUTES = ("unconfined_domain_type", "can_load_policy", "can_setenforce", "can_load_kernmodule",
                        "can_relabelto_binary_policy", "can_write_shadow_passwords")


def attribute_members(seinfo_output: str) -> set[str]:
    """Types listed by `seinfo -a ATTR -x` (indented under each "attribute NAME;" line)."""
    members, listing = set(), False
    for line in seinfo_output.splitlines():
        if line.strip().startswith("attribute "):
            listing = True
            continue
        if listing and line[:1] in ("\t", " ") and line.strip() and not line.strip().endswith(":"):
            members.add(line.split()[0])
    return members


def _sensitive_types(policy: str) -> set[str] | None:
    """Members of SENSITIVE_ATTRIBUTES in `policy`; None if seinfo failed (an attribute the policy lacks is fine)."""
    found: set[str] = set()
    for attribute in SENSITIVE_ATTRIBUTES:
        lines: list[str] = []
        result = run_unprivileged_streaming(_nice(["seinfo", "-a", attribute, "-x", policy]), lines.append, timeout=300)
        if not result.ok:  # seinfo: rc 0 and "Type Attributes: 0" for an absent attribute, rc 1 for a failure
            return None
        found |= attribute_members("\n".join(lines))
    return found


def _attribute_expander(policy: str):
    """
    members(name): the types an attribute stands for in `policy` (empty for a
    plain type), cached; None when seinfo failed - which privileged_entries()
    reports as dangerous rather than reading as "no members".
    """
    cache: dict[str, set[str] | None] = {}

    def members(name: str) -> set[str] | None:
        if name not in cache:
            lines: list[str] = []
            result = run_unprivileged_streaming(_nice(["seinfo", "-a", name, "-x", policy]), lines.append, timeout=300)
            cache[name] = attribute_members("\n".join(lines)) if result.ok else None
        return cache[name]

    return members


def privileged_entries(rules: list[str], transitions: list[str], sensitive: set[str], expand=None) -> list:
    """
    Dangerous findings for added rules that let processes enter a privileged
    domain: `allow S X:process transition` (what grants entry) and
    `type_transition S T:process X` (what makes it automatic), X in
    `sensitive`. The binary policy keeps attribute targets (`allow
    staff_sudo_t userdomain:process transition`), so an allow target that
    isn't itself in the set is expanded with `expand(name)` and flagged when
    its members include a privileged domain. A type_transition's new type is
    always a concrete type.
    """
    why = "Entering it is entering unconfined access or a power like loading policy or switching enforcement."
    found = []
    for rule in rules:
        m = re.match(r"allow\s+(\S+)\s+(\S+)\s*:\s*process\s+(\{[^}]*\}|\S+);", rule)
        if not m or "transition" not in m.group(3).strip("{}").split():
            continue
        source, target = m.group(1), m.group(2)
        if target in sensitive:
            found.append(te_lint.Finding("to_privileged", te_lint.DANGEROUS,
                                         f"{source} may enter the privileged domain {target}", why, 0))
        elif expand is not None:
            members = expand(target)
            if members is None:  # fail closed: an attribute we couldn't expand may hold anything
                found.append(te_lint.Finding("to_privileged", te_lint.DANGEROUS,
                                             f"{source} may enter {target}, which couldn't be expanded to check",
                                             why, 0))
            elif hit := sorted(members & sensitive):
                shown = ", ".join(hit[:6]) + (" …" if len(hit) > 6 else "")
                found.append(te_lint.Finding("to_privileged", te_lint.DANGEROUS,
                                             f"{source} may enter {target}, which includes privileged domains: {shown}",
                                             why, 0))
    for rule in transitions:
        m = re.match(r"type_transition\s+(\S+)\s+(\S+)\s*:\s*process\s+(\S+);", rule)
        if m and m.group(3) in sensitive:
            found.append(te_lint.Finding("to_privileged", te_lint.DANGEROUS,
                                         f"{m.group(1)} running {m.group(2)} becomes the privileged domain {m.group(3)}",
                                         "Entering it is entering unconfined access or a power like loading policy "
                                         "or switching enforcement.", 0))
    return found


def role_changes(sediff_text: str, sensitive: set[str] | None = None) -> list[str]:
    """
    Added role allows and role transitions, users gaining roles, and roles
    gaining a privileged domain (one in `sensitive`) - how a confined user
    reaches an admin domain as much as type transitions are. Listed, not linted.
    """
    out, section, user, role, in_roles = [], "", "", "", False
    for line in sediff_text.splitlines():
        header = _HEADER.match(line.strip())
        if header:
            section, user = header.group("name").lower(), ""
            continue
        stripped = line.strip()
        if section in ("role allow rules", "role_transition rules") and stripped.startswith(("+ ", "* ")):
            out.append(stripped[2:].strip())
        elif section == "roles" and sensitive:
            if stripped.startswith("* "):
                role = stripped[2:].split()[0]
            elif stripped.startswith("+ ") and role and stripped[2:].strip() in sensitive:
                out.append(f"role {role} gains the privileged domain {stripped[2:].strip()}")
        elif section == "users":
            if stripped.startswith("* "):
                user, in_roles = stripped[2:].split()[0], False
            elif stripped.endswith(":") and user:
                in_roles = stripped == "Roles:"  # not "Default level:" / "Range:" (MCS/MLS)
            elif stripped.startswith("+ ") and line.startswith("      + "):
                out.append(f"new user {stripped[2:].strip()}")
            elif stripped.startswith("+ ") and user and in_roles:
                out.append(f"user {user} gains role {stripped[2:].strip()}")
    return out


def section_counts(sediff_text: str) -> dict:
    counts = {}
    for line in sediff_text.splitlines():
        m = _HEADER.match(line.strip())
        if m:
            counts[m.group("name")] = (int(m.group("added")), int(m.group("removed")), int(m.group("modified") or 0))
    return counts


def _nice(argv: list[str]) -> list[str]:
    return ["nice", "-n", "10", *argv] if shutil.which("nice") else argv


def compare_build(tree_root: str, on_line: Callable[[str], None], running: str = RUNNING_POLICY) -> Comparison:
    """
    Link and expand the tree's built modules, sediff them against the
    running policy, and lint the allow rules the build adds. Nothing is
    installed and nothing needs root.
    """
    for tool in ("semodule_link", "semodule_expand", "sediff", "seinfo"):
        if not shutil.which(tool):
            return Comparison(False, f"'{tool}' isn't installed (semodule-utils / setools)")
    base = os.path.join(tree_root, "base.pp")
    if not os.path.isfile(base):
        return Comparison(False, "The tree has no base.pp: build it first (Build above)")
    # Exactly what the tree installs (modules.conf), not every .pp lying in
    # the tree: a leftover from a module since set to off would read as "added".
    from .selinux import tree_module_names

    names = tree_module_names(tree_root) - {"base"}
    if names:
        missing = sorted(n for n in names if not os.path.isfile(os.path.join(tree_root, f"{n}.pp")))
        if missing:
            return Comparison(False, f"modules.conf enables modules the build didn't produce: {', '.join(missing[:8])}"
                                     + (" …" if len(missing) > 8 else "") + " - build the tree first")
        modules = sorted(os.path.join(tree_root, f"{n}.pp") for n in names)
        left_out = sorted(os.path.basename(p)[:-3] for p in glob.glob(os.path.join(tree_root, "*.pp"))
                          if os.path.basename(p)[:-3] not in names | {"base"})
    else:
        left_out = []
        modules = sorted(p for p in glob.glob(os.path.join(tree_root, "*.pp")) if os.path.basename(p) != "base.pp")
    with tempfile.TemporaryDirectory(prefix="atropa-compare-") as work:
        linked, expanded = os.path.join(work, "linked.pp"), os.path.join(work, "build.policy")
        on_line(f"Linking base.pp and {len(modules)} modules…")
        result = run_unprivileged_streaming(_nice(["semodule_link", "-o", linked, base, *modules]),
                                            lambda _l: None, timeout=900)
        if not result.ok:
            return Comparison(False, _last(result, "semodule_link failed"))
        on_line("Expanding into a binary policy…")
        result = run_unprivileged_streaming(_nice(["semodule_expand", linked, expanded]), on_line, timeout=900)
        if not result.ok:
            return Comparison(False, _last(result, "semodule_expand failed"))
        on_line("Comparing permissive types…")
        built_permissive, running_permissive = _permissive(expanded), _permissive(running)
        if built_permissive is None or running_permissive is None:
            return Comparison(False, "seinfo --permissive failed (setools)")
        on_line("Reading the build's privileged domains…")
        sensitive = _sensitive_types(expanded)
        if sensitive is None:
            return Comparison(False, "seinfo couldn't read the build's privileged-domain attributes")
        on_line(f"Comparing with {running} (sediff - this takes a while)…")
        lines: list[str] = []
        result = run_unprivileged_streaming(_nice(["sediff", running, expanded]), lines.append, timeout=1800)
        text = "\n".join(lines)
        counts = section_counts(text)
        if result.returncode not in (0, 1) or (result.returncode == 1 and not counts):
            return Comparison(False, _last(result, "sediff failed"))  # 1 is "they differ"; anything else failed
        added = added_allow_rules(text)
        transitions = added_transitions(text)
        linted = added + transitions
        findings = ([f for f in te_lint.lint("\n".join(linted) + "\n") if f.severity == te_lint.DANGEROUS]
                    if linted else [])
        # Attribute targets are expanded against the build while it still exists.
        findings += privileged_entries(added, transitions, sensitive, _attribute_expander(expanded))
    roles = role_changes(text, sensitive)
    permissive = sorted(built_permissive - running_permissive)
    on_line(f"{len(added)} allow rule(s) and {len(transitions)} type transition(s) added, "
            f"{len(findings)} dangerous finding(s), {len(permissive)} type(s) made permissive")
    return Comparison(True, sections=counts, added_rules=added, findings=findings, built_from=len(modules) + 1,
                      permissive=permissive, left_out=left_out, added_transitions=transitions,
                      role_changes=roles, sensitive=len(sensitive))


def _last(result: CommandResult, fallback: str) -> str:
    lines = [line for line in (result.stdout + "\n" + result.stderr).splitlines() if line.strip()]
    return lines[-1].strip() if lines else fallback
