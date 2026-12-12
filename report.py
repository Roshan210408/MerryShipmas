"""Chat-ready text: the scan report and the patched requirements.txt."""
from __future__ import annotations

import re

from .core import Finding, ScanResult
from .osv import RANK

LIMIT = 10
TAIL = "Upgrade advice is the minimum version OSV lists as fixed - re-scan after upgrading."


def footer(r: ScanResult) -> str:
    if r.transitive_checked:
        return (f"Source: OSV.dev (live). Checked {r.pinned} pinned package(s) plus {r.transitive_count} more "
                f"resolved in an isolated sandbox (transitive or unpinned). " + TAIL)
    return "Source: OSV.dev (live). Checks pinned (==) versions only; transitive dependencies are not checked. " + TAIL


def finding_line(n: int, f: Finding) -> str:
    w = f.worst
    extra = len(f.vulns) - 1
    more = f" (+{extra} more advisor{'y' if extra == 1 else 'ies'})" if extra else ""
    if f.unloaded:
        fix = (f"upgrade to at least {f.target}" if f.target else "fix not known") + (
            f" ({f.unloaded} advisor{'y' if f.unloaded == 1 else 'ies'} could not be loaded; "
            "re-scan before relying on this)")
    elif f.target:
        fix = f"upgrade to {f.target}"
        if f.unfixed:
            rest = f" and {len(f.unfixed) - 3} more" if len(f.unfixed) > 3 else ""
            fix += f" (no fix listed for {', '.join(f.unfixed[:3])}{rest})"
    else:
        fix = "no fixed version listed by OSV yet"
    tag = " [resolved in sandbox]" if f.req.transitive else ""
    return f"{n}. {w.severity}: {f.req.label()}{tag} -> {w.summary} ({w.display_id()}){more} -> {fix}"


def format_scan(r: ScanResult, min_severity: str | None = None, explanation: str | None = None,
                explained_by: str | None = None) -> str:
    floor = RANK.get(min_severity or "", 0)
    shown = [f for f in r.findings if RANK[f.worst.severity] >= floor]
    unp = len(r.unpinned)
    head = (f"Scanned {r.total} package{'s' if r.total != 1 else ''} in {r.req_path} ({r.source}): "
            f"{r.pinned} pinned, {unp} unpinned.")
    lines = [head]
    if not r.findings:
        lines.append("No known vulnerabilities found for the pinned versions." if r.pinned
                     else "Nothing was pinned with ==, so I could not check any version.")
    else:
        n = len(r.findings)
        title = f"Found {n} vulnerable package{'s' if n != 1 else ''}"
        if min_severity:
            title += f" - showing {len(shown)} at {min_severity} or above"
        lines.append(title + ":")
        lines += [finding_line(i, f) for i, f in enumerate(shown[:LIMIT], 1)]
        if len(shown) > LIMIT:
            lines += ["", f"...and {len(shown) - LIMIT} more."]
        if unp or r.deep_note or r.skipped or r.details_missing:
            lines.append("")  # without a blank line, markdown folds the next note into the last list item
    if unp:
        names = ", ".join(x.label() for x in r.unpinned[:8]) + (" ..." if unp > 8 else "")
        lines.append(f"Unpinned (can't be checked, so risky): {names}")
    if r.deep_note:
        lines.append(r.deep_note)
    if r.skipped:
        lines.append(f"Skipped {len(r.skipped)} line(s): options, includes or URL/VCS references.")
    if r.details_missing:
        lines.append(f"{r.details_missing} advisory detail(s) could not be loaded; shown with severity UNKNOWN.")
    if explanation:
        lines += ["", f"In plain English (written by {explained_by or 'an LLM'} from the findings above):", explanation]
    if any(f.target and not f.unloaded for f in r.findings):
        lines += ["", "Want the patched requirements.txt? Reply \"patch\"."]
    if r.deep_available and not r.transitive_checked and not r.deep_note:
        lines += ["", "Reply \"deep scan\" to also check transitive dependencies in a sandbox."]
    lines += ["", footer(r)]
    return "\n".join(lines)


def patch_requirements(r: ScanResult) -> tuple[str, list[str]]:
    """Rewrite pinned versions that OSV lists a fix for. Returns (new_text, change_notes)."""
    lines = r.text.splitlines(keepends=True)
    notes = []
    for f in r.findings:
        if not f.target or f.unloaded or f.req.transitive:  # a partial target could be too low
            continue
        i = f.req.line_no
        body, nl = re.match(r"(.*?)(\r?\n)?$", lines[i], re.S).groups()
        new = re.sub(r"(===?\s*)" + re.escape(f.req.version) + r"(?![\w.])", r"\g<1>" + f.target, body, count=1)
        if new == body:
            continue
        if not new.rstrip().endswith("\\"):  # a trailing comment would break a continued line
            new += f"  # DepShield: was {f.req.version}"
        lines[i] = new + (nl or "")
        notes.append(f"{f.req.name}: {f.req.version} -> {f.target}")
    return "".join(lines), notes


def format_patch(r: ScanResult) -> str:
    text, notes = patch_requirements(r)
    extra = [f for f in r.findings if f.req.transitive and f.target and not f.unloaded]
    partial = [f.req.label() for f in r.findings if f.unloaded]
    tail = ""
    if extra:
        tail = ("\n\nNot in your file (add an explicit pin, or upgrade the package that needs them): "
                + "; ".join(f"{f.req.name} {f.req.version} -> {f.target}" for f in extra) + ".")
    if partial:
        tail += ("\n\nNot patched, because some advisories could not be loaded (re-scan to try again): "
                 + ", ".join(partial) + ".")
    if not notes and partial:
        return "I made no changes." + tail
    if not notes and extra:
        return "Nothing in your requirements.txt itself can be patched." + tail
    if not notes:
        return ("Nothing to patch: no vulnerable pinned package has a fixed version listed by OSV."
                if r.findings else "Nothing to patch: no vulnerable pinned packages were found.")
    return (f"Patched {r.req_path} ({len(notes)} change{'s' if len(notes) != 1 else ''}: " + "; ".join(notes)
            + ").\n\n```\n" + text.rstrip("\n") + "\n```\n\nRe-run the scan after upgrading and test your app: "
            "a newer version can change behaviour. Packages without a listed fix are unchanged." + tail)
