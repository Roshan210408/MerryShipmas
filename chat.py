"""Turn a user's chat message into a reply. Pure Python: no uAgents, easy to test."""
from __future__ import annotations

import re
import time

from . import llm
from .core import ScanError, scan_repo, scan_text
from .parse import parse_repo, parse_requirements
from .report import format_patch, format_scan

HELP = ("I audit Python dependencies for known vulnerabilities (live data from OSV.dev).\n"
        "Send me a public GitHub repo link, e.g. \"Scan github.com/owner/repo for vulnerabilities\", "
        "or paste your requirements.txt.\n"
        "Then say \"only critical\" to filter or \"patch\" for a fixed requirements.txt.\n"
        "v1 reads requirements.txt only and checks pinned (==) versions.")
DEEP_HELP = "\nSay \"deep scan\" to include transitive dependencies."

_PATCH = re.compile(r"\bpatch(ed)?\b|\bfix(ed)?\s+(file|requirements)|\bupdated?\s+requirements|\bgive me the fix", re.I)
_SEV = re.compile(r"\b(critical|high|moderate|medium|low)\b", re.I)
_ONLY = re.compile(r"\b(only|just|at least|above|or higher|and up)\b", re.I)
_DEEP = re.compile(r"\b(deep|transitive|full (dependency )?tree|sub-?dependenc\w*|resolve)\b", re.I)
_FOLLOW = re.compile(r"\b(scan|show|list|again|results?|details|report)\b", re.I)
# ASI:One puts "@<agent address or handle>" in front of the user's text; a full address is 65 characters.
_MENTION = re.compile(r"^(?:\s*@(?:agent1[0-9a-z]{59}|[\w.-]+(?=[\s,:]|$))[,:]?)+")


def min_severity(text: str) -> str | None:
    m = _SEV.search(text)
    if not m or not _ONLY.search(text):
        return None
    return {"medium": "MODERATE"}.get(m.group(1).lower(), m.group(1).upper())


def respond(text: str, state: dict, http, token: str | None = None, budget_s: float = 12.0,
            sandbox=None) -> str:
    """`state` holds this user's last scan (so 'patch' works as a follow-up)."""
    t = _MENTION.sub("", text or "").strip()
    deadline = time.monotonic() + budget_s
    sev, want_patch, deep = min_severity(t), bool(_PATCH.search(t)), bool(_DEEP.search(t))
    try:
        ref = parse_repo(t)
        if ref:
            result = scan_repo(ref, http, token, deadline, sandbox, deep)
        elif any(r.pinned for r in parse_requirements(t)[0]) and "==" in t:
            result = scan_text(t, http, "pasted requirements", "pasted text", deadline, sandbox, deep)
        else:
            result = None
        if result is not None:
            state["last"] = result
        else:
            result = state.get("last")
            if result is None or not (want_patch or sev or deep or _FOLLOW.search(t)):
                return HELP + (DEEP_HELP if sandbox else "")
            if deep and not want_patch:  # "deep scan" as a follow-up: re-scan the same file with the sandbox
                result = scan_text(result.text, http, result.source, result.req_path, deadline, sandbox, True)
                state["last"] = result
    except ScanError as e:
        return str(e)

    if want_patch:
        return format_patch(result)
    exp = llm.explain(result, http) if (llm.configured() and time.monotonic() < deadline - 5) else None
    return format_scan(result, sev, *(exp or (None, None)))
