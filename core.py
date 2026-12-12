"""Scan orchestration: fetch requirements -> OSV -> findings. No chat/uAgents code here."""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from packaging.version import InvalidVersion, Version

from . import osv
from .http_client import HttpError
from .parse import RepoRef, Req, parse_requirements
from .sandbox import Sandbox, SandboxError, resolve_transitive

MAX_BYTES = 500_000
MAX_PINNED = 1000


class ScanError(Exception):
    """Message is safe to show to the user as-is."""


@dataclass
class Finding:
    req: Req
    vulns: list[osv.VulnInfo]
    target: str | None  # minimum version OSV lists as fixed for every advisory that has a fix
    unfixed: list[str] = field(default_factory=list)  # advisory ids with no fix listed
    unloaded: int = 0  # advisories whose record never arrived: nothing is known about their fix

    @property
    def worst(self) -> osv.VulnInfo:
        return max(self.vulns, key=lambda v: (osv.RANK[v.severity], v.score or 0))


@dataclass
class ScanResult:
    source: str
    req_path: str
    text: str
    total: int
    pinned: int
    unpinned: list[Req]
    skipped: list[str]
    findings: list[Finding]
    details_missing: int = 0
    transitive_checked: bool = False  # deep scan ran in a sandbox
    transitive_count: int = 0  # extra packages the sandbox resolved
    deep_note: str = ""  # why a requested deep scan did not run
    deep_available: bool = False  # a sandbox is configured, so deep scan can be offered


def _max_version(vs: list[str]) -> str:
    return max(vs, key=Version)


def scan_text(text: str, http, source: str, req_path: str = "requirements.txt",
              deadline: float | None = None, sandbox: Sandbox | None = None,
              deep: bool = False) -> ScanResult:
    """Check every pinned package in `text` against OSV. `deadline` = time.monotonic() cutoff."""
    reqs, skipped = parse_requirements(text)
    pinned = [r for r in reqs if r.pinned][:MAX_PINNED]
    unpinned = [r for r in reqs if not r.pinned]
    if not reqs:
        raise ScanError(f"I found no Python packages in {req_path}.")

    def budget(default: float) -> float:
        return default if deadline is None else max(1.0, min(default, deadline - time.monotonic()))

    extra: list[Req] = []
    checked, note = False, ""
    if deep:
        left = 99 if deadline is None else deadline - time.monotonic()
        if sandbox is None:
            note = "Deep scan (transitive dependencies) needs an isolated sandbox, which isn't configured on this agent."
        elif left < 7:
            note = "Deep scan skipped: not enough time left in this request."
        else:
            try:
                resolved = resolve_transitive(sandbox, reqs, timeout=min(8, left - 5))
                have = {r.norm for r in pinned}
                extra = [r for r in resolved if r.norm not in have][:MAX_PINNED]
                checked = True
            except SandboxError as e:
                note = f"Deep scan unavailable: {e}."
    pinned = pinned + extra  # the OSV pass below covers direct pins and sandbox-resolved packages alike

    try:
        hits = osv.query_batch(http, pinned, timeout=budget(8)) if pinned else {}
        ids = sorted({i for v in hits.values() for i in v})
        details = osv.fetch_details(http, [r for i, r in enumerate(pinned) if hits.get(i)], timeout=budget(8))
    except osv.OsvError as e:
        raise ScanError(f"I couldn't check OSV.dev right now: {e}. Please try again in a moment.") from None

    missing = sum(1 for i in ids if i not in details)
    findings: list[Finding] = []
    for idx, req in enumerate(pinned):
        if not hits.get(idx):
            continue
        infos = osv.merge_duplicates([osv.build_info(details.get(i), i, req) for i in hits[idx]])
        fixes = [v.fixed for v in infos if v.fixed]
        try:
            target = _max_version(fixes) if fixes else None
        except InvalidVersion:
            target = None
        findings.append(Finding(req, infos, target, [v.id for v in infos if v.loaded and not v.fixed],
                                sum(1 for v in infos if not v.loaded)))
    findings.sort(key=lambda f: (-osv.RANK[f.worst.severity], -(f.worst.score or 0), f.req.norm))
    return ScanResult(source, req_path, text, len(reqs), len(pinned) - len(extra), unpinned, skipped, findings,
                      missing, checked, len(extra), note, sandbox is not None)


def scan_repo(ref: RepoRef, http, token: str | None = None, deadline: float | None = None,
              sandbox: Sandbox | None = None, deep: bool = False) -> ScanResult:
    headers = {"Authorization": f"token {token}"} if token else {}
    try:
        text = http.get_text(ref.raw_url, headers=headers, timeout=6)
    except HttpError as e:
        if e.status in (403, 404):
            raise ScanError(
                f"I couldn't read {ref.req_path} from {ref.slug}. v1 scans public repos and looks for "
                f"{ref.req_path} (default branch). Check the link, or paste the file contents here.") from None
        if e.status == 429:
            raise ScanError("GitHub is rate-limiting me right now. Please retry in a minute.") from None
        raise ScanError("I couldn't reach GitHub. Please try again in a moment.") from None
    if len(text) > MAX_BYTES:
        raise ScanError(f"{ref.req_path} is larger than I can scan in one go ({MAX_BYTES // 1000} KB).")
    return scan_text(text, http, ref.slug, ref.req_path, deadline, sandbox, deep)
