"""OSV.dev client: batch query, advisory details, severity, and fixed-version lookup."""
from __future__ import annotations

import math
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field

from packaging.version import InvalidVersion, Version

from .http_client import HttpError
from .parse import Req, norm_name

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_QUERY = "https://api.osv.dev/v1/query"

RANK = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "LOW": 1, "UNKNOWN": 0}


class OsvError(Exception):
    pass


# ---------- querying ----------
def _q(r: Req, token: str | None = None) -> dict:
    q = {"package": {"name": r.norm, "ecosystem": "PyPI"}, "version": r.version}
    if token:
        q["page_token"] = token
    return q


def query_batch(http, reqs: list[Req], timeout: float = 8) -> dict[int, list[str]]:
    """Map index in `reqs` -> list of OSV ids affecting that exact version."""
    out: dict[int, list[str]] = {i: [] for i in range(len(reqs))}
    CHUNK = 500
    try:
        for start in range(0, len(reqs), CHUNK):
            chunk = reqs[start:start + CHUNK]
            results = http.post_json(OSV_BATCH, {"queries": [_q(r) for r in chunk]}, timeout).get("results", [])
            if len(results) != len(chunk):
                raise OsvError("OSV returned an unexpected number of results")
            for j, item in enumerate(results):
                idx = start + j
                out[idx] += [v["id"] for v in item.get("vulns", [])]
                tok, pages = item.get("next_page_token"), 0
                while tok and pages < 5:  # OSV pages large result sets
                    more = http.post_json(OSV_BATCH, {"queries": [_q(chunk[j], tok)]}, timeout)["results"][0]
                    out[idx] += [v["id"] for v in more.get("vulns", [])]
                    tok, pages = more.get("next_page_token"), pages + 1
    except HttpError as e:
        raise OsvError(f"OSV.dev unreachable ({e})") from None
    except (KeyError, TypeError, ValueError, IndexError) as e:
        raise OsvError(f"OSV.dev returned an unexpected response ({type(e).__name__})") from None
    return out


def fetch_details(http, reqs: list[Req], timeout: float = 6, workers: int = 8) -> dict[str, dict]:
    """Full advisory records for the affected packages: one /v1/query per package, plus result pages.

    `timeout` bounds the whole step. Records that don't arrive in time are absent from the result;
    the caller must report those advisories as not loaded, never as having no fix."""
    if not reqs:
        return {}
    end = time.monotonic() + timeout

    def one(r: Req) -> list[dict]:
        records: list[dict] = []
        token = None
        for _ in range(10):
            left = end - time.monotonic()
            if left <= 0:
                break
            try:
                data = http.post_json(OSV_QUERY, _q(r, token), timeout=left)
                records += [v for v in data.get("vulns", []) if "id" in v]
                token = data.get("next_page_token")
            except (HttpError, ValueError, TypeError, AttributeError):
                break
            if not token:
                break
        return records

    ex = ThreadPoolExecutor(max_workers=min(workers, len(reqs)))
    done, _ = wait([ex.submit(one, r) for r in reqs], timeout=timeout)
    ex.shutdown(wait=False, cancel_futures=True)  # never hold the reply for a slow request
    return {v["id"]: v for f in done for v in f.result()}


# ---------- severity ----------
def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """CVSS v3.x base score from a vector string, or None if it can't be parsed."""
    try:
        parts = dict(p.split(":") for p in vector.split("/")[1:])
        scope_changed = parts["S"] == "C"
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[parts["AV"]]
        ac = {"L": 0.77, "H": 0.44}[parts["AC"]]
        pr = ({"N": 0.85, "L": 0.68, "H": 0.5} if scope_changed else {"N": 0.85, "L": 0.62, "H": 0.27})[parts["PR"]]
        ui = {"N": 0.85, "R": 0.62}[parts["UI"]]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - cia[parts["C"]]) * (1 - cia[parts["I"]]) * (1 - cia[parts["A"]])
    except (KeyError, ValueError):
        return None
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    expl = 8.22 * av * ac * pr * ui
    return _roundup(min((impact + expl) * (1.08 if scope_changed else 1), 10))


def label_for(score: float) -> str:
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MODERATE" if score >= 4 else "LOW"


def severity_of(v: dict) -> tuple[str, float | None]:
    label = str((v.get("database_specific") or {}).get("severity", "")).upper()
    label = {"MEDIUM": "MODERATE"}.get(label, label)
    score = None
    for s in v.get("severity", []) or []:
        if str(s.get("type", "")).startswith("CVSS_V3") and str(s.get("score", "")).startswith("CVSS:3"):
            score = cvss3_score(s["score"])
            if score is not None:
                break
    if label in RANK and label != "UNKNOWN":
        return label, score
    if score is not None:
        return label_for(score), score
    return "UNKNOWN", None


# ---------- fixed version ----------
def fixed_for(v: dict, norm: str, version: str) -> str | None:
    """Smallest fixed version, from OSV's own range data, for the range that contains `version`."""
    try:
        cur = Version(version)
    except InvalidVersion:
        return None
    best: str | None = None
    for aff in v.get("affected", []) or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != "PyPI" or norm_name(pkg.get("name", "")) != norm:
            continue
        for rng in aff.get("ranges", []) or []:
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            intro = None
            for ev in rng.get("events", []) or []:
                if "introduced" in ev:
                    intro = ev["introduced"]
                elif "fixed" in ev:
                    try:
                        lo = Version("0") if intro in (None, "0") else Version(intro)
                        hi = Version(ev["fixed"])
                    except InvalidVersion:
                        intro = None
                        continue
                    if lo <= cur < hi and (best is None or hi < Version(best)):
                        best = ev["fixed"]
                    intro = None
                elif "last_affected" in ev:
                    intro = None
    return best


# ---------- one advisory, as DepShield reports it ----------
@dataclass
class VulnInfo:
    id: str
    aliases: list[str] = field(default_factory=list)
    summary: str = "details unavailable"
    severity: str = "UNKNOWN"
    score: float | None = None
    fixed: str | None = None
    loaded: bool = True  # False: the record never arrived, so severity and fix are unknown

    @property
    def all_ids(self) -> set[str]:
        return {self.id, *self.aliases}

    def display_id(self) -> str:
        ids = sorted(self.all_ids)
        primary = next((i for i in ids if i.startswith("GHSA")), None) or next(
            (i for i in ids if i.startswith("CVE")), None) or self.id
        cve = next((i for i in ids if i.startswith("CVE")), None)
        return primary if not cve or cve == primary else f"{primary}, {cve}"


def build_info(v: dict | None, vid: str, req: Req) -> VulnInfo:
    if not v:
        return VulnInfo(id=vid, loaded=False)
    summary = (v.get("summary") or (v.get("details") or "").strip().split("\n")[0] or "no description")[:140]
    sev, score = severity_of(v)
    return VulnInfo(vid, list(v.get("aliases", []) or []), summary, sev, score, fixed_for(v, req.norm, req.version))


def merge_duplicates(infos: list[VulnInfo]) -> list[VulnInfo]:
    """GHSA/PYSEC/CVE records of the same flaw share aliases; report each flaw once."""
    groups: list[list[VulnInfo]] = []
    for info in infos:
        hit = next((g for g in groups if any(info.all_ids & m.all_ids for m in g)), None)
        (hit.append(info) if hit else groups.append([info]))
    merged = []
    for g in groups:
        best = max(g, key=lambda x: (RANK[x.severity], x.score or 0, x.summary != "details unavailable"))
        fixes = [m.fixed for m in g if m.fixed]
        fixed = min(fixes, key=Version) if fixes else None
        aliases = sorted({i for m in g for i in m.all_ids} - {best.id})
        merged.append(VulnInfo(best.id, aliases, best.summary, best.severity, best.score, fixed,
                               any(m.loaded for m in g)))
    return merged
