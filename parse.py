"""Parse GitHub repo links and requirements.txt files."""
from __future__ import annotations

import re
from dataclasses import dataclass


def norm_name(name: str) -> str:
    """PEP 503 normalisation (what OSV expects for PyPI)."""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class RepoRef:
    owner: str
    repo: str
    ref: str = "HEAD"
    path: str = ""

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def req_path(self) -> str:
        p = self.path.strip("/")
        if p.lower().endswith(".txt"):
            return p
        return (p + "/" if p else "") + "requirements.txt"

    @property
    def raw_url(self) -> str:
        return f"https://raw.githubusercontent.com/{self.owner}/{self.repo}/{self.ref}/{self.req_path}"


_GH = re.compile(
    r"(?<![\w.-])(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?"
    r"(?=[/\s?#,;:!)]|$)(?:/(?:tree|blob)/([^/\s?#]+)(?:/([^\s?#]*))?)?",
    re.I,
)


def parse_repo(text: str) -> RepoRef | None:
    m = _GH.search(text or "")
    if not m:
        return None
    owner, repo = m.group(1), m.group(2).rstrip(".")
    if not repo:
        return None
    return RepoRef(owner, repo, m.group(3) or "HEAD", m.group(4) or "")


@dataclass
class Req:
    name: str
    norm: str
    spec: str
    version: str | None  # exact pinned version, else None
    line_no: int  # 0-based physical line of the requirement (-1 if not in the file)
    transitive: bool = False  # resolved in a sandbox, not pinned in the user's file

    @property
    def pinned(self) -> bool:
        return self.version is not None

    def label(self) -> str:
        return f"{self.name}=={self.version}" if self.pinned else f"{self.name}{self.spec}"


_NAME = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$")
_PIN = re.compile(r"===?\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)")


def parse_requirements(text: str) -> tuple[list[Req], list[str]]:
    """Return (requirements, skipped_lines). Skipped = options, -r includes, URLs/VCS refs."""
    lines = text.splitlines()
    reqs: list[Req] = []
    skipped: list[str] = []
    seen: set[tuple[str, str | None]] = set()
    i = 0
    while i < len(lines):
        start = i
        joined = lines[i]
        while joined.rstrip().endswith("\\") and i + 1 < len(lines):
            joined = joined.rstrip()[:-1] + " " + lines[i + 1]
            i += 1
        i += 1
        s = re.sub(r"\s--hash=\S+", "", joined)
        s = re.split(r"\s#", " " + s, maxsplit=1)[0].strip().rstrip("\\").strip()
        if not s:
            continue
        if s.startswith("-") or "://" in s or " @ " in s:
            skipped.append(s[:80])
            continue
        s = s.split(";")[0].strip()  # drop environment markers
        m = _NAME.match(s)
        if not m:
            skipped.append(s[:80])
            continue
        name, rest = m.group(1), m.group(2).strip()
        version = None
        for clause in (c.strip() for c in rest.split(",")):
            pm = _PIN.fullmatch(clause)
            if pm and "*" not in clause:
                version = pm.group(1)
                break
        key = (norm_name(name), version)
        if key in seen:
            continue
        seen.add(key)
        reqs.append(Req(name, norm_name(name), rest, version, start))
    return reqs, skipped
