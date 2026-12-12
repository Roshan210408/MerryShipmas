"""Isolated sandbox execution (Luxor Agent Cloud) used for the "deep" scan.

Why: the user's requirements file is untrusted input. Resolving it (pip's dependency resolver) finds the
TRANSITIVE packages that v1 can't see - so it runs in a throwaway Linux sandbox, never on the agent host.

The resolver logic below is complete and tested against a fake sandbox. `LuxorSandbox.run` is the ONE
place that needs Luxor's real API (left unfilled on purpose: no endpoint was invented).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Protocol

from .parse import Req, norm_name


class SandboxError(Exception):
    """Message is safe to show to the user."""


@dataclass
class RunResult:
    exit_code: int
    stdout: str
    stderr: str = ""


class Sandbox(Protocol):
    def run(self, cmd: list[str], files: dict[str, str], timeout: float) -> RunResult: ...


class LuxorSandbox:
    """TODO(Luxor docs): implement `run` with Luxor Sandboxes. Contract:
         1. create a fresh sandbox            4. read stdout / stderr / exit code
         2. write `files` into its work dir   5. ALWAYS destroy the sandbox (finally:), even on error
         3. exec `cmd` there, honouring `timeout` seconds
       Raise SandboxError("short reason") on any failure. Keep the sandbox network-limited to the
       Python package index if Luxor allows it.
    """

    def __init__(self, api_key: str, base_url: str | None = None):
        self.api_key, self.base_url = api_key, base_url

    def run(self, cmd: list[str], files: dict[str, str], timeout: float) -> RunResult:
        raise SandboxError("the Luxor sandbox adapter is not filled in yet (LuxorSandbox.run in depshield/sandbox.py)")


def from_env() -> Sandbox | None:
    key = os.getenv("LUXOR_API_KEY")
    return LuxorSandbox(key, os.getenv("LUXOR_BASE_URL")) if key else None


_SAFE_SPEC = re.compile(r"[A-Za-z0-9.,<>=!~* ]*")
PIP_CMD = ["pip", "install", "-q", "--dry-run", "--ignore-installed", "--only-binary=:all:",
           "--no-input", "--report", "-", "-r", "requirements.txt"]


def resolve_transitive(sandbox: Sandbox, reqs: list[Req], timeout: float = 8) -> list[Req]:
    """Resolve `reqs` with pip in the sandbox; return every package pip would install, with exact versions.

    Safety: only sanitised `name+specifier` lines are sent (no URLs, VCS refs or options), and
    --only-binary=:all: means no package build scripts run even inside the sandbox.
    """
    lines = [f"{r.name}{r.spec.replace(' ', '')}" for r in reqs if _SAFE_SPEC.fullmatch(r.spec)]
    if not lines:
        return []
    res = sandbox.run(PIP_CMD, {"requirements.txt": "\n".join(lines) + "\n"}, timeout)
    if res.exit_code != 0:
        reason = (res.stderr.strip().splitlines() or ["unknown error"])[-1][:120]
        raise SandboxError(f"dependency resolution failed ({reason})")
    try:
        items = json.loads(res.stdout).get("install", [])
        out = []
        for it in items:
            md = it["metadata"]
            out.append(Req(md["name"], norm_name(md["name"]), f"=={md['version']}", md["version"], -1, True))
        return out
    except (ValueError, KeyError, TypeError, AttributeError):
        raise SandboxError("the sandbox returned an unreadable dependency report") from None
