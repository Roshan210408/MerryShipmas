"""Optional plain-English explanations from an OpenAI-compatible LLM.

Provider order: Nebius Token Factory (NEBIUS_API_KEY + NEBIUS_BASE_URL + NEBIUS_MODEL, all required -
no endpoint is guessed), then ASI:One / any OpenAI-compatible API (ASI1_API_KEY or LLM_API_KEY).

The LLM never decides versions or severities - it only rephrases findings OSV already returned.
Any problem returns None, so the report still works without it.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from .core import ScanResult


@dataclass
class Provider:
    name: str
    base_url: str
    api_key: str
    model: str


def provider() -> Provider | None:
    nk, nb, nm = (os.getenv(k) for k in ("NEBIUS_API_KEY", "NEBIUS_BASE_URL", "NEBIUS_MODEL"))
    if nk and nb and nm:
        return Provider("Nebius Token Factory", nb.rstrip("/"), nk, nm)
    key = os.getenv("LLM_API_KEY") or os.getenv("ASI1_API_KEY")
    if key:
        base = os.getenv("LLM_BASE_URL", "https://api.asi1.ai/v1").rstrip("/")
        name = "ASI:One" if "asi1.ai" in base else "an OpenAI-compatible LLM"
        return Provider(name, base, key, os.getenv("LLM_MODEL", "asi1-mini"))
    return None


def configured() -> bool:
    return provider() is not None


def explain(r: ScanResult, http, timeout: float = 5, max_packages: int = 5) -> tuple[str, str] | None:
    """Return (text, provider_name) or None."""
    p = provider()
    if p is None or not r.findings:
        return None
    facts = "\n".join(
        f"- {f.req.label()}: {f.worst.severity} - {f.worst.summary}" for f in r.findings[:max_packages])
    prompt = ("For each vulnerable package below, write ONE plain-English sentence (max 25 words) saying what "
              "an attacker could do. Format 'name: sentence'. Do not mention versions, CVE ids or fixes; do "
              "not add packages.\n" + facts)
    try:
        resp = http.post_json(f"{p.base_url}/chat/completions",
                              {"model": p.model, "temperature": 0.2, "max_tokens": 400,
                               "messages": [{"role": "user", "content": prompt}]},
                              timeout=timeout, headers={"Authorization": f"Bearer {p.api_key}"})
        text = resp["choices"][0]["message"]["content"].strip()
    except Exception:  # noqa: BLE001 - optional enhancement; never break the scan
        return None
    return (text[:1200], p.name) if text else None
