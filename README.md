# DepShield - dependency vulnerability auditor (ASI:One agent)

Paste a public GitHub repo link into ASI:One. DepShield reads its `requirements.txt`, checks every
pinned package against the live [OSV.dev](https://osv.dev) database, ranks findings by severity,
gives the minimum fixed version, and can return a patched `requirements.txt`.

    You:       Scan github.com/someuser/flask-app for vulnerabilities
    DepShield: Scanned 18 packages in requirements.txt: 14 pinned, 4 unpinned.
               Found 3 vulnerable packages:
               1. HIGH: jinja2==2.10 -> <summary from OSV> (GHSA-..., CVE-...) -> upgrade to <fixed version>
               ...
               Want the patched requirements.txt? Reply "patch".

(Package names and versions are whatever OSV returns at scan time.)

## v1 scope (state this in the Agentverse README)
- Public repos only; `requirements.txt` at the repo root (or a `/tree/<branch>/<dir>` or `/blob/.../file.txt` link).
- Pinned (`==`) versions only. Unpinned lines (`flask>=2.0`) are listed as "unpinned, so risky".
- Transitive dependencies are checked only by "deep scan" (needs the Luxor sandbox). You can also paste a requirements block into the chat.
- Upgrade advice = the minimum version OSV itself lists as fixed (a fact, not an LLM guess). The optional
  LLM only rephrases findings in plain English and is clearly labelled.

## Power-ups (both optional; off until you fill them in)
| Power-up | What it does here | To switch on |
|---|---|---|
| **Nebius Token Factory** | Open model writes the plain-English section of the report (never versions or severities). | Set `NEBIUS_API_KEY`, `NEBIUS_BASE_URL`, `NEBIUS_MODEL` in `.env`. Nebius also requires a **public GitHub repo URL** in your submission. |
| **Luxor Agent Cloud** | "Deep scan": resolves the full dependency tree with `pip --dry-run --only-binary` inside an isolated sandbox, so transitive and unpinned packages are checked too. | Set `LUXOR_API_KEY`, then implement `LuxorSandbox.run()` in `depshield/sandbox.py` (contract in its docstring). |

Users trigger it by saying "deep scan". If a power-up isn't configured or fails, the quick scan still
returns and the reply says why. Shelled AI is not used (it is a build tool; nothing in the agent calls it).

## Run (Windows cmd)
    py -3.13 -m venv .venv          (3.12/3.13 recommended; 3.14 also works, see agent.py)
    .venv\Scripts\activate
    pip install -r requirements.txt
    copy .env.example .env          (fill in values; never commit .env)
    python -m unittest -v           (42 offline tests, synthetic fixtures)
    python agent.py --requirements-file some_requirements.txt    (live OSV check of a local file)
    python agent.py --local-test "Scan github.com/owner/repo"
    python agent.py --identity      (prints agent1q... address; safe to share)
    python agent.py                 (start; Agent Inspector -> Connect -> Mailbox, Chat Protocol on)

Keep `AGENT_SEED` unchanged all week (ASI:One indexing of a new address takes 8-24 h).

## Telemetry
Copy `fetch_users_ping.py` from shipmas-starter next to `agent.py`, set `MS_PROJECT_ID` and
`MS_INGEST_KEY` in `.env`, and check the `track_shipmas_user(sender)` call in `_track()` matches its signature.

## Layout
    agent.py              uAgents Chat Protocol adapter (instant ack, 15 s guard, event-loop fix for Py 3.14)
    depshield/parse.py    GitHub link + requirements.txt parsing
    depshield/osv.py      OSV querybatch + vuln details, CVSS v3 scoring, fixed-version lookup
    depshield/core.py     scan orchestration (v2 splits this into worker agents)
    depshield/report.py   chat report + patched file
    depshield/llm.py      optional explanations: Nebius Token Factory, else ASI:One / any OpenAI-compatible API
    depshield/sandbox.py  Luxor sandbox adapter (to fill in) + sandboxed pip dependency resolver
    depshield/chat.py     message -> reply, with per-user memory of the last scan
    test_depshield.py     offline tests

## Roadmap
v1 single agent (this) - v2 orchestrator + 3 workers, npm package.json - v3 Payment Protocol, patched-file
download - v4 secret-leak and license checks.
