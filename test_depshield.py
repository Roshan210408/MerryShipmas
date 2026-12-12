"""Offline tests: python -m unittest -v

All OSV/GitHub/LLM responses below are SYNTHETIC fixtures shaped like the real APIs
(fake ids such as GHSA-test-*, CVE-2099-*). Nothing here touches the network.
"""
import asyncio
import os
import time
import unittest

import json

from depshield import llm, osv
from depshield.sandbox import LuxorSandbox, RunResult, SandboxError, resolve_transitive
from depshield.chat import respond
from depshield.core import ScanError, scan_repo, scan_text
from depshield.http_client import HttpError
from depshield.parse import parse_repo, parse_requirements
from depshield.report import format_patch, format_scan, patch_requirements


def _aff(name, events):
    return [{"package": {"ecosystem": "PyPI", "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]


VULNS = {
    "GHSA-test-jinja": {"id": "GHSA-test-jinja", "aliases": ["CVE-2099-0001"], "summary": "XSS in xmlattr filter",
                        "database_specific": {"severity": "HIGH"},
                        "affected": _aff("jinja2", [{"introduced": "0"}, {"fixed": "2.11.3"}])},
    "GHSA-test-req": {"id": "GHSA-test-req", "aliases": ["CVE-2099-0002"], "summary": "Credential leak on redirect",
                      "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
                      "affected": _aff("requests", [{"introduced": "0"}, {"fixed": "2.20.0"}])},
    "PYSEC-test-req": {"id": "PYSEC-test-req", "aliases": ["CVE-2099-0002", "GHSA-test-req"],  # same flaw, other DB
                       "summary": "Credential leak on redirect",
                       "affected": _aff("requests", [{"introduced": "0"}, {"fixed": "2.20.0"}])},
    "GHSA-test-flask": {"id": "GHSA-test-flask", "aliases": [], "summary": "Cookie handling issue",
                        "database_specific": {"severity": "MEDIUM"},
                        "affected": _aff("flask", [{"introduced": "0"}, {"fixed": "1.0"},
                                                   {"introduced": "2.0"}, {"fixed": "2.0.3"}])},
    "GHSA-test-ms": {"id": "GHSA-test-ms", "aliases": [], "summary": "Markup escaping bypass",
                     "database_specific": {"severity": "MODERATE"},
                     "affected": _aff("markupsafe", [{"introduced": "0"}, {"fixed": "2.0.0"}])},
    "GHSA-test-yaml": {"id": "GHSA-test-yaml", "aliases": [], "summary": "Arbitrary code execution",
                       "database_specific": {"severity": "CRITICAL"},
                       "affected": _aff("pyyaml", [{"introduced": "0"}])},  # no fix listed
}
BY_PKG = {("jinja2", "2.10"): ["GHSA-test-jinja"], ("requests", "2.19.0"): ["GHSA-test-req", "PYSEC-test-req"],
          ("flask", "2.0.1"): ["GHSA-test-flask"], ("pyyaml", "5.1"): ["GHSA-test-yaml"],
          ("markupsafe", "1.0"): ["GHSA-test-ms"]}

REQS = """# deps
flask==2.0.1  # web
jinja2==2.10
requests==2.19.0 \\
    --hash=sha256:abc
PyYAML==5.1
numpy>=1.20
-r other.txt
git+https://github.com/x/y.git#egg=y
safe-pkg==1.0.0
"""


class FakeHttp:
    def __init__(self, files=None, osv_down=False, llm_text=None, drop_details=()):
        self.files, self.osv_down, self.llm_text, self.drop = files or {}, osv_down, llm_text, set(drop_details)
        self.calls = []

    def get_text(self, url, headers=None, timeout=6):
        self.calls.append(url)
        if url in self.files:
            return self.files[url]
        raise HttpError(404)

    def get_json(self, url, headers=None, timeout=6):
        self.calls.append(url)
        vid = url.rsplit("/", 1)[1]
        if self.osv_down or vid in self.drop or vid not in VULNS:
            raise HttpError(0 if self.osv_down else 404)
        return VULNS[vid]

    def post_json(self, url, body, timeout=8, headers=None):
        self.calls.append(url)
        if "chat/completions" in url:
            if self.llm_text is None:
                raise HttpError(500)
            return {"choices": [{"message": {"content": self.llm_text}}]}
        if self.osv_down:
            raise HttpError(0, "down")
        if url.endswith("/v1/query"):
            ids = BY_PKG.get((body["package"]["name"], body["version"]), [])
            return {"vulns": [VULNS[i] for i in ids if i not in self.drop]}
        res = []
        for q in body["queries"]:
            ids = BY_PKG.get((q["package"]["name"], q["version"]), [])
            res.append({"vulns": [{"id": i} for i in ids]} if ids else {})
        return {"results": res}


RAW = "https://raw.githubusercontent.com/o/r/HEAD/requirements.txt"


class Parsing(unittest.TestCase):
    def test_repo_url_forms(self):
        for t in ["Scan github.com/o/r for vulnerabilities", "https://github.com/o/r.git", "see https://www.github.com/o/r/.",
                  "github.com/o/r?tab=readme", "(github.com/o/r)"]:
            ref = parse_repo(t)
            self.assertEqual((ref.owner, ref.repo), ("o", "r"), t)
        self.assertIsNone(parse_repo("scan my repo please"))

    def test_repo_branch_and_subdir(self):
        ref = parse_repo("https://github.com/o/r/tree/dev/backend")
        self.assertEqual(ref.raw_url, "https://raw.githubusercontent.com/o/r/dev/backend/requirements.txt")
        self.assertTrue(parse_repo("github.com/o/r/blob/main/deploy/prod.txt").raw_url.endswith("/main/deploy/prod.txt"))

    def test_requirements_parsing(self):
        reqs, skipped = parse_requirements(REQS)
        names = {r.norm: r for r in reqs}
        self.assertEqual(names["requests"].version, "2.19.0")  # hash continuation handled
        self.assertEqual(names["pyyaml"].version, "5.1")  # name normalised
        self.assertFalse(names["numpy"].pinned)
        self.assertEqual(len(skipped), 2)  # -r and git+https
        self.assertEqual(len(reqs), 6)

    def test_extras_markers_dupes_wildcards(self):
        reqs, _ = parse_requirements("uvicorn[standard]==0.20.0 ; python_version>='3.8'\nuvicorn[standard]==0.20.0\n"
                                     "django==3.2.*\nfoo>=1,==2.0\n")
        self.assertEqual([(r.norm, r.version) for r in reqs], [("uvicorn", "0.20.0"), ("django", None), ("foo", "2.0")])


class Severity(unittest.TestCase):
    def test_cvss_known_vectors(self):
        self.assertEqual(osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), 7.5)
        self.assertIsNone(osv.cvss3_score("garbage"))

    def test_label_sources(self):
        self.assertEqual(osv.severity_of(VULNS["GHSA-test-flask"])[0], "MODERATE")  # MEDIUM -> MODERATE
        self.assertEqual(osv.severity_of(VULNS["GHSA-test-req"]), ("HIGH", 7.5))  # from CVSS vector
        self.assertEqual(osv.severity_of({"id": "x"}), ("UNKNOWN", None))


class Fixes(unittest.TestCase):
    def test_picks_range_containing_version(self):
        v = VULNS["GHSA-test-flask"]
        self.assertEqual(osv.fixed_for(v, "flask", "2.0.1"), "2.0.3")
        self.assertEqual(osv.fixed_for(v, "flask", "0.12"), "1.0")
        self.assertIsNone(osv.fixed_for(v, "flask", "2.0.3"))  # already fixed
        self.assertIsNone(osv.fixed_for(VULNS["GHSA-test-yaml"], "pyyaml", "5.1"))  # no fix listed


class Scan(unittest.TestCase):
    def setUp(self):
        self.http = FakeHttp({RAW: REQS})
        self.r = scan_repo(parse_repo("github.com/o/r"), self.http)

    def test_findings_ranked_by_severity(self):
        self.assertEqual([f.req.norm for f in self.r.findings], ["pyyaml", "requests", "jinja2", "flask"])  # HIGH tie: scored 7.5 beats unscored
        self.assertEqual(self.r.total, 6)
        self.assertEqual(self.r.pinned, 5)

    def test_duplicates_merged_and_fix_is_fact(self):
        req = next(f for f in self.r.findings if f.req.norm == "requests")
        self.assertEqual(len(req.vulns), 1)
        self.assertEqual(req.target, "2.20.0")
        self.assertEqual(next(f for f in self.r.findings if f.req.norm == "flask").target, "2.0.3")

    def test_report_text(self):
        out = format_scan(self.r)
        self.assertIn("Scanned 6 packages in requirements.txt", out)
        self.assertIn("HIGH: jinja2==2.10 -> XSS in xmlattr filter (GHSA-test-jinja, CVE-2099-0001) -> upgrade to 2.11.3", out)
        self.assertIn("CRITICAL: PyYAML==5.1", out)
        self.assertIn("no fixed version listed by OSV yet", out)
        self.assertIn("Unpinned (can't be checked, so risky): numpy>=1.20", out)
        self.assertIn("Reply \"patch\"", out)

    def test_severity_filter(self):
        out = format_scan(self.r, "HIGH")
        self.assertIn("showing 3 at HIGH or above", out)
        self.assertNotIn("flask==2.0.1", out)

    def test_clean_repo(self):
        out = format_scan(scan_text("safe-pkg==1.0.0\n", FakeHttp(), "x"))
        self.assertIn("No known vulnerabilities", out)
        self.assertNotIn("patch", out.lower().replace("patched", ""))

    def test_details_missing_is_disclosed(self):
        r = scan_text("jinja2==2.10\n", FakeHttp(drop_details={"GHSA-test-jinja"}), "x")
        self.assertIn("could not be loaded", format_scan(r))
        self.assertEqual(r.findings[0].worst.severity, "UNKNOWN")


class Errors(unittest.TestCase):
    def test_repo_without_requirements(self):
        with self.assertRaises(ScanError) as c:
            scan_repo(parse_repo("github.com/o/missing"), FakeHttp())
        self.assertIn("public repos", str(c.exception))

    def test_osv_down_is_reported_not_faked(self):
        out = respond("scan github.com/o/r", {}, FakeHttp({RAW: REQS}, osv_down=True))
        self.assertIn("couldn't check OSV.dev", out)
        self.assertNotIn("Scanned", out)

    def test_empty_requirements(self):
        with self.assertRaises(ScanError):
            scan_text("# nothing\n", FakeHttp(), "x")


class Patch(unittest.TestCase):
    def test_patch_rewrites_only_fixable_pins(self):
        r = scan_text(REQS, FakeHttp(), "x")
        text, notes = patch_requirements(r)
        self.assertIn("jinja2==2.11.3  # DepShield: was 2.10", text)
        self.assertIn("flask==2.0.3  # web  # DepShield: was 2.0.1", text)
        self.assertIn("requests==2.20.0 \\\n    --hash=sha256:abc", text)  # continuation line left intact
        self.assertIn("PyYAML==5.1", text)  # no fix listed -> untouched
        self.assertIn("numpy>=1.20", text)
        self.assertEqual(len(notes), 3)

    def test_crlf_preserved(self):
        r = scan_text("jinja2==2.10\r\nsafe==1.0\r\n", FakeHttp(), "x")
        self.assertIn("jinja2==2.11.3  # DepShield: was 2.10\r\nsafe==1.0\r\n", patch_requirements(r)[0])


class Conversation(unittest.TestCase):
    def setUp(self):
        self.http, self.state = FakeHttp({RAW: REQS}), {}

    def test_scan_then_followups(self):
        self.assertIn("Found 4 vulnerable packages", respond("Scan github.com/o/r for vulnerabilities", self.state, self.http))
        self.assertIn("showing 3 at HIGH or above", respond("only show high and critical", self.state, self.http))
        self.assertIn("```", respond("give me the patched requirements", self.state, self.http))

    def test_patch_without_scan_shows_help(self):
        self.assertIn("GitHub repo link", respond("patch", {}, self.http))

    def test_pasted_requirements(self):
        out = respond("jinja2==2.10\nrequests==2.19.0", {}, self.http)
        self.assertIn("pasted requirements", out)
        self.assertIn("Found 2 vulnerable packages", out)

    def test_leading_mention_keeps_first_package(self):
        address = "agent1q" + "x" * 58  # synthetic, right length
        for prefix in (f"@{address} ", f"@{address}\n", f"@{address}", "@depshield ", "@depshield: "):
            out = respond(prefix + "jinja2==2.10\nrequests==2.19.0", {}, self.http)
            self.assertIn("Found 2 vulnerable packages", out, prefix)
            self.assertNotIn("Skipped", out, prefix)

    def test_mention_before_followup(self):
        respond("@depshield Scan github.com/o/r", self.state, self.http)
        self.assertIn("```", respond("@depshield patch", self.state, self.http))

    def test_skipped_note_is_not_part_of_the_list(self):
        out = respond("scan github.com/o/r", self.state, self.http)
        self.assertIn("\n\nUnpinned", out)

    def test_chitchat_gets_help(self):
        self.assertIn("GitHub repo link", respond("hello", {}, self.http))


class Llm(unittest.TestCase):
    def setUp(self):
        self._old = {k: os.environ.pop(k, None) for k in ("ASI1_API_KEY", "LLM_API_KEY")}

    def tearDown(self):
        for k, v in self._old.items():
            os.environ.pop(k, None)
            if v:
                os.environ[k] = v

    def test_no_key_means_no_llm_section(self):
        out = respond("scan github.com/o/r", {}, FakeHttp({RAW: REQS}, llm_text="x: y"))
        self.assertNotIn("plain English", out)

    def test_llm_text_is_labelled_and_failures_are_silent(self):
        os.environ["ASI1_API_KEY"] = "test-key-not-real"
        ok = respond("scan github.com/o/r", {}, FakeHttp({RAW: REQS}, llm_text="jinja2: an attacker injects script."))
        self.assertIn("written by ASI:One", ok)
        self.assertIn("upgrade to 2.11.3", ok)  # facts still come from OSV
        bad = respond("scan github.com/o/r", {}, FakeHttp({RAW: REQS}, llm_text=None))
        self.assertNotIn("written by", bad)
        self.assertIn("Found 4", bad)


class Nebius(unittest.TestCase):
    KEYS = ("NEBIUS_API_KEY", "NEBIUS_BASE_URL", "NEBIUS_MODEL", "ASI1_API_KEY", "LLM_API_KEY", "LLM_BASE_URL")

    def setUp(self):
        self._old = {k: os.environ.pop(k, None) for k in self.KEYS}

    def tearDown(self):
        for k in self.KEYS:
            os.environ.pop(k, None)
            if self._old[k]:
                os.environ[k] = self._old[k]

    def test_needs_all_three_nebius_vars(self):
        os.environ["NEBIUS_API_KEY"] = "k"
        self.assertIsNone(llm.provider())  # no guessed endpoint or model
        os.environ.update(NEBIUS_BASE_URL="https://example.invalid/v1/", NEBIUS_MODEL="some-model")
        p = llm.provider()
        self.assertEqual((p.name, p.base_url, p.model), ("Nebius Token Factory", "https://example.invalid/v1", "some-model"))

    def test_nebius_beats_asi_and_is_credited(self):
        os.environ.update(NEBIUS_API_KEY="k", NEBIUS_BASE_URL="https://example.invalid/v1", NEBIUS_MODEL="m",
                          ASI1_API_KEY="other")
        http = FakeHttp({RAW: REQS}, llm_text="jinja2: attacker injects script.")
        out = respond("scan github.com/o/r", {}, http)
        self.assertIn("written by Nebius Token Factory", out)
        self.assertTrue(any(c == "https://example.invalid/v1/chat/completions" for c in http.calls))


class FakeSandbox:
    def __init__(self, installs=None, exit_code=0, stderr="", raw_stdout=None):
        self.installs = installs if installs is not None else [
            ("flask", "2.0.1"), ("jinja2", "2.10"), ("requests", "2.19.0"), ("pyyaml", "5.1"),
            ("safe-pkg", "1.0.0"), ("numpy", "1.26.0"), ("markupsafe", "1.0")]
        self.exit_code, self.stderr, self.raw_stdout, self.sent = exit_code, stderr, raw_stdout, []

    def run(self, cmd, files, timeout):
        self.sent.append((cmd, files, timeout))
        out = self.raw_stdout if self.raw_stdout is not None else json.dumps(
            {"install": [{"metadata": {"name": n, "version": v}} for n, v in self.installs]})
        return RunResult(self.exit_code, out, self.stderr)


class DeepScan(unittest.TestCase):
    def setUp(self):
        self.http = FakeHttp({RAW: REQS})

    def test_sandbox_gets_only_sanitised_lines(self):
        sb = FakeSandbox()
        resolve_transitive(sb, parse_requirements(REQS)[0])
        cmd, files, _ = sb.sent[0]
        self.assertIn("--only-binary=:all:", cmd)
        sent = files["requirements.txt"]
        self.assertIn("numpy>=1.20", sent)
        self.assertNotIn("git+", sent)
        self.assertNotIn("--hash", sent)
        self.assertNotIn("other.txt", sent)

    def test_deep_scan_finds_transitive_vuln(self):
        r = scan_repo(parse_repo("github.com/o/r"), self.http, sandbox=FakeSandbox(), deep=True)
        self.assertTrue(r.transitive_checked)
        self.assertEqual(r.pinned, 5)
        self.assertEqual(r.transitive_count, 2)  # numpy (unpinned, resolved) + markupsafe
        out = format_scan(r)
        self.assertIn("MODERATE: markupsafe==1.0 [resolved in sandbox]", out)
        self.assertIn("2 more resolved in an isolated sandbox", out)
        self.assertNotIn("Reply \"deep scan\"", out)

    def test_patch_never_edits_transitive_lines(self):
        r = scan_repo(parse_repo("github.com/o/r"), self.http, sandbox=FakeSandbox(), deep=True)
        text, notes = patch_requirements(r)
        self.assertNotIn("markupsafe", text)
        self.assertEqual(len(notes), 3)
        self.assertIn("markupsafe 1.0 -> 2.0.0", format_patch(r))

    def test_deep_without_sandbox_is_honest(self):
        out = respond("deep scan github.com/o/r", {}, self.http, sandbox=None)
        self.assertIn("needs an isolated sandbox, which isn't configured", out)
        self.assertIn("Found 4 vulnerable packages", out)  # quick scan still delivered

    def test_sandbox_failure_falls_back_to_quick_scan(self):
        for sb in (FakeSandbox(exit_code=1, stderr="ERROR: No matching distribution\nfoo"),
                   FakeSandbox(raw_stdout="not json")):
            out = respond("deep scan github.com/o/r", {}, self.http, sandbox=sb)
            self.assertIn("Deep scan unavailable", out)
            self.assertIn("Found 4 vulnerable packages", out)

    def test_unfilled_luxor_adapter_says_so(self):
        out = respond("deep scan github.com/o/r", {}, self.http, sandbox=LuxorSandbox("k"))
        self.assertIn("Luxor sandbox adapter is not filled in", out)
        self.assertIn("Found 4 vulnerable packages", out)

    def test_deep_as_followup_rescans_same_file(self):
        state = {}
        respond("scan github.com/o/r", state, self.http)
        out = respond("do a deep scan", state, self.http, sandbox=FakeSandbox())
        self.assertIn("resolved in an isolated sandbox", out)
        self.assertEqual(state["last"].transitive_count, 2)

    def test_deep_scan_offered_only_with_a_sandbox(self):
        with_box = respond("scan github.com/o/r", {}, self.http, sandbox=FakeSandbox())
        self.assertIn("Reply \"deep scan\"", with_box)
        for text in ("scan github.com/o/r", "hello"):
            self.assertNotIn("deep scan", respond(text, {}, self.http, sandbox=None))
        self.assertIn("deep scan", respond("hello", {}, self.http, sandbox=FakeSandbox()))


class ManyHttp(FakeHttp):
    """SYNTHETIC: one package with 150 advisories, returned in two pages."""

    def __init__(self, delay=0.0):
        super().__init__()
        self.delay = delay
        self.records = [{"id": f"GHSA-test-{n:03}", "summary": "synthetic", "database_specific": {"severity": "LOW"},
                         "affected": _aff("jinja2", [{"introduced": "0"}, {"fixed": "3.0" if n == 149 else "2.11"}])}
                        for n in range(150)]

    def post_json(self, url, body, timeout=8, headers=None):
        if url.endswith("/v1/query"):
            time.sleep(self.delay)
            if "page_token" in body:
                return {"vulns": self.records[100:]}
            return {"vulns": self.records[:100], "next_page_token": "p2"}
        return {"results": [{"vulns": [{"id": v["id"]} for v in self.records]}]}


class Details(unittest.TestCase):
    def test_every_advisory_is_loaded(self):
        r = scan_text("jinja2==2.10\n", ManyHttp(), "x")
        self.assertEqual((r.details_missing, r.findings[0].unloaded), (0, 0))
        self.assertEqual(r.findings[0].target, "3.0")  # the advisory past the old 80 cap sets the target
        self.assertNotIn("no fix listed", format_scan(r))

    def test_slow_details_are_cut_off_and_not_called_unfixed(self):
        started = time.monotonic()
        r = scan_text("jinja2==2.10\n", ManyHttp(delay=4), "x", deadline=time.monotonic() + 1.5)
        self.assertLess(time.monotonic() - started, 3)
        out = format_scan(r)
        self.assertIn("150 advisories could not be loaded", out)
        self.assertNotIn("no fix", out)
        self.assertNotIn("Reply \"patch\"", out)
        self.assertIn("I made no changes", format_patch(r))

    def test_partial_details_block_the_patch_for_that_package(self):
        r = scan_text("jinja2==2.10\n", FakeHttp(drop_details={"GHSA-test-jinja"}), "x")
        self.assertNotIn("no fix", format_scan(r))
        self.assertEqual(patch_requirements(r), ("jinja2==2.10\n", []))


class AgentGlue(unittest.TestCase):
    def test_answer_runs_in_sla(self):
        import agent
        agent.HTTP = FakeHttp({RAW: REQS})
        out = asyncio.run(agent.answer("u1", "Scan github.com/o/r"))
        self.assertIn("Found 4 vulnerable packages", out)

    def test_uagent_builds_on_this_python(self):
        try:
            import uagents  # noqa: F401
        except ImportError:
            self.skipTest("uagents not installed")
        os.environ.setdefault("AGENT_SEED", "unit-test-seed-not-a-real-one")
        import agent
        self.assertTrue(agent.create_uagent().address.startswith("agent1q"))


if __name__ == "__main__":
    unittest.main()
