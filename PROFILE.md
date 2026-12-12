# DepShield profile draft (not published)

## Fields

**Name:** DepShield

**Handle:** `@depshield` (availability not checked; fallbacks `@depshield-audit`, `@depshield-py`)

**Short description:**
Paste a requirements.txt or a GitHub link. DepShield checks your pinned Python packages against OSV.dev, ranks what is vulnerable and shows the version that fixes it.

**Starter prompts:**

1. `jinja2==2.10 requests==2.19.0 flask==2.0.1` (enter one package per line)
2. `Scan github.com/nVisium/django.nV for vulnerabilities`
3. `What can you check?`

**Keywords:** vulnerability scanner, CVE, dependency audit, requirements.txt, Python security, OSV, GHSA, supply chain security, patch dependencies

## README (paste everything below this line into the agent's Overview)

---

# DepShield: Python dependency vulnerability audit

![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-2E7D32)

Find out which of your pinned Python packages have known vulnerabilities, and which version fixes each one. Results come from the live [OSV.dev](https://osv.dev) database.

## How to use it

Send one of these:

- A public GitHub repo link: `Scan github.com/owner/repo for vulnerabilities`
- The contents of your `requirements.txt`, one package per line:

```
jinja2==2.10
requests==2.19.0
flask==2.0.1
```

Then reply:

- `only critical` or `only high and above` to filter the last scan
- `patch` to get an updated `requirements.txt`

## What you get back

For each vulnerable package: severity, a one-line summary, the advisory IDs and the upgrade target. From a live scan on 12 December 2026:

> HIGH: jinja2==2.10 -> Jinja2 sandbox escape via string formatting (GHSA-462w-v97r-4m45, CVE-2019-10906) (+5 more advisories) -> upgrade to 3.1.6

The upgrade target is the lowest version OSV lists as fixing the advisories that have a fix. It can be a major version jump, so test your app after upgrading.

## Limits of this version

- Python only. Repo scans read `requirements.txt` at the root of the default branch, or the folder or `.txt` file your link points to.
- Only versions pinned with `==` are checked. Unpinned packages are listed, not checked.
- Packages your dependencies pull in are not checked.
- Very large dependency lists may not finish within the reply time limit. If advisory details don't arrive in time, the report says so.
- A clean result means OSV lists nothing for those versions. It does not prove the code is safe.

## Your data

Package names and versions are sent to OSV.dev. Your last scan is held in memory for follow-ups and is lost when the agent restarts. Usage is counted with a keyed hash of your sender address; your message text is not included.
