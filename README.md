# VibeGuard 🛡️

[![VibeSecurity Code Guard](https://github.com/Aryan544-byte/VibeSecurity/actions/workflows/security-scan.yml/badge.svg)](https://github.com/Aryan544-byte/VibeSecurity/actions/workflows/security-scan.yml)
[![Real-Time Shield](https://img.shields.io/badge/VibeSecurity%20Shield-Active%20%26%20Armed-00D68F)](https://vibe-security.vercel.app/dashboard)

**Security Audit Tool & Real-Time Defense Shield for AI-Coded Apps**

VibeGuard scans apps built with AI coding assistants (Cursor, Copilot, Lovable, Bolt) for critical security vulnerabilities — exposed API keys, RLS misconfigurations, missing rate limiting, and insecure headers.

## How It Works

1. Submit a URL → VibeGuard opens it in a real headless browser (Playwright)
2. Intercepts all network requests, downloads JS bundles, scans for exposed secrets
3. Audits HTTP security headers, discovers API endpoints, tests rate limiting
4. **Killer feature:** Finds Supabase anon key in JS bundle → queries database as anonymous user → confirms RLS is off. Zero credentials needed.
5. Returns a structured security report with risk score in 60–120 seconds

## Project Structure

```
VibeSecurity/
├── backend/                 # FastAPI scanner API and CLI
│   ├── main.py              # App entry point
│   ├── cli.py               # Code scanner for CI and git hooks
│   ├── api/                 # Routes, auth, rate limits, payments, reports
│   ├── scanner/             # URL, code, schema and dependency scanners
│   └── utils/               # Helpers, SSRF guard, mailer
├── ai/                      # Knowledge base, ML engine, pattern learner, zero-day heuristics
├── frontend/                # Vite + React + Tailwind + shadcn/ui
└── tests/                   # Python test suite
```

## Quick Start

Windows PowerShell, from the repository root. `start.bat` runs both servers once set up.

```powershell
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
playwright install chromium
copy .env.example .env      # then fill in the values
uvicorn main:app --reload
```

```powershell
cd frontend
npm install
npm run dev
```

Run the tests from the repository root:

```powershell
backend\venv\Scripts\python -m pytest tests
```

## Tech Stack

| Layer | Tool |
|-------|------|
| Backend | Python (3.13 tested) + FastAPI |
| Browser | Playwright (Chromium) |
| AI fix suggestions | Groq API (`GROQ_API_KEY`) |
| Detection engine | `ai/`, local, standard library only |
| Frontend | Vite + React + Tailwind + shadcn/ui |
| Auth and database | Supabase |
| Payments | Lemon Squeezy |
| Email alerts | Resend |

## AI Detection Engine

Every scan runs the knowledge base, ML engine, learned patterns and zero-day heuristics.
Scans do **not** train the models. Training happens only through reviewed feedback:

- `POST /api/v1/ai/learn` and `/ai/retrain` need the `X-Admin-Token` header (`AI_ADMIN_TOKEN`).
- Mark a wrong finding with `"false_positive": true`; send an empty `findings` list for known-clean code.
- Credentials are redacted before anything is stored in `ai/data/` (ignored by git).

## Security Setup

- **Database:** new projects run `frontend/supabase_schema.sql`. Existing projects run
  `frontend/supabase_migrations/20261126_lock_down_profiles.sql`.
- **Payments:** the webhook needs `LEMON_SQUEEZY_WEBHOOK_SECRET` and `SUPABASE_SERVICE_ROLE_KEY`.
- **Scanner:** private and internal addresses are refused. For local testing only, set
  `ALLOW_PRIVATE_SCAN_TARGETS=1`.

## Live Dashboard Alerts

CI can report each result to your own dashboard. Only you receive it, and browsers cannot send alerts.

1. Run `frontend/supabase_migrations/20261126_private_alert_channel.sql` in Supabase.
2. On the backend set `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `ALERT_USER_ID` and `ALERT_INGEST_TOKEN`.
3. In the repository's CI secrets set `VIBESECURITY_ALERT_URL` (backend address) and
   `VIBESECURITY_ALERT_TOKEN` (same value as `ALERT_INGEST_TOKEN`).

## Evidence Levels

Every finding is labelled. **Proven**: the scanner obtained something it should not have (an exposed
file, database rows, a redirect to another site); only on verified sites. **Observed**: seen directly
but not shown to be exploitable (missing header, key in a script). **Suspected**: pattern matches,
dependency versions and AI suggestions. No scanned code is executed.

## Experimental Code Model

Our own model (CodeBERT fine-tuned on CVEfixes) runs locally on pasted code and repository scans.
It **did not pass its test** and is used only as a hint:

| On 145 unseen fix pairs | Result |
|---|---|
| Flawed version ranked above its fix | 66% (guessing 50%) |
| Flawed functions flagged | 28% |
| Fixed functions wrongly flagged | 16.5% (limit was 12%) |

On 31 short hand-written examples it flagged 13 of 14 flawed and 9 of 17 safe functions.
In real code, where few functions are flawed, most hints will be wrong. Hints are "info",
experimental, at most five per scan, and do not change the risk score. It also tells the AI review
which functions to read first (that benefit has not been measured). `CODE_MODEL_ENABLED=0` turns it
off. It needs `pip install -r backend/requirements-model.txt` and about 800 MB of memory; without
them scans simply run without it. The model files in `ai/models/` are not in git.

Instead of running it on the paid website server, it can run for free on your own computer, with
the website calling out to it through a tunnel: see
[ai/training/RUN_MODEL_ON_YOUR_PC.md](ai/training/RUN_MODEL_ON_YOUR_PC.md). Set `MODEL_SERVICE_URL`
and `MODEL_SERVICE_TOKEN` on the website's server to use this instead of `CODE_MODEL_ENABLED`; if
your computer is off, scans simply run without the hint.

Attribution: trained on [CVEfixes](https://zenodo.org/records/13118970) (Bhandari, Naseer, Moonen;
CC BY 4.0). Base model `microsoft/codebert-base`: its
[GitHub repository](https://github.com/microsoft/CodeBERT) states MIT, but that licence text does
not say whether it covers the trained weights, so confirm before commercial use.

## AI Review

Optional, off by default, signed-in users only, for pasted code and repository scans. Excerpts around
risky code (about 10,000 characters per scan) are sent to Groq after detected secrets are removed.
Results are marked **Suspected**; answers that do not quote a real line are discarded.
Groq says it does not retain inference data by default and offers Zero Data Retention in its console's
Data Controls. Check its terms before sending customers' code.

## Deeper Code Analysis

Code and repository scans also run [Opengrep](https://github.com/opengrep/opengrep) (LGPL-2.1) with
our own rules in `backend/rules/security.yml`. Do not add rules from the Semgrep or Opengrep
registries: their licences do not allow use in a hosted service.

Install v2.0.0 from the project's releases into `tools/opengrep/` (ignored by git) or set
`OPENGREP_PATH`. The server needs the build for its own operating system. Without it, scans say
that deeper analysis did not run.

## Dependency Checks

Repository scans read `package-lock.json`, `package.json` and `requirements.txt` and look up every
exactly versioned package in [OSV](https://osv.dev). Matches on CISA's Known Exploited
Vulnerabilities list (cached for a day) are shown first. Package names and versions are sent to OSV.
Version ranges without a lockfile, and `yarn.lock` or `pnpm-lock.yaml`, are not checked.

## Website Scans: Passive and Active

Anyone gets a **passive** scan: it reads only what a normal visit loads.
**Active** tests (rate limits, database and storage access, probing) run only for a signed-in user
who has proven control of the site with the token file, meta tag or DNS TXT record shown after a scan.
Set `OWNERSHIP_SECRET` on the backend. Each active test is recorded in `AUDIT_LOG`.

## Benchmark

```powershell
backend\venv\Scripts\python benchmarks\run.py
```

Scores the rules and AI engine against `benchmarks/baseline.json`. The 28 built-in cases are a
small hand-written smoke test, not a measure of real-world accuracy.

## Training the Code Model

Run in its own terminal. It downloads CVEfixes (about 12.7 GB), prepares the data, trains
`microsoft/codebert-base` on your GPU and scores the result. Press Ctrl+C once to stop; running
it again continues. Everything is written to `ai/training/data/` and `ai/training/runs/`,
which are not committed to git, so back up `runs/` yourself.

```powershell
D:\Scanner\VibeSecurity\ai\training\train.bat
```

Before using a trained model commercially: CVEfixes data is CC BY 4.0 (credit the authors), and
the `codebert-base` model page states no licence.

### Version 2

Version 1 memorised its training data and flagged 83% of clean code on unseen projects.
`ai/training/train_v2.bat` uses only trustworthy before/after pairs, freezes the lower layers and
is judged against a pass mark fixed in `evaluate.py` before training. It downloads the dataset again
if needed. Read `ai/training/data/v2/audit.json` and `audit_examples.txt`. Do not connect a model
that has not passed.

## Monetization

| Tier | Price | Features |
|------|-------|----------|
| **Starter** | Free | URL scan, issue names + severity, 3 scans/day |
| **Pro** | $15/mo | Unlimited scans, AI fixes, code paste, PDF export, GitHub monitoring |
| **Team** | $49/mo | 10 projects, white-label reports, Slack/email alerts |

## 🚀 CI/CD & Local Terminal Security Validation

### 1. Local Terminal (Pre-Push Hook)
Block vulnerable AI-generated code right inside your terminal before it leaves your machine:
```bash
python backend/cli.py --install-hook
```
Now, whenever you run `git push`:
- Scans all files against 30+ CWE Top 25 & OWASP rules in ~1 second.
- Prints exact vulnerability details, line numbers, and instant fixes in your terminal.
- Automatically aborts the push if Critical/High vulnerabilities exist.

### 2. GitHub Actions CI/CD Plugin
Add `.github/workflows/security-scan.yml` to your repository:
```yaml
name: VibeSecurity Code Guard

on: [push, pull_request]

permissions:
  contents: read

jobs:
  security-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      # Pin to a full commit SHA (see "Pin the action" below), not @main
      - uses: Aryan544-byte/VibeSecurity@<full-commit-sha>   # v1.0
        with:
          fail-on: 'high'
```
The job turns red when the scan finds High or Critical issues. **On its own that does not protect anything**:
a workflow on `push` runs after GitHub has already received the code, and anyone who can change the
`.yml` in a pull request can switch the scan off. Do the setup below so a vulnerable change cannot reach your main branch.

#### Pin the action
`uses: Aryan544-byte/VibeSecurity@main` means "run whatever is on the `main` branch of that repository today".
If that repository ever changes (a mistake, or a stolen account), every project using `@main` runs the new code
with its own secrets, on its next push. A full commit SHA names one exact, unchangeable version instead.

1. Open the VibeSecurity repository, then **Commits**, and copy the 40-character code of the version you reviewed
   (or click the copy icon next to a release).
2. Write it after the `@`, with the version in a comment so people can read it:
   `uses: Aryan544-byte/VibeSecurity@0123456789abcdef0123456789abcdef01234567   # v1.0`
3. To update, repeat with a newer commit after you have looked at what changed. Dependabot can propose these updates.

A tag such as `@v1` is easier to read but the owner can move it, so use the SHA.

#### Make it enforceable (so nothing vulnerable lands on `main`)
In **Settings > Rules > Rulesets** (or **Settings > Branches** for a classic protection rule), for your default branch:

- **Require a pull request before merging**, so nobody pushes straight to `main`.
- **Require status checks to pass** and add `security-audit`. If a pull request deletes the workflow, the check
  never reports and the merge stays blocked.
- **Do not allow bypassing**, so admins follow the same rule.
- **Require review from Code Owners**, and keep a `CODEOWNERS` file that lists `/.github/`
  (see [.github/CODEOWNERS](.github/CODEOWNERS)), so any change to the workflow needs your approval.
- Under **Settings > Actions > General**, set **Approval for running workflows from fork pull requests** to
  *Require approval for all outside collaborators*.
- Organizations: use **Require workflows to pass before merging** in a ruleset so the scan runs from a separate
  repository that a pull request cannot edit (check that your plan includes it).

What this gives you: a pull request that changes the scan, or contains High/Critical problems, cannot be merged.
What it does not do: stop someone pushing the code to a *feature branch*, which exists on GitHub until deleted.
Only secret scanning's push protection blocks at push time, and only for known secret types.

VibeSecurity also reports a workflow that weakens its own scan (`continue-on-error: true`, `fail-on: none`,
`if: false`, or `|| true` on the command), but that only helps when the check really runs, so it does not replace the settings above.

If you review a finding and decide it is fine, add a comment `vibesecurity-ignore: <rule id>` to that file. The rule id
is shown in the report. A comment without a rule id does nothing.
