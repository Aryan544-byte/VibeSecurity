# Vibe Security 🛡️

[![Vibe Security Code Guard](https://github.com/Aryan544-byte/VibeSecurity/actions/workflows/security-scan.yml/badge.svg)](https://github.com/Aryan544-byte/VibeSecurity/actions/workflows/security-scan.yml)
[![Real-Time Shield](https://img.shields.io/badge/Vibe%20Security%20Shield-Active%20%26%20Armed-00D68F)](https://vibe-security.vercel.app/dashboard)

**Autonomous Security Validation & Dual-Layer Remediation Platform for AI-Generated Code**

Vibe Security scans web apps and repositories built with AI coding assistants (Cursor, GitHub Copilot, Lovable, Bolt.new, v0) for critical vulnerabilities — exposed API keys, disabled Row-Level Security (RLS), missing rate limiting, injection flaws, SSRF, and insecure headers.

Every finding is delivered with **Dual-Layer Remediation**:
- **Technical layer (engineers):** exact file/line/evidence, CWE mapping, and a drop-in hardened code patch.
- **Business impact layer (founders):** plain-English risk explanation (financial, user, and legal impact such as GDPR / DPDP Act exposure or runaway API bills).

---

## How It Works

### Dynamic URL Audit (Playwright + Active Proof)
1. Opens the target URL in headless **Chromium (Playwright)** and intercepts network requests.
2. Downloads compiled JS chunks and source maps, scanning against **50+ secret patterns** (Stripe `sk_live_`, OpenAI, Anthropic, AWS `AKIA`, SendGrid, Supabase service-role, GitHub, Groq, etc.).
3. Audits HTTP security headers (CORS wildcards, CSP, `X-Frame-Options`, `frame-ancestors`, HSTS, `X-Content-Type-Options`, COOP, Permissions-Policy, SRI).
4. Discovers API routes and fires a **20-request burst** to verify HTTP `429` throttling (Denial-of-Wallet protection).
5. **Zero-credential RLS proof:** extracts the public Supabase URL and `anon` key from client bundles and queries tables as an unauthenticated visitor to prove whether RLS is off (active tests run only on verified owned sites).
6. Checks for **CVE-2025-29927** (`x-middleware-subrequest` Next.js Middleware bypass), cloud storage exposure, and outdated packages.

### Static Code, Repo, Local Pre-Push & CI/CD Validation
- **Local Pre-Push Hook (100% local & offline):** scans changed files across unpushed commits in **~0.28s** and blocks pushes on Critical/High findings without sending code off your machine.
- **Pure-Python AST Analyzer** (`backend/scanner/python_ast_checker.py`): zero-dependency in-memory stdlib `ast` checks and regex false-positive suppression for `.py` files.
- **Opengrep v2.0.0 Intrafile Taint Engine** (`backend/rules/security.yml`): 24 custom rules covering JS/TS and Python (`CWE-89`, `78`, `79`, `94`, `22`, `918`, `943`, `502`, `601`, `347`, `295`, `916`, LLM output sinks).
- **Schema, Rules, Env & Infra:** PostgreSQL RLS/schema SQL, Firebase `.rules`, `.env` names, GitHub Actions workflows, Dockerfiles, `docker-compose.yml`, `vercel.json`, `nginx.conf`, and `next.config.js`.
- **Dependency Auditing:** parses `package-lock.json`, `package.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `Cargo.lock`, and `go.mod`, querying [OSV.dev](https://osv.dev) and CISA KEV (disable with `--no-deps` for fully offline runs).

---

## Project Structure

```text
VibeSecurity/
├── backend/                 # FastAPI scanner API and CLI
│   ├── main.py              # App entry point
│   ├── cli.py               # Local pre-push hook & CI/CD validator
│   ├── api/                 # Routes, auth, rate limits, alerts, PDF reports
│   ├── rules/security.yml   # Custom Opengrep rules (JS/TS & Python)
│   ├── scanner/             # URL, code, Python AST, Opengrep, RLS, header, secret & dep scanners
│   ├── utils/               # Helpers, SSRF guard, mailer
│   └── mock_vulnerable_target.py  # Local intentionally vulnerable demo target
├── ai/                      # Knowledge base, ML engine, pattern learner, zero-day heuristics
├── ci/                      # Reusable GitLab CI & Jenkins templates + integration guide
├── benchmarks/              # Smoke test, CWE Top 25 audit, external suite adapters & latency check
├── frontend/                # Vite + React + TypeScript + Tailwind + shadcn/ui dashboard
├── tests/                   # 260+ pytest unit & integration tests
├── action.yml               # Reusable GitHub Actions composite action
└── start.bat                # Convenience launcher for Windows (backend + frontend)
```

---

## Quick Start

Tested on Windows with Python 3.13 and Node.js 24. Open two PowerShell terminals in the repository root. In the first, install and start the API.

```powershell
cd backend
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe -m playwright install chromium
if (!(Test-Path .env)) { Copy-Item .env.example .env }
.\venv\Scripts\python.exe -m uvicorn main:app --reload
```

In the second terminal, start the web app.

```powershell
cd frontend
npm.cmd ci
npm.cmd run dev
```

Open [the app](http://localhost:5173) or [the API docs](http://localhost:8000/docs). On later runs, you can launch both servers with `start.bat` from the repository root.

**Quick demo** — Open the [local example report](http://localhost:5173/audit?example=1) to explore the findings and suggested fixes. This uses bundled sample data and requires no account or live target.

Guest mode works without Supabase. For accounts and saved history, run [the schema](frontend/supabase_schema.sql) and then the [migrations](frontend/supabase_migrations/) in your Supabase project. Fill in the Supabase settings in `backend/.env`. Copy `frontend/.env.example` to `frontend/.env.local` and enter the same project's URL and public key. Keep the service role key in the backend only. Restart both servers after editing these files.

For a hosted frontend, set `VITE_API_URL` to the HTTPS API origin and provide the public Supabase settings before building. Set `FRONTEND_URL` on the API to the frontend origin.

### Run Tests & Checks

Run these from the repository root.

```powershell
# Backend tests (262 tests)
backend\venv\Scripts\python -m pytest tests -q

# Frontend tests & production build
npm.cmd --prefix frontend run lint
npm.cmd --prefix frontend run typecheck
npm.cmd --prefix frontend test
npm.cmd --prefix frontend run build

# Benchmarks & audits
backend\venv\Scripts\python benchmarks\run.py
backend\venv\Scripts\python benchmarks\cwe_top25.py
backend\venv\Scripts\python benchmarks\external.py --perf
```

---

## Tech Stack

| Layer | Technology |
|---|---|
| Backend API & CLI | Python 3.11+ (3.13 tested) + FastAPI |
| Headless Browser | Playwright (Chromium) |
| Static / Taint Engine | Opengrep v2.0.0 (JS/TS & Python) + stdlib `ast` checker (Python) |
| Detection Engine | Local `ai/` knowledge base, heuristics & ML engine |
| AI Fix Suggestions | Groq API (optional, `GROQ_API_KEY`) or local Ollama (optional) |
| Frontend | Vite + React + TypeScript + Tailwind CSS + shadcn/ui |
| Auth, DB & Live Alerts | Supabase (private Realtime WebSocket broadcast channels) |
| PDF Reports | ReportLab |
| CI/CD | GitHub Actions (`action.yml`), GitLab CI (`ci/gitlab-ci.yml`), Jenkins (`ci/Jenkinsfile`) |
| Email Alerts | Resend (optional) |

---

## CI/CD & Local Pre-Push Validation

See [ci/README.md](ci/README.md) for full setup guides across **GitHub Actions**, **GitLab CI**, **Jenkins**, and local git hooks.

### 1. Local Pre-Push Hook (100% Local, Offline, `<1s`)

```bash
python backend/cli.py --install-hook
```

Installs `.git/hooks/pre-push` running:

```sh
"<python>" "<repo>/backend/cli.py" . --changed-only --no-deps --no-opengrep --fail-on high
```

- Scans changed files across all unpushed commits (`@{u}...HEAD`, falling back to `HEAD~1..HEAD`).
- Runs entirely offline in **~0.28s** average with zero external network calls.
- Aborts the push automatically when Critical or High issues are detected.

### 2. GitHub Actions CI/CD Quality Gate

```yaml
name: Vibe Security Code Guard

on: [push, pull_request]

permissions:
  contents: read

jobs:
  security-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false
      # Pin to a full 40-char commit SHA rather than @main
      - uses: Aryan544-byte/VibeSecurity@<full-commit-sha>   # v1.0
        with:
          fail-on: 'high'
          scan-mode: 'changed'
          output: 'vibesecurity-report.json'
          sarif: 'vibesecurity.sarif'
```

#### Pinning & Branch Protection
- **Pin by full commit SHA:** prevents upstream tag/branch tampering from executing untrusted code in CI.
- **Require pull requests + required status check (`security-audit`)** in **Settings → Rules → Rulesets** so failing or tampered PRs cannot merge to `main`.
- **Require Code Owner review** using [.github/CODEOWNERS](.github/CODEOWNERS) so changes to workflows, `action.yml`, `backend/cli.py`, `backend/scanner/`, or `backend/rules/` require explicit approval.
- To accept a reviewed finding, add `vibesecurity-ignore: <rule_id>` to that file (a bare marker without a rule ID is ignored).

### 3. GitLab CI & Jenkins
- **GitLab CI:** include [ci/gitlab-ci.yml](ci/gitlab-ci.yml).
- **Jenkins:** use [ci/Jenkinsfile](ci/Jenkinsfile).

---

## Benchmarks & Coverage

| Check | Command | Latest Measured Result |
|---|---|---|
| Core smoke suite (28 hand-written cases) | `python benchmarks/run.py` | `code_scan`: **100%** detection, **7.1%** false-alarm rate |
| CWE Top 25 & AI-Web audit | `python benchmarks/cwe_top25.py` | **19/25 (76.0%)** Top 25 (6 uncovered are C/C++ memory safety); **10/10 (100%)** AI-Web CWEs; **42** unique CWEs |
| Local pre-push hook latency | `python benchmarks/external.py --perf` | **274.1 ms** min / **275.9 ms** avg (target `<1,000 ms`) |

External dataset adapters in [benchmarks/external.py](benchmarks/external.py) support user-supplied copies of **OWASP Benchmark v1.2** (`--suite owasp`), **SATE IV Juliet** (`--suite juliet`), **FormAI** (`--suite formai`), and JSONL suites such as **MultiAIGCD**, **KodCode**, and **The Stack** (`--suite jsonl`). No external datasets are bundled and no unmeasured scores are claimed.

---

## Evidence Levels & Passive vs. Active Scans

Every finding carries an explicit evidence level:
- **Proven:** the scanner obtained something it should not have (exposed file, database rows, open redirect); runs only on ownership-verified sites.
- **Observed:** seen directly in HTTP headers, scripts, or bundles, but not actively exploited.
- **Suspected:** static pattern matches, dependency versions, and AI suggestions.

Anyone can run a **passive** scan (reads only what a normal page load returns). **Active** probes (rate limits, RLS probing, storage tests, CVE-2025-29927 probe) require a signed-in user who has proven site ownership (`OWNERSHIP_SECRET`). All active tests are logged in `AUDIT_LOG`, and private/internal targets are blocked by SSRF guards (set `ALLOW_PRIVATE_SCAN_TARGETS=1` for local testing against `backend/mock_vulnerable_target.py` only).

---

## Security & AI Configuration

- **Database schema:** new projects run [frontend/supabase_schema.sql](frontend/supabase_schema.sql); existing projects apply migrations under `frontend/supabase_migrations/`.
- **Live dashboard alerts:** CI posts findings using `VIBESECURITY_ALERT_URL` and `VIBESECURITY_ALERT_TOKEN` to `POST /api/v1/alerts/incident`, which broadcasts over each user's private Supabase Realtime WebSocket channel (browsers cannot spoof alerts).
- **AI Detection Engine:** scans do **not** self-train. Reviewed feedback requires `X-Admin-Token` (`AI_ADMIN_TOKEN`) on `POST /api/v1/ai/learn` and `/ai/retrain`; credentials are redacted before writing to `ai/data/` (gitignored).
- **Optional AI Review:** off by default, signed-in users only, sends redacted excerpts to Groq. Answers that do not quote a real line are discarded.
- **Optional Opengrep:** install v2.0.0 into `tools/opengrep/` (gitignored) or set `OPENGREP_PATH`. Do not add Semgrep/Opengrep registry rules (their licences prohibit hosted-service use).
- **Experimental Code Model:** fine-tuned on [CVEfixes](https://zenodo.org/records/13118970) (Bhandari, Naseer, Moonen; CC BY 4.0) using `microsoft/codebert-base`. Because it did not pass its held-out test threshold (66% pair ranking, 28% recall, 16.5% FPR vs 12% limit on 145 unseen fix pairs), it runs solely as an `info` hint (max 5/scan, zero effect on risk score) and can be disabled with `CODE_MODEL_ENABLED=0` or hosted on your own PC via [ai/training/RUN_MODEL_ON_YOUR_PC.md](ai/training/RUN_MODEL_ON_YOUR_PC.md).
- **Training scripts:** see `ai\training\HOW_TO_RUN.md` and `ai\training\train_v2.bat` (confirm base-model licence before commercial deployment).

---

## Disclaimer

Use Vibe Security only on applications and repositories you own or have explicit permission to test.
