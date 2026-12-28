# Vibe Security 🛡️

[![Vibe Security Code Guard](https://github.com/Aryan544-byte/VibeSecurity/actions/workflows/security-scan.yml/badge.svg)](https://github.com/Aryan544-byte/VibeSecurity/actions/workflows/security-scan.yml)
[![Real-Time Shield](https://img.shields.io/badge/Vibe%20Security%20Shield-Active%20%26%20Armed-00D68F)](https://vibe-security.vercel.app/dashboard)

**Autonomous Security Validation & Dual-Layer Remediation Platform for AI-Generated Code**

Vibe Security scans web apps and repositories built with AI coding assistants (Cursor, GitHub Copilot, Lovable, Bolt.new, v0) for critical vulnerabilities — exposed API keys, disabled Row-Level Security (RLS), missing rate limiting, injection flaws, SSRF, and insecure headers.

### Verify a repair

1. Open the [interactive example](http://localhost:5173/audit?example=1) after starting the frontend. No login, payment, API or live target is required. Try hiding every email, then apply the owner-only policy. Run verification and compare the privacy and functionality results. An omitted requirement stays **Not rechecked**.
2. In Code Paste, expand a finding and prepare an editable AI repair request. It uses a recommendation template without automatically including source, URLs, evidence or credentials. Review your own additions before sharing. Use **Recheck corrected code** to submit the revised snippet. Repeating a URL or repository in the same panel compares consecutive reports for that target.
3. A missing warning means **No longer detected** only when coverage is comparable. It cannot establish that behavior is correct. For a real project, run application tests before and after the change, for example with `python -m pytest --junitxml=before.xml` and then `python -m pytest --junitxml=after.xml`.
4. In [Verify a release](http://localhost:5173/audit?requirements=1), select both XML reports. Describe each expected behavior and pair its security test with a different functional test. Use stable test names. A failing security test is marked **Resolved** only when both selected tests pass on the second run. Skipped or missing evidence prevents a passing verdict. This view evaluates your selected test results locally and cannot authenticate their origin or certify the whole application.
5. Export the release summary. The separate [sample PDF](frontend/public/sample-report.pdf) contains synthetic findings. Private PDF generation still requires a paid account.

### Data handling

- Use `python backend/cli.py . --offline --json` for local analysis without remote dependency checks, Opengrep or alert delivery. Reports may contain sensitive paths and snippets. Keep them private.
- The web UI sends submitted code or targets to the configured API. Public repository checks contact GitHub and dependency services. Optional external review sends redacted excerpts to Groq. Local testing of synthetic policies and JUnit comparisons requires no scan API.
- A block indicates a configured threshold failure. Review warnings, missing coverage and unavailable engines before release. A pass applies only to the selected checks.

---

## How It Works

### Dynamic URL Audit (Playwright + Active Proof)
1. Opens the target URL in headless **Chromium (Playwright)** and intercepts network requests.
2. Downloads compiled JS chunks and source maps, scanning against **50+ secret patterns** (Stripe `sk_live_`, OpenAI, Anthropic, AWS `AKIA`, SendGrid, Supabase service-role, GitHub, Groq, etc.).
3. Audits HTTP security headers (CORS wildcards, CSP, `X-Frame-Options`, `frame-ancestors`, HSTS, `X-Content-Type-Options`, COOP, Permissions-Policy, SRI).
4. For authorized tests, reports whether throttling was observed during the sample. Higher quotas or other controls may still apply.
5. Reports observed anonymous reads on verified sites. Readability alone does not establish RLS configuration or whether the data was intended to be public.
6. Checks for **CVE-2025-29927** (`x-middleware-subrequest` Next.js Middleware bypass), cloud storage exposure, and outdated packages.

### Static Code, Repo, Local Pre-Push & CI/CD Validation
- **Local pre-push hook** checks the outgoing committed snapshot and checks earlier incoming file versions for supported secret patterns, subject to exclusions and size limits.
- **Pure-Python AST Analyzer** (`backend/scanner/python_ast_checker.py`): zero-dependency in-memory stdlib `ast` checks and regex false-positive suppression for `.py` files.
- **Opengrep v2.0.0 Intrafile Taint Engine** (`backend/rules/security.yml`): 24 custom rules covering JS/TS and Python (`CWE-89`, `78`, `79`, `94`, `22`, `918`, `943`, `502`, `601`, `347`, `295`, `916`, LLM output sinks).
- **Schema, Rules, Env & Infra:** PostgreSQL RLS/schema SQL, Firebase `.rules`, `.env` names, GitHub Actions workflows, Dockerfiles, `docker-compose.yml`, `vercel.json`, `nginx.conf`, and `next.config.js`.
- **Dependency Auditing:** parses `package-lock.json`, `package.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `Cargo.lock`, and `go.mod`, querying [OSV.dev](https://osv.dev) and CISA KEV (use `--offline` for local checks only).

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
├── tests/                   # 280+ pytest unit & integration tests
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
# Backend tests (283 tests)
backend\venv\Scripts\python -m pytest tests -q

# Optional end-to-end test with the real local API and a temporary frontend build
# Install frontend dependencies and Playwright Chromium first. Allow two minutes.
backend\venv\Scripts\python tests\e2e_release.py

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

### 1. Local pre-push hook

```bash
python backend/cli.py --install-hook
```

Run the installer again to upgrade a previous VibeSecurity hook. The installer keeps unrelated hooks intact. Git supplies outgoing ref updates to `--pre-push --offline --fail-on high`. Files are read from committed Git objects, so uncommitted repairs cannot mask a failing commit. New branches can require a larger history check. Generated directories, project fixtures, engine sources in this repository and oversized files have coverage limits. Oversized eligible source and environment files stop the hook.

For CI, changed mode uses the push event range or the pull request merge base. Missing range information triggers a full eligible snapshot. A valid empty diff stays empty. JSON includes revision, selection, counts, skipped files and release decision. The required engine option stops CI when eligible code cannot be analyzed. Review the explicit exclusions in the repository workflow.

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
          require-opengrep: 'true'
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

### Optional model installation

For CPU-only environments, install the pinned CPU wheel first using a single trusted index. The normal model requirements use PyPI separately. The model is optional for the demo and the CLI.

```powershell
backend\venv\Scripts\python.exe -m pip install --index-url https://download.pytorch.org/whl/cpu torch==2.15.0+cpu
backend\venv\Scripts\python.exe -m pip install -r backend/requirements-model.txt
```

## Benchmarks & Coverage

| Check | Command | Latest Measured Result |
|---|---|---|
| Internal 28-case smoke suite | `python benchmarks/run.py` | Pasted-code configuration flagged 14/14 expected positives and 1/14 clean examples. Any high or critical finding counts in this test. |
| OWASP labeled Python fixtures | `python benchmarks/owasp_python.py` | Offline high/critical exact-CWE recall **33.19%**, precision **71.43%**, false-positive rate **7.71%** on 1,230 files |
| 2024 CWE inventory | `python benchmarks/cwe_top25.py` | 19/25 references, 10/10 team-selected web categories, 42 unique identifiers. Counts references only. |
| Local hook CLI entry point | `python benchmarks/external.py --perf` | Three runs on the two-file change ending at `0ec0d3a` averaged 575.2 ms on one Windows machine. Larger ranges can take longer. |

**Benchmark reproducibility.** Save the [pinned OWASP BenchmarkPython 0.1 ZIP](https://codeload.github.com/OWASP-Benchmark/BenchmarkPython/zip/f1291485808b66e20ddb6b01b10dc71b3df8c8ba) as `tools/owasp-python-f129148.zip`. The runner verifies the archive checksum and reads fixtures as text. It checks the labeled file and CWE at the high/critical threshold, without Opengrep, remote services or model review. See [counts by category](benchmarks/owasp_python_results.json). On these same fixtures, recall rose from 12.17% to 33.19% and precision rose from 47.83% to 71.43%. True positives increased from 55 to 150 and misses fell from 397 to 302. False positives stayed at 60 and true negatives at 718. We used this synthetic dataset during development, so the results need confirmation on a separate test set. The internal suite uses a different pipeline and scoring rule. Neither result establishes performance on AI-generated production apps. Use independent application tests and code review alongside these checks.

External dataset adapters in [benchmarks/external.py](benchmarks/external.py) support user-supplied copies of **OWASP Benchmark v1.2** (`--suite owasp`), **SATE IV Juliet** (`--suite juliet`), **FormAI** (`--suite formai`), and JSONL suites such as **MultiAIGCD**, **KodCode**, and **The Stack** (`--suite jsonl`). No external datasets are bundled and no unmeasured scores are claimed.

---

## Evidence Levels & Passive vs. Active Scans

Website findings distinguish three evidence levels.
- **Proven:** directly demonstrated behavior for the specific check.
- **Observed:** a direct observation such as a header, anonymous read or throttling sample. Its impact depends on the intended policy.
- **Suspected:** static pattern matches, dependency versions, and AI suggestions.

Anyone can run a **passive** scan (reads only what a normal page load returns). **Active** probes (rate limits, RLS probing, storage tests, CVE-2025-29927 probe) require a signed-in user who has proven site ownership (`OWNERSHIP_SECRET`). All active tests are logged in `AUDIT_LOG`, and private/internal targets are blocked by SSRF guards (set `ALLOW_PRIVATE_SCAN_TARGETS=1` for local testing against `backend/mock_vulnerable_target.py` only).

---

## Security & AI Configuration

- **Database schema:** new projects run [frontend/supabase_schema.sql](frontend/supabase_schema.sql); existing projects apply migrations under `frontend/supabase_migrations/`.
- **Live dashboard alerts:** CI posts findings using `VIBESECURITY_ALERT_URL` and `VIBESECURITY_ALERT_TOKEN` to `POST /api/v1/alerts/incident`, which broadcasts over each user's private Supabase Realtime WebSocket channel (browsers cannot spoof alerts).
- **AI Detection Engine:** scans do **not** self-train. Reviewed feedback requires `X-Admin-Token` (`AI_ADMIN_TOKEN`) on `POST /api/v1/ai/learn` and `/ai/retrain`; credentials are redacted before writing to `ai/data/` (gitignored).
- **Optional AI Review:** off by default, signed-in users only, sends redacted excerpts to Groq. Answers that do not quote a real line are discarded.
- **Render Linux x86-64** — Append ` && bash backend/install_opengrep.sh` to the existing build command, or ` && bash install_opengrep.sh` when the service root is `backend`. Keep the existing Python and Chromium installation steps. Leave `OPENGREP_PATH` unset for automatic discovery. The installer checks the pinned release digest before running the engine. After redeployment, verify that a guest Python code scan returns `deep_analysis` equal to `ok`. A successful health check alone does not verify the engine.
- **Optional Opengrep:** install v2.0.0 into `tools/opengrep/` (gitignored) or set `OPENGREP_PATH`. Do not add Semgrep/Opengrep registry rules (their licences prohibit hosted-service use).
- **Experimental Code Model:** fine-tuned on [CVEfixes](https://zenodo.org/records/13118970) (Bhandari, Naseer, Moonen; CC BY 4.0) using `microsoft/codebert-base`. Because it did not pass its held-out test threshold (66% pair ranking, 28% recall, 16.5% FPR vs 12% limit on 145 unseen fix pairs), it runs solely as an `info` hint (max 5/scan, zero effect on risk score) and can be disabled with `CODE_MODEL_ENABLED=0` or hosted on your own PC via [ai/training/RUN_MODEL_ON_YOUR_PC.md](ai/training/RUN_MODEL_ON_YOUR_PC.md).
- **Training scripts:** see `ai\training\HOW_TO_RUN.md` and `ai\training\train_v2.bat` (confirm base-model licence before commercial deployment).

---

## Disclaimer

Use Vibe Security only on applications and repositories you own or have explicit permission to test.
