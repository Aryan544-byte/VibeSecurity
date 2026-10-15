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
vibeguard/
├── backend/                     # FastAPI scanner engine (Python 3.11)
│   ├── main.py                  # App entry point
│   ├── api/                     # Routes + Pydantic schemas
│   ├── scanner/                 # Core scanning modules
│   │   ├── bundle_fetcher.py    # Playwright: fetch URL + extract JS bundles
│   │   ├── secret_scanner.py    # API key regex scanner (30+ patterns)
│   │   ├── header_auditor.py    # HTTP security header checks
│   │   ├── endpoint_discovery.py # Extract API endpoints from JS bundles
│   │   ├── rate_prober.py       # Rate limit detection (20-request burst)
│   │   ├── supabase_rls_tester.py # Supabase anon RLS confirmation
│   │   └── url_scanner.py       # Orchestrator — runs all 7 steps
│   ├── models/                  # Data models + findings
│   └── utils/                   # Shared helpers
│
├── frontend/                    # Next.js 14 + Tailwind + shadcn/ui (Phase 4)
├── ai/                          # Ollama + fine-tuning workspace (Phase 3/9)
└── tests/                       # Test suite
```

## Quick Start

```bash
# Backend setup
cd backend
python -m venv venv
venv\Scripts\activate          # Windows
pip install -r requirements.txt
playwright install chromium
cp .env.example .env
uvicorn main:app --reload
```

## Tech Stack

| Layer | Tool | Purpose |
|-------|------|---------|
| **Backend** | Python 3.11 + FastAPI | Scanner engine, REST API |
| **Browser** | Playwright (Chromium) | Real headless browser, network interception |
| **AI — Analysis** | Qwen2.5 Coder 3B via Ollama | Code + SQL + security pattern analysis |
| **AI — Fixes** | Phi-3.5 Mini via Ollama | Fix generation + business impact writing |
| **Frontend** | Next.js 14 + Tailwind + shadcn/ui | Web UI (Phase 4) |
| **Auth** | Supabase Auth | Email + Google OAuth (Phase 5) |
| **Payments** | Stripe | Subscription management (Phase 6) |
| **Database** | Supabase | User accounts, scan history (Phase 5) |
| **Storage** | Cloudflare R2 | PDF report storage (Phase 6) |

## AI Architecture

Two small language models running locally via Ollama — **zero API cost per scan**:

| Model | Job | VRAM | Params |
|-------|-----|------|--------|
| Qwen2.5 Coder 3B | Code analysis, SQL, RLS, security patterns | ~2.0 GB | 3B |
| Phi-3.5 Mini | Fix generation + plain-English business impact | ~2.4 GB | 3.8B |

Models load **sequentially** (never simultaneously). Peak VRAM: ~2.5 GB.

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

jobs:
  security-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Aryan544-byte/VibeSecurity@main
        with:
          fail-on: 'high'
```
Any PR containing insecure AI code will be blocked with a red ❌ failure on GitHub!

---
*VibeSecurity Shield: Active & connected to real-time defense interception dashboard.*
