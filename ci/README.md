# VibeSecurity CI/CD Integrations & Local Pre-Push Hook

All CI/CD templates invoke [`backend/cli.py`](../backend/cli.py) directly and export both JSON and SARIF 2.1.0 compliance artifacts.

## 1. Local Pre-Push Hook (100% Local, Offline)

```bash
python backend/cli.py --install-hook
```

Installs `.git/hooks/pre-push` running:

```sh
"<python>" "<repo>/backend/cli.py" . --changed-only --no-deps --no-opengrep --fail-on high
```

- Zero code leaves your machine and zero network requests are made.
- Scans all unpushed changed files (`@{u}...HEAD` with fallback to `HEAD~1..HEAD`).
- Runs pure in-memory Python AST semantic checking (`backend/scanner/python_ast_checker.py`) alongside rule and secret checks.

## 2. GitHub Actions

Uses [`action.yml`](../action.yml) at the repository root:

```yaml
name: AI Code Security Validator
on: [push, pull_request]
jobs:
  security-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: ./
        with:
          fail-on: 'high'
          scan-mode: 'changed'
          output: 'security-audit-report.json'
          sarif: 'vibesecurity.sarif'
```

## 3. GitLab CI

Include [`ci/gitlab-ci.yml`](./gitlab-ci.yml) in your `.gitlab-ci.yml`:

```yaml
include:
  - local: 'ci/gitlab-ci.yml'

variables:
  VIBESECURITY_FAIL_ON: "high"
  VIBESECURITY_SCAN_MODE: "changed"
```

## 4. Jenkins

Point your Pipeline job to [`ci/Jenkinsfile`](./Jenkinsfile) (or copy it into your repo root as `Jenkinsfile`). Artifacts (`vibesecurity-report.json` and `vibesecurity.sarif`) are archived automatically in `post { always }`.

## Architecture Notes

- **AST & Taint Analysis**: Full CI/repo scans keep **Opengrep v2.0.0** as the primary engine because it provides AST and intrafile taint tracking for **both** JavaScript/TypeScript and Python. Pure stdlib Python AST analysis (`backend/scanner/python_ast_checker.py`) complements it for sub-second offline hooks and environments without the Opengrep binary.
- **Live Telemetry Transport**: Dashboard alerts use **Supabase Realtime private broadcast channels** (WebSocket `wss://` transport under the hood) so alerts remain authenticated per user, unforgeable from browsers, and safe across stateless/multi-worker deployments.
