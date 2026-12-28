# VibeSecurity CI/CD Integrations & Local Pre-Push Hook

All CI/CD templates invoke [`backend/cli.py`](../backend/cli.py) directly and export both JSON and SARIF 2.1.0 compliance artifacts.

## 1. Local Pre-Push Hook (100% Local, Offline)

```bash
python backend/cli.py --install-hook
```

The installed hook reads Git ref updates using `--pre-push --offline --fail-on high`. It inspects the outgoing snapshot and supported secret patterns in earlier incoming versions. Run the installer again to upgrade legacy VibeSecurity hooks. Use the full CI job for dependency and deeper engine checks.

Changed CI mode compares the event revisions, falling back to a full eligible snapshot when the range cannot be established. The JSON artifact records the range, coverage and decision. Use `--require-opengrep` when deeper analysis is mandatory. The reusable action exposes the same option through `require-opengrep`.

## 2. GitHub Actions

Uses [`action.yml`](../action.yml) at the repository root:

```yaml
name: AI Code Security Validator
on: [push, pull_request]
jobs:
  security-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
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
