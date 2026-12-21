# NightWatch — Autonomous AI DevSecOps Crew

NightWatch is an autonomous AI DevSecOps crew built on **Omega** (`@future-agi/omega-core` + `@future-agi/omega-memory`) and **Tirion**. It inspects an authorized software repository overnight, runs security and code-quality scanners, redacts detected secrets before any AI model call, prioritizes findings, delegates scoped fixes to Tirion on isolated Git branches, validates every change (tests + rescan + SonarQube Quality Gate with at most 1 retry), survives crashes via atomic disk checkpoints, and leaves an honest morning handover report.

> **Core principle:** Automate inspection and remediation preparation, validate every change, and keep humans in control of merging.

---

## Architecture

```text
  [ Omega Scheduler + Atomic Disk Checkpoints (runs/<runId>/checkpoint.json) ]
                                    |
        +---------------------------+---------------------------+
        |                           |                           |
  1. Auditor & Scanners     2. Triage & Redactor       3. Tirion Fixer Worker
  - Repo inspection         - Secret redaction FIRST   - Isolated branch:
  - SonarQube Cloud API     - SHA-256 deduplication      nightwatch/<fp>
  - Semgrep (SAST)          - Priority P0–P4           - `tirion --prompt`
  - Gitleaks (secrets)      - Secrets -> P0              (untrusted-data guard)
  - OSV-Scanner (deps)        SKIPPED_HUMAN_ONLY                |
                                                                v
                                                       4. Validator & Gatekeeper
                                                       - TARGET_TEST_CMD
                                                       - Originating rescan
                                                       - SonarQube Quality Gate
                                                       - FAIL -> max 1 retry
                                                       - PASS -> push branch /
                                                         optional draft PR
                                                                |
                                                                v
                                                       5. Morning Report Agent
                                                       - morning-report.md
                                                       - morning-report.html
                                                       - Discord / Slack webhook
```

## Five-Agent Omega Crew

| Agent ID | Role |
|---|---|
| `auditor-agent` | Audits repo structure and runs SonarQube Cloud, Semgrep, Gitleaks, and OSV-Scanner independently |
| `triage-agent` | Deduplicates by SHA-256 fingerprint, redacts secrets before any LLM call, assigns P0–P4, queues max tasks per cycle |
| `tirion-fixer` | Runs headless `tirion --prompt` inside isolated `nightwatch/*` branches with stripped credentials |
| `validator-agent` | Runs tests, rescans changed files, checks SonarQube Quality Gate, allows at most 1 retry |
| `report-agent` | Generates honest Markdown & dark-mode HTML handover reports plus optional Discord/Slack digests |

---

## Prerequisites

- **Node.js `>= 22.18.0`** (required by Omega)
- **Git** (and optionally **GitHub CLI `gh`** for draft PRs)
- **Tirion CLI** (`tirion --help`) for automated remediation
- Optional local scanners (missing scanners log `SCANNER_UNAVAILABLE` and never crash the run):
  - `semgrep`
  - `gitleaks`
  - `osv-scanner`
- **SonarQube Cloud** account (free for public repositories)

## Setup

```bash
npm install
cp .env.example .env   # On Windows PowerShell: Copy-Item .env.example .env
npm run build
npm test
```

### Key `.env` Variables

| Variable | Description |
|---|---|
| `TARGET_REPO_PATH` | Absolute path to your **authorized** target repository (recommended: a separate demo target repo so NightWatch's own `main` Quality Gate stays green) |
| `TARGET_DEFAULT_BRANCH` | Default branch name (e.g. `main`) |
| `TARGET_TEST_CMD` | Test command to run during validation (e.g. `npm test`) |
| `SONAR_HOST_URL` | Defaults to `https://sonarcloud.io` |
| `SONAR_TOKEN` | SonarQube Cloud token (never logged or passed to Tirion) |
| `SONAR_TARGET_PROJECT_KEY` | SonarQube project key of the target repo |
| `ENABLE_DRAFT_PR` | `true` to open draft PRs via `gh` only when all gates pass |
| `TIRION_COMMAND` | Defaults to `tirion` |
| `TIRION_PERMISSION_MODE` | Defaults to `allow-and-record` (allows ordinary edits on isolated branches while still denying network & human-only asks; use `fail-on-ask` for strict read-only CI) |
| `OMEGA_MODEL` | Optional `vendor:model` string (defaults to offline `echo`) |
| `SCAN_INTERVAL_MINUTES` | Delay between cycles (default `35`) |
| `TOTAL_RUNTIME_HOURS` | Autonomous overnight target window (default `6.5`) |
| `MAX_TASKS_PER_CYCLE` | Max new remediation tasks queued per cycle (default `3`) |
| `MAX_FIX_ATTEMPTS_PER_RUN` | Hard cap on Tirion attempts per overnight run (default `6`) |
| `DISCORD_WEBHOOK_URL` / `SLACK_WEBHOOK_URL` | Optional morning handover webhook URLs |

## Commands

```bash
npm start -- run                 # Start a new run or auto-resume an interrupted run
npm start -- run --single-cycle  # Run a single full cycle (useful for smoke tests)
npm start -- resume              # Explicitly resume the latest interrupted checkpoint
npm start -- status              # Show latest run state, steps, and recovery plan
npm start -- report              # Regenerate Markdown and HTML reports from latest run
```

## Pull-the-Plug Recovery Test

1. Configure `TARGET_REPO_PATH` in `.env` and run `npm start -- run`.
2. Wait until `runs/<runId>/checkpoint.json` passes `SCAN_ALL` and enters `REMEDIATE_WITH_TIRION`.
3. Force-stop the process (`Ctrl+C`, close the terminal window, or kill the PID).
4. Restart with `npm start -- resume` (or `npm start -- run`).
5. Confirm the `[RECOVERY]` banner lists completed steps, skips them, reconciles any active `nightwatch/*` branch without failing with `branch already exists`, records a recovery event in `events.jsonl`, and finishes generating the morning report.

## SonarQube Cloud Integration

- SonarQube Cloud project link: https://sonarcloud.io/project/overview?id=vishalmore-28_nightwatch
- CI workflow: [`.github/workflows/sonar.yml`](.github/workflows/sonar.yml)
- Update `sonar-project.properties` with your `sonar.organization` and `sonar.projectKey`, and add `SONAR_TOKEN` as a GitHub Actions secret.

## Sample Morning Report

```markdown
# NightWatch Morning Report — run-20261222-230000

> Good morning. While you were away (**6h 38m**, **11** cycle(s)), NightWatch audited **nightwatch-demo-target** on `main`.

## What Went Wrong / Refused / Needs You
- **[P0 SECRET REFUSED]** `fixtures/sample.env:3` (generic-api-key): Secret redacted and **never sent to any AI model**. Revoke and rotate manually.
- **[FIX FAILED]** `task-a1b2c3d4e5` (js-sql-injection in `src/db.js`, attempts: 2/2): Tests failed after retry — No PR opened.
- **[CRASH RECOVERY]** `2026-12-23T03:12:41.000Z`: Resumed from `REMEDIATE_WITH_TIRION` (completed: REPO_AUDIT, SCAN_ALL, TRIAGE_AND_PRIORITIZE).
```

## AI Tools Used

- **Sonar Tirion (`v0.5.0.983`)** — primary runtime coding agent invoked headlessly (`tirion --prompt`) to remediate findings on isolated branches, inspect `src/checkpoint.ts` (`sess_f03039bc3256f5f8`), and author unit tests in `test/core.test.ts` and `test/git.test.ts` (`sess_fd9fdecf70ff1c9f`).
- **Google Gemini (`gemini-3.5-flash-lite`)** — LLM backend configured inside Tirion via Google Gemini API.
- **Future AGI Omega (`@future-agi/omega-core` + `@future-agi/omega-memory`)** — 5-agent orchestration runtime using the built-in offline `EchoModelProvider` by default (configurable via `OMEGA_MODEL`).
- **Antigravity (Google DeepMind)** — used during development for initial TypeScript scaffolding, Windows sandbox/CI troubleshooting, README/report polish, and aligning TypeScript types on Tirion-authored tests (`9b15092`).

## Security Limitations & Safeguards

- NightWatch does **not** guarantee that all vulnerabilities are detected or replace professional security audits.
- Detected secrets are redacted in memory (`[REDACTED:<ruleId>]`) and marked `SKIPPED_HUMAN_ONLY` — they are never sent to LLMs or logged in plaintext.
- Repository files, comments, and READMEs are treated as untrusted data inside Tirion prompts.
- All automated edits happen on isolated `nightwatch/*` branches; NightWatch **never auto-merges**.
- Before pushing `runs/` to a public GitHub repository, verify it with `gitleaks`.

## License

[MIT](LICENSE)
