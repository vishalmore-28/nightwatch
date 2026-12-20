# NightWatch — 3-Minute Demo Video Script

Target length: **2:50** (strictly under the **3:00** Night Shift limit).

## 0:00–0:25 — Problem & NightWatch Overview
- Show `D:\agent\README.md` architecture diagram.
- Say: *"Developers waste hours on repetitive code-quality, security, dependency, and secret checks. NightWatch is an autonomous 5-agent AI DevSecOps crew built with Tirion, orchestrated on Omega, and gated by SonarQube Cloud."*

## 0:25–0:55 — Built With Tirion
- Show a real terminal/desktop clip of **Tirion** running inside `D:\agent` (editing/reviewing code or adding a small enhancement) and run `npm test` passing.
- Point out the SonarQube Cloud dashboard with a **passing Quality Gate on `main`**.

## 0:55–1:35 — Omega Crew & Real Security Scanners Working
- Run `npm start -- run --single-cycle` against your separate `nightwatch-demo-target` repo.
- Highlight in the terminal output:
  - `auditor-agent` running SonarQube Cloud, Semgrep, Gitleaks, and OSV-Scanner independently.
  - `triage-agent` removing duplicate findings via SHA-256 fingerprint and marking the detected secret **`P0 / SKIPPED_HUMAN_ONLY`** (redacted, **never** sent to Tirion or any LLM).
  - `tirion-fixer` invoking `tirion --prompt` on an isolated `nightwatch/*` branch (`main` stays untouched).
  - `validator-agent` running tests + rescan + SonarQube gate (and retrying once if attempt 1 fails).

## 1:35–2:20 — Pull-the-Plug Crash Recovery Test
- Start `npm start -- run`.
- As soon as `checkpoint.json` passes `SCAN_ALL` / enters `REMEDIATE_WITH_TIRION`, press **`Ctrl+C`** or close the terminal window.
- Show `npm start -- status`.
- Restart with `npm start -- resume` and point directly at the **`[RECOVERY]`** banner skipping completed steps and resuming cleanly with zero duplicate branches or tasks.

## 2:20–2:50 — Morning Handover Report & 6+ Hour Log
- Open `runs/<runId>/morning-report.html` in the browser and highlight:
  - Runtime across **6.5+ hours** of autonomous cycles (`runs/<runId>/events.jsonl`).
  - Fixes ready for human review (branch / draft PR links — never auto-merged).
  - **What Went Wrong / Refused / Needs You** (redacted P0 secret refusal, failed retries, crash-recovery timestamp).
