# NightWatch — Hackathon Submission Checklist

**Deadline:** Wednesday, December 23, 2026 — 11:59 PM IST

## 1. Push Public GitHub Repo (`D:\agent`)
Re-authenticate `gh` first (keyring token needs refresh):
```powershell
gh auth refresh -h github.com
# Or: gh auth login
```
Then create the public repo and push:
```powershell
Set-Location 'D:\agent'
gh repo create nightwatch --public --source=. --remote=origin --push
```
Verify `runs/**/*.key`, `.env`, and `clones/` are NOT on GitHub (all excluded by `.gitignore`).

## 2. Connect SonarQube Cloud (Passing Quality Gate on `main`)
1. Sign in to https://sonarcloud.io with GitHub and import your public `nightwatch` repo.
2. Copy your **organization** and **projectKey** into `sonar-project.properties`.
3. Add `SONAR_TOKEN` as a repository secret in GitHub (`Settings -> Secrets and variables -> Actions`).
4. Commit & push `sonar-project.properties` to `main` and confirm `.github/workflows/sonar.yml` turns green on GitHub Actions and SonarQube Cloud.
5. Add your SonarQube Cloud project URL to `README.md`.

## 3. Finish Tirion Model Selection & Record Build Clip
```powershell
tirion auth login --setup   # Pick Google Gemini API (your key is already saved) -> select a model -> save
tirion --prompt "Reply with OK"
```
Record a short clip of Tirion reviewing/editing a file inside `D:\agent` for the **Built with Tirion** segment of your demo video.

## 4. Run 6.5+ Hour Autonomous Overnight Run & Pull-the-Plug Test
1. Plug in your laptop and set Windows **Sleep** & **Hibernate** to **Never**.
2. Copy `.env.example` to `.env`, set `TARGET_REPO_PATH` to your separate target repo (`nightwatch-demo-target`), plus `SONAR_TOKEN` and `SONAR_TARGET_PROJECT_KEY`.
3. Run the pull-the-plug test while recording:
   - Start `npm start -- run`, press `Ctrl+C` (or close terminal) after `SCAN_ALL` / during `REMEDIATE_WITH_TIRION`.
   - Show `npm start -- status`.
   - Resume with `npm start -- resume` (shows `[RECOVERY]` banner).
4. Let the full run execute unattended for **6.5+ hours**.
5. Before committing `runs/`, verify zero secrets leaked:
   ```powershell
   gitleaks detect --no-git --source 'D:\agent\runs'
   ```
6. Commit and push the sanitized `runs/<runId>/` folder.

## 5. Mandatory Final Submission Items
- [ ] Public GitHub repository URL (`README.md`, `LICENSE`, `runs/` with 6+ hours of logs)
- [ ] SonarQube Cloud project URL with passing Quality Gate on `main`
- [ ] Demo video (≤ 3 minutes — follow `docs/DEMO_SCRIPT.md`)
- [ ] Mandatory Tirion & Omega feedback form on the WeMakeDevs Night Shift page

## 6. Optional Bonus Entries
- **HomeView draw:** Star `https://github.com/future-agi/omega` before the deadline.
- **Keychron keyboard:** Share your project on **X** and **LinkedIn** before the deadline and add both post links to your submission.

### Draft X Post
> Built **NightWatch** for the #NightShift hackathon — an autonomous 5-agent AI DevSecOps crew running overnight on @FutureAGI_ Omega and fixing code with @SonarSource Tirion + SonarQube Cloud gating.
>
> Crash-safe checkpoints, secret redaction before any LLM call, isolated branches (never auto-merges), and an honest morning handover report.
>
> Repo: https://github.com/vishalmore-28/nightwatch
> Thanks @WeMakeDevs!

### Draft LinkedIn Post
> I built **NightWatch — Autonomous AI DevSecOps Crew** for the **WeMakeDevs Night Shift** hackathon.
>
> While developers are away, NightWatch coordinates 5 agents on **Future AGI Omega** to audit a repo with SonarQube Cloud, Semgrep, Gitleaks, and OSV-Scanner; redact secrets before any LLM call (`P0 / human-only`); delegate scoped fixes to **Sonar Tirion** on isolated Git branches; validate with tests + rescans + SonarQube Quality Gate (with 1 bounded retry); survive crashes via atomic checkpoints; and leave an honest morning report.
>
> GitHub: https://github.com/vishalmore-28/nightwatch
> SonarQube Cloud: https://sonarcloud.io/project/overview?id=vishalmore-28_nightwatch
> Demo: `<YOUR_DEMO_VIDEO_URL>`
>
> Built for the Night Shift challenge by **WeMakeDevs**, **Sonar**, and **Future AGI**.
