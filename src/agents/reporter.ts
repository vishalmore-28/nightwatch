import fs from "node:fs";
import path from "node:path";
import type { NightWatchConfig } from "../config.js";
import { redactSecrets } from "../logger.js";
import { writeJsonAtomic } from "../checkpoint.js";
import type {
  Checkpoint,
  Finding,
  LogEvent,
  RemediationTask,
  ScannerExecutionSummary,
} from "../types.js";

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function sanitizeSafeUrl(rawUrl: string | undefined): string | null {
  if (!rawUrl) {
    return null;
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function formatDuration(startedAtIso: string, endedAtIso: string): string {
  const startMs = Date.parse(startedAtIso);
  const endMs = Date.parse(endedAtIso);
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) {
    return "<1m";
  }
  const totalMinutes = Math.floor((endMs - startMs) / 60_000);
  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  if (hours === 0) {
    return `${minutes}m`;
  }
  return `${hours}h ${minutes}m`;
}

function formatDurationMs(durationMs: number): string {
  if (!Number.isFinite(durationMs) || durationMs <= 0) {
    return "<0.1s";
  }
  if (durationMs < 1_000) {
    return `${Math.round(durationMs)}ms`;
  }
  return `${(durationMs / 1_000).toFixed(1)}s`;
}

function formatShortTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  const pad = (n: number): string => String(n).padStart(2, "0");
  return `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} UTC`;
}

function formatShortDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return `${date.toISOString().slice(0, 10)} ${formatShortTime(iso)}`;
}

function truncateText(text: string, maxChars: number): string {
  const compact = text.replaceAll(/\s+/g, " ").trim();
  if (compact.length <= maxChars) {
    return compact;
  }
  return `${compact.slice(0, maxChars - 1)}…`;
}

interface ReportStats {
  readonly secretFindings: readonly Finding[];
  readonly humanOnlyFindings: readonly Finding[];
  readonly deferredFindings: readonly Finding[];
  readonly passedTasks: readonly RemediationTask[];
  readonly failedTasks: readonly RemediationTask[];
  readonly unavailableScanners: readonly ScannerExecutionSummary[];
  readonly runtimeLabel: string;
  readonly passRate: number;
  readonly totalRetries: number;
}

function buildReportStats(checkpoint: Checkpoint): ReportStats {
  const secretFindings = checkpoint.findings.filter(
    (f) => f.source === "gitleaks" || f.category === "secret",
  );
  const humanOnlyFindings = checkpoint.findings.filter(
    (f) => f.status === "SKIPPED_HUMAN_ONLY",
  );
  const deferredFindings = checkpoint.findings.filter((f) => f.status === "DEFERRED");
  const passedTasks = checkpoint.tasks.filter((t) => t.status === "PASSED_READY_FOR_REVIEW");
  const failedTasks = checkpoint.tasks.filter((t) => t.status === "FAILED_NEEDS_HUMAN");
  const unavailableScanners = checkpoint.scannerSummaries.filter(
    (s) => s.status === "UNAVAILABLE" || s.status === "FAILED",
  );
  const endIso = checkpoint.completedAt ?? checkpoint.updatedAt;
  const runtimeLabel = formatDuration(checkpoint.startedAt, endIso);
  const resolvedTotal = passedTasks.length + failedTasks.length;
  const passRate = resolvedTotal > 0 ? Math.round((passedTasks.length / resolvedTotal) * 100) : 0;
  const totalRetries = checkpoint.tasks.reduce(
    (sum, task) => sum + Math.max(0, task.attempts - 1),
    0,
  );

  return {
    secretFindings,
    humanOnlyFindings,
    deferredFindings,
    passedTasks,
    failedTasks,
    unavailableScanners,
    runtimeLabel,
    passRate,
    totalRetries,
  };
}

function statusTone(value: string): string {
  const upper = value.toUpperCase();
  if (upper === "PASSED" || upper === "OK" || upper === "COMPLETED") {
    return "ok";
  }
  if (upper === "FAILED" || upper === "ERROR") {
    return "fail";
  }
  if (upper === "WARN" || upper === "UNAVAILABLE" || upper === "INTERRUPTED") {
    return "warn";
  }
  return "neutral";
}

function severityTone(severity: string): string {
  switch (severity.toLowerCase()) {
    case "critical":
    case "high":
      return "fail";
    case "medium":
      return "warn";
    case "low":
      return "info";
    default:
      return "neutral";
  }
}

export function generateMorningReportMarkdown(
  checkpoint: Checkpoint,
  events: readonly LogEvent[],
  knownSecrets: readonly string[] = [],
): string {
  const stats = buildReportStats(checkpoint);
  const safe = (text: string): string => redactSecrets(text, knownSecrets);
  const lines: string[] = [
    `# NightWatch Morning Report — ${safe(checkpoint.runId)}`,
    "",
    `> Good morning. While you were away (**${stats.runtimeLabel}**, **${checkpoint.cycleNumber}** cycle(s)), NightWatch audited **${safe(checkpoint.audit?.repoName ?? checkpoint.targetRepo)}** on \`${safe(checkpoint.targetBranch)}\`.`,
    "",
    "## Scorecard",
    "",
    "| Metric | Value |",
    "|---|---|",
    `| Status | \`${checkpoint.status}\` |`,
    `| Total Runtime | ${stats.runtimeLabel} |`,
    `| Cycles Completed | ${checkpoint.cycleHistory.length} |`,
    `| SonarQube Quality Gate | \`${checkpoint.qualityGate}\` |`,
    `| Total Findings (deduped) | ${checkpoint.findings.length} |`,
    `| Fixes Ready for Review | ${stats.passedTasks.length} (${stats.passRate}% pass rate) |`,
    `| Failed Fixes (Needs Human) | ${stats.failedTasks.length} |`,
    `| Retries Executed | ${stats.totalRetries} |`,
    `| Human-Only / Secrets (P0) | ${stats.humanOnlyFindings.length} |`,
    `| Deferred Findings | ${stats.deferredFindings.length} |`,
    `| Crash Recoveries | ${checkpoint.recoveryEvents.length} |`,
    `| Log Events Recorded | ${events.length} |`,
    "",
  ];

  lines.push("## Fixes Ready for Human Review", "");
  if (stats.passedTasks.length === 0) {
    lines.push("No automated branches passed all gates during this run.", "");
  } else {
    lines.push("| Task | Finding | Branch | Attempts | Tests | Rescan | Sonar Gate | PR |");
    lines.push("|---|---|---|---|---|---|---|---|");
    for (const task of stats.passedTasks) {
      const latest = task.validationHistory[task.validationHistory.length - 1];
      const safePr = sanitizeSafeUrl(task.prUrl);
      const prCell = safePr ? `[Draft PR](${safePr})` : "Branch only";
      lines.push(
        `| \`${safe(task.id)}\` | ${safe(task.source)}: \`${safe(task.ruleId)}\` (${safe(task.filePath)}) | \`${safe(task.branchName)}\` | ${task.attempts}/${task.maxAttempts} | \`${latest?.testStatus ?? "SKIPPED"}\` | \`${latest?.rescanStatus ?? "SKIPPED"}\` | \`${latest?.sonarGateStatus ?? "UNAVAILABLE"}\` | ${prCell} |`,
      );
    }
    lines.push("");
  }

  lines.push("## What Went Wrong / Refused / Needs You", "");
  const issueItems: string[] = [];

  for (const secret of stats.secretFindings) {
    issueItems.push(
      `- **[P0 SECRET REFUSED]** \`${safe(secret.filePath)}:${secret.lineNumber}\` (${safe(secret.ruleId)}): Secret redacted and **never sent to any AI model**. Revoke and rotate manually.`,
    );
  }
  for (const task of stats.failedTasks) {
    issueItems.push(
      `- **[FIX FAILED]** \`${safe(task.id)}\` (${safe(task.ruleId)} in \`${safe(task.filePath)}\`, attempts: ${task.attempts}/${task.maxAttempts}): ${safe(task.lastFailureSummary ?? "Validation did not pass.")} — No PR opened.`,
    );
  }
  for (const scanner of stats.unavailableScanners) {
    issueItems.push(
      `- **[SCANNER ${scanner.status}]** \`${scanner.source}\`: ${safe(scanner.message ?? "Scanner did not run.")}`,
    );
  }
  for (const rec of checkpoint.recoveryEvents) {
    issueItems.push(
      `- **[CRASH RECOVERY]** \`${rec.timestamp}\`: Resumed from \`${rec.resumedFromStep}\` (completed: ${rec.completedSteps.join(", ") || "none"}). ${safe(rec.note)}`,
    );
  }
  if (checkpoint.lastError) {
    issueItems.push(`- **[LAST ERROR]** ${safe(checkpoint.lastError)}`);
  }

  if (issueItems.length === 0) {
    lines.push("No failures, refusals, or crash recoveries were recorded in this run.", "");
  } else {
    lines.push(...issueItems, "");
  }

  if (checkpoint.cycleHistory.length > 0) {
    lines.push("## Autonomous Cycle History", "");
    lines.push("| Cycle | Window (UTC) | Duration | Findings | Passed | Failed | Gate |");
    lines.push("|---|---|---|---|---|---|---|");
    for (const cycle of checkpoint.cycleHistory) {
      lines.push(
        `| #${cycle.cycleNumber} | ${formatShortTime(cycle.startedAt)} → ${formatShortTime(cycle.completedAt)} | ${formatDuration(cycle.startedAt, cycle.completedAt)} | ${cycle.findingsTotal} | ${cycle.passedCount} | ${cycle.failedCount} | \`${cycle.qualityGate}\` |`,
      );
    }
    lines.push("");
  }

  lines.push(
    "## Next Steps",
    "",
    "1. Review and rotate any P0 secret findings first.",
    "2. Inspect each `nightwatch/*` branch or draft PR manually — NightWatch never auto-merges.",
    "3. Triage failed or deferred findings listed above.",
    "4. Confirm the repository's SonarQube Quality Gate remains green after merging.",
    "",
    "---",
    `_Generated by NightWatch at ${new Date().toISOString()} | Checkpoint step: \`${checkpoint.currentStep}\`_`,
    "",
  );

  return lines.join("\n");
}

function renderSvgDonut(checkpoint: Checkpoint, stats: ReportStats): string {
  const passed = stats.passedTasks.length;
  const failed = stats.failedTasks.length;
  const humanOnly = stats.humanOnlyFindings.length;
  const deferred = stats.deferredFindings.length;
  const total = Math.max(1, passed + failed + humanOnly + deferred);
  const circumference = 2 * Math.PI * 52;

  const segments: Array<{ label: string; count: number; color: string }> = [
    { label: "Ready for Review", count: passed, color: "#34d399" },
    { label: "Failed / Needs Human", count: failed, color: "#f87171" },
    { label: "Human-Only / Secrets", count: humanOnly, color: "#fbbf24" },
    { label: "Deferred", count: deferred, color: "#60a5fa" },
  ];

  let offset = 0;
  const circles = segments
    .filter((seg) => seg.count > 0)
    .map((seg) => {
      const length = (seg.count / total) * circumference;
      const circle = `<circle cx="70" cy="70" r="52" fill="none" stroke="${seg.color}" stroke-width="14" stroke-dasharray="${length.toFixed(2)} ${circumference.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" stroke-linecap="butt" />`;
      offset += length;
      return circle;
    })
    .join("");

  const legend = segments
    .map(
      (seg) =>
        `<div class="legend-item"><span class="dot" style="background:${seg.color}"></span><span>${escapeHtml(seg.label)}</span><strong>${seg.count}</strong></div>`,
    )
    .join("");

  const centerMain = checkpoint.findings.length === 0 ? "0" : `${passed}/${passed + failed || checkpoint.findings.length}`;
  const centerSub = checkpoint.findings.length === 0 ? "clean" : "verified";

  return `<div class="donut-wrap">
    <svg class="donut" viewBox="0 0 140 140" width="144" height="144" role="img" aria-label="Remediation outcome chart">
      <circle cx="70" cy="70" r="52" fill="none" stroke="#1f293b" stroke-width="14" />
      <g transform="rotate(-90 70 70)">${circles}</g>
      <text x="70" y="66" text-anchor="middle" class="donut-num">${escapeHtml(centerMain)}</text>
      <text x="70" y="84" text-anchor="middle" class="donut-sub">${escapeHtml(centerSub)}</text>
    </svg>
    <div class="legend">${legend}</div>
  </div>`;
}

function renderScannerMatrix(checkpoint: Checkpoint, knownSecrets: readonly string[]): string {
  if (checkpoint.scannerSummaries.length === 0) {
    return `<p class="muted">No scanner execution summaries recorded.</p>`;
  }
  const maxDuration = Math.max(
    1,
    ...checkpoint.scannerSummaries.map((scanner) => scanner.durationMs),
  );
  const rows = checkpoint.scannerSummaries
    .map((scanner) => {
      const pct = Math.max(4, Math.round((scanner.durationMs / maxDuration) * 100));
      const tone = statusTone(scanner.status);
      const note = scanner.message
        ? `<div class="muted small">${escapeHtml(redactSecrets(truncateText(scanner.message, 120), knownSecrets))}</div>`
        : "";
      return `<div class="scanner-row">
        <div class="scanner-head">
          <div class="scanner-name"><strong>${escapeHtml(scanner.source.toUpperCase())}</strong><span class="pill ${tone}">${escapeHtml(scanner.status)}</span></div>
          <div class="scanner-meta"><span>${scanner.findingsCount} finding(s)</span> · <span>${formatDurationMs(scanner.durationMs)}</span></div>
        </div>
        <div class="bar-track"><div class="bar-fill ${tone}" style="width:${pct}%"></div></div>
        ${note}
      </div>`;
    })
    .join("");
  return `<div class="scanner-list">${rows}</div>`;
}

function renderCycleTimeline(checkpoint: Checkpoint): string {
  if (checkpoint.cycleHistory.length === 0) {
    return `<p class="muted">Cycle history will appear after the first completed cycle.</p>`;
  }
  const items = checkpoint.cycleHistory
    .map((cycle) => {
      const note =
        cycle.cycleNumber === 1
          ? "Audit · Scan · Fix · Validate"
          : "Monitoring · Dedupe check";
      const total = Math.max(1, cycle.findingsTotal);
      const passedPct = Math.round((cycle.passedCount / total) * 100);
      const failedPct = Math.round((cycle.failedCount / total) * 100);
      return `<div class="cycle-card">
        <div class="cycle-top">
          <span class="cycle-num">Cycle #${cycle.cycleNumber}</span>
          <span class="muted small">${escapeHtml(formatShortTime(cycle.startedAt))}</span>
        </div>
        <div class="cycle-role">${escapeHtml(note)}</div>
        <div class="stacked-bar" aria-label="Cycle ${cycle.cycleNumber} results">
          <span class="seg-ok" style="width:${passedPct}%"></span>
          <span class="seg-fail" style="width:${failedPct}%"></span>
        </div>
        <div class="cycle-foot">
          <span class="txt-ok">${cycle.passedCount} pass</span>
          <span class="txt-fail">${cycle.failedCount} fail</span>
          <span class="muted">${cycle.findingsTotal} total</span>
        </div>
      </div>`;
    })
    .join("");
  return `<div class="cycle-grid">${items}</div>`;
}

function renderValidationSteps(task: RemediationTask, knownSecrets: readonly string[]): string {
  if (task.validationHistory.length === 0) {
    return "";
  }
  const steps = task.validationHistory
    .map((entry) => {
      const tone = entry.overallPassed ? "ok" : "fail";
      const detail = entry.overallPassed
        ? "All applicable gates passed."
        : redactSecrets(truncateText(entry.failureSummary || "Validation failed.", 180), knownSecrets);
      return `<div class="attempt-item ${tone}">
        <span class="attempt-label">Attempt ${entry.attempt}</span>
        <span class="pill ${tone}">${entry.overallPassed ? "PASSED" : "FAILED"}</span>
        <span class="attempt-detail">${escapeHtml(detail)}</span>
      </div>`;
    })
    .join("");
  return `<div class="attempts">${steps}</div>`;
}

function renderSafeInlineCode(text: string, knownSecrets: readonly string[]): string {
  const escaped = escapeHtml(redactSecrets(text, knownSecrets));
  return escaped.replaceAll(/`([^`]{1,80})`/g, "<code>$1</code>");
}

function renderHtmlFixesCards(checkpoint: Checkpoint, knownSecrets: readonly string[]): string {
  const passedTasks = checkpoint.tasks.filter((t) => t.status === "PASSED_READY_FOR_REVIEW");
  if (passedTasks.length === 0) {
    return `<p class="muted">No automated branches passed all gates during this run.</p>`;
  }

  const safe = (text: string): string => escapeHtml(redactSecrets(text, knownSecrets));
  const cards = passedTasks
    .map((task) => {
      const latest = task.validationHistory[task.validationHistory.length - 1];
      const safePr = sanitizeSafeUrl(task.prUrl);
      const prHtml = safePr
        ? `<a class="btn-link" href="${escapeHtml(safePr)}" rel="noopener noreferrer">Open Draft PR</a>`
        : `<code class="cmd-chip">git diff ${escapeHtml(redactSecrets(checkpoint.targetBranch, knownSecrets))}..${safe(task.branchName)}</code>`;
      const summary = task.lastChangeSummary
        ? `<p class="fix-summary">${renderSafeInlineCode(truncateText(task.lastChangeSummary, 220), knownSecrets)}</p>`
        : "";
      return `<article class="fix-card">
        <div class="fix-header">
          <div>
            <div class="fix-eyebrow">
              <span class="pill ${severityTone(task.severity)}">${escapeHtml(task.priority)} · ${escapeHtml(task.severity.toUpperCase())}</span>
              <span class="pill neutral">${escapeHtml(task.source)}</span>
              <span class="pill ok">READY FOR REVIEW</span>
            </div>
            <h3>${safe(task.ruleId)}</h3>
            <p class="muted small">Task <code>${safe(task.id)}</code> · File <code>${safe(task.filePath)}:${task.lineNumber}</code> · Branch <code>${safe(task.branchName)}</code></p>
          </div>
          <div class="fix-action">${prHtml}</div>
        </div>
        ${summary}
        <div class="gate-strip">
          <span class="pill ${statusTone(latest?.testStatus ?? "SKIPPED")}">Tests: ${escapeHtml(latest?.testStatus ?? "SKIPPED")}</span>
          <span class="pill ${statusTone(latest?.rescanStatus ?? "SKIPPED")}">Rescan: ${escapeHtml(latest?.rescanStatus ?? "SKIPPED")}</span>
          <span class="pill ${statusTone(latest?.sonarGateStatus ?? "UNAVAILABLE")}">Sonar Gate: ${escapeHtml(latest?.sonarGateStatus ?? "UNAVAILABLE")}</span>
          <span class="pill neutral">${task.attempts}/${task.maxAttempts} attempt(s)</span>
        </div>
        ${renderValidationSteps(task, knownSecrets)}
      </article>`;
    })
    .join("");

  return `<div class="fix-list">${cards}</div>`;
}

function renderFindingsInventory(checkpoint: Checkpoint, knownSecrets: readonly string[]): string {
  if (checkpoint.findings.length === 0) {
    return `<p class="muted">Zero findings detected across all executed scanners.</p>`;
  }
  const safe = (text: string): string => escapeHtml(redactSecrets(text, knownSecrets));
  const rows = checkpoint.findings
    .map((finding) => `<tr>
      <td class="nowrap"><span class="pill ${severityTone(finding.severity)}">${escapeHtml(finding.priority)}</span></td>
      <td class="nowrap"><span class="pill ${severityTone(finding.severity)}">${escapeHtml(finding.severity.toUpperCase())}</span></td>
      <td class="nowrap"><code class="nowrap">${escapeHtml(finding.source)}</code></td>
      <td><strong>${renderSafeInlineCode(truncateText(finding.title, 96), knownSecrets)}</strong><div class="muted small"><code>${safe(finding.ruleId)}</code></div></td>
      <td class="nowrap"><code class="nowrap">${safe(finding.filePath)}:${finding.lineNumber}</code></td>
      <td class="nowrap"><span class="pill ${statusTone(finding.status === "FIXED_READY_FOR_REVIEW" ? "PASSED" : finding.status === "FAILED_NEEDS_HUMAN" ? "FAILED" : "WARN")}">${escapeHtml(finding.status)}</span></td>
    </tr>`)
    .join("");

  return `<div class="table-wrap"><table>
    <thead><tr><th>Priority</th><th>Severity</th><th>Source</th><th>Finding</th><th>Location</th><th>Status</th></tr></thead>
    <tbody>${rows}</tbody>
  </table></div>`;
}

function renderHtmlIssuesList(checkpoint: Checkpoint, knownSecrets: readonly string[]): string {
  const stats = buildReportStats(checkpoint);
  const safe = (text: string): string => escapeHtml(redactSecrets(text, knownSecrets));
  const items: string[] = [];

  for (const secret of stats.secretFindings) {
    items.push(
      `<li class="issue p0">
        <div class="issue-title"><span class="pill fail">P0 SECRET REFUSED</span> <code>${safe(secret.filePath)}:${secret.lineNumber}</code> (${safe(secret.ruleId)})</div>
        <p>Credential value was redacted in memory and <strong>never sent to any AI model</strong>. Revoke and rotate manually in the provider dashboard.</p>
      </li>`,
    );
  }
  for (const task of stats.failedTasks) {
    items.push(
      `<li class="issue fail">
        <div class="issue-title"><span class="pill fail">FIX FAILED</span> <code>${safe(task.id)}</code> · ${safe(task.ruleId)} (${task.attempts}/${task.maxAttempts} attempts)</div>
        <p>${safe(truncateText(task.lastFailureSummary ?? "Validation failed.", 260))} — Incomplete edits isolated on <code>${safe(task.branchName)}</code>; <strong>no PR opened</strong>.</p>
        ${renderValidationSteps(task, knownSecrets)}
      </li>`,
    );
  }
  for (const scanner of stats.unavailableScanners) {
    items.push(
      `<li class="issue warn">
        <div class="issue-title"><span class="pill warn">SCANNER ${escapeHtml(scanner.status)}</span> <code>${escapeHtml(scanner.source)}</code></div>
        <p>${safe(scanner.message ?? "Scanner did not run.")}</p>
      </li>`,
    );
  }
  for (const rec of checkpoint.recoveryEvents) {
    items.push(
      `<li class="issue info">
        <div class="issue-title"><span class="pill info">CRASH RECOVERY</span> <code>${escapeHtml(formatShortDateTime(rec.timestamp))}</code></div>
        <p>Resumed cleanly from <code>${escapeHtml(rec.resumedFromStep)}</code> (completed: ${escapeHtml(rec.completedSteps.join(", ") || "none")}). ${safe(rec.note)}</p>
      </li>`,
    );
  }

  if (items.length === 0) {
    return `<p class="muted">No failures, secret refusals, unavailable scanners, or crash recoveries were recorded.</p>`;
  }
  return `<ul class="issues">${items.join("")}</ul>`;
}

function renderActivityFeed(events: readonly LogEvent[], knownSecrets: readonly string[]): string {
  const important = new Set([
    "RUN_STARTED",
    "REPO_AUDITED",
    "SCAN_COMPLETED",
    "SCANNER_UNAVAILABLE",
    "TRIAGE_COMPLETED",
    "TIRION_INVOKED",
    "VALIDATION_RETRY",
    "VALIDATION_PASSED",
    "VALIDATION_FAILED",
    "RECOVERY_RESUMED",
    "REPORT_GENERATED",
    "RUN_COMPLETED",
    "RUN_FAILED",
  ]);
  const selected = events.filter((event) => important.has(event.event)).slice(0, 18);
  if (selected.length === 0) {
    return `<p class="muted">No milestone log events recorded.</p>`;
  }
  const rows = selected
    .map((event) => {
      const tone = event.level === "ERROR" ? "fail" : event.level === "WARN" ? "warn" : "ok";
      return `<div class="feed-item">
        <span class="feed-time">${escapeHtml(formatShortTime(event.timestamp))}</span>
        <span class="feed-dot ${tone}"></span>
        <div class="feed-body">
          <span class="feed-agent">${escapeHtml(event.agent)}</span>
          <span class="feed-event">${escapeHtml(event.event)}</span>
          <div class="muted small">${escapeHtml(redactSecrets(truncateText(event.message, 150), knownSecrets))}</div>
        </div>
      </div>`;
    })
    .join("");
  return `<div class="feed">${rows}</div>`;
}

function buildReportStyles(): string {
  return `
    :root {
      color-scheme: dark;
      --bg: #070b14;
      --bg-glow: #0f172a;
      --card: rgba(17, 24, 39, 0.92);
      --card-solid: #111827;
      --surface: #0b1120;
      --border: #1f293b;
      --border-strong: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --ok: #34d399;
      --warn: #fbbf24;
      --fail: #f87171;
      --accent: #38bdf8;
      --accent-2: #818cf8;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: "Segoe UI", system-ui, -apple-system, Roboto, sans-serif;
      background:
        radial-gradient(900px 420px at 12% -6%, rgba(56, 189, 248, 0.14), transparent 60%),
        radial-gradient(760px 380px at 92% 0%, rgba(129, 140, 248, 0.12), transparent 60%),
        var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 28px 20px 48px;
    }
    .container { max-width: 1120px; margin: 0 auto; }
    .hero {
      background: linear-gradient(135deg, rgba(15, 23, 42, 0.96), rgba(17, 24, 39, 0.92));
      border: 1px solid var(--border-strong);
      border-radius: 18px;
      padding: 28px 30px;
      margin-bottom: 18px;
      display: grid;
      grid-template-columns: auto 1fr;
      gap: 20px;
      align-items: center;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.45);
    }
    .brand-mark {
      width: 64px; height: 64px; border-radius: 16px;
      display: grid; place-items: center;
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.2), rgba(129, 140, 248, 0.22));
      border: 1px solid rgba(56, 189, 248, 0.35);
    }
    .eyebrow {
      display: inline-flex; align-items: center; gap: 8px;
      font-size: 0.74rem; font-weight: 700; letter-spacing: 0.08em;
      text-transform: uppercase; color: var(--accent); margin-bottom: 6px;
    }
    .pulse { width: 8px; height: 8px; border-radius: 999px; background: var(--ok); display: inline-block; }
    h1 { margin: 0 0 8px; font-size: 1.75rem; letter-spacing: -0.02em; line-height: 1.2; }
    h2 { margin: 0 0 14px; font-size: 1.08rem; letter-spacing: 0.01em; color: #e2e8f0; display: flex; align-items: center; justify-content: space-between; break-after: avoid; }
    h3 { margin: 6px 0 4px; font-size: 1.02rem; word-break: break-word; }
    p { margin: 0; }
    .hero-sub { color: #cbd5e1; font-size: 0.96rem; max-width: 72ch; }
    .chip-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
    .chip { font-size: 0.78rem; padding: 4px 10px; border-radius: 999px; background: rgba(30, 41, 59, 0.85); border: 1px solid var(--border-strong); color: #cbd5e1; }
    .kpi-grid { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 12px; margin-bottom: 18px; }
    .kpi {
      background: var(--card); border: 1px solid var(--border); border-radius: 14px;
      padding: 15px 16px; position: relative; overflow: hidden; break-inside: avoid;
    }
    .kpi::before { content: ""; position: absolute; inset: 0 0 auto 0; height: 3px; background: var(--accent); }
    .kpi.ok::before { background: var(--ok); }
    .kpi.fail::before { background: var(--fail); }
    .kpi.warn::before { background: var(--warn); }
    .kpi.neutral::before { background: #64748b; }
    .kpi-label { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-weight: 600; }
    .kpi-val { font-size: 1.5rem; font-weight: 800; margin-top: 6px; letter-spacing: -0.02em; }
    .kpi-note { font-size: 0.76rem; color: var(--muted); margin-top: 3px; }
    .two-col { display: grid; grid-template-columns: 1fr 1.25fr; gap: 16px; margin-bottom: 18px; }
    section {
      background: var(--card); border: 1px solid var(--border); border-radius: 16px;
      padding: 20px 22px; margin-bottom: 18px; break-inside: avoid;
    }
    .two-col section { margin-bottom: 0; }
    .donut-wrap { display: flex; align-items: center; gap: 22px; flex-wrap: wrap; }
    .donut-num { font-size: 1.25rem; font-weight: 800; fill: #f8fafc; }
    .donut-sub { font-size: 0.7rem; fill: #94a3b8; text-transform: uppercase; letter-spacing: 0.08em; }
    .legend { display: grid; gap: 8px; flex: 1; min-width: 170px; }
    .legend-item { display: flex; align-items: center; gap: 8px; font-size: 0.85rem; color: #cbd5e1; }
    .legend-item strong { margin-left: auto; color: #f8fafc; }
    .dot { width: 10px; height: 10px; border-radius: 999px; flex: none; }
    .scanner-list { display: grid; gap: 12px; }
    .scanner-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 5px; }
    .scanner-name { display: inline-flex; align-items: center; gap: 8px; font-size: 0.86rem; }
    .scanner-meta { font-size: 0.78rem; color: var(--muted); }
    .bar-track { height: 7px; border-radius: 999px; background: #1e293b; overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 999px; background: var(--accent); }
    .bar-fill.ok { background: linear-gradient(90deg, #10b981, #34d399); }
    .bar-fill.warn { background: var(--warn); }
    .bar-fill.fail { background: var(--fail); }
    .cycle-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; }
    .cycle-card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 12px; break-inside: avoid; }
    .cycle-top { display: flex; justify-content: space-between; align-items: baseline; gap: 4px; }
    .cycle-num { font-weight: 700; font-size: 0.86rem; color: var(--accent); }
    .cycle-role { font-size: 0.74rem; color: #cbd5e1; margin: 6px 0 8px; }
    .stacked-bar { display: flex; height: 6px; border-radius: 999px; background: #1e293b; overflow: hidden; margin-bottom: 6px; }
    .seg-ok { background: var(--ok); }
    .seg-fail { background: var(--fail); }
    .cycle-foot { display: flex; justify-content: space-between; font-size: 0.72rem; }
    .txt-ok { color: var(--ok); font-weight: 600; }
    .txt-fail { color: var(--fail); font-weight: 600; }
    .fix-list { display: grid; gap: 12px; }
    .fix-card { background: var(--surface); border: 1px solid var(--border-strong); border-left: 4px solid var(--ok); border-radius: 12px; padding: 16px; break-inside: avoid; }
    .fix-header { display: flex; justify-content: space-between; gap: 16px; flex-wrap: wrap; align-items: flex-start; }
    .fix-eyebrow, .gate-strip { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
    .gate-strip { margin-top: 10px; }
    .fix-summary { margin-top: 10px; font-size: 0.86rem; color: #cbd5e1; }
    .btn-link { display: inline-block; padding: 6px 12px; border-radius: 8px; background: rgba(56, 189, 248, 0.16); border: 1px solid rgba(56, 189, 248, 0.45); color: #7dd3fc; text-decoration: none; font-size: 0.82rem; font-weight: 600; }
    .cmd-chip { background: #162032; border: 1px solid var(--border-strong); padding: 5px 9px; border-radius: 7px; font-size: 0.76rem; color: #93c5fd; word-break: break-all; }
    .attempts { margin-top: 10px; display: grid; gap: 6px; }
    .attempt-item { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; font-size: 0.8rem; padding: 7px 10px; border-radius: 8px; background: rgba(15, 23, 42, 0.8); border: 1px solid var(--border); }
    .attempt-label { font-weight: 700; color: #e2e8f0; }
    .attempt-detail { color: #cbd5e1; word-break: break-word; }
    .table-wrap { overflow-x: auto; }
    .nowrap { white-space: nowrap; word-break: normal; }
    table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.05em; }
    code { background: #172033; padding: 2px 6px; border-radius: 5px; font-size: 0.82em; color: #e2e8f0; word-break: break-word; }
    .pill { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px; font-size: 0.7rem; font-weight: 700; letter-spacing: 0.03em; background: #1e293b; color: #cbd5e1; }
    .pill.ok { background: rgba(52, 211, 153, 0.16); color: #6ee7b7; border: 1px solid rgba(52, 211, 153, 0.3); }
    .pill.fail { background: rgba(248, 113, 113, 0.16); color: #fca5a5; border: 1px solid rgba(248, 113, 113, 0.3); }
    .pill.warn { background: rgba(251, 191, 36, 0.16); color: #fcd34d; border: 1px solid rgba(251, 191, 36, 0.3); }
    .pill.info { background: rgba(56, 189, 248, 0.16); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.3); }
    .issues { list-style: none; padding: 0; margin: 0; display: grid; gap: 10px; }
    .issue { padding: 14px 16px; border-radius: 12px; border: 1px solid var(--border); border-left: 4px solid var(--border-strong); background: var(--surface); break-inside: avoid; }
    .issue.p0, .issue.fail { border-left-color: var(--fail); }
    .issue.warn { border-left-color: var(--warn); }
    .issue.info { border-left-color: var(--accent); }
    .issue-title { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 6px; font-weight: 600; font-size: 0.9rem; }
    .issue p { font-size: 0.86rem; color: #cbd5e1; }
    .feed { display: grid; gap: 8px; }
    .feed-item { display: grid; grid-template-columns: 78px 12px 1fr; gap: 10px; align-items: start; font-size: 0.82rem; padding-bottom: 8px; border-bottom: 1px dashed rgba(51, 65, 85, 0.6); break-inside: avoid; }
    .feed-item:last-child { border-bottom: 0; padding-bottom: 0; }
    .feed-time { color: var(--muted); font-variant-numeric: tabular-nums; font-size: 0.76rem; padding-top: 2px; }
    .feed-dot { width: 8px; height: 8px; border-radius: 999px; margin-top: 6px; background: var(--accent); }
    .feed-dot.ok { background: var(--ok); }
    .feed-dot.warn { background: var(--warn); }
    .feed-dot.fail { background: var(--fail); }
    .feed-agent { font-weight: 700; color: #e2e8f0; margin-right: 6px; }
    .feed-event { font-size: 0.74rem; color: var(--accent); font-weight: 600; }
    .steps { margin: 0; padding-left: 20px; display: grid; gap: 8px; font-size: 0.9rem; color: #cbd5e1; }
    .muted { color: var(--muted); }
    .small { font-size: 0.78rem; }
    footer { text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 18px; }
    @media (max-width: 960px) {
      .kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
      .two-col { grid-template-columns: 1fr; }
    }
    @media (max-width: 640px) {
      .hero { grid-template-columns: 1fr; }
    }
    @media (max-width: 560px) {
      .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    @media print {
      @page { margin: 12mm; }
      body { background: #070b14; padding: 0; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
      .hero, section, .fix-card, .issue, .cycle-card, .kpi { box-shadow: none; break-inside: avoid; }
    }
  `;
}

export function generateMorningReportHtml(
  checkpoint: Checkpoint,
  events: readonly LogEvent[],
  knownSecrets: readonly string[] = [],
): string {
  const stats = buildReportStats(checkpoint);
  const safeRepo = escapeHtml(redactSecrets(checkpoint.audit?.repoName ?? checkpoint.targetRepo, knownSecrets));
  const safeBranch = escapeHtml(redactSecrets(checkpoint.targetBranch, knownSecrets));
  const safeRunId = escapeHtml(redactSecrets(checkpoint.runId, knownSecrets));
  const safeLang = escapeHtml(checkpoint.audit?.primaryLanguage ?? "Unknown");
  const safeCommit = escapeHtml(checkpoint.audit?.currentCommit ?? "unknown");
  const cycleCount = checkpoint.cycleHistory.length || checkpoint.cycleNumber;
  const gateTone = statusTone(checkpoint.qualityGate);
  const secretTone = stats.secretFindings.length > 0 ? "fail" : "ok";
  const failedTone = stats.failedTasks.length > 0 ? "warn" : "ok";
  const heroLine =
    stats.passedTasks.length > 0
      ? `While you were away for <strong>${escapeHtml(stats.runtimeLabel)}</strong> across <strong>${cycleCount} cycle(s)</strong>, NightWatch verified <strong>${stats.passedTasks.length} fix branch(es)</strong> ready for your review and honestly flagged <strong>${stats.failedTasks.length} item(s)</strong> needing human attention.`
      : `While you were away for <strong>${escapeHtml(stats.runtimeLabel)}</strong> across <strong>${cycleCount} cycle(s)</strong>, NightWatch audited <strong>${safeRepo}</strong> and recorded <strong>${checkpoint.findings.length}</strong> finding(s) with full audit evidence.`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>NightWatch Morning Report — ${safeRunId}</title>
  <style>${buildReportStyles()}</style>
</head>
<body>
  <div class="container">
    <header class="hero">
      <div class="brand-mark" aria-hidden="true">
        <svg viewBox="0 0 36 36" width="34" height="34" fill="none">
          <path d="M18 3L30 8v9c0 7.5-5.1 13.7-12 16-6.9-2.3-12-8.5-12-16V8L18 3z" stroke="#38bdf8" stroke-width="2.2" fill="rgba(56,189,248,0.12)" />
          <path d="M21 12.2a6.5 6.5 0 1 0 3.2 10.1A5.2 5.2 0 1 1 21 12.2z" fill="#fbbf24" />
        </svg>
      </div>
      <div>
        <div class="eyebrow"><span class="pulse"></span> Morning Handover · ${escapeHtml(checkpoint.status)}</div>
        <h1>Good morning. NightWatch kept watch.</h1>
        <p class="hero-sub">${heroLine}</p>
        <div class="chip-row">
          <span class="chip">Run: <code>${safeRunId}</code></span>
          <span class="chip">Repo: <code>${safeRepo}</code> (<code>${safeBranch}</code>)</span>
          <span class="chip">Language: ${safeLang}</span>
          <span class="chip">Commit: <code>${safeCommit}</code></span>
          <span class="chip">Events: ${events.length}</span>
          <span class="chip">Human merge required</span>
        </div>
      </div>
    </header>

    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Runtime</div><div class="kpi-val">${escapeHtml(stats.runtimeLabel)}</div><div class="kpi-note">${cycleCount} cycle(s) completed</div></div>
      <div class="kpi ok"><div class="kpi-label">Ready for Review</div><div class="kpi-val">${stats.passedTasks.length}</div><div class="kpi-note">${stats.passRate}% fix pass rate</div></div>
      <div class="kpi ${failedTone}"><div class="kpi-label">Needs Human</div><div class="kpi-val">${stats.failedTasks.length}</div><div class="kpi-note">${stats.totalRetries} retry attempt(s)</div></div>
      <div class="kpi ${secretTone}"><div class="kpi-label">Secrets Refused</div><div class="kpi-val">${stats.secretFindings.length}</div><div class="kpi-note">P0 · never sent to AI</div></div>
      <div class="kpi neutral"><div class="kpi-label">Crash Recoveries</div><div class="kpi-val">${checkpoint.recoveryEvents.length}</div><div class="kpi-note">Atomic checkpoints</div></div>
      <div class="kpi ${gateTone}"><div class="kpi-label">Target Sonar Gate</div><div class="kpi-val">${escapeHtml(checkpoint.qualityGate)}</div><div class="kpi-note">${checkpoint.findings.length} deduped findings</div></div>
    </div>

    <div class="two-col">
      <section>
        <h2>Remediation Outcome <span class="pill neutral">${checkpoint.findings.length} total</span></h2>
        ${renderSvgDonut(checkpoint, stats)}
      </section>
      <section>
        <h2>Scanner Coverage &amp; Speed <span class="pill neutral">${checkpoint.scannerSummaries.length} scanners</span></h2>
        ${renderScannerMatrix(checkpoint, knownSecrets)}
      </section>
    </div>

    <section>
      <h2>Autonomous Shift Timeline <span class="muted small">${escapeHtml(formatShortDateTime(checkpoint.startedAt))} → ${escapeHtml(formatShortDateTime(checkpoint.completedAt ?? checkpoint.updatedAt))}</span></h2>
      ${renderCycleTimeline(checkpoint)}
    </section>

    <section>
      <h2>Fixes Ready for Human Review <span class="pill ok">${stats.passedTasks.length} verified branch(es)</span></h2>
      ${renderHtmlFixesCards(checkpoint, knownSecrets)}
    </section>

    <section>
      <h2>What Went Wrong / Refused / Needs You <span class="pill ${failedTone}">Honest handover</span></h2>
      ${renderHtmlIssuesList(checkpoint, knownSecrets)}
    </section>

    <section>
      <h2>Deduplicated Findings Inventory <span class="pill neutral">${checkpoint.findings.length} unique</span></h2>
      ${renderFindingsInventory(checkpoint, knownSecrets)}
    </section>

    <section>
      <h2>Shift Activity Feed <span class="muted small">Key milestones from ${events.length} sanitized events</span></h2>
      ${renderActivityFeed(events, knownSecrets)}
    </section>

    <section>
      <h2>Morning Action Checklist</h2>
      <ol class="steps">
        <li>Review and rotate any <strong>P0 secret findings</strong> immediately before touching code.</li>
        <li>Inspect every verified <code>nightwatch/*</code> branch diff manually — <strong>NightWatch never auto-merges</strong>.</li>
        <li>Triage any <strong>FAILED_NEEDS_HUMAN</strong> items listed above (their incomplete WIP edits stay isolated off <code>${safeBranch}</code>).</li>
        <li>Verify your SonarQube Cloud Quality Gate stays green after merging approved changes.</li>
      </ol>
    </section>

    <footer>Generated by NightWatch (Future AGI Omega + Sonar Tirion) · ${events.length} redacted JSONL events · All secrets stripped before AI calls · Human approval required before merge.</footer>
  </div>
</body>
</html>
`;
}

export function writeMorningReports(
  runsDir: string,
  checkpoint: Checkpoint,
  events: readonly LogEvent[],
  knownSecrets: readonly string[] = [],
): { markdownPath: string; htmlPath: string; markdown: string } {
  const runDir = path.join(runsDir, checkpoint.runId);
  fs.mkdirSync(runDir, { recursive: true });

  const markdown = generateMorningReportMarkdown(checkpoint, events, knownSecrets);
  const html = generateMorningReportHtml(checkpoint, events, knownSecrets);

  const markdownPath = path.join(runDir, "morning-report.md");
  const htmlPath = path.join(runDir, "morning-report.html");
  fs.writeFileSync(markdownPath, markdown, "utf8");
  fs.writeFileSync(htmlPath, html, "utf8");

  writeJsonAtomic(path.join(runDir, "findings.json"), checkpoint.findings);
  writeJsonAtomic(path.join(runDir, "tasks.json"), checkpoint.tasks);

  return { markdownPath, htmlPath, markdown };
}

export function buildShortDigest(checkpoint: Checkpoint, knownSecrets: readonly string[] = []): string {
  const stats = buildReportStats(checkpoint);
  const repo = redactSecrets(checkpoint.audit?.repoName ?? checkpoint.targetRepo, knownSecrets);
  return [
    `NightWatch Morning Handover (${checkpoint.runId})`,
    `Repo: ${repo} (${checkpoint.targetBranch}) | Runtime: ${stats.runtimeLabel}`,
    `Quality Gate: ${checkpoint.qualityGate} | Findings: ${checkpoint.findings.length}`,
    `Ready for review: ${stats.passedTasks.length} | Failed: ${stats.failedTasks.length} | P0 secrets refused: ${stats.secretFindings.length} | Recoveries: ${checkpoint.recoveryEvents.length}`,
  ].join("\n");
}

export async function postWebhookSummary(
  config: Pick<NightWatchConfig, "discordWebhookUrl" | "slackWebhookUrl" | "secretValues">,
  digestText: string,
  fetchFn: typeof fetch = fetch,
): Promise<Array<{ channel: "discord" | "slack"; ok: boolean; status?: number }>> {
  const results: Array<{ channel: "discord" | "slack"; ok: boolean; status?: number }> = [];
  const safeDigest = redactSecrets(digestText, config.secretValues);

  const targets: Array<{ channel: "discord" | "slack"; url: string; body: Record<string, string> }> = [];
  if (config.discordWebhookUrl) {
    targets.push({
      channel: "discord",
      url: config.discordWebhookUrl,
      body: { content: safeDigest.slice(0, 1_900) },
    });
  }
  if (config.slackWebhookUrl) {
    targets.push({
      channel: "slack",
      url: config.slackWebhookUrl,
      body: { text: safeDigest.slice(0, 2_900) },
    });
  }

  for (const target of targets) {
    const safeUrl = sanitizeSafeUrl(target.url);
    if (!safeUrl) {
      results.push({ channel: target.channel, ok: false });
      continue;
    }
    try {
      const response = await fetchFn(safeUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(target.body),
        signal: AbortSignal.timeout(15_000),
      });
      results.push({ channel: target.channel, ok: response.ok, status: response.status });
    } catch {
      results.push({ channel: target.channel, ok: false });
    }
  }

  return results;
}
