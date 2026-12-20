import fs from "node:fs";
import path from "node:path";
import type { NightWatchConfig } from "../config.js";
import { redactSecrets } from "../logger.js";
import { writeJsonAtomic } from "../checkpoint.js";
import type { Checkpoint, LogEvent } from "../types.js";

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

function buildReportStats(checkpoint: Checkpoint) {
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

  return {
    secretFindings,
    humanOnlyFindings,
    deferredFindings,
    passedTasks,
    failedTasks,
    unavailableScanners,
    runtimeLabel,
  };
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
    `| Fixes Ready for Review | ${stats.passedTasks.length} |`,
    `| Failed Fixes (Needs Human) | ${stats.failedTasks.length} |`,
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
    lines.push("| Task | Finding | Branch | Tests | Rescan | Sonar Gate | PR |");
    lines.push("|---|---|---|---|---|---|---|");
    for (const task of stats.passedTasks) {
      const latest = task.validationHistory[task.validationHistory.length - 1];
      const safePr = sanitizeSafeUrl(task.prUrl);
      const prCell = safePr ? `[Draft PR](${safePr})` : "Branch only";
      lines.push(
        `| \`${safe(task.id)}\` | ${safe(task.source)}: \`${safe(task.ruleId)}\` (${safe(task.filePath)}) | \`${safe(task.branchName)}\` | \`${latest?.testStatus ?? "SKIPPED"}\` | \`${latest?.rescanStatus ?? "SKIPPED"}\` | \`${latest?.sonarGateStatus ?? "UNAVAILABLE"}\` | ${prCell} |`,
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

function renderHtmlFixesTable(checkpoint: Checkpoint, knownSecrets: readonly string[]): string {
  const passedTasks = checkpoint.tasks.filter((t) => t.status === "PASSED_READY_FOR_REVIEW");
  if (passedTasks.length === 0) {
    return `<p class="muted">No automated branches passed all gates during this run.</p>`;
  }

  const rows = passedTasks
    .map((task) => {
      const latest = task.validationHistory[task.validationHistory.length - 1];
      const safePr = sanitizeSafeUrl(task.prUrl);
      const prHtml = safePr
        ? `<a href="${escapeHtml(safePr)}" rel="noopener noreferrer">Draft PR</a>`
        : "Branch only";
      return [
        "<tr>",
        `<td><code>${escapeHtml(redactSecrets(task.id, knownSecrets))}</code></td>`,
        `<td>${escapeHtml(task.source)}: <code>${escapeHtml(redactSecrets(task.ruleId, knownSecrets))}</code><br><span class="muted">${escapeHtml(redactSecrets(task.filePath, knownSecrets))}</span></td>`,
        `<td><code>${escapeHtml(redactSecrets(task.branchName, knownSecrets))}</code></td>`,
        `<td><span class="badge ok">${escapeHtml(latest?.testStatus ?? "SKIPPED")}</span></td>`,
        `<td><span class="badge ok">${escapeHtml(latest?.rescanStatus ?? "SKIPPED")}</span></td>`,
        `<td><span class="badge">${escapeHtml(latest?.sonarGateStatus ?? "UNAVAILABLE")}</span></td>`,
        `<td>${prHtml}</td>`,
        "</tr>",
      ].join("");
    })
    .join("\n");

  return [
    "<table>",
    "<thead><tr><th>Task</th><th>Finding</th><th>Branch</th><th>Tests</th><th>Rescan</th><th>Sonar</th><th>PR</th></tr></thead>",
    `<tbody>${rows}</tbody>`,
    "</table>",
  ].join("\n");
}

function renderHtmlIssuesList(checkpoint: Checkpoint, knownSecrets: readonly string[]): string {
  const stats = buildReportStats(checkpoint);
  const safe = (text: string): string => escapeHtml(redactSecrets(text, knownSecrets));
  const items: string[] = [];

  for (const secret of stats.secretFindings) {
    items.push(
      `<li class="issue p0"><strong>P0 SECRET REFUSED:</strong> <code>${safe(secret.filePath)}:${secret.lineNumber}</code> (${safe(secret.ruleId)}) — Redacted and never sent to any AI model. Rotate manually.</li>`,
    );
  }
  for (const task of stats.failedTasks) {
    items.push(
      `<li class="issue fail"><strong>FIX FAILED:</strong> <code>${safe(task.id)}</code> (${safe(task.ruleId)}, ${task.attempts}/${task.maxAttempts} attempts) — ${safe(task.lastFailureSummary ?? "Validation failed.")} No PR opened.</li>`,
    );
  }
  for (const scanner of stats.unavailableScanners) {
    items.push(
      `<li class="issue warn"><strong>SCANNER ${escapeHtml(scanner.status)}:</strong> <code>${escapeHtml(scanner.source)}</code> — ${safe(scanner.message ?? "Unavailable.")}</li>`,
    );
  }
  for (const rec of checkpoint.recoveryEvents) {
    items.push(
      `<li class="issue info"><strong>CRASH RECOVERY:</strong> <code>${escapeHtml(rec.timestamp)}</code> — Resumed from <code>${escapeHtml(rec.resumedFromStep)}</code>. ${safe(rec.note)}</li>`,
    );
  }

  if (items.length === 0) {
    return `<p class="muted">No failures, refusals, or crash recoveries recorded.</p>`;
  }
  return `<ul class="issues">${items.join("\n")}</ul>`;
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

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>NightWatch Morning Report — ${safeRunId}</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0e14;
      --card: #141923;
      --border: #252d3d;
      --text: #e6edf3;
      --muted: #8b949e;
      --ok: #2ea043;
      --warn: #d29922;
      --fail: #f85149;
      --accent: #58a6ff;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; padding: 32px 20px; }
    .container { max-width: 1020px; margin: 0 auto; }
    header { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 24px; margin-bottom: 20px; }
    h1 { margin: 0 0 8px; font-size: 1.6rem; }
    h2 { margin: 0 0 14px; font-size: 1.15rem; color: var(--accent); }
    .muted { color: var(--muted); font-size: 0.92rem; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 20px; }
    .stat { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
    .stat .label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
    .stat .value { font-size: 1.4rem; font-weight: 700; margin-top: 4px; }
    section { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 20px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; }
    code { background: #1e2636; padding: 2px 6px; border-radius: 4px; font-size: 0.85em; }
    a { color: var(--accent); text-decoration: none; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; background: #1e2636; }
    .badge.ok { background: rgba(46, 160, 67, 0.2); color: #56d364; }
    .issues { list-style: none; padding: 0; margin: 0; display: grid; gap: 10px; }
    .issue { padding: 10px 14px; border-radius: 8px; border-left: 4px solid var(--border); background: #10141d; }
    .issue.p0, .issue.fail { border-left-color: var(--fail); }
    .issue.warn { border-left-color: var(--warn); }
    .issue.info { border-left-color: var(--accent); }
    footer { text-align: center; color: var(--muted); font-size: 0.82rem; margin-top: 24px; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>NightWatch Morning Report</h1>
      <p class="muted">Run <code>${safeRunId}</code> · Repo <code>${safeRepo}</code> (<code>${safeBranch}</code>) · Runtime ${escapeHtml(stats.runtimeLabel)} · ${checkpoint.cycleNumber} cycle(s) · Status <code>${escapeHtml(checkpoint.status)}</code></p>
    </header>
    <div class="grid">
      <div class="stat"><div class="label">Quality Gate</div><div class="value">${escapeHtml(checkpoint.qualityGate)}</div></div>
      <div class="stat"><div class="label">Findings</div><div class="value">${checkpoint.findings.length}</div></div>
      <div class="stat"><div class="label">Ready for Review</div><div class="value">${stats.passedTasks.length}</div></div>
      <div class="stat"><div class="label">Failed / Needs Human</div><div class="value">${stats.failedTasks.length}</div></div>
      <div class="stat"><div class="label">Secrets Refused (P0)</div><div class="value">${stats.secretFindings.length}</div></div>
      <div class="stat"><div class="label">Crash Recoveries</div><div class="value">${checkpoint.recoveryEvents.length}</div></div>
    </div>
    <section>
      <h2>Fixes Ready for Human Review</h2>
      ${renderHtmlFixesTable(checkpoint, knownSecrets)}
    </section>
    <section>
      <h2>What Went Wrong / Refused / Needs You</h2>
      ${renderHtmlIssuesList(checkpoint, knownSecrets)}
    </section>
    <footer>Generated by NightWatch (Omega + Tirion) · ${events.length} sanitized log events · Human approval required before merging.</footer>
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

  // Save companion structured snapshots for quick inspection.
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
