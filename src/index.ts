import path from "node:path";
import { loadConfig } from "./config.js";
import {
  findLatestResumableRun,
  findLatestRun,
  formatRecoveryBanner,
  planResume,
} from "./checkpoint.js";
import { readLogEvents } from "./logger.js";
import { writeMorningReports } from "./agents/reporter.js";
import { runNightWatch } from "./scheduler.js";

function printUsage(): void {
  console.log(
    [
      "NightWatch v1.0 — Autonomous AI DevSecOps Crew (Omega + Tirion)",
      "",
      "Usage:",
      "  npm start -- run [--single-cycle]   Start a new run or auto-resume an interrupted run",
      "  npm start -- resume [--single-cycle] Explicitly resume the latest checkpointed run",
      "  npm start -- status                  Display status of the latest run and checkpoint",
      "  npm start -- report                  Regenerate Markdown & HTML morning report from latest run",
    ].join("\n"),
  );
}

function handleStatus(runsDir: string): void {
  const latest = findLatestRun(runsDir);
  if (!latest) {
    console.log("No NightWatch runs found yet.");
    return;
  }
  console.log(`Run ID:          ${latest.runId}`);
  console.log(`Target repo:     ${latest.targetRepo} (${latest.targetBranch})`);
  console.log(`Status:          ${latest.status}`);
  console.log(`Cycle:           ${latest.cycleNumber} (completed cycles: ${latest.cycleHistory.length})`);
  console.log(`Current step:    ${latest.currentStep}`);
  console.log(`Completed steps: ${latest.completedSteps.join(", ") || "none"}`);
  console.log(`Findings:        ${latest.findings.length}`);
  console.log(`Tasks:           ${latest.tasks.length}`);
  console.log(`Quality gate:    ${latest.qualityGate}`);
  console.log(`Recoveries:      ${latest.recoveryEvents.length}`);
  console.log(`Updated at:      ${latest.updatedAt}`);

  const resumable = findLatestResumableRun(runsDir);
  if (resumable) {
    console.log("");
    console.log(formatRecoveryBanner(planResume(resumable)));
  }
}

function handleReport(runsDir: string, secretValues: readonly string[]): void {
  const latest = findLatestRun(runsDir);
  if (!latest) {
    console.error("No NightWatch runs found to generate a report from.");
    process.exitCode = 1;
    return;
  }
  const logPath = path.join(runsDir, latest.runId, "events.jsonl");
  const events = readLogEvents(logPath);
  const { markdownPath, htmlPath } = writeMorningReports(runsDir, latest, events, secretValues);
  console.log(`Generated Markdown report: ${markdownPath}`);
  console.log(`Generated HTML report:     ${htmlPath}`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const command = args[0] ?? "help";
  const singleCycle = args.includes("--single-cycle");
  const config = loadConfig();

  switch (command) {
    case "run": {
      await runNightWatch(config, { singleCycle });
      return;
    }
    case "resume": {
      await runNightWatch(config, { resumeOnly: true, singleCycle });
      return;
    }
    case "status": {
      handleStatus(config.runsDir);
      return;
    }
    case "report": {
      handleReport(config.runsDir, config.secretValues);
      return;
    }
    default: {
      printUsage();
    }
  }
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`NightWatch error: ${message}`);
  process.exitCode = 1;
});
