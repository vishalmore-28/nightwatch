import path from "node:path";
import type { NightWatchConfig } from "./config.js";
import {
  createInitialCheckpoint,
  findLatestResumableRun,
  formatRecoveryBanner,
  markStepCompleted,
  planResume,
  recordRecovery,
  resetForNextCycle,
  saveCheckpointAtomic,
  upsertTask,
} from "./checkpoint.js";
import { readLogEvents, RunLogger } from "./logger.js";
import type { CommandExecutor } from "./scanners/semgrep.js";
import { auditRepository, runAllScanners } from "./agents/auditor.js";
import { createNightWatchCrew } from "./agents/crew.js";
import { buildShortDigest, postWebhookSummary, writeMorningReports } from "./agents/reporter.js";
import { triageAndPrioritize } from "./agents/triage.js";
import { executeRemediationWithRetry } from "./agents/validator.js";
import type { Checkpoint, CycleSummary, WorkflowStep } from "./types.js";

export interface RunWorkflowOptions {
  readonly resumeOnly?: boolean;
  readonly singleCycle?: boolean;
  readonly execFn?: CommandExecutor;
  readonly fetchFn?: typeof fetch;
}

function shouldRunStep(checkpoint: Checkpoint, step: WorkflowStep): boolean {
  return !checkpoint.completedSteps.includes(step);
}

async function sleepWithHeartbeat(
  durationMs: number,
  heartbeatMs: number,
  logger: RunLogger,
  cycleNumber: number,
  isStopping: () => boolean,
): Promise<void> {
  let remaining = durationMs;
  let elapsedSinceBeat = 0;
  const sliceMs = 1_000;

  while (remaining > 0 && !isStopping()) {
    const step = Math.min(sliceMs, remaining);
    await new Promise<void>((resolve) => setTimeout(resolve, step));
    remaining -= step;
    elapsedSinceBeat += step;

    if (elapsedSinceBeat >= heartbeatMs && remaining > 0) {
      elapsedSinceBeat = 0;
      logger.info(
        "scheduler",
        "HEARTBEAT",
        `Waiting for next cycle (${Math.ceil(remaining / 60_000)}m remaining).`,
        { cycleNumber },
      );
    }
  }
}

export async function runNightWatch(
  config: NightWatchConfig,
  options: RunWorkflowOptions = {},
): Promise<Checkpoint> {
  const existing = findLatestResumableRun(config.runsDir);
  if (options.resumeOnly && !existing) {
    throw new Error("No interrupted or running NightWatch checkpoint found to resume.");
  }

  let checkpoint: Checkpoint;
  if (existing) {
    const plan = planResume(existing);
    console.log(formatRecoveryBanner(plan));
    checkpoint = recordRecovery(existing, plan);
  } else {
    if (!config.targetRepoPath) {
      throw new Error(
        "TARGET_REPO_PATH is not configured. Set TARGET_REPO_PATH in .env before running NightWatch.",
      );
    }
    checkpoint = createInitialCheckpoint({
      targetRepo: config.targetRepoPath,
      targetBranch: config.targetDefaultBranch,
    });
  }

  const runDir = path.join(config.runsDir, checkpoint.runId);
  const logger = new RunLogger(config.runsDir, checkpoint.runId, {
    minLevel: config.logLevel,
    knownSecrets: config.secretValues,
  });

  const crew = createNightWatchCrew(config, runDir);
  saveCheckpointAtomic(config.runsDir, checkpoint);

  if (existing) {
    logger.info("scheduler", "RECOVERY_RESUMED", checkpoint.recoveryEvents.at(-1)?.note ?? "Resumed run.", {
      cycleNumber: checkpoint.cycleNumber,
      step: checkpoint.currentStep,
    });
  } else {
    logger.info(
      "scheduler",
      "RUN_STARTED",
      `Started NightWatch run ${checkpoint.runId} using Omega model "${crew.modelId}" (5 agents registered).`,
      { cycleNumber: checkpoint.cycleNumber, step: checkpoint.currentStep },
    );
  }

  let stopping = false;
  const onSignal = (signal: NodeJS.Signals): void => {
    if (stopping) {
      return;
    }
    stopping = true;
    checkpoint = { ...checkpoint, status: "INTERRUPTED" };
    saveCheckpointAtomic(config.runsDir, checkpoint);
    logger.warn(
      "scheduler",
      "SIGNAL_INTERRUPTED",
      `Received ${signal}; saved atomic checkpoint at ${checkpoint.currentStep}.`,
      { cycleNumber: checkpoint.cycleNumber, step: checkpoint.currentStep },
    );
  };

  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  const deadlineMs = Date.parse(checkpoint.startedAt) + config.totalRuntimeHours * 3_600_000;
  const intervalMs = config.scanIntervalMinutes * 60_000;
  const heartbeatMs = config.heartbeatIntervalSeconds * 1_000;

  try {
    while (!stopping) {
      const cycleStartedAt = new Date().toISOString();

      // Step 1: REPO_AUDIT
      if (shouldRunStep(checkpoint, "REPO_AUDIT")) {
        checkpoint = { ...checkpoint, currentStep: "REPO_AUDIT" };
        saveCheckpointAtomic(config.runsDir, checkpoint);

        const audit = await auditRepository(
          checkpoint.targetRepo,
          config.targetDefaultBranch,
          config.targetTestCmd,
          options.execFn,
        );
        checkpoint = markStepCompleted(
          { ...checkpoint, audit, targetBranch: audit.defaultBranch },
          "REPO_AUDIT",
        );
        saveCheckpointAtomic(config.runsDir, checkpoint);
        logger.info(
          "auditor-agent",
          "REPO_AUDITED",
          `Audited ${audit.repoName}: lang=${audit.primaryLanguage}, files=${audit.fileCount}, commit=${audit.currentCommit}`,
          { cycleNumber: checkpoint.cycleNumber, step: "REPO_AUDIT" },
        );
        await crew.recordStepNote(
          "auditor-agent",
          checkpoint.runId,
          `Cycle ${checkpoint.cycleNumber} audited ${audit.repoName} (${audit.primaryLanguage}, ${audit.fileCount} files).`,
        );
      }

      if (stopping) {
        break;
      }

      // Step 2: SCAN_ALL
      if (shouldRunStep(checkpoint, "SCAN_ALL")) {
        checkpoint = { ...checkpoint, currentStep: "SCAN_ALL" };
        saveCheckpointAtomic(config.runsDir, checkpoint);

        const scanOut = await runAllScanners(config, checkpoint.targetRepo, logger, {
          cycleNumber: checkpoint.cycleNumber,
          execFn: options.execFn,
          fetchFn: options.fetchFn,
        });
        checkpoint = markStepCompleted(
          {
            ...checkpoint,
            findings: [...checkpoint.findings, ...scanOut.findings],
            scannerSummaries: scanOut.summaries,
            qualityGate: scanOut.qualityGate,
          },
          "SCAN_ALL",
        );
        saveCheckpointAtomic(config.runsDir, checkpoint);
      }

      if (stopping) {
        break;
      }

      // Step 3: TRIAGE_AND_PRIORITIZE
      if (shouldRunStep(checkpoint, "TRIAGE_AND_PRIORITIZE")) {
        checkpoint = { ...checkpoint, currentStep: "TRIAGE_AND_PRIORITIZE" };
        saveCheckpointAtomic(config.runsDir, checkpoint);

        const triaged = triageAndPrioritize(checkpoint.findings, {
          maxTasksPerCycle: config.maxTasksPerCycle,
          existingTasks: checkpoint.tasks,
          knownSecrets: config.secretValues,
          maxAttemptsPerTask: 2,
        });
        checkpoint = markStepCompleted(
          {
            ...checkpoint,
            findings: triaged.findings,
            tasks: triaged.tasks,
          },
          "TRIAGE_AND_PRIORITIZE",
        );
        saveCheckpointAtomic(config.runsDir, checkpoint);
        logger.info(
          "triage-agent",
          "TRIAGE_COMPLETED",
          `Triaged ${triaged.findings.length} unique findings (${triaged.duplicateCount} duplicates removed, ${triaged.humanOnlyCount} human-only, ${triaged.tasks.length} total tasks).`,
          { cycleNumber: checkpoint.cycleNumber, step: "TRIAGE_AND_PRIORITIZE" },
        );
        await crew.recordStepNote(
          "triage-agent",
          checkpoint.runId,
          `Cycle ${checkpoint.cycleNumber}: ${triaged.findings.length} unique findings, ${triaged.humanOnlyCount} human-only secrets refused from LLM.`,
        );
      }

      if (stopping) {
        break;
      }

      // Steps 4 & 5: REMEDIATE_WITH_TIRION + VALIDATE_AND_GATE
      if (
        shouldRunStep(checkpoint, "REMEDIATE_WITH_TIRION") ||
        shouldRunStep(checkpoint, "VALIDATE_AND_GATE")
      ) {
        const remainingBudget = Math.max(
          0,
          config.maxFixAttemptsPerRun - checkpoint.totalFixAttemptsUsed,
        );
        const testCmd = config.targetTestCmd || checkpoint.audit?.detectedTestCommand || "";

        const batch = await executeRemediationWithRetry({
          repoPath: checkpoint.targetRepo,
          defaultBranch: checkpoint.targetBranch,
          testCmd,
          tasks: checkpoint.tasks,
          config,
          logger,
          cycleNumber: checkpoint.cycleNumber,
          remainingAttemptBudget: remainingBudget,
          execFn: options.execFn,
          fetchFn: options.fetchFn,
          onTaskCheckpoint: (task, step) => {
            checkpoint = upsertTask(
              { ...checkpoint, currentStep: step, activeTaskId: task.id },
              task,
            );
            saveCheckpointAtomic(config.runsDir, checkpoint);
          },
        });

        checkpoint = {
          ...checkpoint,
          tasks: batch.tasks,
          totalFixAttemptsUsed: checkpoint.totalFixAttemptsUsed + batch.fixAttemptsDelta,
          activeTaskId: undefined,
        };
        checkpoint = markStepCompleted(checkpoint, "REMEDIATE_WITH_TIRION");
        checkpoint = markStepCompleted(checkpoint, "VALIDATE_AND_GATE");
        saveCheckpointAtomic(config.runsDir, checkpoint);
        await crew.recordStepNote(
          "validator-agent",
          checkpoint.runId,
          `Cycle ${checkpoint.cycleNumber} remediation used ${batch.fixAttemptsDelta} attempt(s).`,
        );
      }

      if (stopping) {
        break;
      }

      // Step 6: GENERATE_REPORT
      if (shouldRunStep(checkpoint, "GENERATE_REPORT")) {
        const cycleSummary: CycleSummary = {
          cycleNumber: checkpoint.cycleNumber,
          startedAt: cycleStartedAt,
          completedAt: new Date().toISOString(),
          findingsTotal: checkpoint.findings.length,
          humanOnlyCount: checkpoint.findings.filter((f) => f.status === "SKIPPED_HUMAN_ONLY").length,
          passedCount: checkpoint.tasks.filter((t) => t.status === "PASSED_READY_FOR_REVIEW").length,
          failedCount: checkpoint.tasks.filter((t) => t.status === "FAILED_NEEDS_HUMAN").length,
          qualityGate: checkpoint.qualityGate,
          unavailableScanners: checkpoint.scannerSummaries
            .filter((s) => s.status === "UNAVAILABLE" || s.status === "FAILED")
            .map((s) => s.source),
        };

        checkpoint = markStepCompleted(
          {
            ...checkpoint,
            cycleHistory: [...checkpoint.cycleHistory, cycleSummary],
          },
          "GENERATE_REPORT",
        );

        const events = readLogEvents(logger.getFilePath());
        const reportOut = writeMorningReports(
          config.runsDir,
          checkpoint,
          events,
          config.secretValues,
        );
        saveCheckpointAtomic(config.runsDir, checkpoint);
        logger.info(
          "report-agent",
          "REPORT_GENERATED",
          `Updated morning report at ${reportOut.markdownPath}`,
          { cycleNumber: checkpoint.cycleNumber, step: "GENERATE_REPORT" },
        );
        await crew.recordStepNote(
          "report-agent",
          checkpoint.runId,
          `Morning report refreshed after cycle ${checkpoint.cycleNumber}.`,
        );
      }

      const nowMs = Date.now();
      if (options.singleCycle || nowMs + 60_000 >= deadlineMs) {
        break;
      }

      logger.info(
        "scheduler",
        "CYCLE_SLEEPING",
        `Cycle ${checkpoint.cycleNumber} complete. Sleeping ${config.scanIntervalMinutes}m before next cycle.`,
        { cycleNumber: checkpoint.cycleNumber },
      );

      await sleepWithHeartbeat(intervalMs, heartbeatMs, logger, checkpoint.cycleNumber, () => stopping);
      if (stopping) {
        break;
      }

      checkpoint = resetForNextCycle(checkpoint);
      saveCheckpointAtomic(config.runsDir, checkpoint);
    }

    if (!stopping) {
      checkpoint = {
        ...checkpoint,
        status: "COMPLETED",
        completedAt: new Date().toISOString(),
      };
      saveCheckpointAtomic(config.runsDir, checkpoint);

      const events = readLogEvents(logger.getFilePath());
      writeMorningReports(config.runsDir, checkpoint, events, config.secretValues);

      const webhookResults = await postWebhookSummary(
        config,
        buildShortDigest(checkpoint, config.secretValues),
        options.fetchFn,
      );
      for (const res of webhookResults) {
        logger.info(
          "report-agent",
          res.ok ? "WEBHOOK_SENT" : "WEBHOOK_FAILED",
          `Webhook notification for ${res.channel}: ${res.ok ? "sent" : "failed"}`,
        );
      }

      logger.info(
        "scheduler",
        "RUN_COMPLETED",
        `Completed NightWatch run ${checkpoint.runId} across ${checkpoint.cycleHistory.length} cycle(s).`,
      );
    }

    return checkpoint;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    checkpoint = {
      ...checkpoint,
      status: "FAILED",
      lastError: message,
    };
    saveCheckpointAtomic(config.runsDir, checkpoint);
    logger.error("scheduler", "RUN_FAILED", message);
    throw error;
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
  }
}
