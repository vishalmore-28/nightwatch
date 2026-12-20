import type { NightWatchConfig } from "../config.js";
import type { RunLogger } from "../logger.js";
import { runOsvScanner } from "../scanners/osv.js";
import { runSemgrepScanner, type CommandExecutor } from "../scanners/semgrep.js";
import { fetchSonarQualityGate, runSonarScanner } from "../scanners/sonar.js";
import { buildSafeEnv, runCommand, splitCommandString, truncateSummary } from "../utils/exec.js";
import {
  commitAndPushBranch,
  ensureIsolatedBranch,
  listChangedFiles,
  openDraftPr,
  returnToDefaultBranch,
  stashFailedAttemptOnBranch,
} from "../utils/git.js";
import { invokeTirionFixer } from "./fixer.js";
import type {
  GateStatus,
  QualityGateState,
  RemediationTask,
  ValidationResult,
} from "../types.js";

export interface GateDecisionInput {
  readonly testStatus: GateStatus;
  readonly rescanStatus: GateStatus;
  readonly sonarGateStatus: GateStatus;
  readonly taskSource: RemediationTask["source"];
}

export function evaluateValidationGates(input: GateDecisionInput): boolean {
  if (input.testStatus === "FAILED") {
    return false;
  }
  if (input.rescanStatus === "FAILED") {
    return false;
  }
  if (input.sonarGateStatus === "FAILED") {
    return false;
  }
  // A SonarQube finding must not be treated as approved without a passing quality gate.
  if (input.taskSource === "sonarqube" && input.sonarGateStatus !== "PASSED") {
    return false;
  }
  return true;
}

export function shouldRetryTask(task: RemediationTask, overallPassed: boolean): boolean {
  const effectiveMaxAttempts = Math.min(2, Math.max(1, task.maxAttempts));
  return !overallPassed && task.attempts < effectiveMaxAttempts;
}

function mapQualityGateToStatus(gate: QualityGateState): GateStatus {
  switch (gate) {
    case "OK":
      return "PASSED";
    case "WARN":
    case "ERROR":
      return "FAILED";
    case "NONE":
      return "SKIPPED";
    default:
      return "UNAVAILABLE";
  }
}

async function runProjectTests(
  repoPath: string,
  testCmd: string,
  knownSecrets: readonly string[],
  execFn: CommandExecutor,
): Promise<{ status: GateStatus; summary: string }> {
  if (!testCmd.trim()) {
    return { status: "SKIPPED", summary: "No test command configured" };
  }
  const { command, args } = splitCommandString(testCmd);
  const result = await execFn(command, args, {
    cwd: repoPath,
    env: buildSafeEnv(),
    timeoutMs: 180_000,
    knownSecrets,
  });

  if (result.notFound) {
    return { status: "UNAVAILABLE", summary: `Test command "${command}" not found` };
  }
  if (result.timedOut) {
    return { status: "FAILED", summary: `Tests timed out: ${testCmd}` };
  }
  if (result.exitCode !== 0) {
    return {
      status: "FAILED",
      summary: truncateSummary(result.stderr || result.stdout || `Exit code ${result.exitCode}`, 900),
    };
  }
  return { status: "PASSED", summary: `Tests passed (${testCmd})` };
}

async function runOriginatingRescan(
  repoPath: string,
  task: RemediationTask,
  changedFiles: readonly string[],
  config: NightWatchConfig,
  execFn: CommandExecutor,
  fetchFn: typeof fetch,
): Promise<{ status: GateStatus; summary: string }> {
  if (task.source === "semgrep") {
    const out = await runSemgrepScanner(repoPath, {
      targetPaths: changedFiles.length > 0 ? changedFiles : [task.filePath],
      knownSecrets: config.secretValues,
      execFn,
    });
    if (out.summary.status === "UNAVAILABLE") {
      return { status: "UNAVAILABLE", summary: out.summary.message ?? "semgrep unavailable" };
    }
    if (out.summary.status === "FAILED") {
      return { status: "FAILED", summary: out.summary.message ?? "semgrep rescan failed" };
    }
    const stillPresent = out.findings.some((f) => f.fingerprint === task.fingerprint || (f.ruleId === task.ruleId && f.filePath === task.filePath));
    return stillPresent
      ? { status: "FAILED", summary: `Semgrep still reports ${task.ruleId} in ${task.filePath}` }
      : { status: "PASSED", summary: `Semgrep rescan cleared ${task.ruleId}` };
  }

  if (task.source === "osv") {
    const out = await runOsvScanner(repoPath, {
      knownSecrets: config.secretValues,
      execFn,
    });
    if (out.summary.status === "UNAVAILABLE") {
      return { status: "UNAVAILABLE", summary: out.summary.message ?? "osv-scanner unavailable" };
    }
    if (out.summary.status === "FAILED") {
      return { status: "FAILED", summary: out.summary.message ?? "osv-scanner rescan failed" };
    }
    const stillPresent = out.findings.some((f) => f.fingerprint === task.fingerprint);
    return stillPresent
      ? { status: "FAILED", summary: `OSV-Scanner still reports ${task.ruleId}` }
      : { status: "PASSED", summary: `OSV-Scanner rescan cleared ${task.ruleId}` };
  }

  if (task.source === "sonarqube") {
    const out = await runSonarScanner(
      {
        hostUrl: config.sonarHostUrl,
        token: config.sonarToken,
        projectKey: config.sonarTargetProjectKey,
        organization: config.sonarOrganization || undefined,
        secretValues: config.secretValues,
      },
      fetchFn,
    );
    if (out.summary.status !== "COMPLETED") {
      return { status: "UNAVAILABLE", summary: out.summary.message ?? "SonarQube rescan unavailable" };
    }
    const stillPresent = out.findings.some((f) => f.fingerprint === task.fingerprint);
    return stillPresent
      ? { status: "FAILED", summary: `SonarQube still reports ${task.ruleId} in ${task.filePath}` }
      : { status: "PASSED", summary: `SonarQube issue ${task.ruleId} cleared` };
  }

  return { status: "SKIPPED", summary: "No automated rescan configured for source" };
}

export async function validateTask(
  repoPath: string,
  defaultBranch: string,
  task: RemediationTask,
  testCmd: string,
  config: NightWatchConfig,
  options?: {
    execFn?: CommandExecutor;
    fetchFn?: typeof fetch;
  },
): Promise<ValidationResult> {
  const execFn = options?.execFn ?? runCommand;
  const fetchFn = options?.fetchFn ?? fetch;

  const changedFiles = await listChangedFiles(repoPath, defaultBranch, execFn);
  const testOutcome = await runProjectTests(repoPath, testCmd, config.secretValues, execFn);
  const rescanOutcome = await runOriginatingRescan(
    repoPath,
    task,
    changedFiles,
    config,
    execFn,
    fetchFn,
  );

  const sonarGate = await fetchSonarQualityGate(
    {
      hostUrl: config.sonarHostUrl,
      token: config.sonarToken,
      projectKey: config.sonarTargetProjectKey,
      organization: config.sonarOrganization || undefined,
      secretValues: config.secretValues,
    },
    fetchFn,
  );
  const sonarGateStatus = mapQualityGateToStatus(sonarGate);
  const sonarSummary = `SonarQube Quality Gate: ${sonarGate}`;

  const overallPassed = evaluateValidationGates({
    testStatus: testOutcome.status,
    rescanStatus: rescanOutcome.status,
    sonarGateStatus,
    taskSource: task.source,
  });

  const failures: string[] = [];
  if (testOutcome.status === "FAILED") {
    failures.push(`Tests failed: ${testOutcome.summary}`);
  }
  if (rescanOutcome.status === "FAILED") {
    failures.push(`Rescan failed: ${rescanOutcome.summary}`);
  }
  if (sonarGateStatus === "FAILED") {
    failures.push(`SonarQube Quality Gate failed (${sonarGate}).`);
  } else if (task.source === "sonarqube" && sonarGateStatus !== "PASSED") {
    failures.push(`SonarQube Quality Gate could not be verified (${sonarGate}).`);
  }

  return {
    taskId: task.id,
    attempt: task.attempts,
    testStatus: testOutcome.status,
    testSummary: testOutcome.summary,
    rescanStatus: rescanOutcome.status,
    rescanSummary: rescanOutcome.summary,
    sonarGateStatus,
    sonarSummary,
    overallPassed,
    failureSummary: failures.join(" | "),
    validatedAt: new Date().toISOString(),
  };
}

export interface RemediationBatchResult {
  readonly tasks: RemediationTask[];
  readonly fixAttemptsDelta: number;
}

export async function executeRemediationWithRetry(params: {
  repoPath: string;
  defaultBranch: string;
  testCmd: string;
  tasks: readonly RemediationTask[];
  config: NightWatchConfig;
  logger: RunLogger;
  cycleNumber: number;
  remainingAttemptBudget: number;
  onTaskCheckpoint: (task: RemediationTask, step: "REMEDIATE_WITH_TIRION" | "VALIDATE_AND_GATE") => void;
  execFn?: CommandExecutor;
  fetchFn?: typeof fetch;
}): Promise<RemediationBatchResult> {
  const execFn = params.execFn ?? runCommand;
  const fetchFn = params.fetchFn ?? fetch;
  const updatedTasks: RemediationTask[] = params.tasks.map((task) => ({ ...task }));
  let budgetLeft = params.remainingAttemptBudget;
  let attemptsUsed = 0;

  for (let idx = 0; idx < updatedTasks.length; idx += 1) {
    let task = updatedTasks[idx];
    if (
      task.status === "PASSED_READY_FOR_REVIEW" ||
      task.status === "FAILED_NEEDS_HUMAN" ||
      task.status === "SKIPPED_HUMAN_ONLY"
    ) {
      continue;
    }

    if (budgetLeft <= 0) {
      params.logger.warn(
        "fixer-agent",
        "BUDGET_CAP_REACHED",
        `Skipping ${task.id}: MAX_FIX_ATTEMPTS_PER_RUN guardrail reached.`,
        { cycleNumber: params.cycleNumber, step: "REMEDIATE_WITH_TIRION" },
      );
      break;
    }

    const resumeExisting = task.status === "RUNNING" || task.status === "VALIDATING";
    const branchOutcome = await ensureIsolatedBranch(
      params.repoPath,
      params.defaultBranch,
      task.branchName,
      { resumeExisting, execFn },
    );

    if (!branchOutcome.ok) {
      task = {
        ...task,
        status: "FAILED_NEEDS_HUMAN",
        lastFailureSummary: branchOutcome.message,
        updatedAt: new Date().toISOString(),
      };
      updatedTasks[idx] = task;
      params.onTaskCheckpoint(task, "REMEDIATE_WITH_TIRION");
      params.logger.error("fixer-agent", "BRANCH_FAILED", branchOutcome.message, {
        cycleNumber: params.cycleNumber,
        step: "REMEDIATE_WITH_TIRION",
        data: { taskId: task.id },
      });
      continue;
    }

    let previousFailure = task.lastFailureSummary;
    const maxAttempts = Math.min(2, Math.max(1, task.maxAttempts));

    while (task.attempts < maxAttempts && budgetLeft > 0) {
      task = {
        ...task,
        status: "RUNNING",
        attempts: task.attempts + 1,
        updatedAt: new Date().toISOString(),
      };
      attemptsUsed += 1;
      budgetLeft -= 1;
      updatedTasks[idx] = task;
      params.onTaskCheckpoint(task, "REMEDIATE_WITH_TIRION");

      params.logger.info(
        "fixer-agent",
        "TIRION_INVOKED",
        `Running Tirion on ${task.id} (attempt ${task.attempts}/${maxAttempts}) on branch ${task.branchName}`,
        { cycleNumber: params.cycleNumber, step: "REMEDIATE_WITH_TIRION" },
      );

      const fixResult = await invokeTirionFixer(params.repoPath, task, {
        tirionCommand: params.config.tirionCommand,
        permissionMode: params.config.tirionPermissionMode,
        timeoutMs: params.config.tirionTimeoutMs,
        providerProfile: params.config.tirionProviderProfile,
        baseModel: params.config.tirionBaseModel,
        testCmd: params.testCmd,
        previousFailure,
        knownSecrets: params.config.secretValues,
        execFn,
      });

      if (!fixResult.ok) {
        previousFailure = fixResult.summary;
        task = {
          ...task,
          lastFailureSummary: fixResult.summary,
          status: fixResult.unavailable || !shouldRetryTask(task, false)
            ? "FAILED_NEEDS_HUMAN"
            : "PENDING",
          updatedAt: new Date().toISOString(),
        };
        updatedTasks[idx] = task;
        params.onTaskCheckpoint(task, "REMEDIATE_WITH_TIRION");
        params.logger.warn(
          "fixer-agent",
          fixResult.unavailable ? "TIRION_UNAVAILABLE" : "TIRION_FAILED",
          `${task.id}: ${fixResult.summary}`,
          { cycleNumber: params.cycleNumber, step: "REMEDIATE_WITH_TIRION" },
        );
        if (fixResult.unavailable) {
          break;
        }
        continue;
      }

      task = {
        ...task,
        status: "VALIDATING",
        lastChangeSummary: fixResult.summary,
        updatedAt: new Date().toISOString(),
      };
      updatedTasks[idx] = task;
      params.onTaskCheckpoint(task, "VALIDATE_AND_GATE");

      const validation = await validateTask(
        params.repoPath,
        params.defaultBranch,
        task,
        params.testCmd,
        params.config,
        { execFn, fetchFn },
      );

      const validationHistory = [...task.validationHistory, validation];
      if (validation.overallPassed) {
        const pushRes = await commitAndPushBranch(
          params.repoPath,
          params.defaultBranch,
          task.branchName,
          `fix(${task.source}): resolve ${task.ruleId} [${task.shortFingerprint}]`,
          execFn,
        );

        let prStatus: RemediationTask["prStatus"] = "SKIPPED";
        let prUrl: string | undefined;
        if (params.config.enableDraftPr && pushRes.ok) {
          const prRes = await openDraftPr(
            params.repoPath,
            params.defaultBranch,
            task.branchName,
            `[NightWatch] Fix ${task.ruleId} in ${task.filePath}`,
            [
              `Automated draft fix prepared by NightWatch (Omega + Tirion).`,
              "",
              `- Source: \`${task.source}\` (\`${task.ruleId}\`)`,
              `- Severity / Priority: \`${task.severity}\` / \`${task.priority}\``,
              `- Tests: \`${validation.testStatus}\``,
              `- Rescan: \`${validation.rescanStatus}\``,
              `- SonarQube Quality Gate: \`${validation.sonarGateStatus}\``,
              "",
              "Human review is required before merging.",
            ].join("\n"),
            execFn,
          );
          prStatus = prRes.status;
          prUrl = prRes.url;
        }

        task = {
          ...task,
          status: "PASSED_READY_FOR_REVIEW",
          validationHistory,
          lastFailureSummary: undefined,
          prStatus,
          ...(prUrl ? { prUrl } : {}),
          updatedAt: new Date().toISOString(),
        };
        updatedTasks[idx] = task;
        params.onTaskCheckpoint(task, "VALIDATE_AND_GATE");
        params.logger.info(
          "validator-agent",
          "VALIDATION_PASSED",
          `${task.id} passed all gates; branch ${task.branchName} ready for human review.`,
          { cycleNumber: params.cycleNumber, step: "VALIDATE_AND_GATE" },
        );
        break;
      }

      previousFailure = validation.failureSummary;
      const retry = shouldRetryTask(task, false);
      task = {
        ...task,
        validationHistory,
        lastFailureSummary: validation.failureSummary,
        status: retry ? "PENDING" : "FAILED_NEEDS_HUMAN",
        updatedAt: new Date().toISOString(),
      };
      updatedTasks[idx] = task;
      params.onTaskCheckpoint(task, "VALIDATE_AND_GATE");
      params.logger.warn(
        "validator-agent",
        retry ? "VALIDATION_RETRY" : "VALIDATION_FAILED",
        `${task.id} attempt ${task.attempts}/${maxAttempts} failed: ${validation.failureSummary}`,
        { cycleNumber: params.cycleNumber, step: "VALIDATE_AND_GATE" },
      );
    }

    if (task.status !== "PASSED_READY_FOR_REVIEW") {
      // Preserve any uncommitted edits on the isolated branch so main stays clean for subsequent tasks.
      await stashFailedAttemptOnBranch(
        params.repoPath,
        params.defaultBranch,
        task.branchName,
        `wip(nightwatch): preserve incomplete attempt for ${task.id}`,
        execFn,
      );
    }

    await returnToDefaultBranch(params.repoPath, params.defaultBranch, execFn);
  }

  return { tasks: updatedTasks, fixAttemptsDelta: attemptsUsed };
}
