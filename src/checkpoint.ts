import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  WORKFLOW_STEPS,
  type Checkpoint,
  type RecoveryEvent,
  type RemediationTask,
  type ScannerSource,
  type WorkflowStep,
} from "./types.js";

const CHECKPOINT_FILE = "checkpoint.json";
const CHECKPOINT_SCHEMA_VERSION = 1;

export interface ResumePlan {
  readonly runId: string;
  readonly resumeStep: WorkflowStep;
  readonly completedSteps: readonly WorkflowStep[];
  readonly activeTaskId?: string;
  readonly note: string;
}

export function normalizePathForFingerprint(filePath: string): string {
  return filePath.replaceAll("\\", "/").replace(/^\.\//, "").trim().toLowerCase();
}

export function computeFindingFingerprint(
  source: ScannerSource,
  ruleId: string,
  filePath: string,
  lineNumber: number,
): string {
  const normalized = [
    source.trim().toLowerCase(),
    ruleId.trim().toLowerCase(),
    normalizePathForFingerprint(filePath),
    String(Math.max(0, Math.floor(lineNumber))),
  ].join("|");
  return crypto.createHash("sha256").update(normalized, "utf8").digest("hex");
}

export function generateRunId(now: Date = new Date()): string {
  const pad = (n: number): string => String(n).padStart(2, "0");
  const stamp = [
    now.getUTCFullYear(),
    pad(now.getUTCMonth() + 1),
    pad(now.getUTCDate()),
    "-",
    pad(now.getUTCHours()),
    pad(now.getUTCMinutes()),
    pad(now.getUTCSeconds()),
  ].join("");
  return `run-${stamp}`;
}

export function createInitialCheckpoint(params: {
  runId?: string;
  targetRepo: string;
  targetBranch: string;
  now?: Date;
}): Checkpoint {
  const now = params.now ?? new Date();
  const iso = now.toISOString();
  return {
    runId: params.runId ?? generateRunId(now),
    schemaVersion: CHECKPOINT_SCHEMA_VERSION,
    targetRepo: params.targetRepo,
    targetBranch: params.targetBranch,
    status: "RUNNING",
    cycleNumber: 1,
    startedAt: iso,
    updatedAt: iso,
    currentStep: "REPO_AUDIT",
    completedSteps: [],
    totalFixAttemptsUsed: 0,
    scannerSummaries: [],
    findings: [],
    tasks: [],
    recoveryEvents: [],
    cycleHistory: [],
    qualityGate: "UNAVAILABLE",
  };
}

export function getCheckpointPath(runsDir: string, runId: string): string {
  return path.join(runsDir, runId, CHECKPOINT_FILE);
}

function writeAndSyncFile(filePath: string, content: string): void {
  const fd = fs.openSync(filePath, "w");
  try {
    fs.writeFileSync(fd, content, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function renameWithRetry(src: string, dest: string): void {
  const maxAttempts = 4;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      fs.renameSync(src, dest);
      return;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      const retryable = code === "EPERM" || code === "EBUSY" || code === "EACCES";
      if (!retryable || attempt === maxAttempts) {
        throw error;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 40 * attempt);
    }
  }
}

export function saveCheckpointAtomic(runsDir: string, checkpoint: Checkpoint): string {
  const runDir = path.join(runsDir, checkpoint.runId);
  fs.mkdirSync(runDir, { recursive: true });

  const targetPath = path.join(runDir, CHECKPOINT_FILE);
  const tempPath = `${targetPath}.${process.pid}.${Date.now()}.tmp`;

  const updated: Checkpoint = {
    ...checkpoint,
    updatedAt: new Date().toISOString(),
  };

  try {
    writeAndSyncFile(tempPath, `${JSON.stringify(updated, null, 2)}\n`);
    renameWithRetry(tempPath, targetPath);
  } finally {
    if (fs.existsSync(tempPath)) {
      try {
        fs.unlinkSync(tempPath);
      } catch {
        // Temp file already renamed or removed.
      }
    }
  }

  return targetPath;
}

export function writeJsonAtomic(filePath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tempPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  try {
    writeAndSyncFile(tempPath, `${JSON.stringify(data, null, 2)}\n`);
    renameWithRetry(tempPath, filePath);
  } finally {
    if (fs.existsSync(tempPath)) {
      try {
        fs.unlinkSync(tempPath);
      } catch {
        // Temp file already renamed or removed.
      }
    }
  }
}

export function loadCheckpoint(runsDir: string, runId: string): Checkpoint | null {
  const filePath = getCheckpointPath(runsDir, runId);
  if (!fs.existsSync(filePath)) {
    return null;
  }
  const raw = fs.readFileSync(filePath, "utf8");
  return JSON.parse(raw) as Checkpoint;
}

export function listCheckpoints(runsDir: string): Checkpoint[] {
  if (!fs.existsSync(runsDir)) {
    return [];
  }
  const entries = fs.readdirSync(runsDir, { withFileTypes: true });
  const checkpoints: Checkpoint[] = [];

  for (const entry of entries) {
    if (!entry.isDirectory()) {
      continue;
    }
    try {
      const cp = loadCheckpoint(runsDir, entry.name);
      if (cp) {
        checkpoints.push(cp);
      }
    } catch {
      // Skip malformed run directories rather than blocking recovery of healthy runs.
    }
  }

  return checkpoints.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}

export function findLatestRun(runsDir: string): Checkpoint | null {
  const all = listCheckpoints(runsDir);
  return all.length > 0 ? all[0] : null;
}

export function findLatestResumableRun(runsDir: string): Checkpoint | null {
  const all = listCheckpoints(runsDir);
  return all.find((cp) => cp.status === "RUNNING" || cp.status === "INTERRUPTED") ?? null;
}

export function planResume(checkpoint: Checkpoint): ResumePlan {
  const completedSet = new Set<WorkflowStep>(checkpoint.completedSteps);
  const nextStep =
    WORKFLOW_STEPS.find((step) => !completedSet.has(step)) ?? "GENERATE_REPORT";

  const activeTask = checkpoint.tasks.find(
    (task) => task.status === "RUNNING" || task.status === "VALIDATING",
  );

  const note = activeTask
    ? `Interrupted during ${checkpoint.currentStep} on task ${activeTask.id}; will reconcile branch ${activeTask.branchName} without duplicating work.`
    : `Resuming at ${nextStep} with ${completedSet.size}/${WORKFLOW_STEPS.length} steps already completed.`;

  return {
    runId: checkpoint.runId,
    resumeStep: nextStep,
    completedSteps: [...checkpoint.completedSteps],
    activeTaskId: activeTask?.id ?? checkpoint.activeTaskId,
    note,
  };
}

export function recordRecovery(checkpoint: Checkpoint, plan: ResumePlan): Checkpoint {
  const recoveryEvent: RecoveryEvent = {
    timestamp: new Date().toISOString(),
    resumedFromStep: plan.resumeStep,
    completedSteps: plan.completedSteps,
    ...(plan.activeTaskId ? { activeTaskId: plan.activeTaskId } : {}),
    note: plan.note,
  };

  return {
    ...checkpoint,
    status: "RUNNING",
    currentStep: plan.resumeStep,
    recoveryEvents: [...checkpoint.recoveryEvents, recoveryEvent],
  };
}

export function markStepCompleted(checkpoint: Checkpoint, step: WorkflowStep): Checkpoint {
  const completed = checkpoint.completedSteps.includes(step)
    ? [...checkpoint.completedSteps]
    : [...checkpoint.completedSteps, step];
  const stepIndex = WORKFLOW_STEPS.indexOf(step);
  const nextStep =
    stepIndex >= 0 && stepIndex + 1 < WORKFLOW_STEPS.length
      ? WORKFLOW_STEPS[stepIndex + 1]
      : step;

  return {
    ...checkpoint,
    completedSteps: completed,
    currentStep: nextStep,
  };
}

export function resetForNextCycle(checkpoint: Checkpoint): Checkpoint {
  return {
    ...checkpoint,
    status: "RUNNING",
    cycleNumber: checkpoint.cycleNumber + 1,
    currentStep: "REPO_AUDIT",
    completedSteps: [],
    activeTaskId: undefined,
    scannerSummaries: [],
  };
}

export function upsertTask(checkpoint: Checkpoint, task: RemediationTask): Checkpoint {
  const existingIndex = checkpoint.tasks.findIndex((item) => item.id === task.id);
  const updatedTasks = [...checkpoint.tasks];
  if (existingIndex >= 0) {
    updatedTasks[existingIndex] = task;
  } else {
    updatedTasks.push(task);
  }
  return {
    ...checkpoint,
    tasks: updatedTasks,
  };
}

export function formatRecoveryBanner(plan: ResumePlan): string {
  const completedLabel =
    plan.completedSteps.length > 0 ? plan.completedSteps.join(", ") : "none";
  return [
    "================================================================",
    `[RECOVERY] Detected interrupted run: ${plan.runId}`,
    `[RECOVERY] Completed steps (${plan.completedSteps.length}/${WORKFLOW_STEPS.length}): ${completedLabel}`,
    `[RECOVERY] Resuming at step: ${plan.resumeStep}`,
    plan.activeTaskId ? `[RECOVERY] Reconciling active task: ${plan.activeTaskId}` : "",
    `[RECOVERY] ${plan.note}`,
    "================================================================",
  ]
    .filter(Boolean)
    .join("\n");
}
