import { computeFindingFingerprint } from "../checkpoint.js";
import { redactSecrets } from "../logger.js";
import type {
  Finding,
  FindingSeverity,
  PriorityLevel,
  RemediationTask,
} from "../types.js";

const SEVERITY_RANK: Readonly<Record<FindingSeverity, number>> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const PRIORITY_RANK: Readonly<Record<PriorityLevel, number>> = {
  P0: 5,
  P1: 4,
  P2: 3,
  P3: 2,
  P4: 1,
};

export interface TriageOptions {
  readonly maxTasksPerCycle?: number;
  readonly existingTasks?: readonly RemediationTask[];
  readonly knownSecrets?: readonly string[];
  readonly maxAttemptsPerTask?: number;
}

export interface TriageOutput {
  readonly findings: Finding[];
  readonly tasks: RemediationTask[];
  readonly duplicateCount: number;
  readonly humanOnlyCount: number;
}

function classifyPriority(finding: Finding): {
  priority: PriorityLevel;
  reason: string;
} {
  if (finding.source === "gitleaks" || finding.category === "secret") {
    return {
      priority: "P0",
      reason: "Potential exposed credential — never sent to AI; requires immediate human rotation.",
    };
  }
  if (finding.severity === "critical") {
    return {
      priority: "P1",
      reason: `Critical ${finding.category} finding from ${finding.source}.`,
    };
  }
  if (finding.severity === "high") {
    const fixNote = finding.fixedVersion ? ` Fixed version ${finding.fixedVersion} is available.` : "";
    return {
      priority: "P1",
      reason: `High-severity ${finding.category} finding from ${finding.source}.${fixNote}`,
    };
  }
  if (finding.severity === "medium") {
    return {
      priority: "P2",
      reason: `Medium-severity ${finding.category} finding from ${finding.source}.`,
    };
  }
  if (finding.severity === "low") {
    return {
      priority: "P3",
      reason: `Low-severity ${finding.category} finding from ${finding.source}.`,
    };
  }
  return {
    priority: "P4",
    reason: `Informational finding from ${finding.source}.`,
  };
}

function isSafeForAutomatedFix(finding: Finding): boolean {
  // Never pass secret findings to any AI model or automated worker.
  if (finding.source === "gitleaks" || finding.category === "secret") {
    return false;
  }
  // Dependency findings without a known fixed version stay human-review.
  if (finding.category === "dependency" && !finding.fixedVersion) {
    return false;
  }
  // Must reference a concrete file path.
  if (!finding.filePath || finding.filePath === "unknown") {
    return false;
  }
  return true;
}

export function deduplicateFindings(rawFindings: readonly Finding[]): {
  unique: Finding[];
  duplicateCount: number;
} {
  const byFingerprint = new Map<string, Finding>();
  let duplicateCount = 0;

  for (const item of rawFindings) {
    const fingerprint =
      item.fingerprint ||
      computeFindingFingerprint(item.source, item.ruleId, item.filePath, item.lineNumber);
    const normalized: Finding = { ...item, fingerprint };

    const existing = byFingerprint.get(fingerprint);
    if (!existing) {
      byFingerprint.set(fingerprint, normalized);
      continue;
    }

    duplicateCount += 1;
    // Keep the higher-severity entry when duplicates collide.
    if (SEVERITY_RANK[normalized.severity] > SEVERITY_RANK[existing.severity]) {
      byFingerprint.set(fingerprint, normalized);
    }
  }

  return {
    unique: [...byFingerprint.values()],
    duplicateCount,
  };
}

function createTaskFromFinding(
  finding: Finding,
  maxAttemptsPerTask: number,
  knownSecrets: readonly string[],
): RemediationTask {
  const shortFingerprint = finding.fingerprint.slice(0, 10);
  const safeDescription = redactSecrets(finding.description, knownSecrets);
  const now = new Date().toISOString();

  return {
    id: `task-${shortFingerprint}`,
    findingId: finding.id,
    fingerprint: finding.fingerprint,
    shortFingerprint,
    source: finding.source,
    ruleId: finding.ruleId,
    severity: finding.severity,
    priority: finding.priority,
    filePath: finding.filePath,
    lineNumber: finding.lineNumber,
    sanitizedDescription: safeDescription,
    branchName: `nightwatch/${shortFingerprint}`,
    status: "PENDING",
    attempts: 0,
    maxAttempts: maxAttemptsPerTask,
    validationHistory: [],
    updatedAt: now,
  };
}

export function triageAndPrioritize(
  rawFindings: readonly Finding[],
  options: TriageOptions = {},
): TriageOutput {
  const maxTasksPerCycle = options.maxTasksPerCycle ?? 3;
  const maxAttemptsPerTask = options.maxAttemptsPerTask ?? 2;
  const knownSecrets = options.knownSecrets ?? [];
  const existingTaskMap = new Map<string, RemediationTask>();

  for (const task of options.existingTasks ?? []) {
    existingTaskMap.set(task.fingerprint, task);
  }

  const { unique, duplicateCount } = deduplicateFindings(rawFindings);
  const scored = unique
    .map((finding) => {
      const { priority, reason } = classifyPriority(finding);
      return {
        ...finding,
        title: redactSecrets(finding.title, knownSecrets),
        description: redactSecrets(finding.description, knownSecrets),
        priority,
        priorityReason: reason,
      };
    })
    .sort((a, b) => {
      const prioDiff = PRIORITY_RANK[b.priority] - PRIORITY_RANK[a.priority];
      if (prioDiff !== 0) {
        return prioDiff;
      }
      return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    });

  const finalFindings: Finding[] = [];
  const tasks: RemediationTask[] = [...(options.existingTasks ?? [])];
  let queuedThisCycle = 0;
  let humanOnlyCount = 0;

  for (const finding of scored) {
    const existingTask = existingTaskMap.get(finding.fingerprint);

    if (finding.source === "gitleaks" || finding.category === "secret") {
      humanOnlyCount += 1;
      finalFindings.push({
        ...finding,
        status: "SKIPPED_HUMAN_ONLY",
        recommendation:
          "Revoke and rotate this credential immediately. NightWatch never sends detected secrets to any AI model.",
      });
      continue;
    }

    if (existingTask) {
      const status =
        existingTask.status === "PASSED_READY_FOR_REVIEW"
          ? "FIXED_READY_FOR_REVIEW"
          : existingTask.status === "FAILED_NEEDS_HUMAN"
            ? "FAILED_NEEDS_HUMAN"
            : "QUEUED_FOR_FIX";
      finalFindings.push({ ...finding, status });
      continue;
    }

    if (!isSafeForAutomatedFix(finding)) {
      humanOnlyCount += 1;
      finalFindings.push({ ...finding, status: "SKIPPED_HUMAN_ONLY" });
      continue;
    }

    if (queuedThisCycle < maxTasksPerCycle) {
      queuedThisCycle += 1;
      finalFindings.push({ ...finding, status: "QUEUED_FOR_FIX" });
      const newTask = createTaskFromFinding(finding, maxAttemptsPerTask, knownSecrets);
      tasks.push(newTask);
      existingTaskMap.set(newTask.fingerprint, newTask);
    } else {
      finalFindings.push({ ...finding, status: "DEFERRED" });
    }
  }

  return {
    findings: finalFindings,
    tasks,
    duplicateCount,
    humanOnlyCount,
  };
}
