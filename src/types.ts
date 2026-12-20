export type ScannerSource = "sonarqube" | "semgrep" | "gitleaks" | "osv";

export type FindingCategory = "security" | "secret" | "dependency" | "quality";

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";

export type PriorityLevel = "P0" | "P1" | "P2" | "P3" | "P4";

export type FindingStatus =
  | "OPEN"
  | "QUEUED_FOR_FIX"
  | "SKIPPED_HUMAN_ONLY"
  | "FIXED_READY_FOR_REVIEW"
  | "FAILED_NEEDS_HUMAN"
  | "DEFERRED";

export type WorkflowStep =
  | "REPO_AUDIT"
  | "SCAN_ALL"
  | "TRIAGE_AND_PRIORITIZE"
  | "REMEDIATE_WITH_TIRION"
  | "VALIDATE_AND_GATE"
  | "GENERATE_REPORT";

export const WORKFLOW_STEPS: readonly WorkflowStep[] = [
  "REPO_AUDIT",
  "SCAN_ALL",
  "TRIAGE_AND_PRIORITIZE",
  "REMEDIATE_WITH_TIRION",
  "VALIDATE_AND_GATE",
  "GENERATE_REPORT",
] as const;

export type RunStatus = "RUNNING" | "COMPLETED" | "FAILED" | "INTERRUPTED";

export type TaskStatus =
  | "PENDING"
  | "RUNNING"
  | "VALIDATING"
  | "PASSED_READY_FOR_REVIEW"
  | "FAILED_NEEDS_HUMAN"
  | "SKIPPED_HUMAN_ONLY";

export type GateStatus = "PASSED" | "FAILED" | "SKIPPED" | "UNAVAILABLE";

export type LogLevel = "INFO" | "WARN" | "ERROR";

export type QualityGateState = "OK" | "WARN" | "ERROR" | "NONE" | "UNAVAILABLE";

export interface Finding {
  readonly id: string;
  readonly fingerprint: string;
  readonly source: ScannerSource;
  readonly category: FindingCategory;
  readonly ruleId: string;
  readonly title: string;
  readonly description: string;
  readonly severity: FindingSeverity;
  readonly filePath: string;
  readonly lineNumber: number;
  readonly priority: PriorityLevel;
  readonly priorityReason: string;
  readonly status: FindingStatus;
  readonly packageName?: string;
  readonly installedVersion?: string;
  readonly fixedVersion?: string;
  readonly vulnerabilityIds?: readonly string[];
  readonly recommendation: string;
  readonly detectedAt: string;
}

export interface RepositoryAudit {
  readonly repoPath: string;
  readonly repoName: string;
  readonly defaultBranch: string;
  readonly currentCommit: string;
  readonly primaryLanguage: string;
  readonly buildSystems: readonly string[];
  readonly detectedTestCommand: string;
  readonly fileCount: number;
  readonly auditedAt: string;
}

export interface ScannerExecutionSummary {
  readonly source: ScannerSource;
  readonly status: "COMPLETED" | "UNAVAILABLE" | "FAILED";
  readonly findingsCount: number;
  readonly qualityGate?: QualityGateState;
  readonly message?: string;
  readonly durationMs: number;
}

export interface ValidationResult {
  readonly taskId: string;
  readonly attempt: number;
  readonly testStatus: GateStatus;
  readonly testSummary: string;
  readonly rescanStatus: GateStatus;
  readonly rescanSummary: string;
  readonly sonarGateStatus: GateStatus;
  readonly sonarSummary: string;
  readonly overallPassed: boolean;
  readonly failureSummary: string;
  readonly validatedAt: string;
}

export interface RemediationTask {
  readonly id: string;
  readonly findingId: string;
  readonly fingerprint: string;
  readonly shortFingerprint: string;
  readonly source: ScannerSource;
  readonly ruleId: string;
  readonly severity: FindingSeverity;
  readonly priority: PriorityLevel;
  readonly filePath: string;
  readonly lineNumber: number;
  readonly sanitizedDescription: string;
  readonly branchName: string;
  readonly status: TaskStatus;
  readonly attempts: number;
  readonly maxAttempts: number;
  readonly lastChangeSummary?: string;
  readonly lastFailureSummary?: string;
  readonly prUrl?: string;
  readonly prStatus?: "OPENED_DRAFT" | "SKIPPED" | "FAILED";
  readonly validationHistory: readonly ValidationResult[];
  readonly updatedAt: string;
}

export interface RecoveryEvent {
  readonly timestamp: string;
  readonly resumedFromStep: WorkflowStep;
  readonly completedSteps: readonly WorkflowStep[];
  readonly activeTaskId?: string;
  readonly note: string;
}

export interface CycleSummary {
  readonly cycleNumber: number;
  readonly startedAt: string;
  readonly completedAt: string;
  readonly findingsTotal: number;
  readonly humanOnlyCount: number;
  readonly passedCount: number;
  readonly failedCount: number;
  readonly qualityGate: QualityGateState;
  readonly unavailableScanners: readonly ScannerSource[];
}

export interface Checkpoint {
  readonly runId: string;
  readonly schemaVersion: number;
  readonly targetRepo: string;
  readonly targetBranch: string;
  readonly status: RunStatus;
  readonly cycleNumber: number;
  readonly startedAt: string;
  readonly updatedAt: string;
  readonly completedAt?: string;
  readonly currentStep: WorkflowStep;
  readonly completedSteps: readonly WorkflowStep[];
  readonly totalFixAttemptsUsed: number;
  readonly activeTaskId?: string;
  readonly audit?: RepositoryAudit;
  readonly scannerSummaries: readonly ScannerExecutionSummary[];
  readonly findings: readonly Finding[];
  readonly tasks: readonly RemediationTask[];
  readonly recoveryEvents: readonly RecoveryEvent[];
  readonly cycleHistory: readonly CycleSummary[];
  readonly qualityGate: QualityGateState;
  readonly lastError?: string;
}

export interface LogEvent {
  readonly timestamp: string;
  readonly runId: string;
  readonly agent: string;
  readonly level: LogLevel;
  readonly event: string;
  readonly message: string;
  readonly cycleNumber?: number;
  readonly step?: WorkflowStep;
  readonly data?: Record<string, unknown>;
}

export interface AgentResult {
  readonly agent: string;
  readonly runId: string;
  readonly status: "completed" | "partial" | "failed" | "skipped";
  readonly findingsCount: number;
  readonly tasksCreated: number;
  readonly errors: readonly string[];
  readonly startedAt: string;
  readonly completedAt: string;
}

export interface CommandResult {
  readonly command: string;
  readonly args: readonly string[];
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly timedOut: boolean;
  readonly notFound: boolean;
  readonly durationMs: number;
}
