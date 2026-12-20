import path from "node:path";
import { computeFindingFingerprint } from "../checkpoint.js";
import { redactSecrets } from "../logger.js";
import { runCommand, type ExecOptions } from "../utils/exec.js";
import type {
  CommandResult,
  Finding,
  FindingSeverity,
  ScannerExecutionSummary,
} from "../types.js";

export type CommandExecutor = (
  command: string,
  args: readonly string[],
  options?: ExecOptions,
) => Promise<CommandResult>;

export interface SemgrepScanOutput {
  readonly findings: Finding[];
  readonly summary: ScannerExecutionSummary;
}

interface SemgrepResultItem {
  readonly check_id?: string;
  readonly path?: string;
  readonly start?: { readonly line?: number };
  readonly extra?: {
    readonly message?: string;
    readonly severity?: string;
  };
}

interface SemgrepJsonOutput {
  readonly results?: readonly SemgrepResultItem[];
}

function mapSemgrepSeverity(severity: string | undefined): FindingSeverity {
  switch ((severity ?? "").toUpperCase()) {
    case "ERROR":
      return "high";
    case "WARNING":
      return "medium";
    case "INFO":
      return "low";
    default:
      return "medium";
  }
}

function makeRelativePath(repoPath: string, findingPath: string): string {
  const relative = path.isAbsolute(findingPath)
    ? path.relative(repoPath, findingPath)
    : findingPath;
  return relative.replaceAll("\\", "/");
}

export async function runSemgrepScanner(
  repoPath: string,
  options?: {
    targetPaths?: readonly string[];
    knownSecrets?: readonly string[];
    timeoutMs?: number;
    execFn?: CommandExecutor;
  },
): Promise<SemgrepScanOutput> {
  const startedAt = Date.now();
  const execFn = options?.execFn ?? runCommand;
  const knownSecrets = options?.knownSecrets ?? [];
  const targets =
    options?.targetPaths && options.targetPaths.length > 0
      ? options.targetPaths
      : [repoPath];

  const args = ["--json", "--quiet", "--config", "auto", ...targets];
  const result = await execFn("semgrep", args, {
    cwd: repoPath,
    timeoutMs: options?.timeoutMs ?? 180_000,
    knownSecrets,
  });

  if (result.notFound) {
    return {
      findings: [],
      summary: {
        source: "semgrep",
        status: "UNAVAILABLE",
        findingsCount: 0,
        message: "semgrep CLI is not installed or not on PATH",
        durationMs: Date.now() - startedAt,
      },
    };
  }

  if (result.timedOut) {
    return {
      findings: [],
      summary: {
        source: "semgrep",
        status: "FAILED",
        findingsCount: 0,
        message: "semgrep scan timed out",
        durationMs: Date.now() - startedAt,
      },
    };
  }

  if (!result.stdout.trim()) {
    const failed = result.exitCode !== 0 && result.exitCode !== 1;
    return {
      findings: [],
      summary: {
        source: "semgrep",
        status: failed ? "FAILED" : "COMPLETED",
        findingsCount: 0,
        ...(failed ? { message: result.stderr.slice(0, 240) || "semgrep returned no output" } : {}),
        durationMs: Date.now() - startedAt,
      },
    };
  }

  try {
    const parsed = JSON.parse(result.stdout) as SemgrepJsonOutput;
    const rawResults = Array.isArray(parsed.results) ? parsed.results : [];
    const detectedAt = new Date().toISOString();

    const findings: Finding[] = rawResults.map((item) => {
      const ruleId = item.check_id ?? "semgrep:unknown";
      const filePath = makeRelativePath(repoPath, item.path ?? "unknown");
      const lineNumber = item.start?.line && item.start.line > 0 ? item.start.line : 0;
      const fingerprint = computeFindingFingerprint("semgrep", ruleId, filePath, lineNumber);
      const message = redactSecrets(
        item.extra?.message ?? `Semgrep rule ${ruleId} triggered`,
        knownSecrets,
      );

      return {
        id: `semgrep-${fingerprint.slice(0, 12)}`,
        fingerprint,
        source: "semgrep",
        category: "security",
        ruleId,
        title: message.slice(0, 140),
        description: message,
        severity: mapSemgrepSeverity(item.extra?.severity),
        filePath,
        lineNumber,
        priority: "P2",
        priorityReason: "Pending triage",
        status: "OPEN",
        recommendation: `Remediate static analysis finding ${ruleId} with safe coding practices.`,
        detectedAt,
      };
    });

    return {
      findings,
      summary: {
        source: "semgrep",
        status: "COMPLETED",
        findingsCount: findings.length,
        durationMs: Date.now() - startedAt,
      },
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      findings: [],
      summary: {
        source: "semgrep",
        status: "FAILED",
        findingsCount: 0,
        message: `Failed to parse semgrep JSON output: ${redactSecrets(message, knownSecrets)}`,
        durationMs: Date.now() - startedAt,
      },
    };
  }
}
