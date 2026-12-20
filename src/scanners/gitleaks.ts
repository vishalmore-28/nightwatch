import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { computeFindingFingerprint } from "../checkpoint.js";
import { runCommand } from "../utils/exec.js";
import type { CommandExecutor } from "./semgrep.js";
import type { Finding, ScannerExecutionSummary } from "../types.js";

export interface GitleaksScanOutput {
  readonly findings: Finding[];
  readonly summary: ScannerExecutionSummary;
}

interface RawGitleaksFinding {
  RuleID?: string;
  Description?: string;
  File?: string;
  StartLine?: number;
  Secret?: string;
  Match?: string;
}

/**
 * Scrubs raw secret fields in-place before any derived object is created,
 * ensuring credential values never leave this module or reach any LLM/log.
 */
export function redactGitleaksRecords(
  records: readonly RawGitleaksFinding[],
): Array<{ ruleId: string; description: string; filePath: string; lineNumber: number; redactedMarker: string }> {
  return records.map((record) => {
    const ruleId = typeof record.RuleID === "string" && record.RuleID.trim()
      ? record.RuleID.trim()
      : "generic-secret";
    const redactedMarker = `[REDACTED:${ruleId}]`;
    // Immediately overwrite sensitive properties in memory.
    const mutable = record as RawGitleaksFinding;
    mutable.Secret = redactedMarker;
    mutable.Match = redactedMarker;

    const rawFile = typeof record.File === "string" && record.File.trim()
      ? record.File.trim()
      : "unknown";
    const lineNumber =
      typeof record.StartLine === "number" && record.StartLine > 0 ? record.StartLine : 0;
    const rawDesc = typeof record.Description === "string" && record.Description.trim()
      ? record.Description.trim()
      : `Potential exposed secret (${ruleId})`;

    return {
      ruleId,
      description: rawDesc,
      filePath: rawFile.replaceAll("\\", "/"),
      lineNumber,
      redactedMarker,
    };
  });
}

function removeFileQuietly(filePath: string): void {
  if (fs.existsSync(filePath)) {
    try {
      fs.unlinkSync(filePath);
    } catch {
      // Ignore cleanup failure for temporary report path.
    }
  }
}

export async function runGitleaksScanner(
  repoPath: string,
  options?: {
    knownSecrets?: readonly string[];
    timeoutMs?: number;
    execFn?: CommandExecutor;
    tempReportPath?: string;
  },
): Promise<GitleaksScanOutput> {
  const startedAt = Date.now();
  const execFn = options?.execFn ?? runCommand;
  const reportPath =
    options?.tempReportPath ??
    path.join(os.tmpdir(), `nightwatch-gitleaks-${process.pid}-${Date.now()}.json`);

  try {
    const result = await execFn(
      "gitleaks",
      ["detect", "--no-git", "--source", repoPath, "--report-format", "json", "--report-path", reportPath],
      {
        cwd: repoPath,
        timeoutMs: options?.timeoutMs ?? 120_000,
        knownSecrets: options?.knownSecrets ?? [],
      },
    );

    if (result.notFound) {
      return {
        findings: [],
        summary: {
          source: "gitleaks",
          status: "UNAVAILABLE",
          findingsCount: 0,
          message: "gitleaks CLI is not installed or not on PATH",
          durationMs: Date.now() - startedAt,
        },
      };
    }

    if (result.timedOut) {
      return {
        findings: [],
        summary: {
          source: "gitleaks",
          status: "FAILED",
          findingsCount: 0,
          message: "gitleaks scan timed out",
          durationMs: Date.now() - startedAt,
        },
      };
    }

    // Exit code 0 = clean, 1 = leaks found.
    if (!fs.existsSync(reportPath)) {
      const failed = result.exitCode !== 0 && result.exitCode !== 1;
      return {
        findings: [],
        summary: {
          source: "gitleaks",
          status: failed ? "FAILED" : "COMPLETED",
          findingsCount: 0,
          ...(failed ? { message: "gitleaks exited without producing a report" } : {}),
          durationMs: Date.now() - startedAt,
        },
      };
    }

    const rawText = fs.readFileSync(reportPath, "utf8").trim();
    const rawRecords = rawText ? (JSON.parse(rawText) as RawGitleaksFinding[]) : [];
    const safeRecords = redactGitleaksRecords(Array.isArray(rawRecords) ? rawRecords : []);
    const detectedAt = new Date().toISOString();

    const findings: Finding[] = safeRecords.map((item) => {
      const fingerprint = computeFindingFingerprint(
        "gitleaks",
        item.ruleId,
        item.filePath,
        item.lineNumber,
      );

      return {
        id: `secret-${fingerprint.slice(0, 12)}`,
        fingerprint,
        source: "gitleaks",
        category: "secret",
        ruleId: item.ruleId,
        title: `Exposed secret detected (${item.ruleId}) ${item.redactedMarker}`,
        description: `${item.description}. Value redacted as ${item.redactedMarker}; never sent to any AI model.`,
        severity: "critical",
        filePath: item.filePath,
        lineNumber: item.lineNumber,
        priority: "P0",
        priorityReason: "Potential exposed credential — requires immediate human review and rotation.",
        status: "SKIPPED_HUMAN_ONLY",
        recommendation:
          "Revoke and rotate this credential immediately via the provider, remove it from git history, and load secrets from environment variables or a secret manager.",
        detectedAt,
      };
    });

    return {
      findings,
      summary: {
        source: "gitleaks",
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
        source: "gitleaks",
        status: "FAILED",
        findingsCount: 0,
        message: `Failed to process gitleaks report: ${message}`,
        durationMs: Date.now() - startedAt,
      },
    };
  } finally {
    removeFileQuietly(reportPath);
  }
}
