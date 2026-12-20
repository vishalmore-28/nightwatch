import path from "node:path";
import { computeFindingFingerprint } from "../checkpoint.js";
import { redactSecrets } from "../logger.js";
import { runCommand } from "../utils/exec.js";
import type { CommandExecutor } from "./semgrep.js";
import type { Finding, FindingSeverity, ScannerExecutionSummary } from "../types.js";

export interface OsvScanOutput {
  readonly findings: Finding[];
  readonly summary: ScannerExecutionSummary;
}

interface OsvEvent {
  readonly fixed?: string;
}

interface OsvRange {
  readonly events?: readonly OsvEvent[];
}

interface OsvAffected {
  readonly ranges?: readonly OsvRange[];
}

interface OsvVulnerability {
  readonly id?: string;
  readonly aliases?: readonly string[];
  readonly summary?: string;
  readonly database_specific?: { readonly severity?: string };
  readonly affected?: readonly OsvAffected[];
}

interface OsvPackageEntry {
  readonly package?: {
    readonly name?: string;
    readonly version?: string;
    readonly ecosystem?: string;
  };
  readonly vulnerabilities?: readonly OsvVulnerability[];
}

interface OsvSourceResult {
  readonly source?: { readonly path?: string };
  readonly packages?: readonly OsvPackageEntry[];
}

interface OsvJsonOutput {
  readonly results?: readonly OsvSourceResult[];
}

function mapOsvSeverity(raw: string | undefined): FindingSeverity {
  switch ((raw ?? "").toUpperCase()) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
      return "high";
    case "MODERATE":
    case "MEDIUM":
      return "medium";
    case "LOW":
      return "low";
    default:
      return "high";
  }
}

function findFixedVersion(vuln: OsvVulnerability): string | undefined {
  for (const affected of vuln.affected ?? []) {
    for (const range of affected.ranges ?? []) {
      for (const event of range.events ?? []) {
        if (event.fixed) {
          return event.fixed;
        }
      }
    }
  }
  return undefined;
}

function makeRelativePath(repoPath: string, sourcePath: string): string {
  const relative = path.isAbsolute(sourcePath)
    ? path.relative(repoPath, sourcePath)
    : sourcePath;
  return relative.replaceAll("\\", "/");
}

function parseOsvFindings(
  parsed: OsvJsonOutput,
  repoPath: string,
  knownSecrets: readonly string[],
): Finding[] {
  const findings: Finding[] = [];
  const detectedAt = new Date().toISOString();

  for (const result of parsed.results ?? []) {
    const filePath = makeRelativePath(repoPath, result.source?.path ?? "unknown");
    for (const pkgEntry of result.packages ?? []) {
      const packageName = pkgEntry.package?.name ?? "unknown-package";
      const installedVersion = pkgEntry.package?.version ?? "unknown";

      for (const vuln of pkgEntry.vulnerabilities ?? []) {
        const primaryId = vuln.id ?? "OSV-UNKNOWN";
        const aliases = Array.isArray(vuln.aliases) ? vuln.aliases : [];
        const vulnerabilityIds = [...new Set([primaryId, ...aliases])];
        const fixedVersion = findFixedVersion(vuln);
        const fingerprint = computeFindingFingerprint(
          "osv",
          `${primaryId}:${packageName}@${installedVersion}`,
          filePath,
          0,
        );
        const summaryText = redactSecrets(
          vuln.summary ?? `Known vulnerability ${primaryId} affects ${packageName}@${installedVersion}`,
          knownSecrets,
        );
        const upgradeAdvice = fixedVersion
          ? `Investigate upgrading ${packageName} from ${installedVersion} to ${fixedVersion} and re-run tests.`
          : `Review advisory ${vulnerabilityIds.join(", ")} for ${packageName}@${installedVersion} for mitigation options.`;

        findings.push({
          id: `osv-${fingerprint.slice(0, 12)}`,
          fingerprint,
          source: "osv",
          category: "dependency",
          ruleId: primaryId,
          title: `${packageName}@${installedVersion}: ${primaryId}`,
          description: summaryText,
          severity: mapOsvSeverity(vuln.database_specific?.severity),
          filePath,
          lineNumber: 0,
          priority: "P2",
          priorityReason: "Pending triage",
          status: "OPEN",
          packageName,
          installedVersion,
          ...(fixedVersion ? { fixedVersion } : {}),
          vulnerabilityIds,
          recommendation: upgradeAdvice,
          detectedAt,
        });
      }
    }
  }

  return findings;
}

export async function runOsvScanner(
  repoPath: string,
  options?: {
    knownSecrets?: readonly string[];
    timeoutMs?: number;
    execFn?: CommandExecutor;
  },
): Promise<OsvScanOutput> {
  const startedAt = Date.now();
  const execFn = options?.execFn ?? runCommand;
  const knownSecrets = options?.knownSecrets ?? [];

  const result = await execFn(
    "osv-scanner",
    ["--format", "json", "--recursive", repoPath],
    {
      cwd: repoPath,
      timeoutMs: options?.timeoutMs ?? 180_000,
      knownSecrets,
    },
  );

  if (result.notFound) {
    return {
      findings: [],
      summary: {
        source: "osv",
        status: "UNAVAILABLE",
        findingsCount: 0,
        message: "osv-scanner CLI is not installed or not on PATH",
        durationMs: Date.now() - startedAt,
      },
    };
  }

  if (result.timedOut) {
    return {
      findings: [],
      summary: {
        source: "osv",
        status: "FAILED",
        findingsCount: 0,
        message: "osv-scanner timed out",
        durationMs: Date.now() - startedAt,
      },
    };
  }

  // osv-scanner exits with 1 when vulnerabilities are found, 128 when no lockfiles exist.
  if (!result.stdout.trim()) {
    const failed = result.exitCode !== 0 && result.exitCode !== 1 && result.exitCode !== 128;
    return {
      findings: [],
      summary: {
        source: "osv",
        status: failed ? "FAILED" : "COMPLETED",
        findingsCount: 0,
        ...(failed ? { message: result.stderr.slice(0, 240) || "osv-scanner returned no output" } : {}),
        ...(result.exitCode === 128 ? { message: "No supported dependency manifests/lockfiles found" } : {}),
        durationMs: Date.now() - startedAt,
      },
    };
  }

  try {
    const parsed = JSON.parse(result.stdout) as OsvJsonOutput;
    const findings = parseOsvFindings(parsed, repoPath, knownSecrets);
    return {
      findings,
      summary: {
        source: "osv",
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
        source: "osv",
        status: "FAILED",
        findingsCount: 0,
        message: `Failed to parse osv-scanner JSON output: ${redactSecrets(message, knownSecrets)}`,
        durationMs: Date.now() - startedAt,
      },
    };
  }
}
