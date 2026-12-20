import fs from "node:fs";
import path from "node:path";
import type { NightWatchConfig } from "../config.js";
import type { RunLogger } from "../logger.js";
import { runGitleaksScanner } from "../scanners/gitleaks.js";
import { runOsvScanner } from "../scanners/osv.js";
import { runSemgrepScanner, type CommandExecutor } from "../scanners/semgrep.js";
import { runSonarScanner } from "../scanners/sonar.js";
import { runCommand } from "../utils/exec.js";
import type {
  Finding,
  QualityGateState,
  RepositoryAudit,
  ScannerExecutionSummary,
} from "../types.js";

const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "target",
  ".venv",
  "venv",
  "__pycache__",
  "clones",
  "runs",
]);

const EXTENSION_TO_LANG: Readonly<Record<string, string>> = {
  ".ts": "TypeScript",
  ".tsx": "TypeScript",
  ".js": "JavaScript",
  ".jsx": "JavaScript",
  ".mjs": "JavaScript",
  ".java": "Java",
  ".py": "Python",
  ".go": "Go",
  ".rs": "Rust",
  ".cs": "C#",
  ".rb": "Ruby",
};

const BUILD_FILE_LABELS: readonly [string, string][] = [
  ["package.json", "npm"],
  ["pom.xml", "maven"],
  ["build.gradle", "gradle"],
  ["build.gradle.kts", "gradle"],
  ["pyproject.toml", "python-pyproject"],
  ["requirements.txt", "pip"],
  ["go.mod", "go-modules"],
  ["Cargo.toml", "cargo"],
];

function walkRepoStats(repoPath: string): { fileCount: number; langCounts: Map<string, number> } {
  let fileCount = 0;
  const langCounts = new Map<string, number>();
  const stack: string[] = [repoPath];

  while (stack.length > 0) {
    const currentDir = stack.pop();
    if (!currentDir) {
      continue;
    }
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          stack.push(path.join(currentDir, entry.name));
        }
        continue;
      }
      if (!entry.isFile()) {
        continue;
      }
      fileCount += 1;
      const ext = path.extname(entry.name).toLowerCase();
      const lang = EXTENSION_TO_LANG[ext];
      if (lang) {
        langCounts.set(lang, (langCounts.get(lang) ?? 0) + 1);
      }
    }
  }

  return { fileCount, langCounts };
}

function pickPrimaryLanguage(langCounts: Map<string, number>): string {
  let bestLang = "Unknown";
  let bestCount = 0;
  for (const [lang, count] of langCounts.entries()) {
    if (count > bestCount) {
      bestLang = lang;
      bestCount = count;
    }
  }
  return bestLang;
}

function detectBuildSystems(repoPath: string): string[] {
  const systems: string[] = [];
  for (const [filename, label] of BUILD_FILE_LABELS) {
    if (fs.existsSync(path.join(repoPath, filename)) && !systems.includes(label)) {
      systems.push(label);
    }
  }
  return systems;
}

function detectDefaultTestCommand(
  repoPath: string,
  buildSystems: readonly string[],
  configuredTestCmd: string,
): string {
  if (configuredTestCmd.trim()) {
    return configuredTestCmd.trim();
  }
  if (buildSystems.includes("npm") && fs.existsSync(path.join(repoPath, "package.json"))) {
    return "npm test";
  }
  if (buildSystems.includes("maven")) {
    return "mvn test";
  }
  if (buildSystems.includes("gradle")) {
    return "gradle test";
  }
  if (buildSystems.includes("python-pyproject") || buildSystems.includes("pip")) {
    return "pytest";
  }
  if (buildSystems.includes("go-modules")) {
    return "go test ./...";
  }
  return "";
}

export async function auditRepository(
  repoPath: string,
  configuredBranch: string,
  configuredTestCmd: string,
  execFn: CommandExecutor = runCommand,
): Promise<RepositoryAudit> {
  const { fileCount, langCounts } = walkRepoStats(repoPath);
  const buildSystems = detectBuildSystems(repoPath);
  const commitRes = await execFn("git", ["rev-parse", "--short", "HEAD"], {
    cwd: repoPath,
    timeoutMs: 15_000,
  });
  const branchRes = await execFn("git", ["rev-parse", "--abbrev-ref", "HEAD"], {
    cwd: repoPath,
    timeoutMs: 15_000,
  });

  const detectedBranch =
    branchRes.exitCode === 0 && branchRes.stdout.trim() && branchRes.stdout.trim() !== "HEAD"
      ? branchRes.stdout.trim()
      : configuredBranch || "main";

  return {
    repoPath,
    repoName: path.basename(repoPath),
    defaultBranch: configuredBranch || detectedBranch,
    currentCommit: commitRes.exitCode === 0 ? commitRes.stdout.trim() || "unknown" : "unknown",
    primaryLanguage: pickPrimaryLanguage(langCounts),
    buildSystems,
    detectedTestCommand: detectDefaultTestCommand(repoPath, buildSystems, configuredTestCmd),
    fileCount,
    auditedAt: new Date().toISOString(),
  };
}

export interface ScanSuiteResult {
  readonly findings: Finding[];
  readonly summaries: ScannerExecutionSummary[];
  readonly qualityGate: QualityGateState;
}

export async function runAllScanners(
  config: NightWatchConfig,
  repoPath: string,
  logger: RunLogger,
  options?: {
    cycleNumber?: number;
    execFn?: CommandExecutor;
    fetchFn?: typeof fetch;
  },
): Promise<ScanSuiteResult> {
  const execFn = options?.execFn ?? runCommand;
  const fetchFn = options?.fetchFn ?? fetch;
  const findings: Finding[] = [];
  const summaries: ScannerExecutionSummary[] = [];

  const logSummary = (summary: ScannerExecutionSummary): void => {
    summaries.push(summary);
    if (summary.status === "UNAVAILABLE") {
      logger.warn(
        "auditor-agent",
        "SCANNER_UNAVAILABLE",
        `${summary.source} unavailable: ${summary.message ?? "not installed"}`,
        { cycleNumber: options?.cycleNumber, step: "SCAN_ALL", data: { source: summary.source } },
      );
      return;
    }
    if (summary.status === "FAILED") {
      logger.warn(
        "auditor-agent",
        "SCANNER_FAILED",
        `${summary.source} failed: ${summary.message ?? "unknown error"}`,
        { cycleNumber: options?.cycleNumber, step: "SCAN_ALL", data: { source: summary.source } },
      );
      return;
    }
    logger.info(
      "auditor-agent",
      "SCAN_COMPLETED",
      `${summary.source} completed with ${summary.findingsCount} findings`,
      {
        cycleNumber: options?.cycleNumber,
        step: "SCAN_ALL",
        data: { source: summary.source, findingsCount: summary.findingsCount },
      },
    );
  };

  // Run scanners independently so a failure or missing binary never stops the others.
  const sonarOut = await runSonarScanner(
    {
      hostUrl: config.sonarHostUrl,
      token: config.sonarToken,
      projectKey: config.sonarTargetProjectKey,
      organization: config.sonarOrganization || undefined,
      secretValues: config.secretValues,
    },
    fetchFn,
  );
  findings.push(...sonarOut.findings);
  logSummary(sonarOut.summary);

  const semgrepOut = await runSemgrepScanner(repoPath, {
    knownSecrets: config.secretValues,
    execFn,
  });
  findings.push(...semgrepOut.findings);
  logSummary(semgrepOut.summary);

  const gitleaksOut = await runGitleaksScanner(repoPath, {
    knownSecrets: config.secretValues,
    execFn,
  });
  findings.push(...gitleaksOut.findings);
  logSummary(gitleaksOut.summary);

  const osvOut = await runOsvScanner(repoPath, {
    knownSecrets: config.secretValues,
    execFn,
  });
  findings.push(...osvOut.findings);
  logSummary(osvOut.summary);

  return {
    findings,
    summaries,
    qualityGate: sonarOut.qualityGate,
  };
}
