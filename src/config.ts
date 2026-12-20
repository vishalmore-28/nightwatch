import fs from "node:fs";
import path from "node:path";
import type { LogLevel } from "./types.js";

const SENSITIVE_ENV_KEYS = [
  "SONAR_TOKEN",
  "GITHUB_TOKEN",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "GEMINI_API_KEY",
  "DISCORD_WEBHOOK_URL",
  "SLACK_WEBHOOK_URL",
] as const;

export interface NightWatchConfig {
  readonly targetRepoPath: string;
  readonly targetRepoUrl: string;
  readonly targetDefaultBranch: string;
  readonly targetTestCmd: string;
  readonly sonarHostUrl: string;
  readonly sonarToken: string;
  readonly sonarTargetProjectKey: string;
  readonly sonarOrganization: string;
  readonly githubToken: string;
  readonly enableDraftPr: boolean;
  readonly tirionCommand: string;
  readonly tirionPermissionMode: string;
  readonly tirionTimeoutMs: number;
  readonly tirionProviderProfile: string;
  readonly tirionBaseModel: string;
  readonly omegaModel: string;
  readonly omegaProvider: string;
  readonly scanIntervalMinutes: number;
  readonly totalRuntimeHours: number;
  readonly maxTasksPerCycle: number;
  readonly maxFixAttemptsPerRun: number;
  readonly heartbeatIntervalSeconds: number;
  readonly discordWebhookUrl: string;
  readonly slackWebhookUrl: string;
  readonly runsDir: string;
  readonly clonesDir: string;
  readonly logLevel: LogLevel;
  readonly secretValues: readonly string[];
}

function stripOuterQuotes(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length >= 2) {
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

export function loadDotEnvFile(filePath: string): void {
  if (!fs.existsSync(filePath)) {
    return;
  }
  const content = fs.readFileSync(filePath, "utf8");
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const eqIndex = line.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }
    const key = line.slice(0, eqIndex).trim();
    if (!/^[A-Z_][A-Z0-9_]*$/i.test(key)) {
      continue;
    }
    if (process.env[key] !== undefined) {
      continue;
    }
    process.env[key] = stripOuterQuotes(line.slice(eqIndex + 1));
  }
}

function readString(env: NodeJS.ProcessEnv, key: string, fallback = ""): string {
  const raw = env[key];
  return typeof raw === "string" ? raw.trim() : fallback;
}

function readPositiveNumber(
  env: NodeJS.ProcessEnv,
  key: string,
  fallback: number,
): number {
  const raw = readString(env, key);
  if (!raw) {
    return fallback;
  }
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function readBoolean(env: NodeJS.ProcessEnv, key: string, fallback = false): boolean {
  const raw = readString(env, key).toLowerCase();
  if (!raw) {
    return fallback;
  }
  return raw === "true" || raw === "1" || raw === "yes";
}

function readLogLevel(env: NodeJS.ProcessEnv): LogLevel {
  const raw = readString(env, "LOG_LEVEL", "INFO").toUpperCase();
  if (raw === "WARN" || raw === "ERROR") {
    return raw;
  }
  return "INFO";
}

export function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === "/") {
    end -= 1;
  }
  return value.slice(0, end);
}

export function collectKnownSecrets(env: NodeJS.ProcessEnv): string[] {
  const values: string[] = [];
  for (const key of SENSITIVE_ENV_KEYS) {
    const val = env[key];
    if (typeof val === "string" && val.trim().length >= 6) {
      values.push(val.trim());
    }
  }
  return values.sort((a, b) => b.length - a.length);
}

export function loadConfig(
  cwd: string = process.cwd(),
  env: NodeJS.ProcessEnv = process.env,
): NightWatchConfig {
  if (env === process.env) {
    loadDotEnvFile(path.join(cwd, ".env"));
  }

  const runsDirRaw = readString(env, "RUNS_DIR", "runs");
  const clonesDirRaw = readString(env, "CLONES_DIR", "clones");

  return {
    targetRepoPath: readString(env, "TARGET_REPO_PATH"),
    targetRepoUrl: readString(env, "TARGET_REPO_URL"),
    targetDefaultBranch: readString(env, "TARGET_DEFAULT_BRANCH", "main"),
    targetTestCmd: readString(env, "TARGET_TEST_CMD"),
    sonarHostUrl: trimTrailingSlashes(readString(env, "SONAR_HOST_URL", "https://sonarcloud.io")),
    sonarToken: readString(env, "SONAR_TOKEN"),
    sonarTargetProjectKey: readString(env, "SONAR_TARGET_PROJECT_KEY"),
    sonarOrganization: readString(env, "SONAR_ORGANIZATION"),
    githubToken: readString(env, "GITHUB_TOKEN"),
    enableDraftPr: readBoolean(env, "ENABLE_DRAFT_PR", false),
    tirionCommand: readString(env, "TIRION_COMMAND", "tirion"),
    tirionPermissionMode: readString(env, "TIRION_PERMISSION_MODE", "allow-and-record"),
    tirionTimeoutMs: Math.floor(readPositiveNumber(env, "TIRION_TIMEOUT_MS", 300_000)),
    tirionProviderProfile: readString(env, "TIRION_PROVIDER_PROFILE"),
    tirionBaseModel: readString(env, "TIRION_BASE_MODEL"),
    omegaModel: readString(env, "OMEGA_MODEL", "echo"),
    omegaProvider: readString(env, "OMEGA_PROVIDER", "echo"),
    scanIntervalMinutes: readPositiveNumber(env, "SCAN_INTERVAL_MINUTES", 35),
    totalRuntimeHours: readPositiveNumber(env, "TOTAL_RUNTIME_HOURS", 6.5),
    maxTasksPerCycle: Math.floor(readPositiveNumber(env, "MAX_TASKS_PER_CYCLE", 3)),
    maxFixAttemptsPerRun: Math.floor(readPositiveNumber(env, "MAX_FIX_ATTEMPTS_PER_RUN", 6)),
    heartbeatIntervalSeconds: Math.floor(readPositiveNumber(env, "HEARTBEAT_INTERVAL_SECONDS", 300)),
    discordWebhookUrl: readString(env, "DISCORD_WEBHOOK_URL"),
    slackWebhookUrl: readString(env, "SLACK_WEBHOOK_URL"),
    runsDir: path.isAbsolute(runsDirRaw) ? runsDirRaw : path.join(cwd, runsDirRaw),
    clonesDir: path.isAbsolute(clonesDirRaw) ? clonesDirRaw : path.join(cwd, clonesDirRaw),
    logLevel: readLogLevel(env),
    secretValues: collectKnownSecrets(env),
  };
}
