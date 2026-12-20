import fs from "node:fs";
import path from "node:path";
import type { LogEvent, LogLevel, WorkflowStep } from "./types.js";

const SECRET_REPLACEMENT = "[REDACTED]";

const SECRET_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]{1,40}PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]{1,40}PRIVATE KEY-----/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,255}\b/g,
  /\bsk-[A-Za-z0-9_-]{16,255}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,45}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bsqu_[A-Fa-f0-9]{30,64}\b/g,
  /\bxox[bpars]-[A-Za-z0-9-]{10,100}\b/g,
  /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+/g,
  /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+/g,
  /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]{8,}=*/gi,
  /((?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|sonar[_-]?token|github[_-]?token)\s*[:=]\s*["']?)([^\s"',;}{]{6,})(["']?)/gi,
];

export function redactSecrets(
  input: string,
  knownSecrets: readonly string[] = [],
): string {
  if (!input) {
    return input;
  }

  let output = input;
  const sortedSecrets = [...knownSecrets]
    .filter((secret) => secret.length >= 6)
    .sort((a, b) => b.length - a.length);

  for (const secret of sortedSecrets) {
    output = output.split(secret).join(SECRET_REPLACEMENT);
  }

  for (const pattern of SECRET_PATTERNS) {
    if (pattern.source.startsWith("\\b(Bearer|Basic)")) {
      output = output.replace(pattern, "$1 [REDACTED]");
    } else if (pattern.source.startsWith("((?:password")) {
      output = output.replace(pattern, "$1[REDACTED]$3");
    } else {
      output = output.replace(pattern, SECRET_REPLACEMENT);
    }
  }

  return output;
}

export function redactUnknown(
  value: unknown,
  knownSecrets: readonly string[] = [],
  seen: WeakSet<object> = new WeakSet(),
): unknown {
  if (typeof value === "string") {
    return redactSecrets(value, knownSecrets);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactUnknown(item, knownSecrets, seen));
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (/^(?:password|secret|token|authorization|apikey|api_key|webhookurl|webhook_url)$/i.test(k)) {
      out[k] = SECRET_REPLACEMENT;
    } else {
      out[k] = redactUnknown(v, knownSecrets, seen);
    }
  }
  return out;
}

const LEVEL_WEIGHT: Record<LogLevel, number> = {
  INFO: 1,
  WARN: 2,
  ERROR: 3,
};

export interface LogOptions {
  readonly cycleNumber?: number;
  readonly step?: WorkflowStep;
  readonly data?: Record<string, unknown>;
}

export class RunLogger {
  private readonly logFilePath: string;
  private readonly minLevel: LogLevel;
  private readonly knownSecrets: readonly string[];
  private readonly echoToConsole: boolean;
  readonly runId: string;

  constructor(
    runsDir: string,
    runId: string,
    options?: {
      minLevel?: LogLevel;
      knownSecrets?: readonly string[];
      echoToConsole?: boolean;
    },
  ) {
    this.runId = runId;
    this.minLevel = options?.minLevel ?? "INFO";
    this.knownSecrets = options?.knownSecrets ?? [];
    this.echoToConsole = options?.echoToConsole ?? true;

    const runDir = path.join(runsDir, runId);
    fs.mkdirSync(runDir, { recursive: true });
    this.logFilePath = path.join(runDir, "events.jsonl");
  }

  getFilePath(): string {
    return this.logFilePath;
  }

  log(
    level: LogLevel,
    agent: string,
    event: string,
    message: string,
    options?: LogOptions,
  ): LogEvent {
    const safeEvent: LogEvent = {
      timestamp: new Date().toISOString(),
      runId: this.runId,
      agent: redactSecrets(agent, this.knownSecrets),
      level,
      event: redactSecrets(event, this.knownSecrets),
      message: redactSecrets(message, this.knownSecrets),
      ...(options?.cycleNumber !== undefined ? { cycleNumber: options.cycleNumber } : {}),
      ...(options?.step !== undefined ? { step: options.step } : {}),
      ...(options?.data !== undefined
        ? { data: redactUnknown(options.data, this.knownSecrets) as Record<string, unknown> }
        : {}),
    };

    if (LEVEL_WEIGHT[level] >= LEVEL_WEIGHT[this.minLevel]) {
      fs.appendFileSync(this.logFilePath, `${JSON.stringify(safeEvent)}\n`, "utf8");
      if (this.echoToConsole) {
        const prefix = `[${safeEvent.timestamp}] [${safeEvent.level}] [${safeEvent.agent}] ${safeEvent.event}:`;
        const line = `${prefix} ${safeEvent.message}`;
        if (level === "ERROR") {
          console.error(line);
        } else if (level === "WARN") {
          console.warn(line);
        } else {
          console.log(line);
        }
      }
    }

    return safeEvent;
  }

  info(agent: string, event: string, message: string, options?: LogOptions): LogEvent {
    return this.log("INFO", agent, event, message, options);
  }

  warn(agent: string, event: string, message: string, options?: LogOptions): LogEvent {
    return this.log("WARN", agent, event, message, options);
  }

  error(agent: string, event: string, message: string, options?: LogOptions): LogEvent {
    return this.log("ERROR", agent, event, message, options);
  }
}

export function readLogEvents(logFilePath: string): LogEvent[] {
  if (!fs.existsSync(logFilePath)) {
    return [];
  }
  const lines = fs.readFileSync(logFilePath, "utf8").split(/\r?\n/);
  const events: LogEvent[] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      continue;
    }
    try {
      events.push(JSON.parse(trimmed) as LogEvent);
    } catch {
      // Ignore a trailing partial line caused by an abrupt crash.
    }
  }
  return events;
}
