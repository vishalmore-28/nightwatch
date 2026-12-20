import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { redactSecrets } from "../logger.js";
import type { CommandResult } from "../types.js";

const DEFAULT_TIMEOUT_MS = 120_000;
const DEFAULT_MAX_BUFFER_BYTES = 4 * 1024 * 1024;

const STRIPPED_ENV_KEYS = new Set([
  "SONAR_TOKEN",
  "GITHUB_TOKEN",
  "GH_TOKEN",
  "DISCORD_WEBHOOK_URL",
  "SLACK_WEBHOOK_URL",
  "NPM_TOKEN",
]);

export interface ExecOptions {
  readonly cwd?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly timeoutMs?: number;
  readonly input?: string;
  readonly knownSecrets?: readonly string[];
  readonly maxBufferBytes?: number;
}

export function buildSafeEnv(
  baseEnv: NodeJS.ProcessEnv = process.env,
  extraEnv: NodeJS.ProcessEnv = {},
): NodeJS.ProcessEnv {
  const safe: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(baseEnv)) {
    if (STRIPPED_ENV_KEYS.has(key.toUpperCase())) {
      continue;
    }
    if (value !== undefined) {
      safe[key] = value;
    }
  }
  for (const [key, value] of Object.entries(extraEnv)) {
    if (value !== undefined) {
      safe[key] = value;
    }
  }
  return safe;
}

export function splitCommandString(commandLine: string): {
  command: string;
  args: string[];
} {
  const tokens: string[] = [];
  let current = "";
  let quote: '"' | "'" | null = null;

  for (let i = 0; i < commandLine.length; i += 1) {
    const ch = commandLine[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
    } else {
      current += ch;
    }
  }

  if (current.length > 0) {
    tokens.push(current);
  }

  const [command = "", ...args] = tokens;
  return { command, args };
}

function terminateProcess(pid: number | undefined, childKill: () => boolean): void {
  if (process.platform === "win32" && pid !== undefined) {
    try {
      const systemRoot = process.env.SystemRoot || "C:\\Windows";
      const taskkillPath = path.join(systemRoot, "System32", "taskkill.exe");
      const killer = spawn(taskkillPath, ["/PID", String(pid), "/T", "/F"], {
        shell: false,
        stdio: "ignore",
      });
      killer.on("error", () => {
        childKill();
      });
      return;
    } catch {
      childKill();
      return;
    }
  }
  childKill();
}

function appendChunk(
  chunks: Buffer[],
  currentBytes: number,
  chunk: Buffer,
  maxBytes: number,
): number {
  if (currentBytes >= maxBytes) {
    return currentBytes;
  }
  const remaining = maxBytes - currentBytes;
  if (chunk.length <= remaining) {
    chunks.push(chunk);
    return currentBytes + chunk.length;
  }
  chunks.push(chunk.subarray(0, remaining));
  return maxBytes;
}

function resolveWindowsNodeShim(
  command: string,
  args: readonly string[],
): { command: string; args: readonly string[] } {
  if (process.platform !== "win32") {
    return { command, args };
  }
  const normalized = command.toLowerCase();
  const shimScript =
    normalized === "npm" || normalized === "npm.cmd"
      ? "npm-cli.js"
      : normalized === "npx" || normalized === "npx.cmd"
        ? "npx-cli.js"
        : null;
  if (!shimScript) {
    return { command, args };
  }
  const candidate = path.join(
    path.dirname(process.execPath),
    "node_modules",
    "npm",
    "bin",
    shimScript,
  );
  if (fs.existsSync(candidate)) {
    return { command: process.execPath, args: [candidate, ...args] };
  }
  return { command, args };
}

export async function runCommand(
  command: string,
  args: readonly string[],
  options: ExecOptions = {},
): Promise<CommandResult> {
  const startedAt = Date.now();
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBufferBytes ?? DEFAULT_MAX_BUFFER_BYTES;
  const knownSecrets = options.knownSecrets ?? [];

  if (!command.trim()) {
    return {
      command,
      args,
      exitCode: null,
      stdout: "",
      stderr: "Empty command provided",
      timedOut: false,
      notFound: true,
      durationMs: 0,
    };
  }

  const resolved = resolveWindowsNodeShim(command, args);

  return new Promise<CommandResult>((resolve) => {
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let timedOut = false;
    let notFound = false;
    let settled = false;

    const finish = (exitCode: number | null, fallbackError?: string): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);

      const rawStdout = Buffer.concat(stdoutChunks).toString("utf8");
      const rawStderr = fallbackError
        ? `${Buffer.concat(stderrChunks).toString("utf8")}\n${fallbackError}`.trim()
        : Buffer.concat(stderrChunks).toString("utf8");

      resolve({
        command,
        args,
        exitCode,
        stdout: redactSecrets(rawStdout, knownSecrets),
        stderr: redactSecrets(rawStderr, knownSecrets),
        timedOut,
        notFound,
        durationMs: Date.now() - startedAt,
      });
    };

    const child = spawn(resolved.command, [...resolved.args], {
      cwd: options.cwd,
      env: options.env ?? buildSafeEnv(),
      shell: false,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    const timer = setTimeout(() => {
      timedOut = true;
      terminateProcess(child.pid, () => child.kill("SIGKILL"));
      finish(null, `Command timed out after ${timeoutMs}ms`);
    }, timeoutMs);

    child.stdout?.on("data", (chunk: Buffer) => {
      stdoutBytes = appendChunk(stdoutChunks, stdoutBytes, chunk, maxBytes);
    });

    child.stderr?.on("data", (chunk: Buffer) => {
      stderrBytes = appendChunk(stderrChunks, stderrBytes, chunk, maxBytes);
    });

    child.on("error", (error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") {
        notFound = true;
      }
      finish(null, error.message);
    });

    child.on("close", (code) => {
      finish(code);
    });

    if (options.input !== undefined && child.stdin) {
      child.stdin.write(options.input, "utf8");
      child.stdin.end();
    } else if (child.stdin) {
      child.stdin.end();
    }
  });
}

export function truncateSummary(text: string, maxChars = 1_500): string {
  const cleaned = text.trim();
  if (cleaned.length <= maxChars) {
    return cleaned;
  }
  return `${cleaned.slice(0, maxChars)}\n...[truncated ${cleaned.length - maxChars} chars]`;
}
