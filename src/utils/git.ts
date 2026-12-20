import { runCommand } from "./exec.js";
import type { CommandExecutor } from "../scanners/semgrep.js";

export interface GitOperationResult {
  readonly ok: boolean;
  readonly message: string;
  readonly reusedExisting?: boolean;
}

export interface PullRequestResult {
  readonly status: "OPENED_DRAFT" | "SKIPPED" | "FAILED";
  readonly url?: string;
  readonly message: string;
}

export function buildRemediationBranchName(shortFingerprint: string): string {
  const safeSlug = shortFingerprint.toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 16);
  if (!safeSlug) {
    throw new Error("Invalid task fingerprint for git branch name");
  }
  return `nightwatch/${safeSlug}`;
}

export async function getCurrentBranch(
  repoPath: string,
  execFn: CommandExecutor = runCommand,
): Promise<string> {
  const res = await execFn("git", ["rev-parse", "--abbrev-ref", "HEAD"], {
    cwd: repoPath,
    timeoutMs: 15_000,
  });
  return res.exitCode === 0 ? res.stdout.trim() : "";
}

export async function hasUncommittedChanges(
  repoPath: string,
  execFn: CommandExecutor = runCommand,
): Promise<boolean> {
  const res = await execFn("git", ["status", "--porcelain"], {
    cwd: repoPath,
    timeoutMs: 15_000,
  });
  return res.exitCode === 0 && res.stdout.trim().length > 0;
}

export async function branchExists(
  repoPath: string,
  branchName: string,
  execFn: CommandExecutor = runCommand,
): Promise<boolean> {
  const res = await execFn(
    "git",
    ["show-ref", "--verify", "--quiet", `refs/heads/${branchName}`],
    {
      cwd: repoPath,
      timeoutMs: 15_000,
    },
  );
  return res.exitCode === 0;
}

/**
 * Switches to an isolated `nightwatch/<id>` branch without touching the default branch.
 * On crash recovery, safely reuses an existing remediation branch instead of failing with
 * "branch already exists", while refusing to clobber unrelated dirty edits on main.
 */
export async function ensureIsolatedBranch(
  repoPath: string,
  defaultBranch: string,
  branchName: string,
  options?: {
    resumeExisting?: boolean;
    execFn?: CommandExecutor;
  },
): Promise<GitOperationResult> {
  const execFn = options?.execFn ?? runCommand;
  if (!branchName.startsWith("nightwatch/") || branchName === defaultBranch) {
    return {
      ok: false,
      message: `Refusing unsafe branch name "${branchName}"`,
    };
  }

  const current = await getCurrentBranch(repoPath, execFn);
  const dirty = await hasUncommittedChanges(repoPath, execFn);
  const exists = await branchExists(repoPath, branchName, execFn);

  // Protect unrelated user changes sitting on default or another unrelated branch.
  if (dirty && current !== branchName) {
    return {
      ok: false,
      message: `Repository has uncommitted changes on branch "${current || "unknown"}"; refusing to overwrite user work.`,
    };
  }

  if (exists && (options?.resumeExisting || current === branchName)) {
    if (current !== branchName) {
      const checkoutRes = await execFn("git", ["checkout", branchName], {
        cwd: repoPath,
        timeoutMs: 20_000,
      });
      if (checkoutRes.exitCode !== 0) {
        return {
          ok: false,
          message: `Failed to check out existing branch ${branchName}: ${checkoutRes.stderr}`,
        };
      }
    }
    return {
      ok: true,
      reusedExisting: true,
      message: `Reused existing remediation branch ${branchName}`,
    };
  }

  // Create or safely reset the isolated branch off defaultBranch without altering defaultBranch.
  const createRes = await execFn("git", ["checkout", "-B", branchName, defaultBranch], {
    cwd: repoPath,
    timeoutMs: 20_000,
  });
  if (createRes.exitCode !== 0) {
    return {
      ok: false,
      message: `Failed to prepare branch ${branchName} from ${defaultBranch}: ${createRes.stderr}`,
    };
  }

  return {
    ok: true,
    reusedExisting: exists,
    message: exists
      ? `Reset isolated remediation branch ${branchName} from ${defaultBranch}`
      : `Created isolated remediation branch ${branchName} from ${defaultBranch}`,
  };
}

export async function listChangedFiles(
  repoPath: string,
  defaultBranch: string,
  execFn: CommandExecutor = runCommand,
): Promise<string[]> {
  const diffRes = await execFn("git", ["diff", "--name-only", defaultBranch], {
    cwd: repoPath,
    timeoutMs: 15_000,
  });
  const statusRes = await execFn("git", ["status", "--porcelain"], {
    cwd: repoPath,
    timeoutMs: 15_000,
  });

  const files = new Set<string>();
  if (diffRes.exitCode === 0) {
    for (const line of diffRes.stdout.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed) {
        files.add(trimmed.replaceAll("\\", "/"));
      }
    }
  }
  if (statusRes.exitCode === 0) {
    for (const line of statusRes.stdout.split(/\r?\n/)) {
      const entry = line.slice(3).trim();
      if (entry) {
        files.add(entry.replaceAll("\\", "/"));
      }
    }
  }
  return [...files];
}

async function stageAndCommitOnRemediationBranch(
  repoPath: string,
  defaultBranch: string,
  branchName: string,
  commitMessage: string,
  execFn: CommandExecutor,
): Promise<{ ok: boolean; committed: boolean; message: string }> {
  const current = await getCurrentBranch(repoPath, execFn);
  if (current === defaultBranch || !branchName.startsWith("nightwatch/")) {
    return {
      ok: false,
      committed: false,
      message: `Safety guard blocked commit on protected branch "${current}"`,
    };
  }
  const dirty = await hasUncommittedChanges(repoPath, execFn);
  if (!dirty) {
    return { ok: true, committed: false, message: "Working tree already clean" };
  }
  const addRes = await execFn("git", ["add", "-A"], { cwd: repoPath, timeoutMs: 20_000 });
  if (addRes.exitCode !== 0) {
    return { ok: false, committed: false, message: `git add failed: ${addRes.stderr}` };
  }
  const commitRes = await execFn("git", ["commit", "-m", commitMessage], {
    cwd: repoPath,
    timeoutMs: 20_000,
  });
  if (commitRes.exitCode !== 0) {
    return { ok: false, committed: false, message: `git commit failed: ${commitRes.stderr}` };
  }
  return { ok: true, committed: true, message: `Committed changes on ${branchName}` };
}

export async function commitAndPushBranch(
  repoPath: string,
  defaultBranch: string,
  branchName: string,
  commitMessage: string,
  execFn: CommandExecutor = runCommand,
): Promise<GitOperationResult> {
  const stageRes = await stageAndCommitOnRemediationBranch(
    repoPath,
    defaultBranch,
    branchName,
    commitMessage,
    execFn,
  );
  if (!stageRes.ok) {
    return { ok: false, message: stageRes.message };
  }

  const pushRes = await execFn("git", ["push", "-u", "origin", branchName], {
    cwd: repoPath,
    timeoutMs: 60_000,
  });
  if (pushRes.exitCode !== 0) {
    return {
      ok: true,
      message: `Committed locally on ${branchName} (push skipped/failed: ${pushRes.stderr.trim() || "no remote"})`,
    };
  }

  return {
    ok: true,
    message: `Committed and pushed branch ${branchName}`,
  };
}

export async function openDraftPr(
  repoPath: string,
  defaultBranch: string,
  branchName: string,
  title: string,
  body: string,
  execFn: CommandExecutor = runCommand,
): Promise<PullRequestResult> {
  // Check idempotently whether a PR already exists for this branch.
  const existing = await execFn(
    "gh",
    ["pr", "view", branchName, "--json", "url", "--jq", ".url"],
    { cwd: repoPath, timeoutMs: 20_000 },
  );
  if (existing.notFound) {
    return { status: "SKIPPED", message: "gh CLI is not installed" };
  }
  if (existing.exitCode === 0 && existing.stdout.trim().startsWith("http")) {
    return {
      status: "OPENED_DRAFT",
      url: existing.stdout.trim(),
      message: "Reused existing pull request for branch",
    };
  }

  const created = await execFn(
    "gh",
    [
      "pr",
      "create",
      "--draft",
      "--base",
      defaultBranch,
      "--head",
      branchName,
      "--title",
      title,
      "--body",
      body,
    ],
    { cwd: repoPath, timeoutMs: 30_000 },
  );

  if (created.exitCode !== 0) {
    return {
      status: "FAILED",
      message: created.stderr.trim() || "gh pr create failed",
    };
  }

  const url = created.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.startsWith("http"));

  return {
    status: "OPENED_DRAFT",
    ...(url ? { url } : {}),
    message: "Opened draft PR for human review",
  };
}

export async function stashFailedAttemptOnBranch(
  repoPath: string,
  defaultBranch: string,
  branchName: string,
  commitMessage: string,
  execFn: CommandExecutor = runCommand,
): Promise<GitOperationResult> {
  const stageRes = await stageAndCommitOnRemediationBranch(
    repoPath,
    defaultBranch,
    branchName,
    commitMessage,
    execFn,
  );
  if (!stageRes.ok) {
    return { ok: false, message: stageRes.message };
  }
  return {
    ok: true,
    message: stageRes.committed
      ? `Preserved failed attempt on isolated branch ${branchName}`
      : stageRes.message,
  };
}

export async function returnToDefaultBranch(
  repoPath: string,
  defaultBranch: string,
  execFn: CommandExecutor = runCommand,
): Promise<void> {
  await execFn("git", ["checkout", defaultBranch], {
    cwd: repoPath,
    timeoutMs: 20_000,
  });
}
