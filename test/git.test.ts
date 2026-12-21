import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { CommandExecutor } from "../src/scanners/semgrep.js";
import type { CommandResult } from "../src/types.js";
import { buildRemediationBranchName, stashFailedAttemptOnBranch } from "../src/utils/git.js";

function okResult(cmd: string, args: readonly string[], stdout = ""): CommandResult {
  return {
    command: cmd,
    args,
    exitCode: 0,
    stdout,
    stderr: "",
    timedOut: false,
    notFound: false,
    durationMs: 1,
  };
}

describe("git utilities with mock execFn", () => {
  it("buildRemediationBranchName constructs correct safe branch names", () => {
    const branch = buildRemediationBranchName("abc123XYZ");
    assert.equal(branch, "nightwatch/abc123xyz");

    const special = buildRemediationBranchName("a/b-c_d.e#f!");
    assert.equal(special, "nightwatch/ab-c_def");
  });

  it("stashFailedAttemptOnBranch stages and commits using mock execFn successfully", async () => {
    const calls: Array<{ cmd: string; args: readonly string[] }> = [];
    const mockExec: CommandExecutor = async (cmd, args) => {
      calls.push({ cmd, args });
      if (cmd === "git" && args[0] === "rev-parse") {
        return okResult(cmd, args, "nightwatch/abc123\n");
      }
      if (cmd === "git" && args[0] === "status") {
        return okResult(cmd, args, " M src/index.ts\n");
      }
      return okResult(cmd, args);
    };

    const result = await stashFailedAttemptOnBranch(
      "/fake/repo",
      "main",
      "nightwatch/abc123",
      "Failed attempt",
      mockExec,
    );

    assert.equal(result.ok, true);
    assert.match(result.message, /Preserved failed attempt/);
    assert.equal(calls.some((c) => c.cmd === "git" && c.args.includes("commit")), true);
  });

  it("stashFailedAttemptOnBranch handles clean working tree gracefully", async () => {
    const mockExec: CommandExecutor = async (cmd, args) => {
      if (cmd === "git" && args[0] === "rev-parse") {
        return okResult(cmd, args, "nightwatch/abc123\n");
      }
      return okResult(cmd, args);
    };

    const result = await stashFailedAttemptOnBranch(
      "/fake/repo",
      "main",
      "nightwatch/abc123",
      "Failed attempt",
      mockExec,
    );

    assert.equal(result.ok, true);
    assert.equal(result.message, "Working tree already clean");
  });

  it("stashFailedAttemptOnBranch prevents staging/committing on protected default branch", async () => {
    const mockExec: CommandExecutor = async (cmd, args) => {
      if (cmd === "git" && args[0] === "rev-parse") {
        return okResult(cmd, args, "main\n");
      }
      return okResult(cmd, args);
    };

    const result = await stashFailedAttemptOnBranch(
      "/fake/repo",
      "main",
      "main",
      "Failed attempt",
      mockExec,
    );

    assert.equal(result.ok, false);
    assert.match(result.message, /protected branch/);
  });
});
