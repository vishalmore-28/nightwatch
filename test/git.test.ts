import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildRemediationBranchName, stashFailedAttemptOnBranch } from "../src/utils/git.js";
import type { CommandResult, CommandOptions } from "../src/utils/exec.js";

describe("git utilities with mock execFn", () => {
  it("buildRemediationBranchName constructs correct safe branch names", () => {
    const branch = buildRemediationBranchName("abc123XYZ");
    assert.equal(branch, "nightwatch/abc123xyz");

    const special = buildRemediationBranchName("a/b-c_d.e#f!");
    assert.equal(special, "nightwatch/ab-c_de");
  });

  it("stashFailedAttemptOnBranch stages and commits using mock execFn successfully", async () => {
    const calls: Array<{ cmd: string; args: string[] }> = [];
    const mockExec = async (cmd: string, args: string[], _opts?: CommandOptions): Promise<CommandResult> => {
      calls.push({ cmd, args });
      if (cmd === "git" && args[0] === "rev-parse") {
        return { exitCode: 0, stdout: "main\n", stderr: "", durationMs: 1 };
      }
      if (cmd === "git" && args[0] === "status") {
        return { exitCode: 0, stdout: " M src/index.ts\n", stderr: "", durationMs: 1 };
      }
      return { exitCode: 0, stdout: "", stderr: "", durationMs: 1 };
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
    assert.equal(calls.some(c => c.cmd === "git" && c.args.includes("commit")), true);
  });

  it("stashFailedAttemptOnBranch handles clean working tree gracefully", async () => {
    const mockExec = async (cmd: string, args: string[], _opts?: CommandOptions): Promise<CommandResult> => {
      if (cmd === "git" && args[0] === "rev-parse") {
        return { exitCode: 0, stdout: "main\n", stderr: "", durationMs: 1 };
      }
      if (cmd === "git" && args[0] === "status") {
        return { exitCode: 0, stdout: "", stderr: "", durationMs: 1 };
      }
      return { exitCode: 0, stdout: "", stderr: "", durationMs: 1 };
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
    const mockExec = async (cmd: string, args: string[], _opts?: CommandOptions): Promise<CommandResult> => {
      if (cmd === "git" && args[0] === "rev-parse") {
        return { exitCode: 0, stdout: "main\n", stderr: "", durationMs: 1 };
      }
      return { exitCode: 0, stdout: "", stderr: "", durationMs: 1 };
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
