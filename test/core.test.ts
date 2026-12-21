import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  computeFindingFingerprint,
  createInitialCheckpoint,
  findLatestResumableRun,
  formatRecoveryBanner,
  loadCheckpoint,
  markStepCompleted,
  planResume,
  recordRecovery,
  saveCheckpointAtomic,
} from "../src/checkpoint.js";
import { redactSecrets, redactUnknown, RunLogger, readLogEvents } from "../src/logger.js";
import { buildSafeEnv, splitCommandString } from "../src/utils/exec.js";
import { buildSafeEnv, splitCommandString } from "../src/utils/exec.js";
import { trimTrailingSlashes } from "../src/config.js";

describe("trimTrailingSlashes", () => {
  it("trims trailing slashes from strings", () => {
    assert.equal(trimTrailingSlashes("https://example.com/"), "https://example.com");
    assert.equal(trimTrailingSlashes("https://example.com///"), "https://example.com");
    assert.equal(trimTrailingSlashes("https://example.com"), "https://example.com");
    assert.equal(trimTrailingSlashes("/"), "");
    assert.equal(trimTrailingSlashes(""), "");
  });
});


describe("logger secret redaction", () => {
  it("redacts known secret values and common token formats", () => {
    const fakeKnown = "my-super-secret-value-987654";
    const fakeGh = `ghp_${"A1b2C3d4E5f6G7h8I9j0K1l2M3n4"}`;
    const sample = `token=${fakeKnown} Authorization: Bearer abcdef123456789 gh=${fakeGh}`;
    const redacted = redactSecrets(sample, [fakeKnown]);

    assert.equal(redacted.includes(fakeKnown), false);
    assert.equal(redacted.includes(fakeGh), false);
    assert.equal(redacted.includes("abcdef123456789"), false);
    assert.match(redacted, /\[REDACTED\]/);
  });

  it("redacts sensitive object fields recursively and survives cycles", () => {
    const obj: Record<string, unknown> = {
      ok: true,
      password: "do-not-expose-password",
      nested: {
        apiKey: "super-secret-key",
        message: "Bearer secret_header_token_123",
      },
    };
    obj.self = obj;
    const result = redactUnknown(obj) as Record<string, unknown>;
    assert.equal(result.password, "[REDACTED]");
    assert.equal((result.nested as Record<string, unknown>).apiKey, "[REDACTED]");
    assert.equal(
      String((result.nested as Record<string, unknown>).message).includes("secret_header_token_123"),
      false,
    );
    assert.equal(result.self, "[Circular]");
  });

  it("writes redacted JSONL entries to runs/<runId>/events.jsonl", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "nw-log-"));
    try {
      const secret = "sonar_live_token_abcdef1234";
      const logger = new RunLogger(tmpDir, "run-test-log", {
        knownSecrets: [secret],
        echoToConsole: false,
      });
      logger.info("auditor-agent", "SCAN", `Calling API with ${secret}`);
      const events = readLogEvents(logger.getFilePath());
      assert.equal(events.length, 1);
      assert.equal(events[0].message.includes(secret), false);
      assert.equal(events[0].message.includes("[REDACTED]"), true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("fingerprinting and atomic checkpoint recovery", () => {
  it("produces deterministic OS-independent sha256 fingerprints", () => {
    const fpWin = computeFindingFingerprint("semgrep", "js.sql", ".\\src\\db\\user.ts", 42);
    const fpPosix = computeFindingFingerprint("semgrep", "JS.SQL", "src/db/user.ts", 42);
    const fpDifferentLine = computeFindingFingerprint("semgrep", "js.sql", "src/db/user.ts", 43);

    assert.equal(fpWin, fpPosix);
    assert.equal(fpWin.length, 64);
    assert.notEqual(fpWin, fpDifferentLine);
  });

  it("saves atomically, finds resumable run, and plans resume from next incomplete step", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "nw-cp-"));
    try {
      let cp = createInitialCheckpoint({
        runId: "run-recovery-01",
        targetRepo: "D:\\demo-target",
        targetBranch: "main",
      });
      cp = markStepCompleted(cp, "REPO_AUDIT");
      cp = markStepCompleted(cp, "SCAN_ALL");
      cp = markStepCompleted(cp, "TRIAGE_AND_PRIORITIZE");

      saveCheckpointAtomic(tmpDir, cp);
      const found = findLatestResumableRun(tmpDir);
      if (!found) {
        assert.fail("Expected resumable checkpoint to be found");
      }
      assert.equal(found.runId, "run-recovery-01");

      const loaded = loadCheckpoint(tmpDir, "run-recovery-01");
      if (!loaded) {
        assert.fail("Expected checkpoint to load from disk");
      }
      const plan = planResume(loaded);
      assert.equal(plan.resumeStep, "REMEDIATE_WITH_TIRION");
      assert.equal(plan.completedSteps.length, 3);

      const banner = formatRecoveryBanner(plan);
      assert.match(banner, /\[RECOVERY\]/);
      assert.match(banner, /REMEDIATE_WITH_TIRION/);

      const recovered = recordRecovery(loaded, plan);
      assert.equal(recovered.recoveryEvents.length, 1);
      assert.equal(recovered.currentStep, "REMEDIATE_WITH_TIRION");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("exec safety helpers", () => {
  it("strips sensitive tokens from subprocess env", () => {
    const safe = buildSafeEnv({
      PATH: "C:\\Windows\\System32",
      SONAR_TOKEN: "should-strip",
      GITHUB_TOKEN: "should-strip",
      DISCORD_WEBHOOK_URL: "https://discord.com/api/webhooks/1/abc",
      NODE_ENV: "test",
    });
    assert.equal(safe.SONAR_TOKEN, undefined);
    assert.equal(safe.GITHUB_TOKEN, undefined);
    assert.equal(safe.DISCORD_WEBHOOK_URL, undefined);
    assert.equal(safe.NODE_ENV, "test");
  });

  it("splits command strings preserving quoted arguments", () => {
    const parsed = splitCommandString(`node --test "test/my spec.test.js" --reporter spec`);
    assert.equal(parsed.command, "node");
    assert.deepEqual(parsed.args, ["--test", "test/my spec.test.js", "--reporter", "spec"]);
  });
});
