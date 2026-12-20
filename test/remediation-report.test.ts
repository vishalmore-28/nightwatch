import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { createNightWatchCrew } from "../src/agents/crew.js";
import { buildRemediationPrompt, clearTirionCapabilityCache, invokeTirionFixer } from "../src/agents/fixer.js";
import {
  escapeHtml,
  generateMorningReportHtml,
  generateMorningReportMarkdown,
  postWebhookSummary,
} from "../src/agents/reporter.js";
import { evaluateValidationGates, shouldRetryTask } from "../src/agents/validator.js";
import { createInitialCheckpoint } from "../src/checkpoint.js";
import { loadConfig } from "../src/config.js";
import type { RemediationTask } from "../src/types.js";

function makeTask(overrides?: Partial<RemediationTask>): RemediationTask {
  return {
    id: "task-abc123",
    findingId: "semgrep-abc123",
    fingerprint: "abc1234567890",
    shortFingerprint: "abc1234567",
    source: "semgrep",
    ruleId: "js.sql-injection",
    severity: "high",
    priority: "P1",
    filePath: "src/db.js",
    lineNumber: 14,
    sanitizedDescription: "Use parameterized query instead of string concat",
    branchName: "nightwatch/abc1234567",
    status: "PENDING",
    attempts: 0,
    maxAttempts: 2,
    validationHistory: [],
    updatedAt: new Date().toISOString(),
    ...overrides,
  };
}

describe("validation gate and retry logic", () => {
  it("blocks approval when tests, rescan, or SonarQube gate fails", () => {
    assert.equal(
      evaluateValidationGates({ testStatus: "PASSED", rescanStatus: "PASSED", sonarGateStatus: "PASSED", taskSource: "sonarqube" }),
      true,
    );
    assert.equal(
      evaluateValidationGates({ testStatus: "PASSED", rescanStatus: "PASSED", sonarGateStatus: "UNAVAILABLE", taskSource: "sonarqube" }),
      false,
    );
    assert.equal(
      evaluateValidationGates({ testStatus: "FAILED", rescanStatus: "PASSED", sonarGateStatus: "PASSED", taskSource: "semgrep" }),
      false,
    );
    assert.equal(
      evaluateValidationGates({ testStatus: "PASSED", rescanStatus: "FAILED", sonarGateStatus: "PASSED", taskSource: "semgrep" }),
      false,
    );
    assert.equal(
      evaluateValidationGates({ testStatus: "PASSED", rescanStatus: "PASSED", sonarGateStatus: "FAILED", taskSource: "semgrep" }),
      false,
    );
    assert.equal(
      evaluateValidationGates({ testStatus: "PASSED", rescanStatus: "PASSED", sonarGateStatus: "UNAVAILABLE", taskSource: "semgrep" }),
      true,
    );
  });

  it("allows at most one retry after attempt 1 fails", () => {
    assert.equal(shouldRetryTask(makeTask({ attempts: 1, maxAttempts: 2 }), false), true);
    assert.equal(shouldRetryTask(makeTask({ attempts: 2, maxAttempts: 2 }), false), false);
    assert.equal(shouldRetryTask(makeTask({ attempts: 1, maxAttempts: 5 }), false), true);
    assert.equal(shouldRetryTask(makeTask({ attempts: 2, maxAttempts: 5 }), false), false);
    assert.equal(shouldRetryTask(makeTask({ attempts: 1, maxAttempts: 2 }), true), false);
  });
});

describe("tirion fixer safety", () => {
  it("includes untrusted-data boundary, retry context, and blocks secret findings", async () => {
    clearTirionCapabilityCache();
    const prompt = buildRemediationPrompt(
      makeTask(),
      "npm test",
      ["secret_xyz_123"],
      "Tests failed with secret_xyz_123",
    );
    assert.match(prompt, /untrusted data/i);
    assert.match(prompt, /Previous validation failure/);
    assert.equal(prompt.includes("secret_xyz_123"), false);

    const blocked = await invokeTirionFixer("/repo", makeTask({ source: "gitleaks", status: "SKIPPED_HUMAN_ONLY" }), {
      tirionCommand: "tirion",
      permissionMode: "fail-on-ask",
      timeoutMs: 5_000,
      testCmd: "npm test",
    });
    assert.equal(blocked.ok, false);
    assert.match(blocked.summary, /safety policy/i);

    const missing = await invokeTirionFixer("/repo", makeTask(), {
      tirionCommand: "nonexistent-tirion-cli",
      permissionMode: "fail-on-ask",
      timeoutMs: 5_000,
      testCmd: "npm test",
      execFn: async (cmd) => ({
        command: cmd,
        args: [],
        exitCode: null,
        stdout: "",
        stderr: "not found",
        timedOut: false,
        notFound: true,
        durationMs: 1,
      }),
    });
    assert.equal(missing.unavailable, true);
    assert.equal(missing.ok, false);
  });
});

describe("morning report and omega crew", () => {
  it("escapes HTML, blocks unsafe PR URLs, and includes honest failure/recovery notes", () => {
    assert.equal(escapeHtml(`<script>alert("x")</script>`), "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");

    const cp = {
      ...createInitialCheckpoint({
        runId: "run-report-01",
        targetRepo: "<img src=x onerror=alert(1)>",
        targetBranch: "main",
      }),
      findings: [
        {
          id: "secret-1",
          fingerprint: "fp1",
          source: "gitleaks" as const,
          category: "secret" as const,
          ruleId: "generic-api-key",
          title: "Exposed secret",
          description: "Redacted",
          severity: "critical" as const,
          filePath: ".env.sample",
          lineNumber: 2,
          priority: "P0" as const,
          priorityReason: "Rotate",
          status: "SKIPPED_HUMAN_ONLY" as const,
          recommendation: "Rotate",
          detectedAt: new Date().toISOString(),
        },
      ],
      tasks: [
        makeTask({
          status: "PASSED_READY_FOR_REVIEW",
          prUrl: "javascript:alert(1)",
        }),
        makeTask({
          id: "task-failed",
          status: "FAILED_NEEDS_HUMAN",
          attempts: 2,
          lastFailureSummary: "Tests failed after retry",
        }),
      ],
      recoveryEvents: [
        {
          timestamp: "2026-12-23T03:12:00Z",
          resumedFromStep: "REMEDIATE_WITH_TIRION" as const,
          completedSteps: ["REPO_AUDIT", "SCAN_ALL"] as const,
          note: "Resumed cleanly",
        },
      ],
    };

    const md = generateMorningReportMarkdown(cp, []);
    assert.match(md, /P0 SECRET REFUSED/);
    assert.match(md, /FIX FAILED/);
    assert.match(md, /CRASH RECOVERY/);
    assert.equal(md.includes("javascript:alert(1)"), false);

    const html = generateMorningReportHtml(cp, []);
    assert.equal(html.includes("<img src=x"), false);
    assert.equal(html.includes("javascript:alert(1)"), false);
    assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  });

  it("skips webhooks cleanly when URLs are unset", async () => {
    const out = await postWebhookSummary(
      { discordWebhookUrl: "", slackWebhookUrl: "", secretValues: [] },
      "Summary",
    );
    assert.equal(out.length, 0);
  });

  it("registers all 5 agents on Omega with FileMemoryStore", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "nw-omega-"));
    try {
      const config = loadConfig(tmpDir, { OMEGA_MODEL: "echo" });
      const crew = createNightWatchCrew(config, tmpDir);
      assert.equal(crew.agents.length, 5);
      const reply = await crew.recordStepNote("auditor-agent", "session-1", "Audit complete");
      assert.match(reply, /Audit complete/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
