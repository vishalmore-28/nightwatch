import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { runAllScanners } from "../src/agents/auditor.js";
import { triageAndPrioritize } from "../src/agents/triage.js";
import { loadConfig } from "../src/config.js";
import { RunLogger, readLogEvents } from "../src/logger.js";
import { redactGitleaksRecords, runGitleaksScanner } from "../src/scanners/gitleaks.js";
import { runOsvScanner } from "../src/scanners/osv.js";
import { runSemgrepScanner, type CommandExecutor } from "../src/scanners/semgrep.js";
import { runSonarScanner } from "../src/scanners/sonar.js";
import type { CommandResult, Finding } from "../src/types.js";

function makeResult(partial: Partial<CommandResult>): CommandResult {
  return {
    command: partial.command ?? "mock",
    args: partial.args ?? [],
    exitCode: partial.exitCode ?? 0,
    stdout: partial.stdout ?? "",
    stderr: partial.stderr ?? "",
    timedOut: partial.timedOut ?? false,
    notFound: partial.notFound ?? false,
    durationMs: partial.durationMs ?? 5,
  };
}

describe("scanners", () => {
  it("redacts Gitleaks Secret and Match fields in memory and removes temp report", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "nw-gl-"));
    const reportPath = path.join(tmpDir, "gitleaks-report.json");
    const fakeSecret = "FAKE_TEST_CREDENTIAL_999999";

    const raw = [
      {
        RuleID: "generic-api-key",
        Description: "Detected generic API key",
        File: "fixtures/sample.env",
        StartLine: 3,
        Secret: fakeSecret,
        Match: `API_KEY=${fakeSecret}`,
      },
    ];
    const scrubbed = redactGitleaksRecords(raw);
    assert.equal(raw[0].Secret, "[REDACTED:generic-api-key]");
    assert.equal(raw[0].Match, "[REDACTED:generic-api-key]");
    assert.equal(scrubbed[0].redactedMarker, "[REDACTED:generic-api-key]");

    const execFn: CommandExecutor = async () => {
      fs.writeFileSync(
        reportPath,
        JSON.stringify([
          {
            RuleID: "aws-access-token",
            Description: "AWS Access Key",
            File: "config/dev.env",
            StartLine: 7,
            Secret: fakeSecret,
            Match: fakeSecret,
          },
        ]),
        "utf8",
      );
      return makeResult({ command: "gitleaks", exitCode: 1 });
    };

    try {
      const out = await runGitleaksScanner(tmpDir, { execFn, tempReportPath: reportPath });
      assert.equal(out.summary.status, "COMPLETED");
      assert.equal(out.findings.length, 1);
      assert.equal(out.findings[0].priority, "P0");
      assert.equal(out.findings[0].status, "SKIPPED_HUMAN_ONLY");
      assert.equal(JSON.stringify(out.findings).includes(fakeSecret), false);
      assert.equal(fs.existsSync(reportPath), false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("handles missing CLI scanners gracefully without crashing and logs SCANNER_UNAVAILABLE", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "nw-miss-"));
    try {
      const notFoundExec: CommandExecutor = async (cmd) =>
        makeResult({ command: cmd, exitCode: null, notFound: true });

      const config = loadConfig(tmpDir, {});
      const logger = new RunLogger(tmpDir, "run-missing", { echoToConsole: false });
      const result = await runAllScanners(config, tmpDir, logger, {
        execFn: notFoundExec,
        fetchFn: async () => new Response("{}", { status: 503 }),
      });

      assert.equal(result.summaries.length, 4);
      assert.ok(result.summaries.every((s) => s.status === "UNAVAILABLE"));
      assert.equal(result.findings.length, 0);

      const events = readLogEvents(logger.getFilePath());
      const unavail = events.filter((e) => e.event === "SCANNER_UNAVAILABLE");
      assert.equal(unavail.length, 4);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("normalizes Semgrep, OSV-Scanner, and SonarQube findings", async () => {
    const semgrepOut = await runSemgrepScanner("/repo", {
      execFn: async () =>
        makeResult({
          command: "semgrep",
          exitCode: 0,
          stdout: JSON.stringify({
            results: [
              {
                check_id: "js.security.sql-injection",
                path: "src/db.js",
                start: { line: 12 },
                extra: { message: "Avoid string concat in SQL", severity: "ERROR" },
              },
            ],
          }),
        }),
    });
    assert.equal(semgrepOut.findings.length, 1);
    assert.equal(semgrepOut.findings[0].severity, "high");

    const osvOut = await runOsvScanner("/repo", {
      execFn: async () =>
        makeResult({
          command: "osv-scanner",
          exitCode: 1,
          stdout: JSON.stringify({
            results: [
              {
                source: { path: "package-lock.json" },
                packages: [
                  {
                    package: { name: "lodash", version: "4.17.15" },
                    vulnerabilities: [
                      {
                        id: "GHSA-jf85-cpcp-j695",
                        aliases: ["CVE-2019-10744"],
                        summary: "Prototype pollution in lodash",
                        database_specific: { severity: "HIGH" },
                        affected: [{ ranges: [{ events: [{ fixed: "4.17.21" }] }] }],
                      },
                    ],
                  },
                ],
              },
            ],
          }),
        }),
    });
    assert.equal(osvOut.findings.length, 1);
    assert.equal(osvOut.findings[0].packageName, "lodash");
    assert.equal(osvOut.findings[0].fixedVersion, "4.17.21");
    assert.deepEqual(osvOut.findings[0].vulnerabilityIds, ["GHSA-jf85-cpcp-j695", "CVE-2019-10744"]);

    const sonarOut = await runSonarScanner(
      { hostUrl: "https://sonarcloud.io", token: "fake_sonar_tok", projectKey: "org_proj" },
      async (input) => {
        const url = String(input);
        if (url.includes("/api/qualitygates/project_status")) {
          return new Response(JSON.stringify({ projectStatus: { status: "OK" } }), { status: 200 });
        }
        return new Response(
          JSON.stringify({
            issues: [
              {
                key: "AX1",
                rule: "typescript:S1234",
                severity: "CRITICAL",
                component: "org_proj:src/app.ts",
                line: 9,
                message: "Remove unsafe pattern",
                type: "VULNERABILITY",
              },
            ],
          }),
          { status: 200 },
        );
      },
    );
    assert.equal(sonarOut.qualityGate, "OK");
    assert.equal(sonarOut.findings.length, 1);
    assert.equal(sonarOut.findings[0].filePath, "src/app.ts");
  });
});

describe("triage deduplication and prioritization", () => {
  it("deduplicates findings, blocks secrets from AI queue, and caps tasks per cycle", () => {
    const base: Omit<Finding, "id" | "fingerprint" | "source" | "category" | "ruleId" | "severity" | "filePath" | "lineNumber"> = {
      title: "Issue",
      description: "Desc",
      priority: "P3",
      priorityReason: "",
      status: "OPEN",
      recommendation: "Fix it",
      detectedAt: new Date().toISOString(),
    };

    const findings: Finding[] = [
      { ...base, id: "1", fingerprint: "fp-sql", source: "semgrep", category: "security", ruleId: "sql", severity: "medium", filePath: "src/a.ts", lineNumber: 1 },
      { ...base, id: "2", fingerprint: "fp-sql", source: "semgrep", category: "security", ruleId: "sql", severity: "high", filePath: "src/a.ts", lineNumber: 1 },
      { ...base, id: "3", fingerprint: "fp-sec", source: "gitleaks", category: "secret", ruleId: "api-key", severity: "critical", filePath: ".env.sample", lineNumber: 2 },
      { ...base, id: "4", fingerprint: "fp-dep-fix", source: "osv", category: "dependency", ruleId: "CVE-1", severity: "high", filePath: "package-lock.json", lineNumber: 0, fixedVersion: "2.0.0" },
      { ...base, id: "5", fingerprint: "fp-q1", source: "sonarqube", category: "quality", ruleId: "S1", severity: "medium", filePath: "src/b.ts", lineNumber: 4 },
      { ...base, id: "6", fingerprint: "fp-q2", source: "sonarqube", category: "quality", ruleId: "S2", severity: "low", filePath: "src/c.ts", lineNumber: 5 },
    ];

    const out = triageAndPrioritize(findings, { maxTasksPerCycle: 2 });
    assert.equal(out.duplicateCount, 1);
    assert.equal(out.findings.length, 5);
    assert.equal(out.humanOnlyCount, 1);
    assert.equal(out.tasks.length, 2);

    const secret = out.findings.find((f) => f.fingerprint === "fp-sec");
    assert.equal(secret?.priority, "P0");
    assert.equal(secret?.status, "SKIPPED_HUMAN_ONLY");

    const deferred = out.findings.filter((f) => f.status === "DEFERRED");
    assert.equal(deferred.length, 2);
  });
});
