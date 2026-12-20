import { computeFindingFingerprint } from "../checkpoint.js";
import { trimTrailingSlashes } from "../config.js";
import { redactSecrets } from "../logger.js";
import type {
  Finding,
  FindingCategory,
  FindingSeverity,
  QualityGateState,
  ScannerExecutionSummary,
} from "../types.js";

export interface SonarConfig {
  readonly hostUrl: string;
  readonly token: string;
  readonly projectKey: string;
  readonly organization?: string;
  readonly secretValues?: readonly string[];
}

export interface SonarScanOutput {
  readonly findings: Finding[];
  readonly summary: ScannerExecutionSummary;
  readonly qualityGate: QualityGateState;
}

interface SonarIssuePayload {
  readonly key?: string;
  readonly rule?: string;
  readonly severity?: string;
  readonly component?: string;
  readonly line?: number;
  readonly message?: string;
  readonly type?: string;
}

interface SonarIssuesResponse {
  readonly issues?: readonly SonarIssuePayload[];
}

interface SonarQualityGateResponse {
  readonly projectStatus?: {
    readonly status?: string;
  };
}

function mapSonarSeverity(severity: string | undefined): FindingSeverity {
  switch ((severity ?? "").toUpperCase()) {
    case "BLOCKER":
      return "critical";
    case "CRITICAL":
      return "high";
    case "MAJOR":
      return "medium";
    case "MINOR":
      return "low";
    default:
      return "info";
  }
}

function mapSonarCategory(issueType: string | undefined): FindingCategory {
  const normalized = (issueType ?? "").toUpperCase();
  if (normalized === "VULNERABILITY" || normalized === "SECURITY_HOTSPOT") {
    return "security";
  }
  return "quality";
}

function stripProjectPrefix(component: string | undefined, projectKey: string): string {
  if (!component) {
    return "unknown";
  }
  const prefix = `${projectKey}:`;
  return component.startsWith(prefix) ? component.slice(prefix.length) : component;
}

function buildAuthHeaders(token: string): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (token) {
    const encoded = Buffer.from(`${token}:`, "utf8").toString("base64");
    headers.Authorization = `Basic ${encoded}`;
  }
  return headers;
}

function normalizeGateStatus(raw: string | undefined): QualityGateState {
  switch ((raw ?? "").toUpperCase()) {
    case "OK":
      return "OK";
    case "WARN":
      return "WARN";
    case "ERROR":
      return "ERROR";
    case "NONE":
      return "NONE";
    default:
      return "UNAVAILABLE";
  }
}

export async function fetchSonarQualityGate(
  config: SonarConfig,
  fetchFn: typeof fetch = fetch,
  branch?: string,
): Promise<QualityGateState> {
  if (!config.projectKey) {
    return "UNAVAILABLE";
  }

  const url = new URL(`${trimTrailingSlashes(config.hostUrl)}/api/qualitygates/project_status`);
  url.searchParams.set("projectKey", config.projectKey);
  if (branch) {
    url.searchParams.set("branch", branch);
  }

  try {
    const response = await fetchFn(url, {
      method: "GET",
      headers: buildAuthHeaders(config.token),
      signal: AbortSignal.timeout(30_000),
    });
    if (!response.ok) {
      return "UNAVAILABLE";
    }
    const payload = (await response.json()) as SonarQualityGateResponse;
    return normalizeGateStatus(payload.projectStatus?.status);
  } catch {
    return "UNAVAILABLE";
  }
}

export async function runSonarScanner(
  config: SonarConfig,
  fetchFn: typeof fetch = fetch,
): Promise<SonarScanOutput> {
  const startedAt = Date.now();
  const knownSecrets = config.secretValues ?? (config.token ? [config.token] : []);

  if (!config.projectKey) {
    return {
      findings: [],
      qualityGate: "UNAVAILABLE",
      summary: {
        source: "sonarqube",
        status: "UNAVAILABLE",
        findingsCount: 0,
        qualityGate: "UNAVAILABLE",
        message: "SONAR_TARGET_PROJECT_KEY not configured",
        durationMs: Date.now() - startedAt,
      },
    };
  }

  const baseUrl = trimTrailingSlashes(config.hostUrl);
  const issuesUrl = new URL(`${baseUrl}/api/issues/search`);
  issuesUrl.searchParams.set("componentKeys", config.projectKey);
  issuesUrl.searchParams.set("statuses", "OPEN,CONFIRMED,REOPENED");
  issuesUrl.searchParams.set("ps", "100");
  if (config.organization) {
    issuesUrl.searchParams.set("organization", config.organization);
  }

  try {
    const [issuesResp, qualityGate] = await Promise.all([
      fetchFn(issuesUrl, {
        method: "GET",
        headers: buildAuthHeaders(config.token),
        signal: AbortSignal.timeout(30_000),
      }),
      fetchSonarQualityGate(config, fetchFn),
    ]);

    if (!issuesResp.ok) {
      return {
        findings: [],
        qualityGate,
        summary: {
          source: "sonarqube",
          status: "FAILED",
          findingsCount: 0,
          qualityGate,
          message: `SonarQube API returned HTTP ${issuesResp.status}`,
          durationMs: Date.now() - startedAt,
        },
      };
    }

    const payload = (await issuesResp.json()) as SonarIssuesResponse;
    const issues = Array.isArray(payload.issues) ? payload.issues : [];
    const detectedAt = new Date().toISOString();

    const findings: Finding[] = issues.map((issue) => {
      const ruleId = issue.rule ?? "sonar:unknown";
      const filePath = stripProjectPrefix(issue.component, config.projectKey);
      const lineNumber = typeof issue.line === "number" && issue.line > 0 ? issue.line : 0;
      const fingerprint = computeFindingFingerprint("sonarqube", ruleId, filePath, lineNumber);
      const message = redactSecrets(issue.message ?? "SonarQube issue detected", knownSecrets);
      const severity = mapSonarSeverity(issue.severity);

      return {
        id: `sonar-${fingerprint.slice(0, 12)}`,
        fingerprint,
        source: "sonarqube",
        category: mapSonarCategory(issue.type),
        ruleId,
        title: message.slice(0, 140),
        description: message,
        severity,
        filePath,
        lineNumber,
        priority: "P3",
        priorityReason: "Pending triage",
        status: "OPEN",
        recommendation: `Resolve SonarQube rule ${ruleId} without disabling quality checks.`,
        detectedAt,
      };
    });

    return {
      findings,
      qualityGate,
      summary: {
        source: "sonarqube",
        status: "COMPLETED",
        findingsCount: findings.length,
        qualityGate,
        durationMs: Date.now() - startedAt,
      },
    };
  } catch (error) {
    const rawMsg = error instanceof Error ? error.message : String(error);
    return {
      findings: [],
      qualityGate: "UNAVAILABLE",
      summary: {
        source: "sonarqube",
        status: "FAILED",
        findingsCount: 0,
        qualityGate: "UNAVAILABLE",
        message: redactSecrets(rawMsg, knownSecrets),
        durationMs: Date.now() - startedAt,
      },
    };
  }
}
