export type ModuleName =
  | "scamshield"
  | "webshield"
  | "appshield"
  | "cybershield"
  | "identityshield";

export type RiskLevel = "LOW_CONCERN" | "REVIEW" | "SUSPICIOUS";

export interface AnalysisResult {
  module: ModuleName;
  status: "COMPLETED" | "NOT_IMPLEMENTED";
  risk_level: RiskLevel | null;
  confidence: number | null;
  indicators: string[];
  explanation: string;
  limitations: string[];
  recommended_actions: string[];
}

export interface AggregateResult {
  overall_risk_level: RiskLevel;
  module_count: number;
  risk_distribution: Record<string, number>;
  analyses: AnalysisResult[];
  indicators: string[];
  explanation: string;
  limitations: string[];
  recommended_actions: string[];
}

const API_BASE = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";

async function request<T>(path: string, body?: unknown): Promise<T> {
  let response: Response;

  try {
    response = await fetch(`${API_BASE}${path}`, {
      method: body ? "POST" : "GET",
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Error("Cannot reach the backend. Check that FastAPI is running on port 8000.");
  }

  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    throw new Error(
      detail?.detail
        ? typeof detail.detail === "string"
          ? detail.detail
          : JSON.stringify(detail.detail)
        : `Request failed (${response.status})`
    );
  }

  return response.json() as Promise<T>;
}

export const analyzeModule = (module: ModuleName, content: string) =>
  request<AnalysisResult>(`/api/v1/${module}/analyze`, { content });

export const aggregateResults = (analyses: AnalysisResult[]) =>
  request<AggregateResult>("/api/v1/intelligence/aggregate", { analyses });

export const checkBackend = () =>
  request<{ status: string; service: string }>("/health");