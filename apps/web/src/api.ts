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

export interface HistoryRecord {
  id: string;
  analysis_type: ModuleName | "intelligence";
  risk_level: RiskLevel;
  explanation: string;
  indicators: string[];
  recommendations: string[];
  limitations: string[];
  report_data: AnalysisResult | AggregateResult;
  created_at: string;
}

export interface HistoryList {
  total: number;
  items: HistoryRecord[];
}

const API_BASE =
  import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";

async function request<T>(
  path: string,
  method: "GET" | "POST" | "DELETE" = "GET",
  body?: unknown
): Promise<T> {
  let response: Response;

  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Error(
      "Cannot reach the backend. Check that FastAPI is running on port 8000."
    );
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
  request<AnalysisResult>(
    `/api/v1/${module}/analyze`,
    "POST",
    { content }
  );

export const aggregateResults = (analyses: AnalysisResult[]) =>
  request<AggregateResult>(
    "/api/v1/intelligence/aggregate",
    "POST",
    { analyses }
  );

export const saveHistory = (
  analysis_type: ModuleName | "intelligence",
  report_data: AnalysisResult | AggregateResult
) =>
  request<HistoryRecord>("/api/v1/history", "POST", {
    analysis_type,
    report_data,
  });

export const listHistory = (limit = 20, offset = 0) =>
  request<HistoryList>(
    `/api/v1/history?limit=${limit}&offset=${offset}`
  );

export const getHistoryRecord = (id: string) =>
  request<HistoryRecord>(`/api/v1/history/${encodeURIComponent(id)}`);

export const deleteHistoryRecord = (id: string) =>
  request<{ message?: string }>(
    `/api/v1/history/${encodeURIComponent(id)}`,
    "DELETE"
  );

export const checkBackend = () =>
  request<{ status: string; service: string }>("/health");