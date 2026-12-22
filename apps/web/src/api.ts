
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

export interface AuthUser {
  id: string;
  email: string;
  created_at: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: "bearer";
  expires_in: number;
  user: AuthUser;
}

const API_BASE =
  import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";

const TOKEN_KEY = "rakshak_access_token";

export function getAccessToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function setAccessToken(token: string): void {
  sessionStorage.setItem(TOKEN_KEY, token);
}

export function clearAccessToken(): void {
  sessionStorage.removeItem(TOKEN_KEY);
}

async function request<T>(
  path: string,
  method: "GET" | "POST" | "DELETE" = "GET",
  body?: unknown
): Promise<T> {
  const headers: Record<string, string> = {};
  const token = getAccessToken();

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  let response: Response;

  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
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

// Authentication

export async function registerAccount(
  email: string,
  password: string
): Promise<AuthUser> {
  const result = await request<AuthResponse>(
    "/api/v1/auth/register",
    "POST",
    { email, password }
  );

  setAccessToken(result.access_token);
  return result.user;
}

export async function loginAccount(
  email: string,
  password: string
): Promise<AuthUser> {
  const result = await request<AuthResponse>(
    "/api/v1/auth/login",
    "POST",
    { email, password }
  );

  setAccessToken(result.access_token);
  return result.user;
}

export const getCurrentUser = () =>
  request<AuthUser>("/api/v1/auth/me");

export function logoutAccount(): void {
  clearAccessToken();
}

// Security analysis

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

// Analysis history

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
  request<HistoryRecord>(
    `/api/v1/history/${encodeURIComponent(id)}`
  );

export const deleteHistoryRecord = (id: string) =>
  request<{ message?: string }>(
    `/api/v1/history/${encodeURIComponent(id)}`,
    "DELETE"
  );

// Backend health

export const checkBackend = () =>
  request<{ status: string; service: string }>("/health");
