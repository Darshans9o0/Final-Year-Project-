/**
 * Client for the PhishCatcher Node.js backend (`Backend/`). The only place
 * in the frontend that knows the API's base URL and request/response
 * shapes — scanning, auth, and scan history all go through `requestJson`.
 */

const API_BASE_URL: string =
  (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/+$/, "") ||
  "http://localhost:5000";

const REQUEST_TIMEOUT_MS = 25_000; // a bit above the backend's own REQUEST_TIMEOUT_MS (20s)

export type Verdict = "phishing" | "legitimate";
export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface AnalysisDetail {
  label: string;
  value: string;
  flagged?: boolean;
}

export interface AnalysisSection {
  safe: boolean;
  score: number;
  available: boolean;
  reasons: string[];
  details: AnalysisDetail[];
}

export interface FeatureImportance {
  name: string;
  importance: number;
}

export interface MlModelResult {
  prediction: Verdict;
  probabilityPhishing: number;
  confidence: number;
  modelVersion: string;
  isFallback: boolean;
  topFeatures: FeatureImportance[];
}

export interface ScanResult {
  url: string;
  scannedAt: string;
  processingTimeMs: number;
  prediction: Verdict;
  confidence: number; // 0..100
  riskScore: number; // 0..100
  riskLevel: RiskLevel;
  recommendation: string;
  suspiciousFactors: string[];
  urlAnalysis: AnalysisSection;
  domainAnalysis: AnalysisSection;
  contentAnalysis: AnalysisSection;
  mlModel: MlModelResult;
  /** Present when a valid token was sent — true if the scan was saved to the user's history. */
  savedToHistory?: boolean;
}

export interface AuthUser {
  id: string;
  email: string;
  name: string | null;
}

interface AuthResponseData {
  token: string;
  user: AuthUser;
}

export interface ScanHistoryItem {
  id: string;
  url: string;
  prediction: Verdict;
  confidence: number;
  riskScore: number;
  riskLevel: RiskLevel;
  suspiciousFactors: string[];
  recommendation: string;
  modelVersion: string;
  isFallback: boolean;
  scannedAt: string;
  createdAt: string;
}

export interface ScanHistoryPagination {
  page: number;
  limit: number;
  total: number;
  totalPages: number;
}

export interface ScanHistoryPage {
  scans: ScanHistoryItem[];
  pagination: ScanHistoryPagination;
}

interface ApiSuccessBody<T> {
  success: true;
  data: T;
}

interface ApiErrorBody {
  success: false;
  error?: { message?: string; code?: string };
}

export class ApiError extends Error {
  code: string;
  status: number;

  constructor(message: string, code = "UNKNOWN_ERROR", status = 0) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
  }
}

/**
 * Shared fetch wrapper: timeout via AbortController, JSON parsing, and a
 * consistent ApiError for any non-`{success:true}` response, malformed
 * body, or network/timeout failure. Every function below is a thin
 * wrapper around this.
 */
async function requestJson<T>(
  path: string,
  { signal, ...init }: RequestInit & { signal?: AbortSignal } = {}
): Promise<T> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  // Let an external abort (e.g. component unmount) cancel the request too.
  const onExternalAbort = () => controller.abort();
  signal?.addEventListener("abort", onExternalAbort);

  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      signal: controller.signal,
      headers: { "Content-Type": "application/json", ...(init.headers || {}) },
    });

    let body: ApiSuccessBody<T> | ApiErrorBody | null = null;
    try {
      body = await response.json();
    } catch {
      // non-JSON response (e.g. a proxy error page) — fall through, body stays null
    }

    if (!response.ok || !body || body.success !== true) {
      const message =
        (body as ApiErrorBody | null)?.error?.message || `Request failed (HTTP ${response.status}).`;
      const code = (body as ApiErrorBody | null)?.error?.code || "REQUEST_FAILED";
      throw new ApiError(message, code, response.status);
    }

    return body.data;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiError("The request took too long and was cancelled. Please try again.", "TIMEOUT");
    }
    throw new ApiError(
      "Could not reach the PhishCatcher server. Check your connection and try again.",
      "NETWORK_ERROR"
    );
  } finally {
    clearTimeout(timeoutId);
    signal?.removeEventListener("abort", onExternalAbort);
  }
}

function authHeader(token?: string | null): Record<string, string> {
  return token ? { Authorization: `Bearer ${token}` } : {};
}

/**
 * Scans a URL via POST /api/scan. Works with or without a token — pass
 * `token` when the user is logged in so the backend saves the scan to
 * their history (`result.savedToHistory`); omit it (or pass null/undefined)
 * for a normal anonymous scan, which behaves exactly as before.
 */
export function scanUrl(url: string, token?: string | null, signal?: AbortSignal): Promise<ScanResult> {
  return requestJson<ScanResult>("/api/scan", {
    method: "POST",
    body: JSON.stringify({ url }),
    headers: authHeader(token),
    signal,
  });
}

export function registerUser(email: string, password: string, name?: string): Promise<AuthResponseData> {
  return requestJson<AuthResponseData>("/api/auth/register", {
    method: "POST",
    body: JSON.stringify({ email, password, name }),
  });
}

export function loginUser(email: string, password: string): Promise<AuthResponseData> {
  return requestJson<AuthResponseData>("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
}

export async function fetchCurrentUser(token: string): Promise<AuthUser> {
  const data = await requestJson<{ user: AuthUser }>("/api/auth/me", {
    method: "GET",
    headers: authHeader(token),
  });
  return data.user;
}

export function fetchScanHistory(
  token: string,
  { page, limit }: { page?: number; limit?: number } = {}
): Promise<ScanHistoryPage> {
  const params = new URLSearchParams();
  if (page) params.set("page", String(page));
  if (limit) params.set("limit", String(limit));
  const qs = params.toString();

  return requestJson<ScanHistoryPage>(`/api/scan/history${qs ? `?${qs}` : ""}`, {
    method: "GET",
    headers: authHeader(token),
  });
}
