import type { HealthResponse, ScanResponse } from "@/types/panoptes";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "/api/v1";

export async function apiRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = localStorage.getItem("panoptes_token");
  const isFormData = options.body instanceof FormData;
  const headers: Record<string, string> = {
    ...(isFormData ? {} : { "Content-Type": "application/json" }),
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (!response.ok) {
    if (response.status === 401 && token) {
      localStorage.removeItem("panoptes_token");
      localStorage.removeItem("panoptes_user");
      window.dispatchEvent(new Event("panoptes-auth-changed"));
    }
    let message = `HTTP ${response.status}`;
    try {
      const body = await response.json();
      message = body.detail || JSON.stringify(body);
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(message);
  }

  if (response.status === 204) {
    return {} as T;
  }
  return response.json() as Promise<T>;
}

export const panoptesApi = {
  health: () => apiRequest<HealthResponse>("/health"),
  login: (username: string, password: string) =>
    apiRequest<{ access_token: string; expires_in_minutes: number; user: { username: string; role: string; full_name: string } }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  me: () => apiRequest<{ username: string; role: string; full_name: string }>("/auth/me"),

  // Scans
  scanPrompt: (payload: {
    prompt: string;
    source_type: string;
    source_identifier?: string;
    conversation_id?: string;
    conversation_mode?: boolean;
    send_to_target_llm?: boolean;
    action_sensitivity?: string;
  }) =>
    apiRequest<ScanResponse>(payload.conversation_mode ? "/scan/conversation" : "/scan", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getScan: (scanId: string) => apiRequest<ScanResponse>(`/scan/${scanId}`),
  listScans: (params?: { category?: string; decision?: string; search?: string }) => {
    const sp = new URLSearchParams();
    if (params?.category) sp.set("category", params.category);
    if (params?.decision) sp.set("decision", params.decision);
    if (params?.search) sp.set("search", params.search);
    const qs = sp.toString();
    return apiRequest<any[]>(`/scans${qs ? `?${qs}` : ""}`);
  },
  reviewScan: (scanId: string, decision: "ALLOW" | "BLOCK", notes?: string) =>
    apiRequest<any>(`/scan/${scanId}/review`, {
      method: "POST",
      body: JSON.stringify({ decision, notes }),
    }),

  // Dashboard
  dashboardOverview: () => apiRequest<any>("/dashboard/overview"),

  // Conversations
  listConversations: () => apiRequest<any[]>("/conversations"),
  getConversation: (id: string) => apiRequest<any>(`/conversations/${id}`),
  deleteConversation: (id: string) => apiRequest<{ deleted: boolean; id: string }>(`/conversations/${id}`, { method: "DELETE" }),

  // Threats
  listThreats: (params?: { category?: string; severity?: string; search?: string }) => {
    const sp = new URLSearchParams();
    if (params?.category) sp.set("category", params.category);
    if (params?.severity) sp.set("severity", params.severity);
    if (params?.search) sp.set("search", params.search);
    const qs = sp.toString();
    return apiRequest<any[]>(`/threats${qs ? `?${qs}` : ""}`);
  },
  createThreat: (payload: any) => apiRequest<any>("/threats", { method: "POST", body: JSON.stringify(payload) }),
  updateThreat: (id: string, payload: any) =>
    apiRequest<any>(`/threats/${id}`, { method: "PUT", body: JSON.stringify(payload) }),
  deleteThreat: (id: string) => apiRequest<void>(`/threats/${id}`, { method: "DELETE" }),

  // Models
  getModels: () => apiRequest<any>("/models"),
  reloadBert: () => apiRequest<any>("/models/bert/reload", { method: "POST" }),
  probePromptGuard: () => apiRequest<any>("/models/prompt-guard/probe", { method: "POST" }),

  // Evaluation
  getEvaluationSummary: () => apiRequest<any>("/evaluation/summary"),
  runEvaluation: (payload: { dataset_id: string; run_name: string; split: string; detector_modes: string[] }) =>
    apiRequest<any>("/evaluation/run", { method: "POST", body: JSON.stringify(payload) }),

  // Datasets
  listDatasets: () => apiRequest<any[]>("/datasets"),
  uploadDataset: (formData: FormData) =>
    apiRequest<any>("/datasets/upload", { method: "POST", body: formData }),
  importHuggingFaceDataset: (payload: { dataset_id: string; config?: string; max_rows_per_split?: number; name?: string }) =>
    apiRequest<any>("/datasets/import-huggingface", { method: "POST", body: JSON.stringify(payload) }),
  getDatasetSamples: (id: string, params?: { label?: string; split?: string }) => {
    const sp = new URLSearchParams();
    if (params?.label) sp.set("label", params.label);
    if (params?.split) sp.set("split", params.split);
    const qs = sp.toString();
    return apiRequest<any>(`/datasets/${id}/samples${qs ? `?${qs}` : ""}`);
  },
  deleteDataset: (id: string) => apiRequest<void>(`/datasets/${id}`, { method: "DELETE" }),

  // Audit Logs
  listAuditLogs: (params?: { event_type?: string; severity?: string; search?: string }) => {
    const sp = new URLSearchParams();
    if (params?.event_type) sp.set("event_type", params.event_type);
    if (params?.severity) sp.set("severity", params.severity);
    if (params?.search) sp.set("search", params.search);
    const qs = sp.toString();
    return apiRequest<any[]>(`/audit-logs${qs ? `?${qs}` : ""}`);
  },

  // Settings, Rules & Tools
  getSettings: () => apiRequest<any>("/settings"),
  updateRiskThresholds: (payload: { low_max: number; medium_max: number; high_max: number }) =>
    apiRequest<any>("/settings/risk-thresholds", { method: "PUT", body: JSON.stringify(payload) }),
  updateSecurityPolicy: (payload: any) =>
    apiRequest<any>("/settings/security-policy", { method: "PUT", body: JSON.stringify(payload) }),
  getRules: () => apiRequest<any>("/rules"),
  updateRules: (payload: any) => apiRequest<any>("/rules", { method: "PUT", body: JSON.stringify(payload) }),
  listTools: () => apiRequest<any>("/tools"),
  executeTool: (payload: any) => apiRequest<any>("/tools/execute", { method: "POST", body: JSON.stringify(payload) }),
  approveToolExecution: (id: string, approve: boolean) =>
    apiRequest<any>(`/tools/executions/${id}/approve`, { method: "POST", body: JSON.stringify({ approve }) }),
};
