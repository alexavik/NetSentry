import type {
  AIAnalyzeResponse,
  DetectionRule,
  DiscoveredDevice,
  DiscoveryStatus,
  DnsInfo,
  GatewayInfo,
  IntelResponse,
  MonitoringMetrics,
  MonitoringStatus,
  NetworkEventItem,
  NetworkInterface,
  ProbeResult,
  PublicSettings,
  ReportItem,
  SecurityAlert,
  SystemInfo,
  TrafficSample,
} from "../types/api";

class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

let apiToken = "";
export function setApiToken(token: string): void {
  apiToken = token.trim();
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init.headers as Record<string, string> | undefined),
  };
  if (apiToken) {
    headers["Authorization"] = `Bearer ${apiToken}`;
  }
  const resp = await fetch(path, { ...init, headers });
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    try {
      const body = await resp.json();
      if (body?.message) msg = body.message;
    } catch {
      // ignore non-json error body
    }
    throw new ApiError(msg, resp.status);
  }
  return (await resp.json()) as T;
}

export const api = {
  health: () => request<{ status: string; monitoring_state: string }>("/api/health"),
  systemInfo: () => request<SystemInfo>("/api/system/info"),
  interfaces: () => request<{ interfaces: NetworkInterface[] }>("/api/network/interfaces"),
  gateway: () => request<GatewayInfo>("/api/network/gateway"),
  dns: () => request<DnsInfo>("/api/network/dns"),
  devices: (params?: { status?: string; search?: string }) => {
    const qs = new URLSearchParams();
    if (params?.status) qs.set("status", params.status);
    if (params?.search) qs.set("search", params.search);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ devices: DiscoveredDevice[]; count: number }>(`/api/network/devices${suffix}`);
  },
  updateDevice: (id: number, body: { user_label?: string | null; classification?: string }) =>
    request(`/api/network/devices/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  deviceHistory: (id: number) =>
    request<{ ip_address: string; history: Array<{ id: number; event_type: string; details: Record<string, unknown>; timestamp: string }> }>(
      `/api/network/devices/${id}/history`
    ),
  startDiscovery: (body: { subnet_cidr?: string | null; interface_name?: string | null }) =>
    request<DiscoveryStatus>("/api/network/discovery/start", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  stopDiscovery: () => request<DiscoveryStatus>("/api/network/discovery/stop", { method: "POST" }),
  discoveryStatus: () => request<DiscoveryStatus>("/api/network/discovery/status"),
  runProbe: (body: { probe_type: "tcp" | "dns" | "ping"; target: string; port?: number; resolver_ip?: string | null }) =>
    request<ProbeResult>("/api/network/probes/run", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  monitoringStatus: () => request<MonitoringStatus>("/api/monitoring/status"),
  startMonitoring: (body: { interface_name?: string | null; interval_seconds?: number }) =>
    request<MonitoringStatus>("/api/monitoring/start", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  pauseMonitoring: () => request<MonitoringStatus>("/api/monitoring/pause", { method: "POST" }),
  resumeMonitoring: () => request<MonitoringStatus>("/api/monitoring/resume", { method: "POST" }),
  stopMonitoring: () => request<MonitoringStatus>("/api/monitoring/stop", { method: "POST" }),
  traffic: (limit = 120) =>
    request<{ samples: TrafficSample[]; count: number }>(`/api/monitoring/traffic?limit=${limit}`),
  metrics: () => request<MonitoringMetrics>("/api/monitoring/metrics"),
  events: (limit = 80) =>
    request<{ events: NetworkEventItem[] }>(`/api/events?limit=${limit}`),
  alerts: (params?: { severity?: string; status?: string; search?: string }) => {
    const qs = new URLSearchParams();
    if (params?.severity) qs.set("severity", params.severity);
    if (params?.status) qs.set("status", params.status);
    if (params?.search) qs.set("search", params.search);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ alerts: SecurityAlert[]; count: number }>(`/api/alerts${suffix}`);
  },
  markAlertRead: (id: string, is_read = true) =>
    request<SecurityAlert>(`/api/alerts/${id}/read`, {
      method: "POST",
      body: JSON.stringify({ is_read }),
    }),
  resolveAlert: (id: string, note?: string) =>
    request<SecurityAlert>(`/api/alerts/${id}/resolve`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),
  addAlertNote: (id: string, note: string) =>
    request<SecurityAlert>(`/api/alerts/${id}/notes`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),
  detectionRules: () => request<{ rules: DetectionRule[] }>("/api/detection/rules"),
  updateDetectionRule: (body: {
    id: string;
    enabled?: boolean;
    threshold?: number;
    severity?: string;
    window_seconds?: number;
  }) => request<DetectionRule>("/api/detection/rules", { method: "POST", body: JSON.stringify(body) }),
  evaluateDetection: () =>
    request<{ findings_count: number; alerts: SecurityAlert[] }>("/api/detection/evaluate", {
      method: "POST",
    }),
  intelIp: (ip: string, allowExternal = false) =>
    request<IntelResponse>(
      `/api/intelligence/ip/${encodeURIComponent(ip)}?allow_external=${allowExternal}`
    ),
  intelDomain: (domain: string, allowExternal = false) =>
    request<IntelResponse>(
      `/api/intelligence/domain/${encodeURIComponent(domain)}?allow_external=${allowExternal}`
    ),
  aiAnalyze: (body: {
    task_type: string;
    question: string;
    context?: Record<string, unknown>;
    user_confirmed_external?: boolean;
  }) =>
    request<AIAnalyzeResponse>("/api/ai/analyze", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  aiHistory: () =>
    request<{
      history: Array<{
        id: number;
        task_type: string;
        model_name: string;
        response_text: string;
        status: string;
        created_at: string;
      }>;
    }>("/api/ai/history"),
  testTelegram: () => request<{ sent: boolean; reason?: string }>("/api/integrations/telegram/test", { method: "POST" }),
  reports: () => request<{ reports: ReportItem[] }>("/api/reports"),
  exportReport: (body: {
    format: "json" | "csv" | "html";
    include_traffic: boolean;
    include_health: boolean;
    include_devices: boolean;
    include_alerts: boolean;
  }) => request<ReportItem>("/api/reports/export", { method: "POST", body: JSON.stringify(body) }),
  settings: () => request<PublicSettings>("/api/settings"),
  updateSettings: (body: Record<string, unknown>) =>
    request<PublicSettings>("/api/settings", { method: "PUT", body: JSON.stringify(body) }),
  backupDatabase: () =>
    request<{ filename: string; size_bytes: number }>("/api/database/backup", { method: "POST" }),
};
