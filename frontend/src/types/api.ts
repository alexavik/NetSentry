export type NavPageId =
  | "overview"
  | "visibility"
  | "monitoring"
  | "devices"
  | "topology"
  | "threats"
  | "incidents"
  | "intelligence"
  | "ai"
  | "reports"
  | "integrations"
  | "settings"
  | "diagnostics";

export interface CapabilityItem {
  name: string;
  available: boolean;
  mode: "full" | "limited" | "unavailable";
  source: string;
  reason?: string | null;
}

export interface SystemInfo {
  os_name: string;
  os_release: string;
  architecture: string;
  python_version: string;
  is_termux: boolean;
  is_android: boolean;
  is_root: boolean;
  hostname: string;
  capabilities: CapabilityItem[];
}

export interface NetworkInterface {
  name: string;
  status: string;
  ipv4_addresses: string[];
  ipv6_addresses: string[];
  mac_address: string | null;
  mtu: number | null;
  subnet_cidr: string | null;
  is_loopback: boolean;
  stats_available: boolean;
  source: string;
}

export interface GatewayInfo {
  ip_address: string | null;
  interface_name: string | null;
  reachable: boolean | null;
  source: string;
  inferred: boolean;
  limitation?: string | null;
}

export interface ProbeResult {
  target: string;
  probe_type: string;
  success: boolean;
  latency_ms: number | null;
  packet_loss_pct: number | null;
  resolved_addresses: string[];
  error: string | null;
  details: Record<string, unknown>;
}

export interface DnsInfo {
  servers: string[];
  source: string;
  test_domain: string;
  probe: ProbeResult;
}

export interface TrafficSample {
  session_id: string;
  interface_name: string;
  timestamp: string;
  upload_bps: number | null;
  download_bps: number | null;
  total_bytes_sent: number | null;
  total_bytes_recv: number | null;
  active_connections: number | null;
  latency_ms: number | null;
  packet_loss_pct: number | null;
  dns_resolution_ms: number | null;
  dns_ok?: boolean;
  gateway_ip?: string | null;
  gateway_reachable: boolean | null;
  internet_reachable: boolean | null;
  health_score: number;
  measurement_mode: string;
  limitations: string | null;
}

export interface MonitoringStatus {
  state: "stopped" | "running" | "paused";
  session_id: string | null;
  interface_name: string | null;
  interval_seconds: number;
  started_at: string | null;
  samples_collected: number;
  last_sample_at: string | null;
  measurement_mode: string;
  limitations: string[];
  last_error: string | null;
}

export interface DiscoveryStatus {
  running: boolean;
  scan_id: string | null;
  subnet_cidr: string | null;
  interface_name: string | null;
  scanned_hosts: number;
  total_hosts: number;
  devices_found: number;
  new_devices: number;
  started_at: string | null;
  completed_at: string | null;
  last_error: string | null;
  limitations: string[];
}

export interface DiscoveredDevice {
  id: number;
  ip_address: string;
  mac_address: string | null;
  hostname: string | null;
  vendor: string | null;
  interface_name: string | null;
  subnet_cidr: string | null;
  status: string;
  classification: string;
  is_gateway: boolean;
  user_label: string | null;
  open_ports: number[];
  discovery_method: string;
  first_seen: string | null;
  last_seen: string | null;
}

export interface DetectionRule {
  id: string;
  name: string;
  description: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "informational";
  enabled: boolean;
  threshold: number;
  window_seconds: number;
  recommended_action: string;
  updated_at: string | null;
}

export interface AlertNote {
  id: number;
  author: string;
  note: string;
  created_at: string | null;
}

export interface SecurityAlert {
  id: string;
  rule_id: string;
  detection_name: string;
  severity: "critical" | "high" | "medium" | "low" | "informational";
  risk_score: number;
  confidence: number;
  status: string;
  is_read: boolean;
  evidence_source: string;
  metadata: Record<string, unknown>;
  explanation: string;
  recommended_action: string;
  occurrence_count: number;
  timestamp: string | null;
  last_seen: string | null;
  resolved_at: string | null;
  notes: AlertNote[];
}

export interface MonitoringMetrics {
  monitoring: MonitoringStatus;
  latest_sample: TrafficSample | null;
  devices_total: number;
  devices_online: number;
  open_alerts: number;
  severity_breakdown: Record<string, number>;
  has_data: boolean;
}

export interface NetworkEventItem {
  id: number;
  event_type: string;
  severity: string;
  source: string;
  target: string | null;
  success: boolean;
  latency_ms: number | null;
  metadata: Record<string, unknown>;
  message: string;
  timestamp: string | null;
}

export interface IntelLookupResult {
  indicator: string;
  indicator_type: string;
  provider: string;
  status: string;
  reputation_label: string;
  risk_score: number | null;
  summary: string;
  queried_at: string;
  cached: boolean;
  raw_metadata: Record<string, unknown>;
}

export interface IntelResponse {
  indicator: string;
  indicator_type: string;
  is_private?: boolean;
  is_internal?: boolean;
  local_only_mode: boolean;
  privacy_notice?: string;
  results: IntelLookupResult[];
}

export interface AIAnalyzeResponse {
  id: number;
  task_type: string;
  status: string;
  advisory_only: boolean;
  model: string;
  sanitized_prompt: string;
  analysis: string;
  created_at: string;
}

export interface ReportItem {
  filename: string;
  format: string;
  size_bytes: number;
  created_at: string;
}

export interface PublicSettings {
  app_name: string;
  organization: string;
  version: string;
  network_binding: {
    host: string;
    port: number;
    remote_access: boolean;
    api_token_configured: boolean;
    allowed_origins: string[];
  };
  monitoring: {
    interval_seconds: number;
    history_limit: number;
    retention_days: number;
    dns_test_domain: string;
    health_targets: Array<{ name: string; host: string; port: number; kind: string }>;
  };
  discovery: {
    rate_limit_ms: number;
    connect_timeout_sec: number;
    max_hosts: number;
    probe_ports: number[];
  };
  security: {
    local_only_mode: boolean;
    blocked_destinations: string[];
  };
  detection_thresholds: {
    failed_conn_count: number;
    burst_conn_count: number;
    dns_failure_count: number;
    latency_spike_ms: number;
  };
  ai: {
    enabled: boolean;
    endpoint: string;
    model: string;
    temperature: number;
    max_tokens: number;
    timeout_sec: number;
    sanitize_ips: boolean;
    api_key_configured: boolean;
    api_key_hint: string;
  };
  intelligence_providers: Record<string, { configured: boolean; hint: string }>;
  telegram: {
    enabled: boolean;
    chat_id_configured: boolean;
    chat_id_hint: string;
    bot_token_configured: boolean;
    bot_token_hint: string;
    min_severity: string;
    include_sensitive: boolean;
    cooldown_seconds: number;
  };
}
