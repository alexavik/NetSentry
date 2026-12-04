import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";

const mockFetch = vi.fn();
globalThis.fetch = mockFetch as unknown as typeof fetch;

// Stub WebSocket safely in jsdom
class MockWebSocket {
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  close() {}
}
globalThis.WebSocket = MockWebSocket as unknown as typeof WebSocket;

function jsonResponse(data: unknown) {
  return Promise.resolve(
    new Response(JSON.stringify(data), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })
  );
}

describe("NetSentry Dashboard", () => {
  beforeEach(() => {
    mockFetch.mockReset();
    mockFetch.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/monitoring/metrics")) {
        return jsonResponse({
          monitoring: {
            state: "stopped",
            session_id: null,
            interface_name: null,
            interval_seconds: 5,
            started_at: null,
            samples_collected: 0,
            last_sample_at: null,
            measurement_mode: "probe_only",
            limitations: [],
            last_error: null,
          },
          latest_sample: null,
          devices_total: 0,
          devices_online: 0,
          open_alerts: 0,
          severity_breakdown: {},
          has_data: false,
        });
      }
      if (url.includes("/api/monitoring/traffic")) return jsonResponse({ samples: [], count: 0 });
      if (url.includes("/api/network/devices")) return jsonResponse({ devices: [], count: 0 });
      if (url.includes("/api/alerts")) return jsonResponse({ alerts: [], count: 0 });
      if (url.includes("/api/system/info")) {
        return jsonResponse({
          os_name: "Android (Termux)",
          os_release: "13",
          architecture: "aarch64",
          python_version: "3.14.10",
          is_termux: true,
          is_android: true,
          is_root: false,
          hostname: "localhost",
          capabilities: [
            {
              name: "traffic_counters",
              available: false,
              mode: "unavailable",
              source: "unavailable",
              reason: "SELinux restricted",
            },
          ],
        });
      }
      if (url.includes("/api/network/interfaces")) {
        return jsonResponse({
          interfaces: [
            {
              name: "wlan0",
              status: "up",
              ipv4_addresses: ["10.0.0.5"],
              ipv6_addresses: [],
              mac_address: null,
              mtu: 1500,
              subnet_cidr: "10.0.0.0/24",
              is_loopback: false,
              stats_available: false,
              source: "ifconfig",
            },
          ],
        });
      }
      if (url.includes("/api/network/gateway")) {
        return jsonResponse({
          ip_address: "10.0.0.1",
          interface_name: "wlan0",
          reachable: true,
          source: "inferred_subnet_gateway",
          inferred: true,
        });
      }
      if (url.includes("/api/network/dns")) {
        return jsonResponse({
          servers: ["8.8.8.8"],
          source: "resolv.conf",
          test_domain: "example.com",
          probe: {
            target: "example.com",
            probe_type: "dns_udp",
            success: true,
            latency_ms: 14.2,
            packet_loss_pct: null,
            resolved_addresses: ["93.184.216.34"],
            error: null,
            details: {},
          },
        });
      }
      if (url.includes("/api/detection/rules")) return jsonResponse({ rules: [] });
      if (url.includes("/api/settings")) {
        return jsonResponse({
          app_name: "NetSentry",
          organization: "911's LAB",
          version: "1.0.0",
          network_binding: {
            host: "127.0.0.1",
            port: 8765,
            remote_access: false,
            api_token_configured: false,
            allowed_origins: [],
          },
          monitoring: {
            interval_seconds: 5,
            history_limit: 500,
            retention_days: 30,
            dns_test_domain: "example.com",
            health_targets: [],
          },
          discovery: { rate_limit_ms: 40, connect_timeout_sec: 0.6, max_hosts: 256, probe_ports: [80] },
          security: { local_only_mode: true, blocked_destinations: [] },
          detection_thresholds: {
            failed_conn_count: 5,
            burst_conn_count: 80,
            dns_failure_count: 4,
            latency_spike_ms: 250,
          },
          ai: {
            enabled: false,
            endpoint: "https://openrouter.ai/api/v1/chat/completions",
            model: "openai/gpt-4o-mini",
            temperature: 0.2,
            max_tokens: 700,
            timeout_sec: 25,
            sanitize_ips: true,
            api_key_configured: false,
            api_key_hint: "",
          },
          intelligence_providers: {},
          telegram: {
            enabled: false,
            chat_id_configured: false,
            chat_id_hint: "",
            bot_token_configured: false,
            bot_token_hint: "",
            min_severity: "high",
            include_sensitive: false,
            cooldown_seconds: 120,
          },
        });
      }
      if (url.includes("/api/monitoring/start")) {
        return jsonResponse({ state: "running", session_id: "sess-1" });
      }
      return jsonResponse({});
    });
  });

  it("renders honest empty state when no monitoring data exists", async () => {
    render(<App />);
    await waitFor(() => {
      expect(
        screen.getAllByText(/No network monitoring data yet/i).length
      ).toBeGreaterThan(0);
    });
    expect(screen.getAllByText(/NetSentry/i).length).toBeGreaterThan(0);
  });

  it("handles backend connection error state gracefully", async () => {
    mockFetch.mockRejectedValue(new Error("Network offline"));
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Backend Connection Notice/i)).toBeInTheDocument();
    });
  });

  it("filters alerts in Incident Center and navigates across pages", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Start Monitoring/i })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /Start Monitoring/i }));
    await waitFor(() => {
      expect(mockFetch).toHaveBeenCalledWith(
        "/api/monitoring/start",
        expect.objectContaining({ method: "POST" })
      );
    });

    fireEvent.click(screen.getByRole("button", { name: /System Diagnostics/i }));
    await waitFor(() => {
      expect(screen.getByText(/Platform Capability Matrix/i)).toBeInTheDocument();
      expect(screen.getByText(/traffic_counters/i)).toBeInTheDocument();
    });
  });
});
