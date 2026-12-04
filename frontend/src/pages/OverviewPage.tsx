import {
  Activity,
  AlertTriangle,
  ArrowDownUp,
  Cpu,
  Globe,
  HardDrive,
  HeartPulse,
  Pause,
  Play,
  RotateCcw,
  Square,
  Wifi,
} from "lucide-react";
import type {
  DiscoveredDevice,
  DnsInfo,
  GatewayInfo,
  MonitoringMetrics,
  NavPageId,
  NetworkInterface,
  SecurityAlert,
  TrafficSample,
} from "../types/api";
import { HealthTrendChart } from "../components/charts/HealthTrendChart";
import { ThreatDonutChart } from "../components/charts/ThreatDonutChart";
import { TrafficOverviewChart } from "../components/charts/TrafficOverviewChart";
import {
  GlassButton,
  GlassCard,
  GlassMetric,
  GlassPanel,
  GlassStatusIndicator,
  GlassTable,
  type ColumnDef,
} from "../components/glass";
import { NetworkTopologyMap } from "../components/network/NetworkTopologyMap";

interface OverviewPageProps {
  metrics: MonitoringMetrics | null;
  samples: TrafficSample[];
  devices: DiscoveredDevice[];
  alerts: SecurityAlert[];
  interfaces: NetworkInterface[];
  gateway: GatewayInfo | null;
  dns: DnsInfo | null;
  searchQuery: string;
  onStartMonitoring: () => Promise<void>;
  onPauseMonitoring: () => Promise<void>;
  onResumeMonitoring: () => Promise<void>;
  onStopMonitoring: () => Promise<void>;
  onNavigate: (page: NavPageId) => void;
}

function formatBps(bps: number | null | undefined): string {
  if (bps === null || bps === undefined) return "Unavailable";
  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(2)} Mbps`;
  if (bps >= 1_000) return `${(bps / 1_000).toFixed(1)} Kbps`;
  return `${Math.round(bps)} bps`;
}

export function OverviewPage({
  metrics,
  samples,
  devices,
  alerts,
  interfaces,
  gateway,
  dns,
  searchQuery,
  onStartMonitoring,
  onPauseMonitoring,
  onResumeMonitoring,
  onStopMonitoring,
  onNavigate,
}: OverviewPageProps) {
  const latest = metrics?.latest_sample ?? null;
  const state = metrics?.monitoring.state ?? "stopped";
  const hasData = Boolean(metrics?.has_data && latest);

  const filteredAlerts = alerts
    .filter((a) =>
      searchQuery
        ? `${a.detection_name} ${a.explanation} ${a.severity}`
            .toLowerCase()
            .includes(searchQuery.toLowerCase())
        : true
    )
    .slice(0, 6);

  const alertCols: ColumnDef<SecurityAlert>[] = [
    {
      key: "severity",
      header: "Severity",
      render: (a) => (
        <span className="rounded-full border border-white/15 bg-zinc-900/80 px-2 py-0.5 text-[11px] font-semibold uppercase">
          {a.severity}
        </span>
      ),
    },
    {
      key: "name",
      header: "Detection",
      render: (a) => <span className="font-medium text-white">{a.detection_name}</span>,
    },
    {
      key: "confidence",
      header: "Confidence",
      render: (a) => `${Math.round(a.confidence * 100)}%`,
    },
    {
      key: "status",
      header: "Status",
      render: (a) => a.status,
    },
  ];

  return (
    <div className="space-y-5">
      {/* Control Banner */}
      <GlassCard glow="blue" className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
        <div>
          <div className="flex items-center gap-2.5">
            <GlassStatusIndicator
              status={state === "running" ? "running" : state === "paused" ? "paused" : "offline"}
              label={`Monitoring ${state.toUpperCase()}`}
            />
            <span className="text-xs text-zinc-400">
              Mode: {metrics?.monitoring.measurement_mode || "probe_only"}
            </span>
          </div>
          <h1 className="mt-1 text-xl font-bold tracking-tight text-white sm:text-2xl">
            Network Security &amp; Telemetry Overview
          </h1>
          <p className="mt-0.5 text-xs text-zinc-400 sm:text-sm">
            {hasData
              ? `Last sample: ${new Date(latest!.timestamp).toLocaleTimeString()} • Samples: ${metrics?.monitoring.samples_collected ?? 0}`
              : "No network monitoring data yet. Start a monitoring session to see live insights."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {state === "stopped" && (
            <GlassButton variant="primary" onClick={onStartMonitoring}>
              <Play className="h-4 w-4" /> Start Monitoring
            </GlassButton>
          )}
          {state === "running" && (
            <GlassButton variant="secondary" onClick={onPauseMonitoring}>
              <Pause className="h-4 w-4" /> Pause
            </GlassButton>
          )}
          {state === "paused" && (
            <GlassButton variant="primary" onClick={onResumeMonitoring}>
              <RotateCcw className="h-4 w-4" /> Resume
            </GlassButton>
          )}
          {state !== "stopped" && (
            <GlassButton variant="danger" onClick={onStopMonitoring}>
              <Square className="h-4 w-4" /> Stop
            </GlassButton>
          )}
          <GlassButton variant="secondary" onClick={() => onNavigate("visibility")}>
            Discover Devices
          </GlassButton>
        </div>
      </GlassCard>

      {/* Limitation Transparency Banner if applicable */}
      {(metrics?.monitoring.limitations?.length ?? 0) > 0 && (
        <div className="rounded-xl border border-amber-400/25 bg-amber-950/35 px-4 py-2.5 text-xs text-amber-200">
          <strong className="font-semibold">Platform Telemetry Notice:</strong>{" "}
          {metrics!.monitoring.limitations[0]}
        </div>
      )}

      {/* 8 Main Dashboard Metric Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <GlassMetric
          label="Network Health"
          value={hasData ? `${latest!.health_score}%` : "No Data"}
          subtext={
            hasData
              ? latest!.internet_reachable
                ? "Connectivity probes passing"
                : "Connectivity degraded"
              : "Start monitoring to compute score"
          }
          accent={hasData && latest!.health_score >= 80 ? "emerald" : "amber"}
          icon={<HeartPulse className="h-4 w-4" />}
        />
        <GlassMetric
          label="Upload / Download"
          value={
            hasData && (latest!.upload_bps !== null || latest!.download_bps !== null)
              ? `${formatBps(latest!.upload_bps)} / ${formatBps(latest!.download_bps)}`
              : "Probe Only"
          }
          subtext={
            hasData && latest!.upload_bps === null
              ? "OS byte counters restricted on non-root platform"
              : "Real-time interface throughput"
          }
          accent="blue"
          icon={<ArrowDownUp className="h-4 w-4" />}
        />
        <GlassMetric
          label="Active Devices"
          value={metrics ? `${metrics.devices_online} / ${metrics.devices_total}` : "0 / 0"}
          subtext="Online vs total discovered inventory"
          accent="purple"
          icon={<HardDrive className="h-4 w-4" />}
        />
        <GlassMetric
          label="Active Connections"
          value={
            hasData && latest!.active_connections !== null
              ? latest!.active_connections
              : "Unavailable"
          }
          subtext={
            hasData && latest!.active_connections === null
              ? "Socket table restricted in non-root mode"
              : "Observed OS inet sockets"
          }
          accent="blue"
          icon={<Cpu className="h-4 w-4" />}
        />
        <GlassMetric
          label="Threat Alerts"
          value={metrics?.open_alerts ?? 0}
          subtext="Open deterministic rule findings"
          accent={(metrics?.open_alerts ?? 0) > 0 ? "rose" : "emerald"}
          icon={<AlertTriangle className="h-4 w-4" />}
        />
        <GlassMetric
          label="Network Latency"
          value={hasData && latest!.latency_ms !== null ? `${latest!.latency_ms} ms` : "No Data"}
          subtext={
            hasData && latest!.packet_loss_pct !== null
              ? `Packet loss: ${latest!.packet_loss_pct}%`
              : "Measured via TCP & ICMP probes"
          }
          accent="blue"
          icon={<Activity className="h-4 w-4" />}
        />
        <GlassMetric
          label="DNS Health"
          value={
            hasData && latest!.dns_resolution_ms !== null
              ? `${latest!.dns_resolution_ms} ms`
              : dns?.probe.latency_ms !== null && dns?.probe.latency_ms !== undefined
              ? `${dns.probe.latency_ms} ms`
              : "Pending"
          }
          subtext={`Resolvers: ${dns?.servers.join(", ") || "Detecting..."}`}
          accent={dns?.probe.success === false ? "rose" : "emerald"}
          icon={<Globe className="h-4 w-4" />}
        />
        <GlassMetric
          label="Monitoring Status"
          value={state.charAt(0).toUpperCase() + state.slice(1)}
          subtext={`Interval: ${metrics?.monitoring.interval_seconds ?? 5}s • Samples: ${metrics?.monitoring.samples_collected ?? 0}`}
          accent={state === "running" ? "emerald" : "purple"}
          icon={<Wifi className="h-4 w-4" />}
        />
      </div>

      {/* Primary Charts */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <div className="xl:col-span-2">
          <TrafficOverviewChart samples={samples} />
        </div>
        <ThreatDonutChart breakdown={metrics?.severity_breakdown ?? {}} />
      </div>

      <HealthTrendChart samples={samples} />

      <NetworkTopologyMap
        interfaces={interfaces}
        gateway={gateway}
        devices={devices}
        monitoringState={state}
      />

      {/* Recent Incidents */}
      <GlassPanel
        title="Recent Security Alerts"
        subtitle="Explainable rule-based findings with confidence and risk scores"
        action={
          <GlassButton size="sm" onClick={() => onNavigate("incidents")}>
            Open Incident Center
          </GlassButton>
        }
      >
        <GlassTable
          columns={alertCols}
          rows={filteredAlerts}
          rowKey={(a) => a.id}
          emptyMessage="No security alerts recorded yet. Run monitoring or evaluate rules in Threat Detection."
          onRowClick={() => onNavigate("incidents")}
        />
      </GlassPanel>
    </div>
  );
}
