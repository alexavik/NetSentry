import { useState } from "react";
import { Pause, Play, RotateCcw, Square } from "lucide-react";
import type { MonitoringStatus, NetworkInterface, TrafficSample } from "../types/api";
import { HealthTrendChart } from "../components/charts/HealthTrendChart";
import { TrafficOverviewChart } from "../components/charts/TrafficOverviewChart";
import {
  GlassButton,
  GlassDropdown,
  GlassPanel,
  GlassTable,
  type ColumnDef,
} from "../components/glass";

interface LiveMonitoringPageProps {
  status: MonitoringStatus | null;
  samples: TrafficSample[];
  interfaces: NetworkInterface[];
  onStart: (iface: string | null, interval: number) => Promise<void>;
  onPause: () => Promise<void>;
  onResume: () => Promise<void>;
  onStop: () => Promise<void>;
}

export function LiveMonitoringPage({
  status,
  samples,
  interfaces,
  onStart,
  onPause,
  onResume,
  onStop,
}: LiveMonitoringPageProps) {
  const [selectedIface, setSelectedIface] = useState("all");
  const [intervalSec, setIntervalSec] = useState(String(status?.interval_seconds || 5));

  const state = status?.state || "stopped";

  const cols: ColumnDef<TrafficSample>[] = [
    {
      key: "ts",
      header: "Time",
      render: (s) => new Date(s.timestamp).toLocaleTimeString(),
    },
    { key: "health", header: "Health", render: (s) => `${s.health_score}%` },
    {
      key: "lat",
      header: "Latency",
      render: (s) => (s.latency_ms !== null ? `${s.latency_ms} ms` : "N/A"),
    },
    {
      key: "dns",
      header: "DNS",
      render: (s) => (s.dns_resolution_ms !== null ? `${s.dns_resolution_ms} ms` : "Fail"),
    },
    {
      key: "loss",
      header: "Loss",
      render: (s) => (s.packet_loss_pct !== null ? `${s.packet_loss_pct}%` : "N/A"),
    },
    {
      key: "bw",
      header: "Up / Down",
      render: (s) =>
        s.upload_bps !== null
          ? `${Math.round(s.upload_bps / 1000)} / ${Math.round((s.download_bps || 0) / 1000)} kbps`
          : "Counter Unavailable",
    },
  ];

  return (
    <div className="space-y-5">
      <GlassPanel
        title="Live Monitoring Controls"
        subtitle={`Measurement source: ${status?.measurement_mode || "probe_only"}`}
      >
        <div className="flex flex-wrap items-end gap-3">
          <GlassDropdown
            label="Target Interface"
            value={selectedIface}
            onChange={setSelectedIface}
            options={[
              { value: "all", label: "All non-loopback" },
              ...interfaces.map((i) => ({ value: i.name, label: `${i.name} (${i.status})` })),
            ]}
          />
          <GlassDropdown
            label="Sampling Interval"
            value={intervalSec}
            onChange={setIntervalSec}
            options={[
              { value: "2", label: "2 seconds" },
              { value: "5", label: "5 seconds" },
              { value: "10", label: "10 seconds" },
              { value: "30", label: "30 seconds" },
              { value: "60", label: "60 seconds" },
            ]}
          />
          <div className="flex flex-wrap gap-2">
            {state === "stopped" && (
              <GlassButton
                variant="primary"
                onClick={() =>
                  onStart(selectedIface === "all" ? null : selectedIface, Number(intervalSec))
                }
              >
                <Play className="h-4 w-4" /> Start Session
              </GlassButton>
            )}
            {state === "running" && (
              <GlassButton variant="secondary" onClick={onPause}>
                <Pause className="h-4 w-4" /> Pause
              </GlassButton>
            )}
            {state === "paused" && (
              <GlassButton variant="primary" onClick={onResume}>
                <RotateCcw className="h-4 w-4" /> Resume
              </GlassButton>
            )}
            {state !== "stopped" && (
              <GlassButton variant="danger" onClick={onStop}>
                <Square className="h-4 w-4" /> Stop Session
              </GlassButton>
            )}
          </div>
        </div>
      </GlassPanel>

      <TrafficOverviewChart samples={samples} />
      <HealthTrendChart samples={samples} />

      <GlassPanel title="Recent Telemetry Samples" subtitle="Newest 25 observations">
        <GlassTable
          columns={cols}
          rows={[...samples].reverse().slice(0, 25)}
          rowKey={(s) => s.timestamp}
          emptyMessage="No samples collected yet. Start a monitoring session above."
        />
      </GlassPanel>
    </div>
  );
}
