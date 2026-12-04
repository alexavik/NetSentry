import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { TrafficSample } from "../../types/api";
import { GlassChart } from "../glass";

function fmtTime(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

export function TrafficOverviewChart({ samples }: { samples: TrafficSample[] }) {
  const hasBandwidth = samples.some(
    (s) => s.upload_bps !== null || s.download_bps !== null
  );

  const chartData = samples.slice(-40).map((s) => ({
    time: fmtTime(s.timestamp),
    uploadKbps: s.upload_bps !== null ? Number((s.upload_bps / 1000).toFixed(2)) : null,
    downloadKbps: s.download_bps !== null ? Number((s.download_bps / 1000).toFixed(2)) : null,
    latencyMs: s.latency_ms ?? 0,
    dnsMs: s.dns_resolution_ms ?? 0,
  }));

  return (
    <GlassChart
      title={hasBandwidth ? "Live Network Traffic (kbps)" : "Live Probe Telemetry (Latency & DNS ms)"}
      subtitle={
        hasBandwidth
          ? "Measured upload and download throughput from platform interface counters"
          : "OS byte counters unavailable on this non-root platform; displaying real probe latency & DNS timing"
      }
      empty={samples.length === 0}
      heightClass="h-64 sm:h-72"
    >
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={chartData} margin={{ top: 10, right: 12, left: -12, bottom: 0 }}>
          <defs>
            <linearGradient id="nsSkyGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#e4e4e7" stopOpacity={0.38} />
              <stop offset="95%" stopColor="#e4e4e7" stopOpacity={0.02} />
            </linearGradient>
            <linearGradient id="nsVioletGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#71717a" stopOpacity={0.42} />
              <stop offset="95%" stopColor="#71717a" stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.08)" />
          <XAxis dataKey="time" stroke="#71717a" fontSize={11} tickLine={false} />
          <YAxis stroke="#71717a" fontSize={11} tickLine={false} />
          <Tooltip
            contentStyle={{
              backgroundColor: "rgba(12, 13, 16, 0.96)",
              borderColor: "rgba(255, 255, 255, 0.22)",
              borderRadius: "12px",
              color: "#f4f4f5",
              fontSize: "12px",
            }}
          />
          {hasBandwidth ? (
            <>
              <Area
                type="monotone"
                dataKey="downloadKbps"
                name="Download (kbps)"
                stroke="#e4e4e7"
                strokeWidth={2}
                fill="url(#nsSkyGrad)"
              />
              <Area
                type="monotone"
                dataKey="uploadKbps"
                name="Upload (kbps)"
                stroke="#a1a1aa"
                strokeWidth={2}
                fill="url(#nsVioletGrad)"
              />
            </>
          ) : (
            <>
              <Area
                type="monotone"
                dataKey="latencyMs"
                name="Latency (ms)"
                stroke="#e4e4e7"
                strokeWidth={2}
                fill="url(#nsSkyGrad)"
              />
              <Area
                type="monotone"
                dataKey="dnsMs"
                name="DNS Lookup (ms)"
                stroke="#a1a1aa"
                strokeWidth={2}
                fill="url(#nsVioletGrad)"
              />
            </>
          )}
        </AreaChart>
      </ResponsiveContainer>
    </GlassChart>
  );
}
