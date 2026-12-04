import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { TrafficSample } from "../../types/api";
import { GlassChart } from "../glass";

export function HealthTrendChart({ samples }: { samples: TrafficSample[] }) {
  const data = samples.slice(-30).map((s) => ({
    time: new Date(s.timestamp).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
    }),
    health: s.health_score,
    loss: s.packet_loss_pct ?? 0,
  }));

  return (
    <GlassChart
      title="Network Health & Packet Loss Trend"
      subtitle="Computed from gateway reachability, DNS resolution, latency, and packet loss"
      empty={samples.length === 0}
      heightClass="h-56"
    >
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 12, left: -14, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.08)" />
          <XAxis dataKey="time" stroke="#71717a" fontSize={11} tickLine={false} />
          <YAxis domain={[0, 100]} stroke="#71717a" fontSize={11} tickLine={false} />
          <Tooltip
            contentStyle={{
              backgroundColor: "rgba(12, 13, 16, 0.96)",
              borderColor: "rgba(255, 255, 255, 0.22)",
              borderRadius: "12px",
              color: "#f4f4f5",
              fontSize: "12px",
            }}
          />
          <Line
            type="monotone"
            dataKey="health"
            name="Health Score"
            stroke="#34d399"
            strokeWidth={2.2}
            dot={false}
          />
          <Line
            type="monotone"
            dataKey="loss"
            name="Packet Loss (%)"
            stroke="#fb7185"
            strokeWidth={1.8}
            dot={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </GlassChart>
  );
}
