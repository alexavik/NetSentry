import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { GlassChart } from "../glass";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#f43f5e",
  high: "#fb923c",
  medium: "#facc15",
  low: "#38bdf8",
  informational: "#94a3b8",
};

export function ThreatDonutChart({
  breakdown,
}: {
  breakdown: Record<string, number>;
}) {
  const data = Object.entries(breakdown)
    .filter(([, count]) => count > 0)
    .map(([severity, count]) => ({
      name: severity.charAt(0).toUpperCase() + severity.slice(1),
      key: severity,
      value: count,
    }));

  return (
    <GlassChart
      title="Threat Severity Distribution"
      subtitle="Open alerts grouped by rule severity"
      empty={data.length === 0}
      emptyText="No open threat alerts. Rule evaluations will appear here when triggered."
      heightClass="h-64 sm:h-72"
    >
      <div className="flex h-full flex-col items-center justify-center sm:flex-row gap-4">
        <div className="h-48 w-full sm:w-56">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={data}
                dataKey="value"
                nameKey="name"
                innerRadius={50}
                outerRadius={76}
                paddingAngle={3}
                stroke="rgba(15,23,42,0.7)"
              >
                {data.map((entry) => (
                  <Cell
                    key={entry.key}
                    fill={SEVERITY_COLORS[entry.key] || "#38bdf8"}
                  />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{
                  backgroundColor: "rgba(12, 13, 16, 0.96)",
                  borderColor: "rgba(255, 255, 255, 0.22)",
                  borderRadius: "12px",
                  color: "#f4f4f5",
                  fontSize: "12px",
                }}
              />
            </PieChart>
          </ResponsiveContainer>
        </div>
        <div className="flex flex-wrap gap-2 sm:flex-col">
          {data.map((item) => (
            <div
              key={item.key}
              className="flex items-center gap-2 rounded-lg border border-white/10 bg-zinc-900/70 px-2.5 py-1 text-xs"
            >
              <span
                className="h-2.5 w-2.5 rounded-full"
                style={{ backgroundColor: SEVERITY_COLORS[item.key] || "#38bdf8" }}
              />
              <span className="text-slate-300">{item.name}</span>
              <span className="font-bold text-white">{item.value}</span>
            </div>
          ))}
        </div>
      </div>
    </GlassChart>
  );
}
