import { useState } from "react";
import { Play } from "lucide-react";
import { api } from "../services/api";
import type { CapabilityItem, ProbeResult, SystemInfo } from "../types/api";
import {
  GlassButton,
  GlassCard,
  GlassDropdown,
  GlassPanel,
  GlassStatusIndicator,
  GlassTable,
  type ColumnDef,
} from "../components/glass";

export function DiagnosticsPage({
  systemInfo,
  notify,
}: {
  systemInfo: SystemInfo | null;
  notify: (tone: "info" | "success" | "warning" | "error", title: string, message: string) => void;
}) {
  const [probeType, setProbeType] = useState<"tcp" | "dns" | "ping">("tcp");
  const [target, setTarget] = useState("1.1.1.1");
  const [port, setPort] = useState("443");
  const [probeOut, setProbeOut] = useState<ProbeResult | null>(null);
  const [running, setRunning] = useState(false);

  const runProbe = async () => {
    setRunning(true);
    try {
      const res = await api.runProbe({
        probe_type: probeType,
        target: target.trim(),
        port: Number(port) || 443,
      });
      setProbeOut(res);
    } catch (err) {
      notify("error", "Probe Error", err instanceof Error ? err.message : "Failed");
    } finally {
      setRunning(false);
    }
  };

  const cols: ColumnDef<CapabilityItem>[] = [
    { key: "name", header: "Capability", render: (c) => <span className="font-mono text-white">{c.name}</span> },
    {
      key: "mode",
      header: "Mode",
      render: (c) => (
        <GlassStatusIndicator
          status={c.mode === "full" ? "online" : c.mode === "limited" ? "warning" : "offline"}
          label={c.mode.toUpperCase()}
        />
      ),
    },
    { key: "source", header: "Telemetry Source", render: (c) => c.source },
    { key: "reason", header: "Notes / Limitations", render: (c) => c.reason || "Supported" },
  ];

  return (
    <div className="space-y-5">
      {systemInfo && (
        <GlassCard className="grid grid-cols-2 gap-3 sm:grid-cols-4 text-xs">
          <div><div className="text-zinc-400">OS / Environment</div><div className="font-semibold text-white">{systemInfo.os_name} {systemInfo.os_release}</div></div>
          <div><div className="text-zinc-400">Architecture</div><div className="font-semibold text-white">{systemInfo.architecture}</div></div>
          <div><div className="text-zinc-400">Python Runtime</div><div className="font-semibold text-white">{systemInfo.python_version}</div></div>
          <div><div className="text-zinc-400">Privilege Mode</div><div className="font-semibold text-white">{systemInfo.is_root ? "Root" : "Non-root"} {systemInfo.is_termux ? "(Termux)" : ""}</div></div>
        </GlassCard>
      )}

      <GlassPanel
        title="Platform Capability Matrix"
        subtitle="Honest detection of OS permissions and fallback telemetry mechanisms"
      >
        <GlassTable
          columns={cols}
          rows={systemInfo?.capabilities || []}
          rowKey={(c) => c.name}
        />
      </GlassPanel>

      <GlassPanel
        title="Interactive Network Diagnostic Probes"
        subtitle="Run on-demand TCP connectivity, DNS lookup, or ICMP ping checks to trusted destinations"
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <GlassDropdown
            label="Probe Type"
            value={probeType}
            onChange={(v) => {
              setProbeType(v as "tcp" | "dns" | "ping");
              if (v === "dns" && target === "1.1.1.1") setTarget("example.com");
              if (v !== "dns" && target === "example.com") setTarget("1.1.1.1");
            }}
            options={[
              { value: "tcp", label: "TCP Connect" },
              { value: "dns", label: "DNS Lookup" },
              { value: "ping", label: "ICMP Ping" },
            ]}
          />
          <label className="flex-1 text-xs text-zinc-300">
            Target Host / IP / Domain
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 font-mono text-sm text-white"
            />
          </label>
          {probeType === "tcp" && (
            <label className="w-28 text-xs text-zinc-300">
              Port
              <input
                type="number"
                value={port}
                onChange={(e) => setPort(e.target.value)}
                className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 font-mono text-sm text-white"
              />
            </label>
          )}
          <GlassButton variant="primary" onClick={runProbe} disabled={running}>
            <Play className="h-4 w-4" /> {running ? "Probing..." : "Run Probe"}
          </GlassButton>
        </div>

        {probeOut && (
          <pre className="mt-4 overflow-auto rounded-xl border border-white/15 bg-zinc-950/75 p-3 font-mono text-xs text-zinc-200">
            {JSON.stringify(probeOut, null, 2)}
          </pre>
        )}
      </GlassPanel>
    </div>
  );
}
