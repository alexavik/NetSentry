import { useEffect, useState } from "react";
import { Play, Radar, RefreshCw, Square } from "lucide-react";
import { api } from "../services/api";
import type { DiscoveryStatus, DnsInfo, GatewayInfo, NetworkInterface } from "../types/api";
import {
  GlassButton,
  GlassCard,
  GlassPanel,
  GlassStatusIndicator,
  GlassTable,
  type ColumnDef,
} from "../components/glass";

interface VisibilityPageProps {
  interfaces: NetworkInterface[];
  gateway: GatewayInfo | null;
  dns: DnsInfo | null;
  onRefreshNetwork: () => Promise<void>;
  onDevicesUpdated: () => Promise<void>;
  notify: (tone: "info" | "success" | "warning" | "error", title: string, message: string) => void;
}

export function VisibilityPage({
  interfaces,
  gateway,
  dns,
  onRefreshNetwork,
  onDevicesUpdated,
  notify,
}: VisibilityPageProps) {
  const defaultSubnet =
    interfaces.find((i) => !i.is_loopback && i.status === "up" && i.subnet_cidr)?.subnet_cidr ||
    "127.0.0.0/30";
  const [subnet, setSubnet] = useState(defaultSubnet);
  const [discStatus, setDiscStatus] = useState<DiscoveryStatus | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setSubnet((prev) => (prev === "127.0.0.0/30" && defaultSubnet !== "127.0.0.0/30" ? defaultSubnet : prev));
  }, [defaultSubnet]);

  useEffect(() => {
    api.discoveryStatus().then(setDiscStatus).catch(() => {});
  }, []);

  useEffect(() => {
    if (!discStatus?.running) return;
    const id = window.setInterval(async () => {
      try {
        const st = await api.discoveryStatus();
        setDiscStatus(st);
        if (!st.running) {
          await onDevicesUpdated();
          notify(
            "success",
            "Discovery Complete",
            `Found ${st.devices_found} device(s) on ${st.subnet_cidr} (${st.new_devices} new).`
          );
        }
      } catch {
        // ignore transient poll errors
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, [discStatus?.running, onDevicesUpdated, notify]);

  const startDiscovery = async () => {
    setLoading(true);
    try {
      const st = await api.startDiscovery({ subnet_cidr: subnet.trim() || null });
      setDiscStatus(st);
      notify("info", "Discovery Started", `Scanning authorized local subnet ${st.subnet_cidr}`);
    } catch (err) {
      notify("error", "Scope Validation Failed", err instanceof Error ? err.message : "Failed to start discovery");
    } finally {
      setLoading(false);
    }
  };

  const stopDiscovery = async () => {
    const st = await api.stopDiscovery();
    setDiscStatus(st);
    await onDevicesUpdated();
  };

  const ifaceCols: ColumnDef<NetworkInterface>[] = [
    { key: "name", header: "Interface", render: (i) => <span className="font-mono font-semibold text-white">{i.name}</span> },
    {
      key: "status",
      header: "Status",
      render: (i) => (
        <GlassStatusIndicator
          status={i.status === "up" ? "online" : "offline"}
          label={i.status.toUpperCase()}
        />
      ),
    },
    { key: "ipv4", header: "IPv4", render: (i) => <span className="font-mono">{i.ipv4_addresses.join(", ") || "-"}</span> },
    { key: "subnet", header: "Subnet", render: (i) => <span className="font-mono">{i.subnet_cidr || "-"}</span> },
    { key: "mtu", header: "MTU", render: (i) => i.mtu ?? "-" },
    { key: "source", header: "Source", render: (i) => i.source },
  ];

  const pct =
    discStatus && discStatus.total_hosts > 0
      ? Math.round((discStatus.scanned_hosts / discStatus.total_hosts) * 100)
      : 0;

  return (
    <div className="space-y-5">
      <GlassPanel
        title="Network Interfaces"
        subtitle="Automatically detected local network interfaces and addresses"
        action={
          <GlassButton size="sm" onClick={onRefreshNetwork}>
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </GlassButton>
        }
      >
        <GlassTable columns={ifaceCols} rows={interfaces} rowKey={(i) => i.name} />
      </GlassPanel>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <GlassCard>
          <div className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
            Default Gateway
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-white">
              {gateway?.ip_address || "Unavailable"}
            </span>
            {gateway?.inferred && (
              <span className="rounded-full bg-amber-500/20 px-2 py-0.5 text-[11px] text-amber-200">
                Inferred candidate
              </span>
            )}
          </div>
          <p className="mt-1 text-xs text-zinc-400">
            Source: {gateway?.source || "unknown"} • Reachable:{" "}
            {gateway?.reachable === true ? "Yes" : gateway?.reachable === false ? "No" : "Unverified"}
          </p>
          {gateway?.limitation && (
            <p className="mt-2 rounded-lg bg-zinc-900/70 p-2 text-[11px] text-amber-200/90">
              {gateway.limitation}
            </p>
          )}
        </GlassCard>

        <GlassCard>
          <div className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
            DNS Resolvers &amp; Health
          </div>
          <div className="mt-2 font-mono text-lg font-bold text-white">
            {dns?.servers.join(", ") || "No DNS servers detected"}
          </div>
          <p className="mt-1 text-xs text-zinc-400">
            Source: {dns?.source || "unknown"} • Probe ({dns?.test_domain}):{" "}
            {dns?.probe.success ? `${dns.probe.latency_ms} ms` : dns?.probe.error || "Not run"}
          </p>
        </GlassCard>
      </div>

      <GlassPanel
        title="Authorized Local Network Discovery"
        subtitle="Scans only explicitly permitted private/local subnets at conservative rate limits. Public IP ranges are blocked."
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <label className="flex-1 text-xs text-zinc-300">
            Authorized Local Subnet (CIDR)
            <input
              type="text"
              value={subnet}
              onChange={(e) => setSubnet(e.target.value)}
              placeholder="e.g. 192.168.1.0/24 or 10.139.48.0/24"
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 font-mono text-sm text-white focus:border-white/35 focus:outline-none"
            />
          </label>
          <div className="flex gap-2">
            {!discStatus?.running ? (
              <GlassButton variant="primary" onClick={startDiscovery} disabled={loading}>
                <Radar className="h-4 w-4" /> Start Discovery
              </GlassButton>
            ) : (
              <GlassButton variant="danger" onClick={stopDiscovery}>
                <Square className="h-4 w-4" /> Stop Scan
              </GlassButton>
            )}
          </div>
        </div>

        {discStatus && (discStatus.running || discStatus.completed_at) && (
          <div className="mt-4 rounded-xl border border-white/15 bg-zinc-950/50 p-3.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-white">
                {discStatus.running ? "Scanning" : "Last scan"}: {discStatus.subnet_cidr}
              </span>
              <span className="text-zinc-300">
                {discStatus.scanned_hosts} / {discStatus.total_hosts} hosts ({pct}%) • Found{" "}
                <strong>{discStatus.devices_found}</strong> ({discStatus.new_devices} new)
              </span>
            </div>
            <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-zinc-800">
              <div
                className="h-full rounded-full bg-gradient-to-r from-zinc-200 to-zinc-500 transition-all"
                style={{ width: `${pct}%` }}
              />
            </div>
            {discStatus.limitations.length > 0 && (
              <p className="mt-2 text-[11px] text-amber-200/90">
                Note: {discStatus.limitations.join(" ")}
              </p>
            )}
          </div>
        )}
      </GlassPanel>
    </div>
  );
}
