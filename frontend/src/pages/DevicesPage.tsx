import { useState } from "react";
import { Download } from "lucide-react";
import { api } from "../services/api";
import type { DiscoveredDevice } from "../types/api";
import {
  GlassButton,
  GlassDropdown,
  GlassModal,
  GlassPanel,
  GlassSearch,
  GlassStatusIndicator,
  GlassTable,
  type ColumnDef,
} from "../components/glass";

interface DevicesPageProps {
  devices: DiscoveredDevice[];
  onRefresh: () => Promise<void>;
  notify: (tone: "info" | "success" | "warning" | "error", title: string, message: string) => void;
}

export function DevicesPage({ devices, onRefresh, notify }: DevicesPageProps) {
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [selected, setSelected] = useState<DiscoveredDevice | null>(null);
  const [history, setHistory] = useState<Array<{ id: number; event_type: string; timestamp: string }>>([]);
  const [labelInput, setLabelInput] = useState("");
  const [classInput, setClassInput] = useState("unknown");

  const filtered = devices.filter((d) => {
    if (statusFilter !== "all" && d.status !== statusFilter) return false;
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return `${d.ip_address} ${d.hostname || ""} ${d.mac_address || ""} ${d.vendor || ""} ${d.user_label || ""}`
      .toLowerCase()
      .includes(q);
  });

  const openDevice = async (dev: DiscoveredDevice) => {
    setSelected(dev);
    setLabelInput(dev.user_label || "");
    setClassInput(dev.classification || "unknown");
    try {
      const res = await api.deviceHistory(dev.id);
      setHistory(res.history);
    } catch {
      setHistory([]);
    }
  };

  const saveDevice = async () => {
    if (!selected) return;
    try {
      await api.updateDevice(selected.id, {
        user_label: labelInput.trim() || null,
        classification: classInput,
      });
      await onRefresh();
      setSelected(null);
      notify("success", "Device Updated", `Saved label and classification for ${selected.ip_address}`);
    } catch (err) {
      notify("error", "Update Failed", err instanceof Error ? err.message : "Failed to save device");
    }
  };

  const exportInventory = () => {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "netsentry-devices.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  const cols: ColumnDef<DiscoveredDevice>[] = [
    {
      key: "status",
      header: "Status",
      render: (d) => (
        <GlassStatusIndicator
          status={d.status === "online" ? "online" : "offline"}
          label={d.status}
        />
      ),
    },
    {
      key: "ip",
      header: "IP Address",
      render: (d) => <span className="font-mono font-semibold text-white">{d.ip_address}</span>,
    },
    { key: "label", header: "Label / Hostname", render: (d) => d.user_label || d.hostname || "-" },
    { key: "mac", header: "MAC", render: (d) => <span className="font-mono">{d.mac_address || "Unavailable"}</span> },
    { key: "vendor", header: "Vendor", render: (d) => d.vendor || "-" },
    {
      key: "class",
      header: "Classification",
      render: (d) => (
        <span className="rounded-full border border-white/15 bg-zinc-900/70 px-2 py-0.5 text-[11px]">
          {d.classification}
        </span>
      ),
    },
    {
      key: "last",
      header: "Last Seen",
      render: (d) => (d.last_seen ? new Date(d.last_seen).toLocaleString() : "-"),
    },
  ];

  return (
    <div className="space-y-5">
      <GlassPanel
        title="Device Inventory"
        subtitle="An unknown device is simply unclassified — it is never treated as malicious without supporting evidence."
        action={
          <GlassButton size="sm" onClick={exportInventory}>
            <Download className="h-3.5 w-3.5" /> Export JSON
          </GlassButton>
        }
      >
        <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center">
          <div className="flex-1">
            <GlassSearch value={search} onChange={setSearch} placeholder="Filter by IP, hostname, MAC, vendor, or label..." />
          </div>
          <GlassDropdown
            value={statusFilter}
            onChange={setStatusFilter}
            options={[
              { value: "all", label: "All statuses" },
              { value: "online", label: "Online only" },
              { value: "offline", label: "Offline only" },
            ]}
          />
        </div>

        <GlassTable
          columns={cols}
          rows={filtered}
          rowKey={(d) => d.id}
          emptyMessage="No devices discovered yet. Run Authorized Local Network Discovery in Visibility."
          onRowClick={openDevice}
        />
      </GlassPanel>

      <GlassModal
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={`Device Details — ${selected?.ip_address || ""}`}
      >
        {selected && (
          <div className="space-y-4 text-sm">
            <div className="grid grid-cols-2 gap-3 rounded-xl border border-white/10 bg-zinc-900/50 p-3 text-xs">
              <div><span className="text-zinc-400">MAC:</span> {selected.mac_address || "Unavailable"}</div>
              <div><span className="text-zinc-400">Vendor:</span> {selected.vendor || "Unknown"}</div>
              <div><span className="text-zinc-400">Hostname:</span> {selected.hostname || "-"}</div>
              <div><span className="text-zinc-400">Method:</span> {selected.discovery_method}</div>
              <div className="col-span-2">
                <span className="text-zinc-400">Observed Open Ports:</span>{" "}
                {selected.open_ports.join(", ") || "None"}
              </div>
            </div>

            <label className="block text-xs text-zinc-300">
              Custom Device Label
              <input
                type="text"
                value={labelInput}
                onChange={(e) => setLabelInput(e.target.value)}
                placeholder="e.g. Lab Workstation, Home Router"
                className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 text-sm text-white"
              />
            </label>

            <GlassDropdown
              label="Classification"
              value={classInput}
              onChange={setClassInput}
              options={[
                { value: "unknown", label: "Unknown" },
                { value: "trusted", label: "Trusted" },
                { value: "gateway", label: "Gateway" },
                { value: "infrastructure", label: "Infrastructure" },
                { value: "watch", label: "Watch" },
              ]}
            />

            <div>
              <div className="mb-1.5 text-xs font-semibold text-zinc-300">Availability History</div>
              <div className="max-h-36 overflow-y-auto rounded-xl border border-white/10 bg-zinc-950/50 p-2 text-xs">
                {history.length === 0 ? (
                  <p className="text-zinc-400">No history entries recorded.</p>
                ) : (
                  history.map((h) => (
                    <div key={h.id} className="flex justify-between py-1 border-b border-white/5 last:border-0">
                      <span className="font-medium text-zinc-200">{h.event_type}</span>
                      <span className="text-zinc-400">{new Date(h.timestamp).toLocaleString()}</span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="flex justify-end gap-2">
              <GlassButton onClick={() => setSelected(null)}>Cancel</GlassButton>
              <GlassButton variant="primary" onClick={saveDevice}>Save Changes</GlassButton>
            </div>
          </div>
        )}
      </GlassModal>
    </div>
  );
}
