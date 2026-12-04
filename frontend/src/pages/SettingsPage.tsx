import { useState } from "react";
import { Database, Save } from "lucide-react";
import { api } from "../services/api";
import type { PublicSettings } from "../types/api";
import { GlassButton, GlassPanel } from "../components/glass";

interface SettingsPageProps {
  settings: PublicSettings | null;
  onRefresh: () => Promise<void>;
  notify: (tone: "info" | "success" | "warning" | "error", title: string, message: string) => void;
}

export function SettingsPage({ settings, onRefresh, notify }: SettingsPageProps) {
  const [intervalSec, setIntervalSec] = useState(
    String(settings?.monitoring.interval_seconds ?? 5)
  );
  const [retentionDays, setRetentionDays] = useState(
    String(settings?.monitoring.retention_days ?? 30)
  );
  const [dnsDomain, setDnsDomain] = useState(
    settings?.monitoring.dns_test_domain || "example.com"
  );
  const [localOnly, setLocalOnly] = useState(settings?.security.local_only_mode ?? true);
  const [blockedText, setBlockedText] = useState(
    (settings?.security.blocked_destinations || []).join(", ")
  );

  const saveSettings = async () => {
    try {
      await api.updateSettings({
        monitoring: {
          interval_seconds: Number(intervalSec),
          retention_days: Number(retentionDays),
          dns_test_domain: dnsDomain.trim(),
        },
        security: {
          local_only_mode: localOnly,
          blocked_destinations: blockedText
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        },
      });
      await onRefresh();
      notify("success", "Settings Saved", "Runtime configuration updated.");
    } catch (err) {
      notify("error", "Save Error", err instanceof Error ? err.message : "Failed");
    }
  };

  const createBackup = async () => {
    try {
      const res = await api.backupDatabase();
      notify("success", "Database Backup Created", `${res.filename} (${res.size_bytes} bytes)`);
    } catch (err) {
      notify("error", "Backup Failed", err instanceof Error ? err.message : "Failed");
    }
  };

  return (
    <div className="space-y-5">
      <GlassPanel
        title="Platform & Monitoring Settings"
        subtitle={`Binding: ${settings?.network_binding.host || "127.0.0.1"}:${settings?.network_binding.port || 8765} • Local-first architecture`}
      >
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 text-xs">
          <label className="text-zinc-300">
            Default Monitoring Interval (seconds)
            <input
              type="number"
              min={1}
              max={3600}
              value={intervalSec}
              onChange={(e) => setIntervalSec(e.target.value)}
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 text-sm text-white"
            />
          </label>

          <label className="text-zinc-300">
            Data Retention (days)
            <input
              type="number"
              min={1}
              max={365}
              value={retentionDays}
              onChange={(e) => setRetentionDays(e.target.value)}
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 text-sm text-white"
            />
          </label>

          <label className="text-zinc-300">
            DNS Health Probe Domain
            <input
              type="text"
              value={dnsDomain}
              onChange={(e) => setDnsDomain(e.target.value)}
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 text-sm text-white"
            />
          </label>

          <label className="text-zinc-300">
            User-Defined Blocked Destinations (comma-separated)
            <input
              type="text"
              value={blockedText}
              onChange={(e) => setBlockedText(e.target.value)}
              placeholder="e.g. bad.example.com, 203.0.113.50"
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 text-sm text-white"
            />
          </label>

          <label className="inline-flex items-center gap-2 text-zinc-200 md:col-span-2 cursor-pointer">
            <input type="checkbox" checked={localOnly} onChange={(e) => setLocalOnly(e.target.checked)} />
            Strict Local-Only Mode (disable external Threat Intelligence HTTP requests by default)
          </label>
        </div>

        <div className="mt-5 flex flex-wrap justify-between gap-3">
          <GlassButton variant="secondary" onClick={createBackup}>
            <Database className="h-4 w-4" /> Backup SQLite Database
          </GlassButton>
          <GlassButton variant="primary" onClick={saveSettings}>
            <Save className="h-4 w-4" /> Save Settings
          </GlassButton>
        </div>
      </GlassPanel>
    </div>
  );
}
