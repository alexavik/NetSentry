import { useState } from "react";
import { CheckCheck, Download, Eye, MessageSquarePlus, Sparkles } from "lucide-react";
import { api } from "../services/api";
import type { NavPageId, SecurityAlert } from "../types/api";
import {
  GlassButton,
  GlassDropdown,
  GlassModal,
  GlassPanel,
  GlassSearch,
  GlassTable,
  type ColumnDef,
} from "../components/glass";

interface IncidentCenterPageProps {
  alerts: SecurityAlert[];
  onRefresh: () => Promise<void>;
  onAskAiWithAlert: (alert: SecurityAlert) => void;
  onNavigate: (page: NavPageId) => void;
  notify: (tone: "info" | "success" | "warning" | "error", title: string, message: string) => void;
}

export function IncidentCenterPage({
  alerts,
  onRefresh,
  onAskAiWithAlert,
  onNavigate,
  notify,
}: IncidentCenterPageProps) {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("all");
  const [status, setStatus] = useState("all");
  const [selected, setSelected] = useState<SecurityAlert | null>(null);
  const [noteText, setNoteText] = useState("");

  const filtered = alerts.filter((a) => {
    if (severity !== "all" && a.severity !== severity) return false;
    if (status !== "all" && a.status !== status) return false;
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return `${a.detection_name} ${a.explanation} ${a.rule_id} ${a.id}`.toLowerCase().includes(q);
  });

  const openAlert = async (alert: SecurityAlert) => {
    setSelected(alert);
    if (!alert.is_read) {
      try {
        const updated = await api.markAlertRead(alert.id, true);
        setSelected(updated);
        await onRefresh();
      } catch {
        // ignore
      }
    }
  };

  const handleResolve = async () => {
    if (!selected) return;
    try {
      const updated = await api.resolveAlert(selected.id, noteText.trim() || undefined);
      setSelected(updated);
      setNoteText("");
      await onRefresh();
      notify("success", "Alert Resolved", `${updated.detection_name} marked resolved.`);
    } catch (err) {
      notify("error", "Resolve Failed", err instanceof Error ? err.message : "Failed");
    }
  };

  const handleAddNote = async () => {
    if (!selected || !noteText.trim()) return;
    try {
      const updated = await api.addAlertNote(selected.id, noteText.trim());
      setSelected(updated);
      setNoteText("");
      await onRefresh();
      notify("success", "Note Added", "Investigation note saved.");
    } catch (err) {
      notify("error", "Note Failed", err instanceof Error ? err.message : "Failed");
    }
  };

  const exportIncident = (alert: SecurityAlert) => {
    const blob = new Blob([JSON.stringify(alert, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${alert.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const cols: ColumnDef<SecurityAlert>[] = [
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
      render: (a) => (
        <div>
          <div className="font-medium text-white">
            {!a.is_read && <span className="mr-1.5 inline-block h-2 w-2 rounded-full bg-zinc-100" />}
            {a.detection_name}
          </div>
          <div className="text-[11px] text-zinc-400 line-clamp-1">{a.explanation}</div>
        </div>
      ),
    },
    {
      key: "risk",
      header: "Risk / Conf.",
      render: (a) => `${a.risk_score}/100 • ${Math.round(a.confidence * 100)}%`,
    },
    { key: "count", header: "Hits", render: (a) => a.occurrence_count },
    { key: "status", header: "Status", render: (a) => a.status },
  ];

  return (
    <div className="space-y-5">
      <GlassPanel
        title="Incident & Alert Center"
        subtitle="Investigate evidence, add analyst notes, export incident packages, or resolve alerts."
      >
        <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center">
          <div className="flex-1">
            <GlassSearch value={search} onChange={setSearch} placeholder="Search alerts by rule, detection, or evidence..." />
          </div>
          <GlassDropdown
            value={severity}
            onChange={setSeverity}
            options={[
              { value: "all", label: "All Severities" },
              { value: "critical", label: "Critical" },
              { value: "high", label: "High" },
              { value: "medium", label: "Medium" },
              { value: "low", label: "Low" },
              { value: "informational", label: "Informational" },
            ]}
          />
          <GlassDropdown
            value={status}
            onChange={setStatus}
            options={[
              { value: "all", label: "All Statuses" },
              { value: "open", label: "Open" },
              { value: "resolved", label: "Resolved" },
            ]}
          />
        </div>

        <GlassTable
          columns={cols}
          rows={filtered}
          rowKey={(a) => a.id}
          emptyMessage="No alerts match the current filter."
          onRowClick={openAlert}
        />
      </GlassPanel>

      <GlassModal
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected ? `${selected.detection_name} (${selected.id})` : "Alert Detail"}
      >
        {selected && (
          <div className="space-y-4 text-xs sm:text-sm">
            <div className="flex flex-wrap gap-2">
              <span className="rounded-full border border-white/20 bg-white/10 px-2.5 py-0.5 text-xs uppercase text-zinc-200">
                Severity: {selected.severity}
              </span>
              <span className="rounded-full border border-white/15 bg-zinc-900 px-2.5 py-0.5 text-xs">
                Risk: {selected.risk_score}/100
              </span>
              <span className="rounded-full border border-white/15 bg-zinc-900 px-2.5 py-0.5 text-xs">
                Confidence: {Math.round(selected.confidence * 100)}%
              </span>
              <span className="rounded-full border border-white/15 bg-zinc-900 px-2.5 py-0.5 text-xs">
                Source: {selected.evidence_source}
              </span>
            </div>

            <div className="rounded-xl border border-white/10 bg-zinc-900/50 p-3">
              <div className="font-semibold text-white">Explanation</div>
              <p className="mt-1 text-zinc-300">{selected.explanation}</p>
              <div className="mt-2 font-semibold text-zinc-200">Recommended Defensive Action</div>
              <p className="mt-0.5 text-zinc-300">{selected.recommended_action}</p>
            </div>

            <div>
              <div className="mb-1 text-xs font-semibold text-zinc-300">Supporting Evidence Metadata</div>
              <pre className="max-h-36 overflow-auto rounded-xl border border-white/10 bg-zinc-950/80 p-3 font-mono text-[11px] text-zinc-200">
                {JSON.stringify(selected.metadata, null, 2)}
              </pre>
            </div>

            <div>
              <div className="mb-1 text-xs font-semibold text-zinc-300">
                Investigation Notes ({selected.notes.length})
              </div>
              <div className="space-y-1.5 max-h-28 overflow-y-auto mb-2">
                {selected.notes.map((n) => (
                  <div key={n.id} className="rounded-lg border border-white/10 bg-zinc-900/50 p-2 text-xs">
                    <span className="font-semibold text-zinc-200">{n.author}:</span> {n.note}
                  </div>
                ))}
              </div>
              <textarea
                rows={2}
                value={noteText}
                onChange={(e) => setNoteText(e.target.value)}
                placeholder="Add investigation findings or resolution note..."
                className="w-full rounded-xl border border-white/15 bg-zinc-900/70 p-2.5 text-xs text-white"
              />
            </div>

            <div className="flex flex-wrap justify-between gap-2">
              <div className="flex gap-2">
                <GlassButton size="sm" onClick={() => exportIncident(selected)}>
                  <Download className="h-3.5 w-3.5" /> Export
                </GlassButton>
                <GlassButton
                  size="sm"
                  onClick={() => {
                    onAskAiWithAlert(selected);
                    setSelected(null);
                    onNavigate("ai");
                  }}
                >
                  <Sparkles className="h-3.5 w-3.5" /> Explain with AI
                </GlassButton>
              </div>
              <div className="flex gap-2">
                <GlassButton size="sm" onClick={handleAddNote} disabled={!noteText.trim()}>
                  <MessageSquarePlus className="h-3.5 w-3.5" /> Add Note
                </GlassButton>
                {selected.status !== "resolved" && (
                  <GlassButton size="sm" variant="primary" onClick={handleResolve}>
                    <CheckCheck className="h-3.5 w-3.5" /> Resolve
                  </GlassButton>
                )}
                {!selected.is_read && (
                  <GlassButton size="sm" onClick={() => api.markAlertRead(selected.id, true).then(onRefresh)}>
                    <Eye className="h-3.5 w-3.5" /> Mark Read
                  </GlassButton>
                )}
              </div>
            </div>
          </div>
        )}
      </GlassModal>
    </div>
  );
}
