import { useEffect, useState } from "react";
import { Download, FileText } from "lucide-react";
import { api } from "../services/api";
import type { ReportItem } from "../types/api";
import {
  GlassButton,
  GlassDropdown,
  GlassPanel,
  GlassTable,
  type ColumnDef,
} from "../components/glass";

export function ReportsPage({
  notify,
}: {
  notify: (tone: "info" | "success" | "warning" | "error", title: string, message: string) => void;
}) {
  const [format, setFormat] = useState<"json" | "csv" | "html">("html");
  const [incTraffic, setIncTraffic] = useState(true);
  const [incHealth, setIncHealth] = useState(true);
  const [incDevices, setIncDevices] = useState(true);
  const [incAlerts, setIncAlerts] = useState(true);
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [loading, setLoading] = useState(false);

  const loadReports = async () => {
    try {
      const res = await api.reports();
      setReports(res.reports);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadReports();
  }, []);

  const generate = async () => {
    setLoading(true);
    try {
      const res = await api.exportReport({
        format,
        include_traffic: incTraffic,
        include_health: incHealth,
        include_devices: incDevices,
        include_alerts: incAlerts,
      });
      await loadReports();
      notify("success", "Report Generated", `Created ${res.filename} (${res.size_bytes} bytes)`);
    } catch (err) {
      notify("error", "Export Failed", err instanceof Error ? err.message : "Failed");
    } finally {
      setLoading(false);
    }
  };

  const cols: ColumnDef<ReportItem>[] = [
    { key: "name", header: "Filename", render: (r) => <span className="font-mono text-white">{r.filename}</span> },
    { key: "fmt", header: "Format", render: (r) => r.format.toUpperCase() },
    { key: "size", header: "Size", render: (r) => `${(r.size_bytes / 1024).toFixed(1)} KB` },
    { key: "date", header: "Created", render: (r) => new Date(r.created_at).toLocaleString() },
    {
      key: "dl",
      header: "Action",
      render: (r) => (
        <a
          href={`/api/reports/download/${encodeURIComponent(r.filename)}`}
          className="inline-flex items-center gap-1 text-zinc-200 hover:underline"
        >
          <Download className="h-3.5 w-3.5" /> Download
        </a>
      ),
    },
  ];

  return (
    <div className="space-y-5">
      <GlassPanel
        title="Generate Security & Monitoring Report"
        subtitle="Export selected sections in JSON, CSV, or branded liquid-glass HTML"
      >
        <div className="space-y-4">
          <div className="flex flex-wrap gap-4 text-xs text-zinc-200">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={incTraffic} onChange={(e) => setIncTraffic(e.target.checked)} />
              Traffic Measurements
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={incHealth} onChange={(e) => setIncHealth(e.target.checked)} />
              Network Health
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={incDevices} onChange={(e) => setIncDevices(e.target.checked)} />
              Device Inventory
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={incAlerts} onChange={(e) => setIncAlerts(e.target.checked)} />
              Security Alerts &amp; Evidence
            </label>
          </div>

          <div className="flex flex-wrap items-end gap-3">
            <GlassDropdown
              label="Export Format"
              value={format}
              onChange={(v) => setFormat(v as "json" | "csv" | "html")}
              options={[
                { value: "html", label: "HTML (Branded Report)" },
                { value: "json", label: "JSON (Machine Readable)" },
                { value: "csv", label: "CSV (Spreadsheet)" },
              ]}
            />
            <GlassButton variant="primary" onClick={generate} disabled={loading}>
              <FileText className="h-4 w-4" /> {loading ? "Exporting..." : "Export Report"}
            </GlassButton>
          </div>
        </div>
      </GlassPanel>

      <GlassPanel title="Generated Reports Archive">
        <GlassTable
          columns={cols}
          rows={reports}
          rowKey={(r) => r.filename}
          emptyMessage="No reports exported yet."
        />
      </GlassPanel>
    </div>
  );
}
