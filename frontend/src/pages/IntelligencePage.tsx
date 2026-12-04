import { useState } from "react";
import { Globe, Search } from "lucide-react";
import { api } from "../services/api";
import type { IntelResponse } from "../types/api";
import { GlassButton, GlassCard, GlassDropdown, GlassPanel } from "../components/glass";

export function IntelligencePage({
  notify,
}: {
  notify: (tone: "info" | "success" | "warning" | "error", title: string, message: string) => void;
}) {
  const [kind, setKind] = useState("ip");
  const [indicator, setIndicator] = useState("");
  const [allowExternal, setAllowExternal] = useState(false);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<IntelResponse | null>(null);

  const runLookup = async () => {
    if (!indicator.trim()) return;
    setLoading(true);
    try {
      const res =
        kind === "ip"
          ? await api.intelIp(indicator.trim(), allowExternal)
          : await api.intelDomain(indicator.trim(), allowExternal);
      setResult(res);
    } catch (err) {
      notify("error", "Lookup Failed", err instanceof Error ? err.message : "Validation error");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      <GlassPanel
        title="IP & Domain Threat Intelligence"
        subtitle="Private IPs and local hostnames are never transmitted externally. Unavailable providers are marked unknown, never clean."
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <GlassDropdown
            label="Indicator Type"
            value={kind}
            onChange={setKind}
            options={[
              { value: "ip", label: "IP Address" },
              { value: "domain", label: "Domain Name" },
            ]}
          />
          <label className="flex-1 text-xs text-zinc-300">
            Indicator
            <input
              type="text"
              value={indicator}
              onChange={(e) => setIndicator(e.target.value)}
              placeholder={kind === "ip" ? "e.g. 8.8.8.8 or 1.1.1.1" : "e.g. example.com"}
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 font-mono text-sm text-white"
            />
          </label>
          <GlassButton variant="primary" onClick={runLookup} disabled={loading}>
            <Search className="h-4 w-4" /> {loading ? "Querying..." : "Analyze"}
          </GlassButton>
        </div>

        <label className="mt-3 inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
          <input
            type="checkbox"
            checked={allowExternal}
            onChange={(e) => setAllowExternal(e.target.checked)}
            className="rounded border-sky-400/40 bg-zinc-900"
          />
          Consent to query configured external providers for public indicators (overrides local-only mode for this lookup)
        </label>
      </GlassPanel>

      {result && (
        <GlassPanel
          title={`Results for ${result.indicator}`}
          subtitle={result.privacy_notice || `Local-only mode: ${result.local_only_mode ? "ON" : "OFF"}`}
        >
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {result.results.map((r) => (
              <GlassCard key={r.provider} className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-semibold text-white">
                    <Globe className="h-4 w-4 text-zinc-200" />
                    <span className="uppercase">{r.provider}</span>
                  </div>
                  <div className="flex items-center gap-1.5 text-[11px]">
                    {r.cached && (
                      <span className="rounded-full bg-zinc-700/40 px-2 py-0.5 text-zinc-200">
                        Cached
                      </span>
                    )}
                    <span className="rounded-full border border-white/15 bg-zinc-900 px-2 py-0.5 uppercase">
                      {r.status}
                    </span>
                  </div>
                </div>
                <div className="text-xs">
                  Reputation:{" "}
                  <strong className="text-zinc-200 uppercase">{r.reputation_label}</strong>
                  {r.risk_score !== null && ` (Risk ${r.risk_score}/100)`}
                </div>
                <p className="text-xs text-zinc-300">{r.summary}</p>
                <div className="text-[11px] text-zinc-500">
                  Timestamp: {new Date(r.queried_at).toLocaleString()}
                </div>
              </GlassCard>
            ))}
          </div>
        </GlassPanel>
      )}
    </div>
  );
}
