import { useState } from "react";
import { Save, Send } from "lucide-react";
import { api } from "../services/api";
import type { PublicSettings } from "../types/api";
import { GlassButton, GlassCard, GlassDropdown, GlassPanel } from "../components/glass";

interface IntegrationsPageProps {
  settings: PublicSettings | null;
  onRefresh: () => Promise<void>;
  notify: (tone: "info" | "success" | "warning" | "error", title: string, message: string) => void;
}

export function IntegrationsPage({ settings, onRefresh, notify }: IntegrationsPageProps) {
  const [aiEnabled, setAiEnabled] = useState(settings?.ai.enabled ?? false);
  const [aiEndpoint, setAiEndpoint] = useState(
    settings?.ai.endpoint || "https://openrouter.ai/api/v1/chat/completions"
  );
  const [aiModel, setAiModel] = useState(settings?.ai.model || "openai/gpt-4o-mini");
  const [aiKey, setAiKey] = useState("");
  const [sanitizeIps, setSanitizeIps] = useState(settings?.ai.sanitize_ips ?? true);

  const [abuseKey, setAbuseKey] = useState("");
  const [vtKey, setVtKey] = useState("");
  const [otxKey, setOtxKey] = useState("");
  const [urlhausKey, setUrlhausKey] = useState("");

  const [tgEnabled, setTgEnabled] = useState(settings?.telegram.enabled ?? false);
  const [tgToken, setTgToken] = useState("");
  const [tgChatId, setTgChatId] = useState("");
  const [tgSeverity, setTgSeverity] = useState(settings?.telegram.min_severity || "high");
  const [tgSensitive, setTgSensitive] = useState(settings?.telegram.include_sensitive ?? false);

  const saveAll = async () => {
    try {
      await api.updateSettings({
        ai: {
          enabled: aiEnabled,
          endpoint: aiEndpoint.trim(),
          model: aiModel.trim(),
          sanitize_ips: sanitizeIps,
          ...(aiKey.trim() ? { api_key: aiKey.trim() } : {}),
        },
        intelligence_providers: {
          ...(abuseKey.trim() ? { abuseipdb_api_key: abuseKey.trim() } : {}),
          ...(vtKey.trim() ? { virustotal_api_key: vtKey.trim() } : {}),
          ...(otxKey.trim() ? { otx_api_key: otxKey.trim() } : {}),
          ...(urlhausKey.trim() ? { urlhaus_auth_key: urlhausKey.trim() } : {}),
        },
        telegram: {
          enabled: tgEnabled,
          min_severity: tgSeverity,
          include_sensitive: tgSensitive,
          ...(tgToken.trim() ? { bot_token: tgToken.trim() } : {}),
          ...(tgChatId.trim() ? { chat_id: tgChatId.trim() } : {}),
        },
      });
      setAiKey("");
      setAbuseKey("");
      setVtKey("");
      setOtxKey("");
      setUrlhausKey("");
      setTgToken("");
      await onRefresh();
      notify("success", "Integrations Saved", "API keys are kept in runtime memory only and never logged or returned.");
    } catch (err) {
      notify("error", "Save Failed", err instanceof Error ? err.message : "Failed");
    }
  };

  const testTelegram = async () => {
    try {
      const res = await api.testTelegram();
      notify(
        res.sent ? "success" : "warning",
        res.sent ? "Telegram Sent" : "Telegram Not Sent",
        res.sent ? "Test notification delivered." : `Reason: ${res.reason}`
      );
    } catch (err) {
      notify("error", "Telegram Test Failed", err instanceof Error ? err.message : "Failed");
    }
  };

  return (
    <div className="space-y-5">
      <GlassPanel
        title="AI Provider Configuration (OpenAI / OpenRouter Compatible)"
        subtitle="Optional. Leave disabled for 100% local deterministic monitoring."
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
          <label className="flex items-center gap-2 text-zinc-200 md:col-span-2 cursor-pointer">
            <input type="checkbox" checked={aiEnabled} onChange={(e) => setAiEnabled(e.target.checked)} />
            Enable AI Security Assistant
          </label>
          <label className="text-zinc-300">
            API Endpoint
            <input
              type="url"
              value={aiEndpoint}
              onChange={(e) => setAiEndpoint(e.target.value)}
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 text-sm text-white"
            />
          </label>
          <label className="text-zinc-300">
            Model Name
            <input
              type="text"
              value={aiModel}
              onChange={(e) => setAiModel(e.target.value)}
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 text-sm text-white"
            />
          </label>
          <label className="text-zinc-300">
            API Key {settings?.ai.api_key_configured ? `(Configured: ${settings.ai.api_key_hint})` : "(Not set)"}
            <input
              type="password"
              value={aiKey}
              onChange={(e) => setAiKey(e.target.value)}
              placeholder="Enter new key to set/update"
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 text-sm text-white"
            />
          </label>
          <label className="flex items-center gap-2 self-end pb-2 text-zinc-200 cursor-pointer">
            <input type="checkbox" checked={sanitizeIps} onChange={(e) => setSanitizeIps(e.target.checked)} />
            Sanitize private IPs &amp; internal hostnames
          </label>
        </div>
      </GlassPanel>

      <GlassPanel
        title="Threat Intelligence Provider Keys"
        subtitle="Optional external reputation sources. Keys are never exposed in responses or persisted as plaintext."
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
          {[
            { id: "abuseipdb", label: "AbuseIPDB Key", val: abuseKey, set: setAbuseKey },
            { id: "virustotal", label: "VirusTotal Key", val: vtKey, set: setVtKey },
            { id: "otx", label: "AlienVault OTX Key", val: otxKey, set: setOtxKey },
            { id: "urlhaus", label: "URLhaus Auth Key", val: urlhausKey, set: setUrlhausKey },
          ].map((p) => {
            const meta = settings?.intelligence_providers?.[p.id];
            return (
              <label key={p.id} className="text-zinc-300">
                {p.label} {meta?.configured ? `(Set: ${meta.hint})` : "(Not configured)"}
                <input
                  type="password"
                  value={p.val}
                  onChange={(e) => p.set(e.target.value)}
                  placeholder="Enter key..."
                  className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 text-sm text-white"
                />
              </label>
            );
          })}
        </div>
      </GlassPanel>

      <GlassPanel
        title="Telegram Alert Notifications"
        subtitle="Rate-limited, deduplicated alert delivery. Sensitive details are redacted by default."
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
          <label className="flex items-center gap-2 text-zinc-200 md:col-span-2 cursor-pointer">
            <input type="checkbox" checked={tgEnabled} onChange={(e) => setTgEnabled(e.target.checked)} />
            Enable Telegram Alert Notifications
          </label>
          <label className="text-zinc-300">
            Bot Token {settings?.telegram.bot_token_configured ? `(Set: ${settings.telegram.bot_token_hint})` : ""}
            <input
              type="password"
              value={tgToken}
              onChange={(e) => setTgToken(e.target.value)}
              placeholder="123456:ABC..."
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 text-sm text-white"
            />
          </label>
          <label className="text-zinc-300">
            Chat ID {settings?.telegram.chat_id_configured ? `(Set: ${settings.telegram.chat_id_hint})` : ""}
            <input
              type="text"
              value={tgChatId}
              onChange={(e) => setTgChatId(e.target.value)}
              placeholder="Numeric chat ID"
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-2 text-sm text-white"
            />
          </label>
          <GlassDropdown
            label="Minimum Alert Severity"
            value={tgSeverity}
            onChange={setTgSeverity}
            options={[
              { value: "critical", label: "Critical only" },
              { value: "high", label: "High & Critical" },
              { value: "medium", label: "Medium+" },
              { value: "low", label: "Low+" },
            ]}
          />
          <label className="flex items-center gap-2 self-end pb-2 text-zinc-200 cursor-pointer">
            <input type="checkbox" checked={tgSensitive} onChange={(e) => setTgSensitive(e.target.checked)} />
            Include private IPs in Telegram alerts
          </label>
        </div>

        <GlassCard className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <GlassButton variant="secondary" onClick={testTelegram}>
            <Send className="h-4 w-4" /> Send Test Notification
          </GlassButton>
          <GlassButton variant="primary" onClick={saveAll}>
            <Save className="h-4 w-4" /> Save Integrations
          </GlassButton>
        </GlassCard>
      </GlassPanel>
    </div>
  );
}
