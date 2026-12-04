import { useEffect, useState } from "react";
import { Bot, ShieldAlert } from "lucide-react";
import { api } from "../services/api";
import type { AIAnalyzeResponse, SecurityAlert } from "../types/api";
import { GlassButton, GlassCard, GlassDropdown, GlassPanel } from "../components/glass";

interface AiAssistantPageProps {
  prefillAlert: SecurityAlert | null;
  notify: (tone: "info" | "success" | "warning" | "error", title: string, message: string) => void;
}

export function AiAssistantPage({ prefillAlert, notify }: AiAssistantPageProps) {
  const [taskType, setTaskType] = useState("anomaly_explanation");
  const [question, setQuestion] = useState(
    "Summarize recent network anomalies, possible false positives, and defensive troubleshooting steps."
  );
  const [confirmedExternal, setConfirmedExternal] = useState(false);
  const [loading, setLoading] = useState(false);
  const [response, setResponse] = useState<AIAnalyzeResponse | null>(null);
  const [history, setHistory] = useState<
    Array<{ id: number; task_type: string; model_name: string; response_text: string; created_at: string }>
  >([]);

  useEffect(() => {
    if (prefillAlert) {
      setTaskType("incident_explanation");
      setQuestion(
        `Explain alert "${prefillAlert.detection_name}" (severity: ${prefillAlert.severity}, confidence: ${Math.round(
          prefillAlert.confidence * 100
        )}%), including false-positive possibilities and defensive checks.`
      );
    }
  }, [prefillAlert]);

  useEffect(() => {
    api.aiHistory().then((r) => setHistory(r.history)).catch(() => {});
  }, []);

  const submitAnalysis = async () => {
    if (!question.trim()) return;
    setLoading(true);
    try {
      const res = await api.aiAnalyze({
        task_type: taskType,
        question: question.trim(),
        context: prefillAlert ? { alerts: [prefillAlert] } : {},
        user_confirmed_external: confirmedExternal,
      });
      setResponse(res);
      const hist = await api.aiHistory();
      setHistory(hist.history);
    } catch (err) {
      notify("error", "AI Analysis Error", err instanceof Error ? err.message : "Failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="rounded-2xl border border-white/15 bg-zinc-900/75 p-4 text-xs text-zinc-200">
        <div className="flex items-center gap-2 font-semibold text-zinc-100">
          <ShieldAlert className="h-4 w-4" /> AI Privacy &amp; Advisory-Only Guardrail
        </div>
        <p className="mt-1 text-zinc-400">
          NetSentry scrubs credentials, MAC addresses, and private IPs before external transmission and never sends packet payloads. AI output is strictly advisory and never executes commands or alters network rules.
        </p>
      </div>

      <GlassPanel
        title="AI Security Assistant"
        subtitle="Provider-independent OpenAI & OpenRouter compatible analyst"
      >
        <div className="space-y-3">
          <GlassDropdown
            label="Analysis Task"
            value={taskType}
            onChange={setTaskType}
            options={[
              { value: "anomaly_explanation", label: "Explain Detected Anomalies" },
              { value: "session_summary", label: "Summarize Monitoring Session" },
              { value: "dns_troubleshooting", label: "DNS & Connectivity Troubleshooting" },
              { value: "incident_explanation", label: "Incident & False-Positive Review" },
              { value: "rule_tuning", label: "Monitoring Rule Recommendations" },
            ]}
          />

          <label className="block text-xs text-zinc-300">
            Analyst Question
            <textarea
              rows={3}
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              className="mt-1 w-full rounded-xl border border-white/15 bg-zinc-900/70 p-3 text-sm text-white"
            />
          </label>

          <label className="inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
            <input
              type="checkbox"
              checked={confirmedExternal}
              onChange={(e) => setConfirmedExternal(e.target.checked)}
            />
            I acknowledge the privacy notice and authorize sending sanitized telemetry metadata to the configured AI endpoint (when AI is enabled)
          </label>

          <div>
            <GlassButton variant="primary" onClick={submitAnalysis} disabled={loading}>
              <Bot className="h-4 w-4" /> {loading ? "Analyzing..." : "Run Advisory Analysis"}
            </GlassButton>
          </div>
        </div>
      </GlassPanel>

      {response && (
        <GlassPanel
          title={`Advisory Response (${response.model})`}
          subtitle={`Status: ${response.status} • Advisory Only`}
        >
          <div className="whitespace-pre-wrap rounded-xl border border-white/15 bg-zinc-950/60 p-4 text-sm text-zinc-200">
            {response.analysis}
          </div>
          <details className="mt-3 text-xs text-zinc-400">
            <summary className="cursor-pointer hover:text-zinc-200">
              Inspect Sanitized Prompt Payload Sent / Prepared
            </summary>
            <pre className="mt-2 overflow-auto rounded-xl bg-zinc-950 p-3 font-mono text-[11px] text-zinc-200">
              {response.sanitized_prompt}
            </pre>
          </details>
        </GlassPanel>
      )}

      {history.length > 0 && (
        <GlassPanel title="Recent AI Analysis History">
          <div className="space-y-2.5">
            {history.slice(0, 5).map((h) => (
              <GlassCard key={h.id} className="text-xs">
                <div className="flex justify-between text-zinc-400">
                  <span className="font-semibold text-zinc-200">{h.task_type} ({h.model_name})</span>
                  <span>{new Date(h.created_at).toLocaleString()}</span>
                </div>
                <p className="mt-1.5 text-zinc-200 whitespace-pre-wrap">{h.response_text}</p>
              </GlassCard>
            ))}
          </div>
        </GlassPanel>
      )}
    </div>
  );
}
