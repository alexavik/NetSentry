import { useState } from "react";
import { Play, ShieldCheck } from "lucide-react";
import { api } from "../services/api";
import type { DetectionRule } from "../types/api";
import { GlassButton, GlassCard, GlassDropdown, GlassPanel } from "../components/glass";

interface ThreatDetectionPageProps {
  rules: DetectionRule[];
  onRefresh: () => Promise<void>;
  onAlertsUpdated: () => Promise<void>;
  notify: (tone: "info" | "success" | "warning" | "error", title: string, message: string) => void;
}

export function ThreatDetectionPage({
  rules,
  onRefresh,
  onAlertsUpdated,
  notify,
}: ThreatDetectionPageProps) {
  const [evaluating, setEvaluating] = useState(false);

  const toggleRule = async (rule: DetectionRule) => {
    try {
      await api.updateDetectionRule({ id: rule.id, enabled: !rule.enabled });
      await onRefresh();
    } catch (err) {
      notify("error", "Rule Update Failed", err instanceof Error ? err.message : "Failed");
    }
  };

  const updateRuleThreshold = async (rule: DetectionRule, threshold: number) => {
    if (Number.isNaN(threshold) || threshold <= 0) return;
    try {
      await api.updateDetectionRule({ id: rule.id, threshold });
      await onRefresh();
      notify("success", "Threshold Updated", `${rule.name} threshold set to ${threshold}`);
    } catch (err) {
      notify("error", "Threshold Error", err instanceof Error ? err.message : "Failed");
    }
  };

  const updateRuleSeverity = async (rule: DetectionRule, severity: string) => {
    try {
      await api.updateDetectionRule({ id: rule.id, severity });
      await onRefresh();
    } catch (err) {
      notify("error", "Severity Error", err instanceof Error ? err.message : "Failed");
    }
  };

  const runEvaluation = async () => {
    setEvaluating(true);
    try {
      const res = await api.evaluateDetection();
      await onAlertsUpdated();
      notify(
        res.findings_count > 0 ? "warning" : "success",
        "Detection Evaluation Complete",
        `Evaluated ${rules.length} rules: ${res.findings_count} finding(s) detected.`
      );
    } catch (err) {
      notify("error", "Evaluation Failed", err instanceof Error ? err.message : "Failed");
    } finally {
      setEvaluating(false);
    }
  };

  return (
    <div className="space-y-5">
      <GlassPanel
        title="Deterministic Defensive Detection Rules"
        subtitle="Explainable rule-based engine with configurable thresholds and separate risk vs confidence scoring. Independent of AI."
        action={
          <GlassButton variant="primary" onClick={runEvaluation} disabled={evaluating}>
            <Play className="h-4 w-4" /> {evaluating ? "Evaluating..." : "Evaluate Rules Now"}
          </GlassButton>
        }
      >
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {rules.map((rule) => (
            <GlassCard key={rule.id} className="space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="h-4 w-4 text-zinc-200" />
                    <h3 className="text-sm font-semibold text-white">{rule.name}</h3>
                  </div>
                  <p className="mt-1 text-xs text-zinc-400">{rule.description}</p>
                </div>
                <button
                  type="button"
                  onClick={() => toggleRule(rule)}
                  className={`shrink-0 rounded-full border px-3 py-1 text-[11px] font-semibold cursor-pointer ${
                    rule.enabled
                      ? "border-emerald-400/35 bg-emerald-500/20 text-emerald-200"
                      : "border-zinc-700 bg-zinc-800/70 text-zinc-400"
                  }`}
                >
                  {rule.enabled ? "Enabled" : "Disabled"}
                </button>
              </div>

              <div className="grid grid-cols-2 gap-3 text-xs">
                <label className="flex flex-col gap-1 text-zinc-400">
                  Threshold
                  <input
                    type="number"
                    step="0.5"
                    defaultValue={rule.threshold}
                    onBlur={(e) => {
                      const val = parseFloat(e.target.value);
                      if (val !== rule.threshold) updateRuleThreshold(rule, val);
                    }}
                    className="rounded-xl border border-white/15 bg-zinc-900/70 px-3 py-1.5 text-sm text-white"
                  />
                </label>

                <GlassDropdown
                  label="Severity"
                  value={rule.severity}
                  onChange={(val) => updateRuleSeverity(rule, val)}
                  options={[
                    { value: "critical", label: "Critical" },
                    { value: "high", label: "High" },
                    { value: "medium", label: "Medium" },
                    { value: "low", label: "Low" },
                    { value: "informational", label: "Informational" },
                  ]}
                />
              </div>

              <div className="rounded-xl bg-zinc-950/50 p-2.5 text-[11px] text-zinc-300">
                <strong className="text-zinc-200">Recommended Action:</strong> {rule.recommended_action}
              </div>
            </GlassCard>
          ))}
        </div>
      </GlassPanel>
    </div>
  );
}
