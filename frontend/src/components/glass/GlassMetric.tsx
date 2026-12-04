import type { ReactNode } from "react";
import { GlassCard } from "./GlassCard";

interface GlassMetricProps {
  label: string;
  value: string | number;
  subtext?: string;
  icon?: ReactNode;
  accent?: "blue" | "purple" | "emerald" | "amber" | "rose";
  badge?: string;
}

const ACCENT_RING: Record<NonNullable<GlassMetricProps["accent"]>, string> = {
  blue: "bg-zinc-500/15 text-zinc-200 border-white/15",
  purple: "bg-zinc-600/20 text-zinc-300 border-zinc-400/25",
  emerald: "bg-emerald-500/15 text-emerald-300 border-emerald-400/25",
  amber: "bg-amber-500/15 text-amber-300 border-amber-400/25",
  rose: "bg-rose-500/15 text-rose-300 border-rose-400/25",
};

export function GlassMetric({
  label,
  value,
  subtext,
  icon,
  accent = "blue",
  badge,
}: GlassMetricProps) {
  return (
    <GlassCard interactive glow={accent} className="flex flex-col justify-between gap-3">
      <div className="flex items-start justify-between gap-2">
        <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
          {label}
        </span>
        {icon && (
          <div className={`rounded-xl border p-2 ${ACCENT_RING[accent]}`}>{icon}</div>
        )}
      </div>
      <div className="flex items-baseline justify-between gap-2">
        <div className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
          {value}
        </div>
        {badge && (
          <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${ACCENT_RING[accent]}`}>
            {badge}
          </span>
        )}
      </div>
      {subtext && <p className="text-xs text-slate-400 line-clamp-2">{subtext}</p>}
    </GlassCard>
  );
}
