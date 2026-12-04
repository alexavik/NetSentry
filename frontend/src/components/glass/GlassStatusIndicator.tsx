interface GlassStatusIndicatorProps {
  status: "online" | "running" | "paused" | "offline" | "warning" | "critical" | "unknown";
  label?: string;
}

const STYLES: Record<GlassStatusIndicatorProps["status"], { dot: string; text: string }> = {
  online: { dot: "bg-emerald-400 shadow-[0_0_10px_rgba(52,211,153,0.9)]", text: "text-emerald-300" },
  running: { dot: "bg-zinc-100 shadow-[0_0_10px_rgba(255,255,255,0.85)]", text: "text-zinc-100" },
  paused: { dot: "bg-amber-400", text: "text-amber-300" },
  warning: { dot: "bg-amber-400", text: "text-amber-300" },
  critical: { dot: "bg-rose-500 shadow-[0_0_10px_rgba(244,63,94,0.9)]", text: "text-rose-300" },
  offline: { dot: "bg-slate-500", text: "text-slate-400" },
  unknown: { dot: "bg-slate-400", text: "text-slate-300" },
};

export function GlassStatusIndicator({ status, label }: GlassStatusIndicatorProps) {
  const s = STYLES[status] || STYLES.unknown;
  return (
    <span className="inline-flex items-center gap-2 text-xs font-medium">
      <span className={`h-2.5 w-2.5 rounded-full ${s.dot}`} />
      {label && <span className={s.text}>{label}</span>}
    </span>
  );
}
