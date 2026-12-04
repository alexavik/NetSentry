import type { ReactNode } from "react";
import { GlassPanel } from "./GlassPanel";

interface GlassChartProps {
  title: string;
  subtitle?: string;
  action?: ReactNode;
  empty?: boolean;
  emptyText?: string;
  heightClass?: string;
  children: ReactNode;
}

export function GlassChart({
  title,
  subtitle,
  action,
  empty = false,
  emptyText = "No network monitoring data yet. Start a monitoring session to see live insights.",
  heightClass = "h-64",
  children,
}: GlassChartProps) {
  return (
    <GlassPanel title={title} subtitle={subtitle} action={action}>
      {empty ? (
        <div
          className={`flex ${heightClass} items-center justify-center rounded-xl border border-dashed border-white/15 bg-zinc-950/45 p-6 text-center text-sm text-zinc-400`}
        >
          {emptyText}
        </div>
      ) : (
        <div className={`w-full ${heightClass}`}>{children}</div>
      )}
    </GlassPanel>
  );
}
