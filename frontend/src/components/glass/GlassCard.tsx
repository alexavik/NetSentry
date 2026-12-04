import type { HTMLAttributes, ReactNode } from "react";

interface GlassCardProps extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;
  interactive?: boolean;
  glow?: "none" | "blue" | "purple" | "emerald" | "amber" | "rose";
}

const GLOW_MAP: Record<NonNullable<GlassCardProps["glow"]>, string> = {
  none: "",
  blue: "ring-1 ring-white/15 shadow-[0_0_28px_-12px_rgba(255,255,255,0.2)]",
  purple: "ring-1 ring-zinc-400/20 shadow-[0_0_28px_-12px_rgba(212,212,216,0.18)]",
  emerald: "ring-1 ring-emerald-400/20 shadow-[0_0_28px_-12px_rgba(52,211,153,0.25)]",
  amber: "ring-1 ring-amber-400/20 shadow-[0_0_28px_-12px_rgba(251,191,36,0.22)]",
  rose: "ring-1 ring-rose-400/25 shadow-[0_0_28px_-12px_rgba(244,63,94,0.3)]",
};

export function GlassCard({
  children,
  interactive = false,
  glow = "none",
  className = "",
  ...rest
}: GlassCardProps) {
  return (
    <div
      className={`liquid-glass rounded-2xl p-4 sm:p-5 ${
        interactive ? "liquid-glass-interactive" : ""
      } ${GLOW_MAP[glow]} ${className}`}
      {...rest}
    >
      {children}
    </div>
  );
}
