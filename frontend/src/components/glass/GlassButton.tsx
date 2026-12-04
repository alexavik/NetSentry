import type { ButtonHTMLAttributes, ReactNode } from "react";

interface GlassButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "danger" | "ghost";
  size?: "sm" | "md";
  children: ReactNode;
}

const VARIANTS: Record<NonNullable<GlassButtonProps["variant"]>, string> = {
  primary:
    "bg-gradient-to-r from-zinc-200 to-zinc-400 hover:from-white hover:to-zinc-300 text-zinc-950 font-semibold border border-white/40 shadow-[0_0_20px_-6px_rgba(255,255,255,0.4)]",
  secondary:
    "bg-zinc-800/75 hover:bg-zinc-700/80 text-zinc-100 border border-white/15",
  danger:
    "bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 border border-rose-400/35",
  ghost:
    "bg-transparent hover:bg-white/5 text-zinc-300 border border-transparent hover:border-white/10",
};

const SIZES: Record<NonNullable<GlassButtonProps["size"]>, string> = {
  sm: "px-3 py-1.5 text-xs rounded-xl",
  md: "px-4 py-2 text-sm rounded-xl",
};

export function GlassButton({
  variant = "secondary",
  size = "md",
  className = "",
  children,
  ...rest
}: GlassButtonProps) {
  return (
    <button
      className={`inline-flex items-center justify-center gap-2 font-medium transition-all active:scale-[0.98] disabled:opacity-50 disabled:pointer-events-none cursor-pointer ${VARIANTS[variant]} ${SIZES[size]} ${className}`}
      {...rest}
    >
      {children}
    </button>
  );
}
