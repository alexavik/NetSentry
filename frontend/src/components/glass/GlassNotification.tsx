import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";

export interface NotificationBanner {
  id: string;
  tone: "info" | "success" | "warning" | "error";
  title: string;
  message: string;
}

const TONE_CLASSES: Record<NotificationBanner["tone"], string> = {
  info: "border-white/25 bg-zinc-900/90 text-zinc-100",
  success: "border-emerald-400/35 bg-emerald-950/75 text-emerald-100",
  warning: "border-amber-400/35 bg-amber-950/75 text-amber-100",
  error: "border-rose-400/40 bg-rose-950/75 text-rose-100",
};

export function GlassNotification({
  item,
  onDismiss,
}: {
  item: NotificationBanner;
  onDismiss: (id: string) => void;
}) {
  const Icon =
    item.tone === "success"
      ? CheckCircle2
      : item.tone === "warning" || item.tone === "error"
      ? AlertTriangle
      : Info;

  return (
    <div
      className={`liquid-glass flex items-start gap-3 rounded-xl border px-3.5 py-3 shadow-lg ${TONE_CLASSES[item.tone]}`}
    >
      <Icon className="mt-0.5 h-4 w-4 shrink-0" />
      <div className="min-w-0 flex-1 text-xs sm:text-sm">
        <div className="font-semibold">{item.title}</div>
        <div className="mt-0.5 opacity-85 break-words">{item.message}</div>
      </div>
      <button
        type="button"
        onClick={() => onDismiss(item.id)}
        aria-label="Dismiss notification"
        className="rounded p-1 opacity-70 hover:opacity-100 cursor-pointer"
      >
        <X className="h-3.5 w-3.5" />
      </button>
    </div>
  );
}
