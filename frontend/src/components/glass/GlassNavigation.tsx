import { Bell, Menu, Shield, Sparkles } from "lucide-react";
import type { NavPageId } from "../../types/api";
import { GlassSearch } from "./GlassSearch";
import { GlassStatusIndicator } from "./GlassStatusIndicator";

interface TopNavItem {
  id: NavPageId;
  label: string;
}

const TOP_LINKS: TopNavItem[] = [
  { id: "overview", label: "Dashboard" },
  { id: "visibility", label: "Visibility" },
  { id: "monitoring", label: "Network" },
  { id: "devices", label: "Devices" },
  { id: "threats", label: "Threats" },
  { id: "reports", label: "Reports" },
  { id: "settings", label: "Settings" },
];

interface GlassNavigationProps {
  activePage: NavPageId;
  onNavigate: (page: NavPageId) => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  unreadAlerts: number;
  monitoringState: "stopped" | "running" | "paused";
  wsConnected: boolean;
  onToggleMobileMenu: () => void;
  onOpenNotifications: () => void;
}

export function GlassNavigation({
  activePage,
  onNavigate,
  searchQuery,
  onSearchChange,
  unreadAlerts,
  monitoringState,
  wsConnected,
  onToggleMobileMenu,
  onOpenNotifications,
}: GlassNavigationProps) {
  return (
    <header className="sticky top-0 z-30 border-b border-white/10 bg-[#070709]/90 backdrop-blur-xl">
      <div className="mx-auto flex max-w-[1600px] items-center justify-between gap-3 px-3 py-2.5 sm:px-6">
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={onToggleMobileMenu}
            aria-label="Open navigation menu"
            className="rounded-xl border border-white/15 bg-zinc-900/80 p-2 text-zinc-200 lg:hidden cursor-pointer"
          >
            <Menu className="h-5 w-5" />
          </button>

          <button
            type="button"
            onClick={() => onNavigate("overview")}
            className="flex items-center gap-2.5 text-left cursor-pointer"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-zinc-700/60 to-zinc-900/90 border border-white/25 shadow-[0_0_20px_-6px_rgba(255,255,255,0.35)]">
              <Shield className="h-5 w-5 text-zinc-100" />
            </div>
            <div className="leading-tight">
              <div className="flex items-center gap-1.5 text-sm font-bold tracking-tight text-white sm:text-base">
                NetSentry
                <span className="hidden rounded-md bg-white/10 px-1.5 py-0.5 text-[10px] font-semibold text-zinc-200 sm:inline">
                  911&apos;s LAB
                </span>
              </div>
              <div className="hidden text-[11px] text-zinc-400 sm:block">
                See Your Network. Understand Every Threat.
              </div>
            </div>
          </button>
        </div>

        <nav className="hidden xl:flex items-center gap-1" aria-label="Primary top navigation">
          {TOP_LINKS.map((item) => {
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                className={`rounded-xl px-3 py-1.5 text-xs font-medium transition-all cursor-pointer ${
                  active
                    ? "liquid-pill-active text-white"
                    : "text-zinc-300 hover:bg-white/5 hover:text-white"
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="flex items-center gap-2 sm:gap-3">
          <div className="hidden md:block w-56 lg:w-64">
            <GlassSearch value={searchQuery} onChange={onSearchChange} />
          </div>

          <div className="hidden sm:flex items-center gap-2 rounded-xl border border-white/10 bg-zinc-900/75 px-2.5 py-1.5">
            <GlassStatusIndicator
              status={monitoringState === "running" ? "running" : monitoringState === "paused" ? "paused" : "offline"}
              label={
                monitoringState === "running"
                  ? wsConnected
                    ? "Live"
                    : "Monitoring"
                  : monitoringState === "paused"
                  ? "Paused"
                  : "Idle"
              }
            />
          </div>

          <button
            type="button"
            onClick={() => onNavigate("ai")}
            title="AI Security Assistant"
            className="hidden sm:inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-zinc-800/80 px-2.5 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700/80 cursor-pointer"
          >
            <Sparkles className="h-3.5 w-3.5" />
            <span className="hidden lg:inline">AI</span>
          </button>

          <button
            type="button"
            onClick={onOpenNotifications}
            aria-label="Notification center"
            className="relative rounded-xl border border-white/15 bg-zinc-900/80 p-2 text-zinc-200 hover:border-white/30 cursor-pointer"
          >
            <Bell className="h-4 w-4" />
            {unreadAlerts > 0 && (
              <span className="absolute -top-1 -right-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-rose-500 px-1 text-[10px] font-bold text-white">
                {unreadAlerts > 99 ? "99+" : unreadAlerts}
              </span>
            )}
          </button>
        </div>
      </div>
    </header>
  );
}
