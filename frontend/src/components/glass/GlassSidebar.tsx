import type { ComponentType } from "react";
import {
  Activity,
  AlertOctagon,
  Bot,
  Cpu,
  FileBarChart2,
  Globe,
  HardDrive,
  LayoutDashboard,
  Network,
  Plug,
  Radar,
  Settings,
  ShieldAlert,
} from "lucide-react";
import type { NavPageId } from "../../types/api";

export interface SidebarNavItem {
  id: NavPageId;
  label: string;
  icon: ComponentType<{ className?: string }>;
  group: "Monitor" | "Security" | "Platform";
}

export const SIDEBAR_ITEMS: SidebarNavItem[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard, group: "Monitor" },
  { id: "visibility", label: "Network Visibility", icon: Radar, group: "Monitor" },
  { id: "monitoring", label: "Live Monitoring", icon: Activity, group: "Monitor" },
  { id: "devices", label: "Device Inventory", icon: HardDrive, group: "Monitor" },
  { id: "topology", label: "Network Topology", icon: Network, group: "Monitor" },
  { id: "threats", label: "Threat Detection", icon: ShieldAlert, group: "Security" },
  { id: "incidents", label: "Incident Center", icon: AlertOctagon, group: "Security" },
  { id: "intelligence", label: "IP Intelligence", icon: Globe, group: "Security" },
  { id: "ai", label: "AI Assistant", icon: Bot, group: "Security" },
  { id: "reports", label: "Reports", icon: FileBarChart2, group: "Platform" },
  { id: "integrations", label: "Integrations", icon: Plug, group: "Platform" },
  { id: "settings", label: "Settings", icon: Settings, group: "Platform" },
  { id: "diagnostics", label: "System Diagnostics", icon: Cpu, group: "Platform" },
];

export function GlassSidebar({
  activePage,
  onNavigate,
  openAlerts,
}: {
  activePage: NavPageId;
  onNavigate: (page: NavPageId) => void;
  openAlerts: number;
}) {
  const groups: Array<SidebarNavItem["group"]> = ["Monitor", "Security", "Platform"];

  return (
    <aside className="liquid-glass flex h-full flex-col justify-between rounded-2xl p-3">
      <div className="space-y-4">
        {groups.map((grp) => (
          <div key={grp}>
            <div className="px-3 pb-1.5 text-[10px] font-semibold uppercase tracking-widest text-slate-400">
              {grp}
            </div>
            <div className="space-y-1">
              {SIDEBAR_ITEMS.filter((i) => i.group === grp).map((item) => {
                const Icon = item.icon;
                const active = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => onNavigate(item.id)}
                    className={`flex w-full items-center justify-between rounded-xl px-3 py-2 text-left text-xs font-medium transition-all cursor-pointer ${
                      active
                        ? "liquid-pill-active text-white"
                        : "text-slate-300 hover:bg-white/5 hover:text-white"
                    }`}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className={`h-4 w-4 ${active ? "text-white" : "text-zinc-400"}`} />
                      <span>{item.label}</span>
                    </span>
                    {item.id === "incidents" && openAlerts > 0 && (
                      <span className="rounded-full bg-rose-500/25 px-1.5 py-0.5 text-[10px] font-bold text-rose-200">
                        {openAlerts}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </div>

      <div className="mt-4 rounded-xl border border-white/10 bg-zinc-900/70 p-3 text-[11px] text-zinc-300">
        <div className="font-semibold text-zinc-100">Local-First Defense</div>
        <div className="mt-0.5 text-zinc-400">
          Zero fake metrics. All telemetry is measured from active probes &amp; platform adapters.
        </div>
      </div>
    </aside>
  );
}
