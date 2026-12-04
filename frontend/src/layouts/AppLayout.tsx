import type { ReactNode } from "react";
import { Activity, AlertOctagon, HardDrive, LayoutDashboard, Settings, X } from "lucide-react";
import type { NavPageId, SecurityAlert } from "../types/api";
import {
  GlassModal,
  GlassNavigation,
  GlassNotification,
  GlassSearch,
  GlassSidebar,
  type NotificationBanner,
} from "../components/glass";

interface AppLayoutProps {
  activePage: NavPageId;
  onNavigate: (page: NavPageId) => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  unreadAlerts: number;
  openAlerts: number;
  alerts: SecurityAlert[];
  monitoringState: "stopped" | "running" | "paused";
  wsConnected: boolean;
  mobileMenuOpen: boolean;
  onSetMobileMenuOpen: (open: boolean) => void;
  notificationsOpen: boolean;
  onSetNotificationsOpen: (open: boolean) => void;
  toasts: NotificationBanner[];
  onDismissToast: (id: string) => void;
  children: ReactNode;
}

const MOBILE_BOTTOM_TABS: Array<{ id: NavPageId; label: string; icon: typeof LayoutDashboard }> = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "monitoring", label: "Monitor", icon: Activity },
  { id: "devices", label: "Devices", icon: HardDrive },
  { id: "incidents", label: "Alerts", icon: AlertOctagon },
  { id: "settings", label: "Settings", icon: Settings },
];

export function AppLayout({
  activePage,
  onNavigate,
  searchQuery,
  onSearchChange,
  unreadAlerts,
  openAlerts,
  alerts,
  monitoringState,
  wsConnected,
  mobileMenuOpen,
  onSetMobileMenuOpen,
  notificationsOpen,
  onSetNotificationsOpen,
  toasts,
  onDismissToast,
  children,
}: AppLayoutProps) {
  const handleNav = (page: NavPageId) => {
    onNavigate(page);
    onSetMobileMenuOpen(false);
  };

  return (
    <div className="min-h-screen flex flex-col pb-20 lg:pb-6">
      <GlassNavigation
        activePage={activePage}
        onNavigate={handleNav}
        searchQuery={searchQuery}
        onSearchChange={onSearchChange}
        unreadAlerts={unreadAlerts}
        monitoringState={monitoringState}
        wsConnected={wsConnected}
        onToggleMobileMenu={() => onSetMobileMenuOpen(!mobileMenuOpen)}
        onOpenNotifications={() => onSetNotificationsOpen(true)}
      />

      {/* Mobile Search Bar */}
      <div className="px-3 pt-3 md:hidden">
        <GlassSearch value={searchQuery} onChange={onSearchChange} />
      </div>

      <div className="mx-auto flex w-full max-w-[1600px] flex-1 gap-5 px-3 py-4 sm:px-6 sm:py-6">
        {/* Desktop Sidebar */}
        <div className="hidden lg:block w-64 shrink-0">
          <div className="sticky top-20">
            <GlassSidebar
              activePage={activePage}
              onNavigate={handleNav}
              openAlerts={openAlerts}
            />
          </div>
        </div>

        {/* Mobile Drawer Sidebar */}
        {mobileMenuOpen && (
          <div className="fixed inset-0 z-40 flex lg:hidden">
            <div
              className="fixed inset-0 bg-slate-950/75 backdrop-blur-sm"
              onClick={() => onSetMobileMenuOpen(false)}
            />
            <div className="relative z-50 w-72 max-w-[85vw] p-3 overflow-y-auto">
              <div className="mb-2 flex justify-end">
                <button
                  type="button"
                  onClick={() => onSetMobileMenuOpen(false)}
                  aria-label="Close navigation menu"
                  className="rounded-xl bg-slate-900/80 p-2 text-slate-300"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>
              <GlassSidebar
                activePage={activePage}
                onNavigate={handleNav}
                openAlerts={openAlerts}
              />
            </div>
          </div>
        )}

        {/* Main Content */}
        <main className="min-w-0 flex-1">{children}</main>
      </div>

      {/* Mobile Compact Bottom Navigation */}
      <nav
        className="fixed bottom-0 inset-x-0 z-30 border-t border-white/12 bg-[#07070a]/92 backdrop-blur-xl lg:hidden"
        aria-label="Mobile quick navigation"
      >
        <div className="grid grid-cols-5">
          {MOBILE_BOTTOM_TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activePage === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => handleNav(tab.id)}
                className={`flex flex-col items-center justify-center py-2 text-[10px] font-medium cursor-pointer ${
                  active ? "text-white" : "text-zinc-400"
                }`}
              >
                <Icon className="h-4 w-4 mb-0.5" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </nav>

      {/* Toast Stack */}
      {toasts.length > 0 && (
        <div className="fixed right-3 bottom-20 z-50 flex w-80 max-w-[calc(100vw-1.5rem)] flex-col gap-2 lg:bottom-5">
          {toasts.map((t) => (
            <GlassNotification key={t.id} item={t} onDismiss={onDismissToast} />
          ))}
        </div>
      )}

      {/* Notification Center Modal */}
      <GlassModal
        open={notificationsOpen}
        onClose={() => onSetNotificationsOpen(false)}
        title={`Notification Center (${unreadAlerts} unread)`}
      >
        <div className="space-y-2.5 text-xs">
          {alerts.length === 0 ? (
            <p className="text-slate-400">No security notifications recorded yet.</p>
          ) : (
            alerts.slice(0, 12).map((a) => (
              <div
                key={a.id}
                onClick={() => {
                  onSetNotificationsOpen(false);
                  handleNav("incidents");
                }}
                className="cursor-pointer rounded-xl border border-white/10 bg-zinc-900/75 p-3 hover:border-white/30"
              >
                <div className="flex justify-between gap-2">
                  <span className="font-semibold text-white">{a.detection_name}</span>
                  <span className="uppercase text-zinc-300">{a.severity}</span>
                </div>
                <p className="mt-1 text-slate-400 line-clamp-2">{a.explanation}</p>
              </div>
            ))
          )}
        </div>
      </GlassModal>
    </div>
  );
}
