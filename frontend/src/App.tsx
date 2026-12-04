import { useCallback, useEffect, useState } from "react";
import type { NotificationBanner } from "./components/glass";
import { useLiveStream } from "./hooks/useLiveStream";
import { AppLayout } from "./layouts/AppLayout";
import { AiAssistantPage } from "./pages/AiAssistantPage";
import { DevicesPage } from "./pages/DevicesPage";
import { DiagnosticsPage } from "./pages/DiagnosticsPage";
import { IncidentCenterPage } from "./pages/IncidentCenterPage";
import { IntegrationsPage } from "./pages/IntegrationsPage";
import { IntelligencePage } from "./pages/IntelligencePage";
import { LiveMonitoringPage } from "./pages/LiveMonitoringPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ReportsPage } from "./pages/ReportsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { ThreatDetectionPage } from "./pages/ThreatDetectionPage";
import { TopologyPage } from "./pages/TopologyPage";
import { VisibilityPage } from "./pages/VisibilityPage";
import { api } from "./services/api";
import type {
  DetectionRule,
  DiscoveredDevice,
  DnsInfo,
  GatewayInfo,
  MonitoringMetrics,
  NavPageId,
  NetworkInterface,
  PublicSettings,
  SecurityAlert,
  SystemInfo,
  TrafficSample,
} from "./types/api";

export function App() {
  const [activePage, setActivePage] = useState<NavPageId>("overview");
  const [searchQuery, setSearchQuery] = useState("");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [toasts, setToasts] = useState<NotificationBanner[]>([]);
  const [loading, setLoading] = useState(true);
  const [backendError, setBackendError] = useState<string | null>(null);

  const [systemInfo, setSystemInfo] = useState<SystemInfo | null>(null);
  const [interfaces, setInterfaces] = useState<NetworkInterface[]>([]);
  const [gateway, setGateway] = useState<GatewayInfo | null>(null);
  const [dns, setDns] = useState<DnsInfo | null>(null);
  const [metrics, setMetrics] = useState<MonitoringMetrics | null>(null);
  const [samples, setSamples] = useState<TrafficSample[]>([]);
  const [devices, setDevices] = useState<DiscoveredDevice[]>([]);
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [settings, setSettings] = useState<PublicSettings | null>(null);
  const [aiPrefillAlert, setAiPrefillAlert] = useState<SecurityAlert | null>(null);

  const notify = useCallback(
    (tone: NotificationBanner["tone"], title: string, message: string) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { id, tone, title, message }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 5000);
    },
    []
  );

  const refreshCoreData = useCallback(async () => {
    try {
      const [metricsRes, trafficRes, devRes, alertRes] = await Promise.all([
        api.metrics(),
        api.traffic(120),
        api.devices(),
        api.alerts(),
      ]);
      setMetrics(metricsRes);
      setSamples(trafficRes.samples);
      setDevices(devRes.devices);
      setAlerts(alertRes.alerts);
      setBackendError(null);
    } catch (err) {
      setBackendError(
        err instanceof Error ? err.message : "Unable to connect to NetSentry backend."
      );
    }
  }, []);

  const refreshNetworkInfo = useCallback(async () => {
    try {
      const [sysRes, ifaceRes, gwRes, dnsRes] = await Promise.all([
        api.systemInfo(),
        api.interfaces(),
        api.gateway(),
        api.dns(),
      ]);
      setSystemInfo(sysRes);
      setInterfaces(ifaceRes.interfaces);
      setGateway(gwRes);
      setDns(dnsRes);
    } catch {
      // handled by core status check
    }
  }, []);

  const refreshConfigData = useCallback(async () => {
    try {
      const [rulesRes, cfgRes] = await Promise.all([api.detectionRules(), api.settings()]);
      setRules(rulesRes.rules);
      setSettings(cfgRes);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    Promise.all([refreshCoreData(), refreshNetworkInfo(), refreshConfigData()]).finally(() =>
      setLoading(false)
    );
  }, [refreshCoreData, refreshNetworkInfo, refreshConfigData]);

  const { connected: wsConnected } = useLiveStream({
    onSample: (sample) => {
      setSamples((prev) => [...prev.slice(-119), sample]);
      setMetrics((prev) =>
        prev
          ? {
              ...prev,
              has_data: true,
              latest_sample: sample,
              monitoring: {
                ...prev.monitoring,
                state: "running",
                samples_collected: prev.monitoring.samples_collected + 1,
                last_sample_at: sample.timestamp,
              },
            }
          : prev
      );
    },
    onAlert: (alert) => {
      setAlerts((prev) => [alert, ...prev.filter((a) => a.id !== alert.id)]);
      notify("warning", `Alert (${alert.severity.toUpperCase()})`, alert.detection_name);
      refreshCoreData();
    },
    onDiscovery: () => {
      refreshCoreData();
    },
  });

  const handleStartMonitoring = async (iface: string | null = null, interval?: number) => {
    try {
      await api.startMonitoring({
        interface_name: iface,
        ...(interval ? { interval_seconds: interval } : {}),
      });
      await refreshCoreData();
      notify("success", "Monitoring Started", "Collecting real-time network telemetry.");
    } catch (err) {
      notify("error", "Start Failed", err instanceof Error ? err.message : "Failed");
    }
  };

  const handlePauseMonitoring = async () => {
    await api.pauseMonitoring();
    await refreshCoreData();
  };

  const handleResumeMonitoring = async () => {
    await api.resumeMonitoring();
    await refreshCoreData();
  };

  const handleStopMonitoring = async () => {
    await api.stopMonitoring();
    await refreshCoreData();
    notify("info", "Monitoring Stopped", "Monitoring session ended cleanly.");
  };

  const unreadAlerts = alerts.filter((a) => !a.is_read && a.status !== "resolved").length;
  const openAlerts = alerts.filter((a) => a.status !== "resolved").length;
  const monitoringState = metrics?.monitoring.state ?? "stopped";

  return (
    <AppLayout
      activePage={activePage}
      onNavigate={setActivePage}
      searchQuery={searchQuery}
      onSearchChange={setSearchQuery}
      unreadAlerts={unreadAlerts}
      openAlerts={openAlerts}
      alerts={alerts}
      monitoringState={monitoringState}
      wsConnected={wsConnected}
      mobileMenuOpen={mobileMenuOpen}
      onSetMobileMenuOpen={setMobileMenuOpen}
      notificationsOpen={notificationsOpen}
      onSetNotificationsOpen={setNotificationsOpen}
      toasts={toasts}
      onDismissToast={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
    >
      {backendError && (
        <div className="mb-4 rounded-xl border border-rose-400/35 bg-rose-950/60 px-4 py-3 text-xs text-rose-100">
          <strong>Backend Connection Notice:</strong> {backendError}
        </div>
      )}

      {loading ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {Array.from({ length: 8 }).map((_, i) => (
            <div
              key={i}
              className="liquid-glass h-32 animate-pulse rounded-2xl bg-zinc-900/40"
            />
          ))}
        </div>
      ) : (
        <>
          {activePage === "overview" && (
            <OverviewPage
              metrics={metrics}
              samples={samples}
              devices={devices}
              alerts={alerts}
              interfaces={interfaces}
              gateway={gateway}
              dns={dns}
              searchQuery={searchQuery}
              onStartMonitoring={() => handleStartMonitoring()}
              onPauseMonitoring={handlePauseMonitoring}
              onResumeMonitoring={handleResumeMonitoring}
              onStopMonitoring={handleStopMonitoring}
              onNavigate={setActivePage}
            />
          )}
          {activePage === "visibility" && (
            <VisibilityPage
              interfaces={interfaces}
              gateway={gateway}
              dns={dns}
              onRefreshNetwork={refreshNetworkInfo}
              onDevicesUpdated={refreshCoreData}
              notify={notify}
            />
          )}
          {activePage === "monitoring" && (
            <LiveMonitoringPage
              status={metrics?.monitoring ?? null}
              samples={samples}
              interfaces={interfaces}
              onStart={handleStartMonitoring}
              onPause={handlePauseMonitoring}
              onResume={handleResumeMonitoring}
              onStop={handleStopMonitoring}
            />
          )}
          {activePage === "devices" && (
            <DevicesPage devices={devices} onRefresh={refreshCoreData} notify={notify} />
          )}
          {activePage === "topology" && (
            <TopologyPage
              interfaces={interfaces}
              gateway={gateway}
              devices={devices}
              monitoringState={monitoringState}
            />
          )}
          {activePage === "threats" && (
            <ThreatDetectionPage
              rules={rules}
              onRefresh={refreshConfigData}
              onAlertsUpdated={refreshCoreData}
              notify={notify}
            />
          )}
          {activePage === "incidents" && (
            <IncidentCenterPage
              alerts={alerts}
              onRefresh={refreshCoreData}
              onAskAiWithAlert={setAiPrefillAlert}
              onNavigate={setActivePage}
              notify={notify}
            />
          )}
          {activePage === "intelligence" && <IntelligencePage notify={notify} />}
          {activePage === "ai" && (
            <AiAssistantPage prefillAlert={aiPrefillAlert} notify={notify} />
          )}
          {activePage === "reports" && <ReportsPage notify={notify} />}
          {activePage === "integrations" && (
            <IntegrationsPage
              settings={settings}
              onRefresh={refreshConfigData}
              notify={notify}
            />
          )}
          {activePage === "settings" && (
            <SettingsPage
              settings={settings}
              onRefresh={refreshConfigData}
              notify={notify}
            />
          )}
          {activePage === "diagnostics" && (
            <DiagnosticsPage systemInfo={systemInfo} notify={notify} />
          )}
        </>
      )}
    </AppLayout>
  );
}

export default App;
