import { useState } from "react";
import type { DiscoveredDevice, GatewayInfo, NetworkInterface } from "../../types/api";
import { GlassPanel, GlassStatusIndicator } from "../glass";

interface NetworkTopologyMapProps {
  interfaces: NetworkInterface[];
  gateway: GatewayInfo | null;
  devices: DiscoveredDevice[];
  monitoringState: "stopped" | "running" | "paused";
}

export function NetworkTopologyMap({
  interfaces,
  gateway,
  devices,
  monitoringState,
}: NetworkTopologyMapProps) {
  const [selectedDevice, setSelectedDevice] = useState<DiscoveredDevice | null>(null);
  const activeIfaces = interfaces.filter((i) => !i.is_loopback && i.status === "up");
  const visibleDevices = devices.slice(0, 10);

  return (
    <GlassPanel
      title="Local Network Topology Map"
      subtitle="Observed interfaces, gateway status, and discovered local segment endpoints (does not fabricate internet hops)"
      action={
        <GlassStatusIndicator
          status={monitoringState === "running" ? "running" : monitoringState === "paused" ? "paused" : "offline"}
          label={`Monitor: ${monitoringState}`}
        />
      }
    >
      <div className="grid gap-4 lg:grid-cols-[1fr_280px]">
        <div className="relative overflow-hidden rounded-xl border border-white/15 bg-zinc-950/75 p-3">
          <svg
            viewBox="0 0 760 360"
            className="h-auto w-full max-h-[380px]"
            role="img"
            aria-label="Local network topology graph"
          >
            <defs>
              <radialGradient id="gwGlow" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor="#ffffff" stopOpacity="0.18" />
                <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
              </radialGradient>
            </defs>

            {/* Gateway hub at top center */}
            <circle cx="380" cy="68" r="54" fill="url(#gwGlow)" />
            <line
              x1="380"
              y1="94"
              x2="380"
              y2="165"
              stroke={gateway?.reachable ? "#34d399" : "#d4d4d8"}
              strokeWidth="2"
              strokeDasharray={gateway?.inferred ? "5 4" : undefined}
            />
            <rect
              x="295"
              y="34"
              width="170"
              height="56"
              rx="14"
              fill="rgba(18, 19, 24, 0.95)"
              stroke={gateway?.reachable ? "#34d399" : "#a1a1aa"}
              strokeWidth="1.5"
            />
            <text x="380" y="57" textAnchor="middle" fill="#fafafa" fontSize="12" fontWeight="700">
              Gateway {gateway?.ip_address || "Unavailable"}
            </text>
            <text x="380" y="75" textAnchor="middle" fill="#a1a1aa" fontSize="10">
              {gateway?.inferred ? "Inferred candidate" : gateway?.source || "Not detected"}
            </text>

            {/* NetSentry Host center node */}
            <rect
              x="285"
              y="165"
              width="190"
              height="54"
              rx="14"
              fill="rgba(32, 34, 42, 0.85)"
              stroke="#e4e4e7"
              strokeWidth="1.8"
            />
            <text x="380" y="188" textAnchor="middle" fill="#ffffff" fontSize="12" fontWeight="700">
              NetSentry Sensor Host
            </text>
            <text x="380" y="205" textAnchor="middle" fill="#a1a1aa" fontSize="10">
              {activeIfaces.length > 0
                ? activeIfaces.map((i) => `${i.name}: ${i.ipv4_addresses[0] || "no IP"}`).join(" | ")
                : "No active non-loopback interface"}
            </text>

            {/* Discovered Devices along bottom arc */}
            {visibleDevices.length === 0 ? (
              <text x="380" y="295" textAnchor="middle" fill="#71717a" fontSize="12">
                No discovered local devices yet. Run Authorized Network Discovery to populate endpoints.
              </text>
            ) : (
              visibleDevices.map((dev, idx) => {
                const count = visibleDevices.length;
                const spacing = 680 / Math.max(1, count);
                const x = 40 + spacing * idx + spacing / 2;
                const y = 300;
                const isSelected = selectedDevice?.id === dev.id;
                const stroke =
                  dev.status === "online"
                    ? "#34d399"
                    : dev.status === "offline"
                    ? "#71717a"
                    : "#facc15";
                return (
                  <g
                    key={dev.id}
                    onClick={() => setSelectedDevice(dev)}
                    style={{ cursor: "pointer" }}
                  >
                    <line
                      x1="380"
                      y1="219"
                      x2={x}
                      y2={y - 24}
                      stroke="rgba(212, 212, 216, 0.35)"
                      strokeWidth="1.3"
                    />
                    <rect
                      x={x - 52}
                      y={y - 24}
                      width="104"
                      height="48"
                      rx="10"
                      fill={isSelected ? "rgba(63, 63, 70, 0.65)" : "rgba(18, 19, 24, 0.9)"}
                      stroke={isSelected ? "#ffffff" : stroke}
                      strokeWidth={isSelected ? "2" : "1.2"}
                    />
                    <text
                      x={x}
                      y={y - 4}
                      textAnchor="middle"
                      fill="#f4f4f5"
                      fontSize="10"
                      fontWeight="600"
                    >
                      {dev.ip_address}
                    </text>
                    <text x={x} y={y + 12} textAnchor="middle" fill="#a1a1aa" fontSize="9">
                      {(dev.user_label || dev.hostname || dev.classification).slice(0, 14)}
                    </text>
                  </g>
                );
              })
            )}
          </svg>
        </div>

        <div className="space-y-3">
          <div className="rounded-xl border border-white/10 bg-zinc-900/70 p-3 text-xs">
            <div className="font-semibold text-zinc-100">Selected Endpoint</div>
            {selectedDevice ? (
              <dl className="mt-2 space-y-1.5 text-zinc-300">
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-400">IP:</dt>
                  <dd className="font-mono text-white">{selectedDevice.ip_address}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-400">Status:</dt>
                  <dd>{selectedDevice.status}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-400">MAC:</dt>
                  <dd className="font-mono">{selectedDevice.mac_address || "Unavailable"}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-400">Vendor:</dt>
                  <dd>{selectedDevice.vendor || "Unknown"}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-400">Ports:</dt>
                  <dd>{selectedDevice.open_ports.join(", ") || "None observed"}</dd>
                </div>
              </dl>
            ) : (
              <p className="mt-1.5 text-zinc-400">
                Tap any discovered endpoint node in the map to inspect its observed attributes.
              </p>
            )}
          </div>

          <div className="rounded-xl border border-white/10 bg-zinc-900/60 p-3 text-xs text-zinc-300">
            <div className="font-semibold text-zinc-100">Scope &amp; Geo Policy</div>
            <p className="mt-1 text-zinc-400">
              Private RFC1918 addresses are never mapped to false geographical coordinates. Use IP Intelligence for public IP metadata when external lookups are enabled.
            </p>
          </div>
        </div>
      </div>
    </GlassPanel>
  );
}
