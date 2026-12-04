import type { DiscoveredDevice, GatewayInfo, NetworkInterface } from "../types/api";
import { NetworkTopologyMap } from "../components/network/NetworkTopologyMap";

interface TopologyPageProps {
  interfaces: NetworkInterface[];
  gateway: GatewayInfo | null;
  devices: DiscoveredDevice[];
  monitoringState: "stopped" | "running" | "paused";
}

export function TopologyPage({
  interfaces,
  gateway,
  devices,
  monitoringState,
}: TopologyPageProps) {
  return (
    <div className="space-y-5">
      <NetworkTopologyMap
        interfaces={interfaces}
        gateway={gateway}
        devices={devices}
        monitoringState={monitoringState}
      />
    </div>
  );
}
