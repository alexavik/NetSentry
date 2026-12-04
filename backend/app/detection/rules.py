"""Default definitions for the 12 modular defensive detection rules."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleDefinition:
    id: str
    name: str
    description: str
    category: str
    severity: str
    threshold: float
    window_seconds: int
    recommended_action: str


DEFAULT_DETECTION_RULES: list[RuleDefinition] = [
    RuleDefinition(
        id="repeated_failed_connections",
        name="Repeated Failed Connection Attempts",
        description="Triggers when consecutive or clustered connection attempts fail within the observation window.",
        category="connectivity_anomaly",
        severity="medium",
        threshold=5.0,
        window_seconds=300,
        recommended_action="Verify upstream connectivity, firewall rules, and whether a local service or destination is unreachable.",
    ),
    RuleDefinition(
        id="unusual_connection_bursts",
        name="Unusual Connection Bursts",
        description="Triggers when active connection counts exceed the configured burst threshold.",
        category="traffic_anomaly",
        severity="high",
        threshold=80.0,
        window_seconds=120,
        recommended_action="Inspect running applications and host processes generating high concurrent socket volume.",
    ),
    RuleDefinition(
        id="unexpected_inventory_change",
        name="Unexpected Device Inventory Change",
        description="Triggers when newly observed or disappearing devices are detected on a monitored local subnet.",
        category="inventory",
        severity="low",
        threshold=1.0,
        window_seconds=600,
        recommended_action="Verify whether the newly observed device belongs to an authorized user before labeling it trusted.",
    ),
    RuleDefinition(
        id="repeated_dns_failures",
        name="Repeated DNS Resolution Failures",
        description="Triggers when multiple DNS lookups fail within the configured time window.",
        category="dns_anomaly",
        severity="medium",
        threshold=4.0,
        window_seconds=300,
        recommended_action="Check configured DNS resolvers, captive portals, or upstream ISP DNS availability.",
    ),
    RuleDefinition(
        id="blocked_destination_connection",
        name="Connection to User-Blocked Destination",
        description="Triggers when telemetry records an event involving a destination on the user-defined blocklist.",
        category="policy",
        severity="high",
        threshold=1.0,
        window_seconds=300,
        recommended_action="Review which application initiated traffic to the user-blocked destination and isolate if unauthorized.",
    ),
    RuleDefinition(
        id="unusual_outbound_patterns",
        name="Unusual Outbound Connection Pattern",
        description="Triggers when outbound probes show abnormal multi-target failure ratios or high latency spikes.",
        category="traffic_anomaly",
        severity="medium",
        threshold=250.0,
        window_seconds=300,
        recommended_action="Inspect outbound routes, VPN/proxy state, and latency spikes across trusted diagnostic endpoints.",
    ),
    RuleDefinition(
        id="repeated_unavailable_ports",
        name="Repeated Probes to Unavailable Ports",
        description="Triggers when repeated connection attempts fail against closed/unavailable destination ports.",
        category="scanning_or_misconfig",
        severity="medium",
        threshold=5.0,
        window_seconds=300,
        recommended_action="Check for misconfigured local services or unauthorized port probing within the monitored segment.",
    ),
    RuleDefinition(
        id="gateway_or_dns_config_change",
        name="Unexpected Gateway or DNS Change",
        description="Triggers when the default gateway IP or system DNS server list changes unexpectedly during a session.",
        category="configuration_integrity",
        severity="high",
        threshold=1.0,
        window_seconds=600,
        recommended_action="Confirm whether network roaming or DHCP renewal occurred; if unexpected, inspect router DHCP and DNS settings.",
    ),
    RuleDefinition(
        id="abnormal_traffic_spike",
        name="Abnormal Traffic Spike vs Baseline",
        description="Triggers when measured upload/download throughput exceeds 3x the rolling baseline and threshold.",
        category="traffic_anomaly",
        severity="medium",
        threshold=3.0,
        window_seconds=300,
        recommended_action="Identify high-bandwidth transfers or unexpected background uploads on the monitored interface.",
    ),
    RuleDefinition(
        id="repeated_source_failures",
        name="Repeated Failures from Same Source",
        description="Triggers when the same monitoring source or local interface logs repeated failed network events.",
        category="connectivity_anomaly",
        severity="medium",
        threshold=6.0,
        window_seconds=300,
        recommended_action="Check the local interface link stability, Wi-Fi signal, or target endpoint status.",
    ),
    RuleDefinition(
        id="suspicious_dns_patterns",
        name="Suspicious DNS Pattern",
        description="Triggers on explainable DNS anomalies such as high domain entropy, overly long labels, or clustered query failures.",
        category="dns_anomaly",
        severity="high",
        threshold=3.6,
        window_seconds=300,
        recommended_action="Inspect the queried domain name in Threat Intelligence and verify which local process generated it.",
    ),
    RuleDefinition(
        id="unusual_connection_frequency",
        name="Unusual Connection Event Frequency",
        description="Triggers when the rate of recorded connection/probe events significantly exceeds normal cadence.",
        category="traffic_anomaly",
        severity="low",
        threshold=30.0,
        window_seconds=120,
        recommended_action="Review automated scripts or applications generating high-frequency connection attempts.",
    ),
]
