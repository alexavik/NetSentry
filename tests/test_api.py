"""API endpoint, monitoring lifecycle, reporting, and settings tests."""

from __future__ import annotations

import time


def test_health_and_system_info(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["app"] == "NetSentry"
    assert body["organization"] == "911's LAB"

    sys_r = client.get("/api/system/info")
    assert sys_r.status_code == 200
    sys_data = sys_r.json()
    assert "capabilities" in sys_data
    assert len(sys_data["capabilities"]) >= 5


def test_network_visibility_endpoints(client):
    ifaces = client.get("/api/network/interfaces")
    assert ifaces.status_code == 200
    assert isinstance(ifaces.json()["interfaces"], list)

    gw = client.get("/api/network/gateway")
    assert gw.status_code == 200
    assert "source" in gw.json()

    dns = client.get("/api/network/dns")
    assert dns.status_code == 200
    assert "servers" in dns.json()


def test_monitoring_lifecycle_and_metrics(client):
    st0 = client.get("/api/monitoring/status").json()
    assert st0["state"] == "stopped"

    start = client.post("/api/monitoring/start", json={"interval_seconds": 1})
    assert start.status_code == 200
    assert start.json()["state"] == "running"

    traffic = {"count": 0, "samples": []}
    for _ in range(30):
        traffic = client.get("/api/monitoring/traffic").json()
        if traffic["count"] >= 1:
            break
        time.sleep(0.2)

    pause = client.post("/api/monitoring/pause")
    assert pause.status_code == 200
    assert pause.json()["state"] == "paused"

    resume = client.post("/api/monitoring/resume")
    assert resume.status_code == 200
    assert resume.json()["state"] == "running"

    stop = client.post("/api/monitoring/stop")
    assert stop.status_code == 200
    assert stop.json()["state"] == "stopped"

    traffic = client.get("/api/monitoring/traffic").json()
    assert traffic["count"] >= 1
    sample = traffic["samples"][0]
    assert "health_score" in sample
    assert "measurement_mode" in sample

    metrics = client.get("/api/monitoring/metrics").json()
    assert metrics["has_data"] is True


def test_reports_export_and_settings_and_backup(client):
    for fmt in ("json", "csv", "html"):
        exp = client.post(
            "/api/reports/export",
            json={
                "format": fmt,
                "include_traffic": True,
                "include_health": True,
                "include_devices": True,
                "include_alerts": True,
            },
        )
        assert exp.status_code == 200
        fname = exp.json()["filename"]
        dl = client.get(f"/api/reports/download/{fname}")
        assert dl.status_code == 200
        assert len(dl.content) > 20

    listed = client.get("/api/reports").json()
    assert len(listed["reports"]) >= 3

    put_res = client.put(
        "/api/settings",
        json={"monitoring": {"interval_seconds": 10}, "security": {"local_only_mode": True}},
    )
    assert put_res.status_code == 200
    assert put_res.json()["monitoring"]["interval_seconds"] == 10

    bak = client.post("/api/database/backup")
    assert bak.status_code == 200
    assert bak.json()["filename"].endswith(".db")
