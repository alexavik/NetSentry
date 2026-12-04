"""Pytest fixtures: isolated temp workspace, local test TCP/DNS servers, and Starlette TestClient."""

from __future__ import annotations

import asyncio
from pathlib import Path
import socket
import struct
import threading

import pytest
from starlette.testclient import TestClient

from backend.app.config.settings import AppSettings, HealthTarget
from backend.app.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> AppSettings:
    data_dir = tmp_path / "data"
    log_dir = tmp_path / "logs"
    reports_dir = tmp_path / "reports"
    return AppSettings(
        host="127.0.0.1",
        port=8765,
        data_dir=data_dir,
        log_dir=log_dir,
        reports_dir=reports_dir,
        db_url=f"sqlite:///{(data_dir / 'test_netsentry.db').as_posix()}",
        monitor_interval_seconds=1,
        discovery_rate_limit_ms=10,
        discovery_connect_timeout_sec=0.2,
        local_only_mode=True,
        health_targets=[
            HealthTarget(name="Local Test", host="127.0.0.1", port=1, kind="tcp"),
        ],
    )


@pytest.fixture()
def client(test_settings: AppSettings):
    app = create_app(test_settings)
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def local_tcp_server():
    """Start a real loopback TCP server for deterministic connectivity probe tests."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop_flag = threading.Event()

    def _serve():
        srv.settimeout(0.2)
        while not stop_flag.is_set():
            try:
                conn, _ = srv.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        yield ("127.0.0.1", port)
    finally:
        stop_flag.set()
        srv.close()
        t.join(timeout=1.0)


@pytest.fixture()
def local_dns_server():
    """Start a real loopback UDP DNS responder returning 127.0.0.42 for A queries."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    stop_flag = threading.Event()

    def _serve():
        sock.settimeout(0.2)
        while not stop_flag.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            txid = data[:2]
            # Find end of question QNAME
            idx = 12
            while idx < len(data) and data[idx] != 0:
                idx += 1 + data[idx]
            q_end = idx + 5  # null + qtype(2) + qclass(2)
            question = data[12:q_end]
            # Standard response, 1 answer pointing to 127.0.0.42
            header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
            answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("127.0.0.42")
            sock.sendto(header + question + answer, addr)

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        yield ("127.0.0.1", port)
    finally:
        stop_flag.set()
        sock.close()
        t.join(timeout=1.0)
