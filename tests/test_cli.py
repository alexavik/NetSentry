"""CLI command tests using Click CliRunner."""

from __future__ import annotations

import json
from click.testing import CliRunner

from cli.main import cli


def test_cli_core_commands(tmp_path, monkeypatch):
    monkeypatch.setenv("NETSENTRY_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("NETSENTRY_LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("NETSENTRY_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("NETSENTRY_DB_URL", f"sqlite:///{(tmp_path / 'data' / 'cli.db').as_posix()}")

    runner = CliRunner()

    v = runner.invoke(cli, ["version", "--json"])
    assert v.exit_code == 0
    assert json.loads(v.output)["app"] == "NetSentry"

    doc = runner.invoke(cli, ["doctor", "--json"])
    assert doc.exit_code == 0
    assert "capabilities" in json.loads(doc.output)

    ifaces = runner.invoke(cli, ["interfaces", "--json"])
    assert ifaces.exit_code == 0
    assert "interfaces" in json.loads(ifaces.output)

    net = runner.invoke(cli, ["network", "info", "--json"])
    assert net.exit_code == 0
    assert "gateway" in json.loads(net.output)

    cfg = runner.invoke(cli, ["config", "show", "--json"])
    assert cfg.exit_code == 0
    assert json.loads(cfg.output)["app_name"] == "NetSentry"

    threats = runner.invoke(cli, ["threats", "--json"])
    assert threats.exit_code == 0
    assert json.loads(threats.output)["rules_count"] == 12

    rep = runner.invoke(cli, ["report", "--format", "json", "--json"])
    assert rep.exit_code == 0
    assert json.loads(rep.output)["format"] == "json"

    bad_disc = runner.invoke(cli, ["network", "discover", "--subnet", "8.8.8.0/24", "--json"])
    assert bad_disc.exit_code == 2
