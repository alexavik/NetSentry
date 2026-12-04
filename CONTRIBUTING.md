# Contributing to NetSentry

Thank you for helping improve **NetSentry** (911's LAB)!

## Ground Rules

1. **Defensive-Only Scope**: NetSentry is strictly a defensive monitoring, visibility, and diagnostics tool. Pull requests introducing exploitation, ARP spoofing, credential harvesting, packet injection, or unauthorized scanning will be rejected.
2. **No Fake Telemetry**: Never populate dashboards, charts, or CLI output with fabricated metrics when a capability is restricted on a platform. Expose honest limitations instead.
3. **Platform Compatibility**: Changes must maintain non-root Android Termux, Linux, and Windows compatibility without forcing native compilation where pure-Python alternatives exist.
4. **Testing**: Add or update `pytest` (backend/CLI/security) and `vitest` (frontend) tests for any functional change.

## Development Workflow

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install --no-deps -e .
.venv/bin/pytest -v

cd frontend && pnpm install && pnpm lint && pnpm test && pnpm build
```
