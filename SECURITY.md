# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Security Architecture Commitments

- **Local-First Binding**: NetSentry binds to `127.0.0.1` by default. Remote binding requires `NETSENTRY_API_TOKEN` (>= 16 chars) and restricts CORS origins.
- **Authorized Local Discovery**: Subnet discovery strictly validates RFC1918/local ranges and refuses arbitrary public IP ranges.
- **No Plaintext Secret Persistence**: API keys (AI, Threat Intelligence, Telegram) are kept in memory/environment only and never written in plaintext to SQLite or exposed in REST responses/logs.
- **Advisory-Only AI**: External AI integrations receive sanitized metadata only after explicit user acknowledgement and cannot execute commands or modify system/network state.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities. Report details privately to the 911's LAB maintainers with reproduction steps and impact assessment.
