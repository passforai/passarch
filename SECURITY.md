# Security Policy

## Reporting a Vulnerability
If you discover a security vulnerability in Passarch (including bypasses in secret detection, taint tracking, lockfile verification, or Win32 Job Object supervision), please report it privately to:

- **Email**: `admin@passforai.org`
- **Subject**: `[Passarch Security] <brief description>`

Please include reproduction steps, Passarch version, OS/Node version, and minimal proof-of-concept payloads. We aim to acknowledge reports within 72 hours and coordinate disclosure responsibly.

## Scope & Honest Threat Model
Passarch is a local defense-in-depth tool and benchmark. Please review [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for explicit out-of-scope boundaries (such as semantic rewording side-channels that require full architectural separation like CaMeL, or cloud-hosted Connectors invisible to local configs).
