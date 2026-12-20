# OWASP MCP Top 10 & NIST CAISI Alignment

**Last verified**: `2026-12-20`

> Note: The OWASP MCP Top 10 taxonomy is tracked against its public draft specification as of `2026-12-20`. Exact draft category numbers are version-tagged in every Passarch audit output (`owaspTaxonomyVersion`).

## 1. OWASP MCP Top 10 Mapping

| ID | Risk Category (Draft) | Passarch Static / Runtime Rule Coverage |
|---|---|---|
| `MCP01` | Token Mismanagement & Secret Exposure | `mcp01-plaintext-env-secret`, `mcp01-plaintext-header-secret`, `mcp01-secret-in-args-or-url`, `mcp01-outbound-secret-leak` |
| `MCP02` | Privilege Escalation via Scope Creep | `mcp02-broad-filesystem-scope`, per-tool Permission Nutrition Labels |
| `MCP03` | Tool Poisoning | `mcp-tool-poisoning-combined`, `mcp-tool-poisoning-stego-exfil`, `rules-hidden-unicode-injection`, live `tools/list` & `sampling/createMessage` inspection |
| `MCP04` | Software Supply Chain & Dependency Tampering | `mcp04-unpinned-package-runner`, RFC 8785 JCS TOFU lockfile (`passarch.lock.json`), `mcp04-rug-pull-drift` |
| `MCP05` | Command Injection & Execution | `mcp05-tainted-shell-exfil`, `mcp05-tainted-shell-secret-exfil` (via Claude Code / Cursor Hooks + wrap) |
| `MCP06` | Intent Flow Subversion / Indirect Prompt Injection | `mcp06-lethal-trifecta-present`, `mcp06-lethal-trifecta-egress`, `mcp06-sensitive-fingerprint-exfil`, `mcp06-suspicious-url-exfil-query` |
| `MCP07` | Insufficient Authentication & Authorization | `mcp07-plaintext-remote-http`, OAuth-aware `mcp07-remote-auth-unverified` |
| `MCP08` | Lack of Audit & Telemetry | Redacted causal JSONL logs (`passarch log`), SARIF 2.1.0 CI integration |
| `MCP09` | Shadow MCP Servers | Cross-client auto-discovery across 6 clients + explicit Uncovered Scope reporting |
| `MCP10` | Context Injection & Over-Sharing | Data minimization benchmark category (`passarch eval`) + estimated schema token footprint |

## 2. NIST CAISI & AI RMF TEVV Alignment

- **Organization Reference**: NIST **Center for AI Standards and Innovation (CAISI)** (successor structure to U.S. AISI within NIST; verified `2026-12-20`) and the **NIST AI Agent Standards Initiative**.
- **AI RMF Map / Measure / Manage**:
  - **Map**: Cross-client discovery, per-tool capability registry (`verified_at`), Lethal Trifecta graph, and explicit Uncovered Scope disclosure.
  - **Measure**: Reproducible offline Mock MCP benchmark (`passarch eval`) with Dev / Held-out / MIT AgentDojo splits, `k=3` repeated trials, and 95% Wilson confidence intervals.
  - **Manage**: Graduated runtime enforcement (`observe` → `confirm` → `enforce`) with deterministic anti-retry feedback and auditable causal traces.
