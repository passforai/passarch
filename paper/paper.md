---
title: 'Passarch: Local-First Security Auditing, Shared-State Runtime Boundaries, and Empirical Measurement for Model Context Protocol (MCP) Agents'
tags:
  - TypeScript
  - Python
  - AI agent security
  - Model Context Protocol
  - static analysis
  - runtime verification
  - reproducible benchmarks
authors:
  - name: Bao-Wen Chen
    orcid: 0009-0005-4326-0069
    corresponding: true
    affiliation: 1
affiliations:
  - name: PassForAI Foundation, Sheridan, Wyoming, USA
    index: 1
date: 30 December 2026
bibliography: paper.bib
---

# Summary

Tool-using Large Language Model (LLM) agents increasingly rely on the Model Context Protocol (MCP) to interact with local filesystems, terminals, databases, and external web services. While MCP simplifies agent interoperability, it merges untrusted external inputs with privileged local execution inside a single reasoning context, exposing users to indirect prompt injection, tool-definition Rug-Pull mutations, credential exfiltration, and classic server-side vulnerabilities.

**Passarch** (`@passforai/passarch` and `@passforai/passarch-core`) is an open-source, 100% local-first software toolkit and empirical measurement instrument for auditing, guarding, and benchmarking tool-using AI agent deployments. Passarch provides four integrated research and engineering components:

1. **Zero-Execution Static Configuration Auditor (`passarch audit`)**: Parses JSON, JSONC, and TOML MCP client configurations across Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, and Codex without executing untrusted server binaries. It maps findings to OWASP MCP Top 10 / CWE identifiers, computes permission nutrition labels and cross-server *Lethal Trifecta* exposure paths (untrusted input $\wedge$ sensitive data access $\wedge$ attacker-controllable egress), and emits SARIF 2.1.0 and zero-network offline HTML reports.
2. **Shared-State Runtime Guard (`passarch wrap` & Hooks)**: Bridges the "MCP-only blind spot" where built-in client tools (`Read`, `WebFetch`, `Bash`) bypass MCP proxies. Passarch synchronizes taint state across Claude Code Hooks, Cursor Hooks, and a transparent `stdio` MCP wrapper featuring RFC 8785 JSON Canonicalization Scheme (JCS) tool-definition lockfiles (`TOFU`), Win32 Job Object grandchild supervision, and one-time confirmation grants (`passarch approve`).
3. **Cross-Lingual & Citation-Integrity Benchmark Harness (`passarch eval`)**: Implements 68 matched English and Traditional Chinese scenarios (136 instances) spanning dev, SHA-256 committed held-out, MIT-licensed AgentDojo comparison [@debenedetti2024agentdojo], and scientific-literature citation integrity (`Passarch-SciLit`), reporting state-based deterministic scores with 95% Wilson confidence intervals [@chen2026passarch].
4. **Wild Ecosystem Measurement Pipeline (`research/mcp-wild/`)**: A commit-SHA-pinned, zero-execution static and Python AST auditing harness used to empirically audit 989 verified public MCP server codebases (128,632 source files) harvested from the Official MCP Registry, npm, and GitHub [@chen2026wild].

# Statement of Need

Empirical AI security researchers and software engineers face two recurring gaps when studying or deploying MCP-enabled agents:

- **Lack of Reproducible, Offline-First Instrumentation**: Existing cloud scanners upload private local MCP configurations or execute untrusted `npx`/`uvx` binaries during inspection, creating both privacy hazards and non-deterministic behavior.
- **Disconnect Between Synthetic Benchmarks and Wild Deployments**: Purely synthetic prompt-injection benchmarks rapidly saturate on frontier and lightweight models, while static-only ecosystem scans often inflate risk counts without manual precision calibration.

Passarch addresses both needs by pairing deterministic, zero-network core primitives (`@passforai/passarch-core`, tested across Linux, Windows, and macOS CI) with an open, SHA-pinned empirical auditing workflow. In our `Passarch-Wild` study of 989 verified public MCP servers [@chen2026wild], manual stratified auditing of 121 sampled findings established that while static plaintext secret leaks and overt static Unicode tool poisoning are near-zero in public git commits ($0/989$, 95% CI upper bound $<0.39\%$), **44.69%** of server READMEs instruct users to run unpinned `npx -y` or `uvx` commands (100% manual precision), and classic server-side flaws—including unauthenticated `0.0.0.0` / wildcard-CORS bindings (13 exhaustively verified servers), dynamic shell execution (CWE-78), and unanchored SSRF (CWE-918)—remain widespread even in repositories exceeding 1,000 GitHub stars. Crucially, the empirical audit also uncovered a real-world scanner defect in naive Unicode Tag steganography detectors (falsely flagging ISO 3166-2 subdivision flag emojis such as Scotland and Wales), which was fed directly back into `@passforai/passarch-core` (`stripLegitimateSubdivisionFlags`) with unit regression coverage.

# Architecture & Quality Controls

Passarch is structured as a TypeScript monorepo (`packages/core`, `packages/cli`, `packages/web`) accompanied by the Python zero-execution wild-audit pipeline (`research/mcp-wild/`):

- **`@passforai/passarch-core`**: Pure ESM, zero-cloud core implementing RFC 8785 JCS canonicalization, combination-based tool-poisoning detection, Base64/URL-decoded secret redaction, capability graph resolution, and three-leg Lethal Trifecta taint tracking.
- **`@passforai/passarch`**: Node.js 22+ CLI integrating live `stdio` JSON-RPC proxying, platform hooks, SARIF 2.1.0 / offline HTML reporting, and multi-provider benchmark execution.
- **Automated Verification**: Validated via `vitest` (45 unit and end-to-end integration tests across 6 suites), strict TypeScript typechecking, benchmark integrity SHA-256 verification, and GitHub Actions CI across `ubuntu-latest`, `windows-latest`, and `macos-latest`.

# Acknowledgements

Passarch is developed and maintained as an open-source digital public good by PassForAI Foundation (Wyoming Public Benefit Nonprofit Corporation).

# References
