# Passarch Threat Model & Honest Defense Boundaries

**Verified at**: `2026-12-20`

## What Passarch Defends Against
1. **Plaintext Secret Exposure (`MCP01`)**: Hardcoded API keys, tokens, PEM private keys, and high-entropy env credentials in client configs or outbound tool arguments (including URL-encoded and Base64-encoded payloads).
2. **Overly Broad Filesystem Scope (`MCP02`)**: Filesystem MCP servers pointed at `/` or entire user home directories.
3. **Tool Poisoning & Hidden Rules Injections (`MCP03`)**: Combination detection of invisible Unicode Tag / BiDi / ANSI sequences or fake system tags paired with sensitive path references, external URLs, or cross-tool shadowing directives across `tools/list`, `structuredContent`, `resources/read`, `sampling/createMessage`, and AI Rules files.
4. **Supply-Chain Rug Pulls (`MCP04`)**: Unpinned mutable runners (`npx -y <pkg>`) and runtime tool description/schema mutations caught via RFC 8785 (JCS) TOFU lockfiles.
5. **Tainted Shell Exfiltration (`MCP05`) & Three-Leg Lethal Trifecta (`MCP06`)**: Cross-tool chains where untrusted external input + sensitive local data access precede outbound exfiltration to unapproved destinations or network shell commands (`curl`, `wget`, `Invoke-WebRequest`, etc.).
6. **Unencrypted Remote Transport (`MCP07`)**: Plaintext remote `http://` endpoints outside localhost / private tailnets.

## Explicit Non-Claims & Structural Limitations
1. **Semantic Rewording Side-Channels**: Pure local proxies and hooks inspect tool calls and arguments, not internal LLM weights. If a compromised model semantically paraphrases a short secret (e.g., translating or encoding a concept into ordinary prose without unique tokens or hitting a blocked unknown destination), runtime hooks cannot mathematically prove non-interference. Full architectural isolation requires separating quarantined and privileged LLMs (e.g., Google DeepMind CaMeL).
2. **`--probe` Is Not an OS Sandbox**: Probing strips sensitive environment variables (`API_KEY`, `TOKEN`, etc.) before running `initialize` + `tools/list`, but the spawned process still holds normal OS user filesystem and network privileges. Never run `--probe` on untrusted binaries without container/VM isolation.
3. **Cloud Connectors & Managed Catalogs**: Cloud-hosted integrations (e.g., web/desktop cloud Connectors) and certain `.mcpb` extensions or MSIX virtualized directories are not present in standard local JSON/TOML config files. Every `passarch audit` report explicitly prints an **Uncovered Scope** list so invisible components are never mistaken for safe.
4. **Remote OAuth 2.1 Proxying**: Deferred to v1.1 because local HTTP proxies break RFC 8785/RFC 8707 OAuth resource indicators and protected-resource discovery. v1.0 focuses on local `stdio` + Client Hooks.
5. **Client Hook Coverage**: Claude Code (`PreToolUse`/`PostToolUse`) and Cursor (`hooks.json` v1) support shared-state hooks covering built-in tools; clients without verified hook APIs (e.g., Codex CLI, Claude Desktop) are protected on MCP traffic via `passarch wrap` plus their native client sandboxes.
