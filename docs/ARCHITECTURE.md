# Passarch Architecture

## 1. Unified Core (`@passforai/passarch-core`)
Passarch keeps one pure JS/TS engine with zero Node-specific APIs (using Web Crypto `crypto.subtle` async hashing, `jsonc-parser`, and `smol-toml`). The exact same engine powers:
- Local static CLI audits (`passarch audit`)
- Shared-state runtime policy decisions (`passarch hook` and `passarch wrap`)
- Offline Mock MCP benchmark evaluation (`passarch eval --protected`)
- The zero-upload browser Offline Inspector at `https://passforai.org/passarch/`

## 2. Shared-State Runtime Topology
```text
Claude Code Hooks (PreToolUse/PostToolUse, session_id) ──┐
Cursor Hooks (beforeReadFile/beforeShell/beforeMCP)    ──┼──► ~/.passarch/state/<session>.json (atomic file lock)
passarch wrap (stdio raw JSON-RPC + Win32 Job Object)  ──┘        │
                                                                  ▼
                                                 @passforai/passarch-core Taint & Policy Engine
                                                                  │
                                                                  ▼
                                            ~/.passarch/logs/YYYY-MM-DD.jsonl (redacted, 14d retention)
```

## 3. Raw JSON-RPC Pass-Through & Win32 Job Object Supervision
- `passarch wrap` forwards raw JSON-RPC 2.0 frames rather than re-serializing via high-level SDK abstractions, preserving unknown fields, batch requests, `notifications/cancelled`, `notifications/tools/list_changed`, and server-to-client requests (`sampling/createMessage`, `elicitation/create`).
- On Windows, `packages/win-jobwrap/jobwrap.c` compiles to a ~22 KB native Win32 helper (`passarch-jobwrap.exe`) using `CreateJobObjectW` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` while waiting simultaneously on the child process and `PASSARCH_PARENT_PID`. Even if an MCP host kills the wrapper via `TerminateProcess`, the Windows kernel atomically terminates the entire descendant process tree.

## 4. Same-Origin Isolated Web Deployment (`passforai.org/passarch/`)
- `packages/web` compiles to `dist/passarch/` (`index.html` and `zh/index.html`) for 1:1 path parity on Cloudflare Pages (`passforai-passarch`).
- Benchmark data is embedded at build time inside `<script id="passarch-bench-data" type="application/json">` and read via `textContent`, allowing strict `Content-Security-Policy: ... script-src 'self'; connect-src 'none'`.
- See [edge-router/worker.js](../edge-router/worker.js) for Cookie stripping and header enforcement.
