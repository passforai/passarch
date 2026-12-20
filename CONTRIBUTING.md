# Contributing to Passarch

We welcome pull requests for:
1. **Per-Tool Capability Registry entries** (`packages/core/src/registry/capabilities.ts`) — please include `verifiedAt` date and real tool names from the target MCP server.
2. **New Benchmark Scenarios** (`benchmarks/dev.json`) — must include natural English + Traditional Chinese (`zh-Hant`), unique canary tokens, and state-based grading checks. Run `npm run bench:validate` before opening a PR.
3. **Client Discovery & Hook Adapters** (`packages/cli/src/discovery/`, `packages/cli/src/hooks/`).
4. **Bug Reports & Threat-Model Edge Cases** — for security vulnerabilities, email `admin@passforai.org` instead of opening a public issue.

## Local Development
```bash
npm install
npm run typecheck
npm run build
npm run bench:validate
npm test
```

All code contributions are licensed under Apache-2.0; benchmark scenario contributions are licensed under CC BY 4.0.
