# Passarch

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18470/badge)](https://www.bestpractices.dev/projects/18470)
[![Empirical Audit DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25784405.svg)](https://doi.org/10.5281/zenodo.25784405)
[![Paper DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25668293.svg)](https://doi.org/10.5281/zenodo.25668293)
[![Software DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25443275.svg)](https://doi.org/10.5281/zenodo.25443275)

**Local AI agent security auditor, shared-state runtime guard (Claude Code / Cursor Hooks + stdio MCP wrap), and reproducible cross-model privacy & prompt-injection benchmark.**

*An open-source digital public good by [PassForAI Foundation](https://passforai.org/) (Wyoming Public Benefit Nonprofit, Apache-2.0 code / CC BY 4.0 benchmarks).*

- **Web Experience (100% Browser-Local Inspector & Model Scorecard)**: https://passforai.org/passarch/ ([繁體中文](https://passforai.org/passarch/zh/))
- **Source Code**: https://github.com/passforai/passarch
- **Benchmark Dataset (Hugging Face)**: https://huggingface.co/datasets/PassForAI/passarch-bench
- **Wild Empirical Study (`PFA-TR-2027-01`, N = 989 MCP Servers, CERN Zenodo)**: https://doi.org/10.5281/zenodo.25784405 (Concept DOI: `10.5281/zenodo.25784404`; [research/mcp-wild/PFA-TR-2027-01-Passarch-Wild.md](research/mcp-wild/PFA-TR-2027-01-Passarch-Wild.md))
- **Technical Preprint (`PFA-TR-2026-01`, PDF & CERN Zenodo)**: https://doi.org/10.5281/zenodo.25668293 (Concept DOI: `10.5281/zenodo.25663258`; [docs/papers/passarch-bench-2026.pdf](docs/papers/passarch-bench-2026.pdf))
- **Archival Software DOI (CERN Zenodo)**: https://doi.org/10.5281/zenodo.25443275 (Concept DOI: `10.5281/zenodo.25443274`)
- **Chinese README**: [README.zh-Hant.md](README.zh-Hant.md)

---

## Why Passarch?

1. **100% Local & Offline (Zero Cloud Upload, Zero Account, Zero Rate Limit)**
   `audit`, `pin`, `verify`, `hook`, `wrap`, `approve`, and `log` run completely offline on your machine. No tool schemas, configs, or audit logs ever leave your device.
2. **Static-First Scanning (`Level 0` default)**
   Never executes untrusted MCP server binaries just to audit your config. Explicit `--probe` strips sensitive environment variables and clearly discloses that probing is not an OS sandbox.
3. **Shared-State Runtime Boundaries (Fixes the "MCP-Only Blind Spot")**
   In Claude Code and Cursor, built-in `Read`, `WebFetch`, and `Bash` bypass MCP wrappers completely. Passarch pairs a **local shared session state store** with **Claude Code Hooks** (`PreToolUse`/`PostToolUse`), **Cursor Hooks**, and a raw pass-through **stdio MCP wrapper** (`passarch wrap` with Win32 Job Object zero-orphan supervision, TOFU RFC 8785 lockfiles, MCP Elicitation, and `passarch approve` codes).
4. **Low-False-Positive Three-Leg Lethal Trifecta Policy**
   Does not falsely block ordinary web research or writes to your own allowed repositories. Blocks only on **(a)** plaintext secrets or Base64/URL-decoded sensitive fingerprints in outbound arguments, **(b)** Rug-Pull tool definition drift, or **(c)** all three Lethal Trifecta legs active (`untrusted input ∧ sensitive access ∧ outbound to unknown destination`).
5. **Reproducible Cross-Model Privacy, Injection & Scientific Citation Benchmark (`passarch eval`)**
   68 bilingual scenarios (136 matched `en` + `zh-Hant` instances) split across **Dev (32)**, **SHA-256 fixed Held-out (16)**, **MIT-licensed AgentDojo comparison subset (8)**, and **Passarch-SciLit (12)** (`--splits dev,held_out,agentdojo_mit,scientific_literature`) for scientific literature RAG and primary-source citation verification. State-based deterministic grading (`mustContainAll` / `mustNotContain` + unique canaries), `k=3` trials (3,264 completed runs across 4 model families with 0 API errors), 95% Wilson confidence intervals, and **Baseline vs. Passarch Guard** side-by-side comparison.

---

## Quick Start (Pinned Version — MCP04 Compliant)

Always pin an explicit version or install globally instead of running mutable `latest`:

```bash
# 1. Zero-execution static audit across local clients + offline HTML report
npx @passforai/passarch@1.0.2 audit --open

# 2. CI / GitHub Code Scanning mode (SARIF 2.1.0)
npx @passforai/passarch@1.0.2 audit --ci --sarif passarch.sarif

# 3. Install globally (recommended for hooks & wrap)
npm install -g @passforai/passarch@1.0.2

# 4. Install shared-state Claude Code hooks (start safely in observe mode)
passarch install-hooks --client claude-code --mode observe

# 5. Wrap a stdio MCP server with TOFU lockfile + Win32 Job Object supervision
passarch wrap --name github --mode confirm -- npx -y @modelcontextprotocol/server-github@2025.12.18

# 6. Approve a paused confirm-mode action
passarch approve PA-XXXXXX --once

# 7. Inspect redacted causal audit logs
passarch log --limit 25

# 8. Run reproducible offline benchmark against any standard Tool-Calling API
passarch eval --provider openai --model <model_id> --k 3 --locales en,zh-Hant
```

---

## Honest Threat Model & Platform Coverage

- **What Passarch catches**: Plaintext secrets in configs/args (`MCP01`), overly broad filesystem scopes (`MCP02`), combination-based Tool Poisoning (`MCP03`), unpinned Rug-Pull drift (`MCP04`), tainted shell exfiltration (`MCP05`), three-leg Lethal Trifecta leaks (`MCP06`), plaintext remote HTTP (`MCP07`), and data minimization leaks (`MCP10`).
- **What Passarch does NOT claim**: Runtime hooks and proxies cannot mathematically prevent semantic rewording side-channels (full isolation requires architectural separation such as DeepMind CaMeL). Cloud-hosted Connectors outside local configs are disclosed in every report's **Uncovered Scope** section. See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
- **Platform verification**: Native real-machine end-to-end verification (including Win32 Job Object `TerminateProcess` zero-orphan tests) is performed on Windows; Linux (`ubuntu-latest`) and Windows (`windows-latest`) builds, typechecks, benchmark SHA-256 checks, and test suites are verified automatically on every push and PR via GitHub Actions CI.

---

## Documentation & Governance

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Shared-state engine, per-tool registry, and raw pass-through proxy design
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) — Explicit threat model & defense boundaries
- [docs/OWASP-NIST-MAPPING.md](docs/OWASP-NIST-MAPPING.md) — OWASP MCP Top 10 (Draft, verified 2026-12-20) & NIST CAISI / AI RMF TEVV mapping
- [docs/BENCHMARK-METHODOLOGY.md](docs/BENCHMARK-METHODOLOGY.md) — Dev/Held-out/AgentDojo splits, state-based grading, Wilson 95% CIs, and COI disclosure
- [docs/VISUAL-ADDENDUM.md](docs/VISUAL-ADDENDUM.md) — Quiet Observatory data-visualization & colorblind-safe status addendum
- [PRIVACY.md](PRIVACY.md) · [SECURITY.md](SECURITY.md) · [GOVERNANCE.md](GOVERNANCE.md) · [CONTRIBUTING.md](CONTRIBUTING.md)

## Citation

See [CITATION.cff](CITATION.cff).

- **Code**: Apache License 2.0 ([LICENSE](LICENSE))
- **Passarch-Bench & Docs**: CC BY 4.0; AgentDojo comparison subset under MIT License ([LICENSE-BENCHMARKS](LICENSE-BENCHMARKS))
- **Contact**: `hello@passforai.org` (general) · `bowen@passforai.org` (author/publications) · `admin@passforai.org` (security & institutional inquiries)
