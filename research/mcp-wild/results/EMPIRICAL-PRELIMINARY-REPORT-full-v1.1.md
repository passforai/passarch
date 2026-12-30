# Passarch-Wild Preliminary Empirical Security Audit (`full-v1.1`)

- **Generated (UTC)**: `2026-12-30T07:38:55Z`
- **Rule Engine**: `wild-rules-v1.1` (100% zero-execution static + Python AST + JS/TS lexical-structural analysis)
- **Attempted Corpus**: `1560` SHA-pinned public repositories
- **Successfully Scanned (`ok`)**: `1200` (`skipped_oversize`: `156`, `skipped_slow_fetch`: `204`, intentional vuln labs excluded from wild denominator: `2`)
- **Verified Production/Wild MCP Server Codebases (`N_verified`)**: **`989`** (128,632 source files scanned)
- **Elapsed Wall Time**: `1183.6s`

## Headline Aggregate Findings (Verified MCP Servers)

- **At least one static code-security finding** (excluding README unpinned `npx`/`uvx`): **272 / 989 (27.5%, 95% Wilson CI: [24.81%, 30.37%])**
- **At least one High / Critical finding**: **199 / 989 (20.12%, 95% Wilson CI: [17.74%, 22.73%])**

## Prevalence by Rule Category (95% Wilson CI)

| Rule ID | Affected Repos | % of Verified MCP | 95% Wilson CI | Total Raw Hits |
|---|---:|---:|---|---:|
| `WILD-CMD` | 74 | 7.48% | [6.0%, 9.29%] | 138 |
| `WILD-PATH` | 53 | 5.36% | [4.12%, 6.94%] | 116 |
| `WILD-EVAL` | 69 | 6.98% | [5.55%, 8.74%] | 153 |
| `WILD-SQLI` | 60 | 6.07% | [4.74%, 7.73%] | 158 |
| `WILD-SSRF` | 47 | 4.75% | [3.59%, 6.26%] | 101 |
| `WILD-SECRET` | 6 | 0.61% | [0.28%, 1.32%] | 15 |
| `WILD-NET` | 15 | 1.52% | [0.92%, 2.49%] | 15 |
| `WILD-POISON-DESC` | 10 | 1.01% | [0.55%, 1.85%] | 15 |
| `WILD-SUPPLY-UNPINNED` | 442 | 44.69% | [41.62%, 47.8%] | 442 |

## Stratification by Repository Popularity (GitHub Stars)

| Star Tier | Verified Repos | Any Code Finding | High/Critical Finding |
|---|---:|---:|---:|
| `1000+` | 228 | 74 (32.46%) | 60 (26.32%) |
| `100-999` | 641 | 164 (25.59%) | 114 (17.78%) |
| `20-99` | 28 | 7 (25.0%) | 5 (17.86%) |
| `0-19` | 92 | 27 (29.35%) | 20 (21.74%) |

## Stratification by Primary Language (Top Languages)

| Language | Verified Repos | `WILD-CMD` | `WILD-PATH` | `WILD-SQLI` | `WILD-EVAL` | `WILD-SSRF` | `WILD-NET` | `WILD-SECRET` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| TypeScript | 424 | 49 | 21 | 17 | 26 | 23 | 4 | 6 |
| Python | 358 | 15 | 26 | 39 | 37 | 16 | 11 | 0 |
| JavaScript | 84 | 9 | 5 | 3 | 4 | 8 | 0 | 0 |
| Go | 71 | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| Rust | 52 | 0 | 0 | 1 | 2 | 0 | 0 | 0 |

## Ethics & Coordinated Disclosure Notice

In accordance with the Passarch-Wild Responsible Disclosure Contract, specific unpatched repository identifiers, file paths, and code snippets are withheld from this public aggregate report and stored locally in `.gitignore`-protected triage artifacts pending manual false-positive verification and maintainer notification.
