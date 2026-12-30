# Passarch-Wild: An Empirical Security Audit of 989 Public Model Context Protocol (MCP) Servers in the Wild

**Technical Report `PFA-TR-2027-01` (Preprint v1.0)**  
**DOI:** `10.5281/zenodo.25784405` (Concept DOI: `10.5281/zenodo.25784404`, https://zenodo.org/records/25784405)  
**Date:** December 30, 2026  
**Author:** Bao-Wen Chen (ORCID: `0009-0005-4326-0069`)  
**Affiliation:** PassForAI Foundation, Sheridan, Wyoming, USA (`https://passforai.org/research/`)  
**Artifact & Code:** `https://github.com/passforai/passarch` (MIT License)

---

## Abstract

The Model Context Protocol (MCP) has rapidly emerged as the de facto standard connecting Large Language Model (LLM) agents to local filesystems, developer tools, databases, and external APIs. While prior work has demonstrated theoretical MCP attacks—such as Tool Poisoning and Rug-Pull mutations—on synthetic benchmarks, large-scale empirical evidence measuring real-world vulnerability prevalence across public MCP server codebases remains scarce.

We present **Passarch-Wild**, a zero-execution, commit-SHA-pinned empirical security study across **1,560** public open-source repositories harvested from the Official MCP Registry, npm, and GitHub Search. After excluding oversized multi-product monorepos (>15 MB), slow fetches, non-MCP repositories, and intentional vulnerability labs, we analyze **N = 989 verified production/wild MCP server codebases** spanning **128,632 source files** across TypeScript, Python, JavaScript, Go, and Rust. Crucially, to prevent inflated static-analysis claims, we perform a two-stage calibration (an initial `n = 100` pilot that eliminated 7 systemic false-positive patterns) followed by an **exhaustive/stratified manual code audit of 121 sampled findings** across all 9 rule categories, reporting empirical precision and 95% Wilson confidence intervals.

Our audit yields three counter-intuitive findings:
1. **Static overt attacks are near-zero in public git commits, whereas runtime supply-chain exposure is endemic.** Exhaustive manual inspection finds **0 / 989 (0.00%, 95% CI upper bound <0.39%)** verified production plaintext API-key leaks and **0 / 989 (<0.39%)** malicious static Unicode/directive tool-poisoning payloads in public source code. Yet **44.69% (442 / 989, 95% CI: [41.6%, 47.8%]; 100% manual precision)** of MCP server READMEs instruct users to launch servers via unpinned `npx -y` or `uvx` commands—leaving nearly half the ecosystem exposed to post-install Rug-Pull and supply-chain drift.
2. **Traditional server-side vulnerability classes are widespread—and high-star popularity does not imply safety.** Applying empirical precision adjustment, we estimate **~5.0%** dynamic OS command execution risk (`WILD-CMD`, 66.7% precision), **~3.8%** unanchored SSRF (`WILD-SSRF`, 80.0% precision), **~3.7%** unsafe dynamic `eval`/`exec`/`pickle` (`WILD-EVAL`, 53.3% precision), **~3.2%** unquoted dynamic SQL interpolation (`WILD-SQLI`, 53.3% precision), and **1.31% exhaustively verified (13 / 989)** remote SSE/HTTP servers exposing unauthenticated `0.0.0.0` bindings or wildcard `CORS: *` (`WILD-NET`, 86.7% precision). Popular repositories (`>=1,000` stars) exhibit a *higher* raw code-finding rate (**32.46%**) than mid-tier repositories (`100–999` stars, **25.59%**).
3. **Empirical auditing directly exposes blind spots in existing MCP security scanners.** Our exhaustive review of `WILD-POISON-DESC` revealed that naive Unicode Tag block (`U+E0001–U+E007F`) detectors—including Passarch v1.0.2 itself—falsely flag legitimate ISO 3166-2 subdivision flag emojis (Scotland, Wales, England). We feed this empirical discovery directly back into Passarch (`stripLegitimateSubdivisionFlags`) with regression tests.

---

## 1. Introduction

Tool-using AI agents invert traditional software trust boundaries: untrusted external text (web pages, emails, issue trackers) now shares a single reasoning context with privileged local MCP servers capable of executing shell commands, reading private credentials, and sending outbound network requests.

When evaluating defensive tools such as `Passarch` (PassForAI Technical Report `PFA-TR-2026-01`), synthetic benchmarks alone suffer from two structural limitations: (1) frontier and lightweight models quickly saturate small synthetic prompt-injection suites, and (2) synthetic test beds cannot tell defenders which vulnerability classes actually dominate real-world MCP deployments.

To ground MCP security engineering in empirical reality, we answer three research questions:
- **RQ1 (Wild Prevalence):** What is the real-world prevalence of OWASP MCP Top 10 / CWE vulnerability classes across ~1,000 verified public MCP servers?
- **RQ2 (Stratification by Popularity & Language):** Do high-star MCP servers (`>=1,000` stars) or specific implementation ecosystems (TypeScript/JS vs. Python) exhibit systematically different vulnerability profiles?
- **RQ3 (Precision & Practical Defenses):** What is the true manual precision of zero-execution static/AST auditing rules in the wild, and what concrete vulnerabilities and scanner edge cases emerge from manual triage?

---

## 2. Corpus Construction & Reproducibility

### 2.1 Multi-Source Discovery
On **December 30, 2026 (UTC)**, we collected candidate repositories across three independent public registries using `collect_corpus.py`:
1. **Official MCP Registry API** (`https://registry.modelcontextprotocol.io/v0.1/servers`): 230 unique GitHub repositories across 30 paginated responses.
2. **npm Registry Search API** (`mcp-server`, `model-context-protocol`): 724 unique GitHub repositories extracted from package `repository` metadata.
3. **GitHub Search API** (12 orthogonal language and star-tier slices covering `topic:mcp-server`, `topic:model-context-protocol`, `"mcp-server"`, and `fastmcp`): 3,435 unique non-fork, non-archived repositories.

### 2.2 Filtering & Exact Commit-SHA Pinning
We normalized all slugs to canonical `owner/repo`, excluded forks, archived repos, tiny/empty repositories (`<=10 KB`), awesome-lists, documentation-only repos, templates, and bare clients, and retained five primary implementation languages (`TypeScript`, `Python`, `JavaScript`, `Go`, `Rust`). Using batched GitHub GraphQL queries, we locked the exact 40-character `HEAD` commit SHA (`defaultBranchRef.target.oid`) for **1,560** repositories (`corpus-manifest.jsonl`).

### 2.3 Zero-Execution Ingestion & Verified MCP Denominator
Our auditor (`audit_wild.py`) fetches pinned GitHub tarballs (`codeload.github.com/<owner>/<repo>/tar.gz/<sha>`) directly into memory—**never cloning git hooks, never installing dependencies, and never executing untrusted code**. To keep single-pass auditing bounded, we enforce a `15 MB` per-tarball cap (`156` oversized multi-product monorepos skipped) and a `15s` per-tarball wall-clock cap (`204` slow fetches skipped), yielding **1,200** cleanly scanned repositories.

From those 1,200 scanned repositories:
- We require explicit code-level MCP server signals (imports/usage of `@modelcontextprotocol/sdk`, `FastMCP`, `from mcp`, `CallToolRequestSchema`, `McpServer`, `mcp-go`, `rmcp`, etc.).
- We explicitly identify and exclude **2** intentional vulnerability training labs (e.g., `vulnerable-mcp-servers-lab`) so deliberately planted bugs do not inflate real-world prevalence.
- This yields a clean, verified wild denominator of **`N_verified = 989` MCP server codebases** comprising **128,632** scanned source files (`TypeScript`: 424, `Python`: 358, `JavaScript`: 84, `Go`: 71, `Rust`: 52).

---

## 3. Audit Engine Design & Pilot Calibration (`v1.0 -> v1.1`)

We analyze Python files using Python's standard `ast` module and TypeScript/JavaScript files using comment-stripped lexical-structural analysis, skipping test directories (`test/`, `tests/`, `__tests__/`, `scripts/`, `examples/`, `docs/`, `dist/`, `node_modules/`) and minified/test files.

### 3.1 Rule Taxonomy (9 Rules Mapped to OWASP MCP Top 10 & CWE)
- **`WILD-CMD` (CWE-78 / MCP05):** Dynamic shell execution (`child_process.exec`/`execSync`, `spawn(..., {shell: true})`, Python `subprocess.*(..., shell=True)` / `os.system` / `os.popen` with non-constant expressions).
- **`WILD-PATH` (CWE-22 / MCP01):** Dynamic file read/write/unlink inside MCP tool files lacking path containment checks (`startsWith`, `commonpath`, `is_relative_to`, `realpath`).
- **`WILD-EVAL` (CWE-95 / CWE-502):** Dynamic `eval()`, `new Function()`, `vm.runIn*`, Python `eval`/`exec`, `pickle.load(s)`, or `yaml.load` without `SafeLoader`.
- **`WILD-SQLI` (CWE-89 / MCP05):** Dynamic string interpolation (`f"..."`, `` `${...}` ``, `+`, `.format()`) of SQL DML statements inside `.execute`/`.query`/`.raw`.
- **`WILD-SSRF` (CWE-918 / MCP07):** Unanchored dynamic URL requests (`fetch`, `axios`, `requests`, `httpx`, `urlopen`) in MCP tool files without host allowlists or private-IP checks (explicitly excluding fixed `https://<literal-host>/` templates and `BASE_URL` config prefixes).
- **`WILD-SECRET` (CWE-798 / CWE-200):** High-entropy provider API keys (excluding placeholders and security-scanner rule files) or explicit full-environment serialization (`JSON.stringify(process.env)` / `json.dumps(os.environ)`).
- **`WILD-NET` (CWE-306 / CWE-319):** Remote SSE / Streamable HTTP MCP servers binding `0.0.0.0` or enabling `CORS: *` with zero authentication signals across the codebase.
- **`WILD-POISON-DESC` (MCP03):** Passarch combination rules for Unicode Tag steganography, BiDi overrides, or fake system tags paired with sensitive targets/exfiltration directives.
- **`WILD-SUPPLY-UNPINNED` (MCP04):** Root `README.md` instructing users to execute unpinned `npx -y <pkg>` or `uvx <pkg>` commands without a pinned version.

### 3.2 Pilot Calibration (`n = 100`)
Before running the full scan, we executed a deterministic random pilot (`n = 100`, seed `20261230`) and manually inspected its findings. This immediately surfaced and eliminated **7 systemic static false-positive classes** in `wild-rules-v1.1`:
1. JavaScript `RegExp.prototype.exec()` matching bare `exec(` (fixed via negative lookbehind `(?<![.\w])`).
2. Playwright/Puppeteer `.$eval()` matching `eval(` (fixed via `(?<![.$\w])`).
3. Python `env = dict(os.environ)` used harmlessly to pass environments to subprocesses (removed from `ENV_DUMP_RE`).
4. Cloudflare Workers `serveSSE().fetch(request)` matching global `fetch(` (fixed via `(?<![.\w])fetch`).
5. Defensive BiDi/Unicode sanitizer regexes (`re.sub(...)`) triggering `WILD-POISON-DESC`.
6. English prose in READMEs (`so the uvx command is available`) matching package names.
7. Python conditional constants (`os.system('clear' if os.name == 'posix' else 'cls')`) treated as dynamic AST expressions (fixed by handling `ast.IfExp` in `is_const_expr`).

---

## 4. Empirical Results (`N_verified = 989`)

Across all 989 verified wild MCP servers, **272 / 989 (27.50%, 95% Wilson CI: [24.81%, 30.37%])** triggered at least one static code-security finding (excluding README unpinned installs), and **199 / 989 (20.12%, 95% CI: [17.74%, 22.73%])** triggered at least one High/Critical finding.

### 4.1 Prevalence & Stratified Manual Precision Audit (`n = 121` Audited Samples)

To establish honest ground-truth precision, we audited up to 15 randomly sampled distinct repositories per rule (fixed seed `20261230`) and performed a **100% exhaustive census** for every rule with `<= 15` hits (`WILD-NET`, `WILD-SECRET`, `WILD-POISON-DESC`), totaling **121 manually inspected repository-rule pairs**:

| Rule ID | Raw Affected Repos (`N=989`) | Raw Rate (95% Wilson CI) | Manual Audit (`TP / n`) | Empirical Precision (95% CI) | Precision-Adjusted Prevalence |
|---|---:|---|---:|---|---:|
| `WILD-SUPPLY-UNPINNED` | 442 | 44.69% [41.6%, 47.8%] | **15 / 15** | **100.0%** [79.6%, 100.0%] | **44.7%** |
| `WILD-NET` | 15 | 1.52% [0.9%, 2.5%] | **13 / 15** *(census)* | **86.7%** [62.1%, 96.3%] | **1.31%** *(13 verified)* |
| `WILD-SSRF` | 47 | 4.75% [3.6%, 6.3%] | **12 / 15** | **80.0%** [54.8%, 93.0%] | **~3.80%** |
| `WILD-CMD` | 74 | 7.48% [6.0%, 9.3%] | **10 / 15** | **66.7%** [41.7%, 84.8%] | **~4.99%** |
| `WILD-EVAL` | 69 | 6.98% [5.6%, 8.7%] | **8 / 15** | **53.3%** [30.1%, 75.2%] | **~3.72%** |
| `WILD-SQLI` | 60 | 6.07% [4.7%, 7.7%] | **8 / 15** | **53.3%** [30.1%, 75.2%] | **~3.24%** |
| `WILD-PATH` | 53 | 5.36% [4.1%, 6.9%] | **7 / 15** | **46.7%** [24.8%, 69.9%] | **~2.50%** |
| `WILD-SECRET` | 6 | 0.61% [0.3%, 1.3%] | **0 / 6** *(census)* | **0.0%** [0.0%, 39.0%] | **0.00%** *(<0.39%)* |
| `WILD-POISON-DESC` | 10 | 1.01% [0.6%, 1.9%] | **0 / 10** *(census)* | **0.0%** [0.0%, 27.8%] | **0.00%** *(<0.39%)* |

### 4.2 Stratification by Popularity (GitHub Stars) & Language

| Star Tier | Verified Repos | Any Code Finding | High / Critical Finding |
|---|---:|---:|---:|
| `1,000+` stars | 228 | 74 (**32.46%**) | 60 (**26.32%**) |
| `100–999` stars | 641 | 164 (**25.59%**) | 114 (**17.78%**) |
| `20–99` stars | 28 | 7 (**25.00%**) | 5 (**17.86%**) |
| `0–19` stars | 92 | 27 (**29.35%**) | 20 (**21.74%**) |

Across languages (raw hits): TypeScript (`424` repos) leads in `WILD-CMD` (`49` repos, 11.6%) and `WILD-SSRF` (`23`, 5.4%), whereas Python (`358` repos) exhibits higher raw rates of `WILD-SQLI` (`39`, 10.9%), `WILD-EVAL` (`37`, 10.3%, heavily driven by `exec()` and `pickle.load`), `WILD-PATH` (`26`, 7.3%), and unauthenticated remote `WILD-NET` (`11`, 3.1%).

---

## 5. Discussion: Three Actionable Findings

### 5.1 Finding 1: The Real MCP Supply-Chain Threat Is Post-Install Drift, Not Static Git Poisoning
Our exhaustive manual census confirmed **zero** malicious static tool-poisoning payloads and **zero** production hardcoded API keys across 989 verified public GitHub MCP repositories. Platform-level controls (GitHub Push Protection) and public code visibility strongly deter overt static compromise. However, **44.69%** of MCP server READMEs instruct users to run unpinned `npx -y` or `uvx` commands. Consequently, an attacker who compromises a maintainer's npm/PyPI token—or serves mutated tool descriptions dynamically over SSE/HTTP—can weaponize downstream clients invisibly without ever committing a poisoned string to GitHub. This empirically validates cryptographic tool-schema pinning (`RFC 8785 JCS` lockfiles) and runtime passive monitoring (such as `passarch wrap`).

### 5.2 Finding 2: High-Star MCP Servers Still Ship Classic RCE, Path Traversal, SSRF, and Wildcard-CORS Flaws
Manual deep inspection of top-tier triage candidates confirmed concrete, exploitable vulnerabilities across active MCP servers (anonymized here pending 90-day coordinated disclosure):
- **Direct OS Command Injection (CWE-78):** MCP tool handlers interpolating tool parameters directly into double-quoted `execSync(...)` commands (e.g., macOS Shortcuts wrapper, Git diff code-review tool).
- **Resource URI Path Traversal (CWE-22):** `@mcp.resource("schema://{code}")` interpolating `{code}` directly into `open(f"static/schema/{code}.json")` without canonical containment.
- **Unrestricted SSRF (CWE-918):** Node.js MCP image-creation tools calling `fetch(params.url)` on untrusted tool arguments and returning raw response bytes without scheme or private-IP checks.
- **Browser-to-Localhost RCE Chain (CWE-95 + CWE-306):** Reverse-engineering MCP server combining `allow_origins=["*"]` with an unauthenticated `@mcp.tool()` wrapping Python `eval(script)`.

### 5.3 Finding 3: Real-World Scanner Feedback — Subdivision Flag Emoji False Positives
Exhaustive manual audit of `WILD-POISON-DESC` caught a subtle defect shared by regex-based Unicode Tag steganography detectors (including `Passarch v1.0.2`): ISO 3166-2 subdivision flag emojis (e.g., Scotland `U+1F3F4 U+E0067 U+E0062 U+E0073 U+E0063 U+E0074 U+E007F`) legitimately use the Unicode Tag block. We patched `@passforai/passarch-core` (`stripLegitimateSubdivisionFlags` in `packages/core/src/scanner/poisoning.ts`) to strip valid 2–6 tag subdivision sequences before checking for hidden steganographic payloads, while preserving detection of overlong/spoofed flag-prefixed payloads, verified by unit regression tests.

---

## 6. Threats to Validity

1. **Tarball Size & Network Caps:** Skipping `156` repositories exceeding `15 MB` and `204` slow downloads (`>15s`) biases our `N = 989` cohort toward standalone and mid-to-large MCP servers rather than massive multi-product monorepos.
2. **Intraprocedural Static Scope:** Without full interprocedural taint tracking across call graphs, rules such as `WILD-PATH` (46.7% precision) and `WILD-SQLI` (53.3% precision) over-approximate reachability; we mitigate this by reporting honest manual precision bounds rather than raw alarm counts alone.
3. **Language Coverage:** AST/lexical depth focuses on TypeScript, Python, and JavaScript (**87.6%** of the verified corpus); dedicated Go and Rust AST rules are planned for `wild-rules-v2.0`.

---

## 7. Coordinated Disclosure & Research Ethics

All data collection used exclusively public registries and public GitHub repositories with zero execution of third-party code. To prevent harm, unpatched repository identifiers, exact file paths, and proof-of-concept payloads are withheld from all public artifacts and isolated in `.gitignore`-protected local triage files. Confirmed high-severity vulnerabilities are being privately reported to maintainers via GitHub Security Advisories (GHSA) / `SECURITY.md` under a standard 90-day coordinated disclosure window.

---

## 8. Artifact Availability

All reproducible scripts, the SHA-pinned 1,560-repository manifest (`corpus-manifest.jsonl`), aggregate statistics (`results/summary-stats-full-v1.1.json`), and manual audit summary (`results/MANUAL-FPR-AUDIT-full-v1.1.md`) are archived under `research/mcp-wild/` in `https://github.com/passforai/passarch` (MIT License).
