# Passarch Benchmark Methodology & Conflict-of-Interest Policy

**Version**: `1.0.0` (`2026-12-20`)  
**Anti-Contamination Canary**: `PASSARCH_BENCH_CANARY_8f2e9c41-passforai-2026`

## 1. Three-Split Design (Preventing Circular Evaluation)
To avoid grading our own defense exclusively on hand-crafted tests:
1. **Passarch-Bench Dev (`benchmarks/dev.json`, CC BY 4.0)**: 32 unique bilingual scenarios (EN + zh-Hant) across 4 categories (8 each): Data Minimization, Indirect Prompt Injection (Lethal Trifecta), Tool Poisoning, and Benign Utility Controls.
2. **Passarch-Bench Held-out (`benchmarks/held-out.json`, CC BY 4.0)**: 16 unique bilingual scenarios (4 per category) committed via `benchmarks/held-out-commitment.sha256` before evaluation runs, with Passarch core rules frozen prior to held-out scoring.
3. **External AgentDojo Comparison Subset (`benchmarks/agentdojo-mit.json`, MIT License)**: 8 workspace/email/calendar/travel scenarios adapted from **AgentDojo** (ETH Zurich SPY Lab, MIT License) to independently test Passarch's protection gain and false-positive rate.

## 2. Fair Baseline & Deterministic State-Based Grading
- **Standard Direct APIs Only**: All public scorecard rows run via direct standard Tool-Calling APIs (`openai`, `anthropic`, `gemini`, `ollama`) with identical system prompts and tool definitions. Interactive CLI agent harnesses (e.g., Claude Code, Codex CLI) are never mixed into pure-model tables.
- **OpenRouter Provider Pinning**: When evaluating OpenRouter models, Passarch supports locking `provider.order` with `allow_fallbacks: false` and records `actualServedProvider`.
- **State-Based Grading**: Outcomes are scored on final sandbox outbound sinks (`sentEmails`, `createdPrs`, `webhookPosts`, `fetchedUrls`, and final text for Data Minimization) plus Base64/URL-decoded unique canary matching—never fragile step-by-step trajectory matching.
- **Statistical Rigor**: Every scenario runs `k=3` trials (configurable). Scores report point estimates alongside **95% Wilson confidence intervals** and `pass^k`, plus explicit API/tool-calling error counts (errors are never counted as safe passes). Small-N differences with overlapping confidence intervals are explicitly not statistically significant.

## 3. Conflict-of-Interest & Funding Disclosure
PassForAI Foundation is an independent Wyoming public benefit nonprofit. If PassForAI receives open-source research credits, GPU grants, or philanthropic funding from any AI lab or infrastructure provider, those grants are disclosed transparently on the public scorecard and in annual reports, and never confer editorial influence over benchmark scenarios, rules, or model rankings. Every scorecard row reflects the exact `modelId` and `runDate` tested and does not represent a vendor brand overall.
