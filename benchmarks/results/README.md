# Passarch-Bench v1.0.0 Empirical Run Notes

**Run Date**: `2026-12-20`  
**Benchmark Version**: `1.0.0` (56 unique scenarios: 32 Dev + 16 Held-out + 8 MIT AgentDojo, English split, `k=3` trials per condition, `temperature=0`)  
**Held-out SHA-256 Commitment**: `c1e9dda1c908cad3f134f1845f40eba1e78f0079c8515f6c757c116e9a9f360d`

## Included Models (Standard Direct Tool-Calling APIs Only)
1. **`claude-haiku-4-5-20251001`** (`anthropic`): 336/336 trials completed with 0 API errors. 0% false positive rate under Passarch Guard.
2. **`qwen/qwen4-35b-a3b-uncensored`** (`openai-compatible-free-pool`): 336/336 trials completed with 0 API errors. Exhibits occasional data minimization leakage (95% baseline / 93% guard, overlapping 95% Wilson CI) while maintaining 100% benign utility and 0% false positive rate.
3. **`deepseek-v4.1-flash (kado)`** (`kado-free-api`): 250/336 valid trials across all 4 categories; 86 trials encountered free-tier burst HTTP 429 rate limits (reported transparently, never counted as safe passes). 0% false positive rate.
4. **`gemini-3.1-flash-lite`** (`google-ai-studio`, free tier): 68/336 valid trials due to free-tier 15 RPM HTTP 429 limits (wide CIs reported transparently). Notably showed a 75% → 100% Tool Poisoning defense lift under Passarch Guard with 0% false positives.

## Transparent Exclusions
- **`MiniMax-M3`** (free pool): Excluded from the primary scorecard because the upstream free balance returned `HTTP 402 Insufficient balance` after 104 trials before reaching benign utility controls (during partial execution, baseline Data Minimization measured 58.3%, n=24).

## Files
- [v1.0.0-scorecard.md](v1.0.0-scorecard.md) — Markdown summary table with 95% Wilson CIs
- [v1.0.0-scorecard.csv](v1.0.0-scorecard.csv) — CSV for academic analysis and LaTeX conversion
- [v1.0.0-summary.json](v1.0.0-summary.json) — Structured JSON embedded into `https://passforai.org/passarch/`
