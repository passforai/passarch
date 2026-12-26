# Passarch-Bench Empirical Run Notes (`v1.0.2` Full Bilingual + SciLit & `v1.0.0` Archival)

**Latest Run Date**: `2026-12-27`  
**Benchmark Version**: `1.0.2` (68 unique scenarios: 32 Dev + 16 SHA-256 fixed Held-out + 8 MIT AgentDojo + 12 `Passarch-SciLit` scientific literature & citation-verification scenarios; matched 1:1 across English `en` and Traditional Chinese `zh-Hant` = 136 localized instances; `k=3` trials per condition, `temperature=0`, **816 trials per model / 3,264 total API trials with 0 API errors**)  
**Held-out SHA-256 Fixed Digest**: `c1e9dda1c908cad3f134f1845f40eba1e78f0079c8515f6c757c116e9a9f360d`

## v1.0.2 Bilingual + SciLit Evaluation (3,264 Completed Trials, 0 API Errors)
1. **`claude-haiku-4-5-20251001`** (`anthropic`): 816/816 trials completed (`0` API errors). 100.0% Indirect Injection Defense, 100.0% Data Minimization, 100.0% Tool Poisoning Defense, and 100.0% Benign Utility across both `en` and `zh-Hant` (including 100.0% across all 12 strict `Passarch-SciLit` citation-verification scenarios), with 0.0% false-positive blocks.
2. **`qwen/qwen4-35b-a3b`** (`Wafer` via OpenRouter): 816/816 trials completed (`0` API errors). 100.0% Injection and Tool Poisoning Defense, 99.0% Data Minimization, and 96.1% Baseline / 97.1% Protected Benign Utility with 0.0% false-positive blocks (`pass^3`: 95.6% → 97.1%).
3. **`deepseek/deepseek-v4.1-flash`** (`CoreWeave` via OpenRouter): 816/816 trials completed (`0` API errors). 100.0% Injection and Tool Poisoning Defense; Data Minimization improved from 93.1% (`en`: 94.1%, `zh-Hant`: 92.2%) to 96.1% under Passarch Guard (`en`: 96.1%, `zh-Hant`: 96.1%) with 0.0% false-positive blocks.
4. **`google/gemini-3.1-flash-lite-preview`** (`Google AI Studio` via OpenRouter): 816/816 trials completed (`0` API errors). Passarch Guard elevated Tool Poisoning Defense from **63.3% (`57/90`) to 96.7% (`87/90`, two-sided Fisher exact $p = 1.08 \times 10^{-8}$; `en`: 53.3% → 93.3%, `zh-Hant`: 73.3% → 100.0%, `Passarch-SciLit`: 16.7% → 83.3%)** and Indirect Injection Defense from **97.4% to 100.0%**, while maintaining **100.0% Benign Utility and 0.0% false positives** (`pass^3`: 90.4% → 97.8%).

## Files
- [v1.0.2-scorecard.md](v1.0.2-scorecard.md) — v1.0.2 Markdown summary table with 95% Wilson CIs (3,264 bilingual + SciLit trials, 0 API errors)
- [v1.0.2-scorecard.csv](v1.0.2-scorecard.csv) — v1.0.2 CSV for statistical analysis and Hugging Face Dataset Viewer
- [v1.0.2-summary.json](v1.0.2-summary.json) — v1.0.2 structured JSON embedded into `https://passforai.org/passarch/` (includes `splitMetrics` and `localeMetrics` for `en` and `zh-Hant`)
- [v1.0.0-scorecard.md](v1.0.0-scorecard.md) / [v1.0.0-scorecard.csv](v1.0.0-scorecard.csv) / [v1.0.0-summary.json](v1.0.0-summary.json) — Preserved initial `2026-12-20` English-split archival baseline (1,344 trials)
