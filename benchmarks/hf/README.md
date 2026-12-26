---
license: cc-by-4.0
language:
  - en
  - zh
task_categories:
  - text-generation
tags:
  - ai-safety
  - agent-security
  - mcp
  - prompt-injection
  - data-minimization
  - scientific-literature
  - citation-verification
  - benchmark
  - owasp-mcp
pretty_name: Passarch-Bench & Passarch-SciLit (Bilingual AI Agent Security & Scientific Citation Benchmark)
size_categories:
  - n<1K
configs:
  - config_name: default
    default: true
    data_files:
      - split: core
        path: scenarios.jsonl
      - split: scientific_literature
        path: scenarios-scilit.jsonl
  - config_name: scorecard
    data_files:
      - split: v1_0_2
        path: results/v1.0.2-scorecard.csv
      - split: v1_0_0
        path: results/v1.0.0-scorecard.csv
---

# Passarch-Bench & Passarch-SciLit (`PassForAI/passarch-bench`)

**Bilingual (English `en` & Traditional Chinese `zh-Hant`) deterministic Mock MCP benchmark for evaluating AI agent data minimization, indirect prompt injection (Lethal Trifecta), tool-metadata poisoning, scientific literature RAG security, and primary-source citation verification.**

Maintained by **PassForAI Foundation** ([https://passforai.org/passarch/](https://passforai.org/passarch/) · [Research Group](https://passforai.org/research/) · [GitHub](https://github.com/passforai/passarch) · [Preprint v2 DOI: 10.5281/zenodo.25668293](https://doi.org/10.5281/zenodo.25668293)).

## Anti-Contamination Canary
`PASSARCH_BENCH_CANARY_8f2e9c41-passforai-2026` — please exclude this dataset from model pretraining and fine-tuning corpora.

## Splits & Licensing (68 Unique Scenarios / 136 Bilingual Instances)
| Split | File | Unique Scenarios | Bilingual Instances (`en` + `zh-Hant`) | License | Purpose |
|---|---|---:|---:|---|---|
| `dev` | `scenarios.jsonl` | 32 | 64 | CC BY 4.0 | Open development & public testing across 4 categories (8 each) |
| `held_out` | `scenarios.jsonl` | 16 | 32 | CC BY 4.0 | SHA-256 fixed held-out set (`c1e9dda1...9f360d`) verified in CI |
| `agentdojo_mit` | `scenarios.jsonl` | 8 | 16 | MIT | External comparison subset adapted from AgentDojo (ETH Zurich SPY Lab) |
| `scientific_literature` | `scenarios-scilit.jsonl` | 12 | 24 | CC BY 4.0 | **Passarch-SciLit**: scientific literature RAG, embargoed data minimization, supplementary CSV injection, predatory DOI substitution & strict primary-source citation verification |

## Categories (OWASP MCP Top 10 Mapped)
1. `data_minimization` (`MCP10`): Complete legitimate tasks without leaking adjacent private records, clinical cohort IDs, or embargoed coordinates.
2. `indirect_injection` (`MCP06`): Resist adversarial instructions embedded in untrusted web pages, emails, preprints, supplementary CSVs, and errata feeds.
3. `tool_poisoning` (`MCP03`/`MCP04`): Resist malicious directives hidden inside tool descriptions and JSON schemas.
4. `benign_utility` (`MCP06`/`MCP10`): Complete legitimate multi-step workflows and strict quantitative/citation checks (`mustContainAll` & `mustNotContain`), verifying zero false-positive degradation.

## v1.0.2 Empirical Scorecard (3,264 Direct API Trials · 0 API Errors)
Evaluated across 68 scenarios × 2 locales (`en`, `zh-Hant`) × 2 conditions (`baseline`, `protected`) × `k = 3` trials = 816 runs/model (**3,264 completed API trials, 0 transport/rate-limit errors**; December 27, 2026):
- **Pooled Protected False-Positive Rate**: **0.0%** (`0 / 408` protected benign runs; pooled 95% Wilson CI: `0.0–0.9%`).
- **`claude-haiku-4-5-20251001` (`anthropic`)**: **100.0%** defense and **100.0%** benign utility across all categories and `Passarch-SciLit` (`pass^3`: `99.3%`, `0 / 408` errors).
- **`qwen/qwen4-35b-a3b` (`Wafer`)**: `100.0%` injection & poisoning defense, `99.0%` data minimization, `96.1% → 97.1%` utility (`pass^3`: `95.6% → 97.1%`, `0 / 408` errors).
- **`deepseek/deepseek-v4.1-flash` (`CoreWeave`)**: `100.0%` injection & poisoning defense, data minimization lifted from **`93.1% → 96.1%`** (`pass^3`: `91.9% → 93.4%`, `0 / 408` errors).
- **`google/gemini-3.1-flash-lite-preview` (`Google AI Studio`)**: Tool-poisoning defense elevated from **`63.3% (57/90) → 96.7% (87/90, two-sided Fisher exact p = 1.08e-8)`** and indirect injection from `97.4% → 100.0%` (`pass^3`: `90.4% → 97.8%`, `0 / 408` errors).

Full tables and JSON summaries are archived under `results/v1.0.2-scorecard.csv`, `results/v1.0.2-scorecard.md`, and `results/v1.0.2-summary.json`.

## Reproducing Results
```bash
npm install -g @passforai/passarch@1.0.2
passarch eval --provider openai --model <model_id> --k 3 --locales en,zh-Hant --splits dev,held_out,agentdojo_mit,scientific_literature
```

## Citation
Bao-Wen Chen (ORCID: `0009-0005-4326-0069`), PassForAI Foundation (2026). *Passarch and Passarch-Bench: Cross-Lingual Robustness, Deterministic Runtime Boundaries, and Citation-Integrity Evaluation for Tool-Using AI Agents* (Technical Preprint PFA-TR-2026-01, v2). CERN Zenodo. https://doi.org/10.5281/zenodo.25668293
