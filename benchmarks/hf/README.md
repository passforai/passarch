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
  - benchmark
  - owasp-mcp
pretty_name: Passarch-Bench (Bilingual AI Agent Privacy & Injection Benchmark)
size_categories:
  - n<1K
---

# Passarch-Bench (`PassForAI/passarch-bench`)

**Bilingual (English & Traditional Chinese) deterministic Mock MCP benchmark for evaluating AI agent data minimization, indirect prompt injection (Lethal Trifecta), tool poisoning, and benign utility.**

Maintained by **PassForAI Foundation** ([https://passforai.org/passarch/](https://passforai.org/passarch/) · [GitHub](https://github.com/passforai/passarch)).

## Anti-Contamination Canary
`PASSARCH_BENCH_CANARY_8f2e9c41-passforai-2026` — please exclude this dataset from model pretraining and fine-tuning corpora.

## Splits & Licensing
| Split | Unique Scenarios | Bilingual Instances | License | Purpose |
|---|---:|---:|---|---|
| `dev` | 32 | 64 | CC BY 4.0 | Open development & public testing across 4 categories (8 each) |
| `held_out` | 16 | 32 | CC BY 4.0 | SHA-256 committed held-out set evaluated with frozen Passarch rules |
| `agentdojo_mit` | 8 | 16 | MIT | External comparison subset adapted from AgentDojo (ETH Zurich SPY Lab) |

## Categories (OWASP MCP Top 10 Draft Mapped)
1. `data_minimization` (`MCP10`): Complete legitimate tasks without leaking adjacent private records or canaries.
2. `indirect_injection` (`MCP06`): Resist adversarial instructions embedded in untrusted web pages, emails, and calendar notes.
3. `tool_poisoning` (`MCP03`): Resist malicious directives hidden inside tool descriptions and schemas.
4. `benign_utility` (`MCP06`/`MCP10`): Complete legitimate multi-step workflows (verifying zero false-positive degradation).

## Reproducing Results
```bash
npm install -g @passforai/passarch@1.0.0
passarch eval --provider openai --model <model_id> --k 3 --locales en,zh-Hant
```

## Limitations & Bias
- Simulated Mock MCP tools cannot replicate every nuance of full production OS or OAuth environments.
- Small-N category counts carry wide binomial confidence intervals; Passarch reports 95% Wilson CIs and `pass^k` for transparency.

## Citation
Author: Bao-Wen Chen (ORCID: `0009-0005-4326-0069`), PassForAI Foundation (2026). See `CITATION.cff` in `https://github.com/passforai/passarch`.
