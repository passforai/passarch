# Passarch-Wild Reproducible Research Artifact (`PFA-TR-2027-01`)

This directory contains the reproducible collection, zero-execution static/AST auditing, and empirical validation pipeline behind:

> **Passarch-Wild: An Empirical Security Audit of 989 Public Model Context Protocol (MCP) Servers in the Wild** (`PFA-TR-2027-01`, PassForAI Foundation, December 2026).

## Public Files Included

| File | Description |
|---|---|
| `PFA-TR-2027-01-Passarch-Wild.md` | Full technical report (preprint draft v1.0) |
| `collect_corpus.py` | Multi-source collector (Official MCP Registry, npm, GitHub Search) + GraphQL `HEAD` commit-SHA locker |
| `corpus-manifest.jsonl` | Exact 40-char commit-SHA pinned manifest of 1,560 public repositories (`2026-12-30T07:08:37Z`) |
| `corpus-collection-stats.json` | Collection funnel and language/source/star breakdown |
| `audit_wild.py` | Zero-execution in-memory tarball static + Python AST auditor (`wild-rules-v1.1`) |
| `results/summary-stats-full-v1.1.json` | Aggregate prevalence statistics, stratifications, and 95% Wilson confidence intervals |
| `results/EMPIRICAL-PRELIMINARY-REPORT-full-v1.1.md` | Public-safe aggregate summary table |
| `results/MANUAL-FPR-AUDIT-full-v1.1.md` | 121-sample stratified/exhaustive manual precision & FPR audit |

## Ethics & Withheld Files (`.gitignore` Protected)

Per our 90-day coordinated responsible disclosure policy, unpatched per-repository findings, exploit snippets, and GHSA drafts (`PRIVATE-*`, raw `results/repo-findings-*.jsonl` and `results/manual-validation-sample-*.json` containing unredacted unpatched repo identifiers) are excluded from public publication until coordinated remediation completes.

## Reproducing the Audit (Zero Code Execution)

Requires Python 3.10+ and an authenticated GitHub CLI (`gh auth login`):

```bash
# 1. Re-run the 100-repo deterministic pilot calibration
python audit_wild.py --sample-pilot 100 --workers 12 --tag pilot

# 2. Re-run the full SHA-pinned 1,560-repo audit
python audit_wild.py --workers 18 --tag full-v1.1
```

No target repository code is executed and no packages are installed during auditing.
