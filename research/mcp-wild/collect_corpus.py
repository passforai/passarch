#!/usr/bin/env python3
"""
Passarch-Wild Corpus Collector (v1.0)
Collects N >= 1,000 unique, public, non-fork, code-bearing MCP server repositories
from Official MCP Registry, GitHub Search API (multi-slice), and npm Registry,
then locks exact 40-char HEAD commit SHAs via batched GitHub GraphQL queries.

Zero untrusted code execution. Outputs reproducible corpus-manifest.jsonl.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = OUT_DIR / "corpus-manifest.jsonl"
STATS_PATH = OUT_DIR / "corpus-collection-stats.json"

ALLOWED_LANGUAGES = {"TypeScript", "JavaScript", "Python", "Go", "Rust"}

# Exclude pure lists, docs, specs, bare SDKs, clients, and templates
EXCLUDE_NAME_PATTERNS = re.compile(
    r"(^awesome[-_]|[-_]awesome$|^list[-_]of|curated|specification|modelcontextprotocol/specification"
    r"|/docs$|/website$|/examples$|[-_]docs$|[-_]guide$|[-_]tutorial$|[-_]cheatsheet$"
    r"|[-_]boilerplate$|[-_]template$|[-_]starter$|[-_]client$|^mcp[-_]client|^mcp[-_]sdk$)",
    re.IGNORECASE,
)

EXCLUDE_DESC_PATTERNS = re.compile(
    r"(curated list of|awesome list|collection of mcp|directory of mcp|index of mcp|list of model context protocol)",
    re.IGNORECASE,
)

GITHUB_REPO_RE = re.compile(
    r"(?:https?://|git\+https?://|git@)github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:[/?#].*)?$"
)


def get_gh_token() -> str:
    res = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=True)
    tok = res.stdout.strip()
    if not tok:
        raise RuntimeError("Empty GitHub token from `gh auth token`")
    return tok


def http_json(url: str, headers: dict[str, str] | None = None, data: bytes | None = None, timeout: int = 25) -> dict:
    req_headers = {"User-Agent": "PassForAI-Passarch-Wild/1.0 (+https://passforai.org/research/)"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, data=data)
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")[:300]
            if e.code in (403, 429):
                reset = e.headers.get("X-RateLimit-Reset")
                wait = 5 * (attempt + 1)
                if reset and reset.isdigit():
                    wait = max(2, min(65, int(reset) - int(time.time()) + 2))
                print(f"  [rate-limit {e.code}] sleeping {wait}s for {url[:80]}...", flush=True)
                time.sleep(wait)
                continue
            if e.code >= 500 and attempt < 3:
                time.sleep(3 * (attempt + 1))
                continue
            raise RuntimeError(f"HTTP {e.code} for {url}: {body}") from e
        except Exception:
            if attempt < 3:
                time.sleep(2 * (attempt + 1))
                continue
            raise
    raise RuntimeError(f"Failed after retries: {url}")


def normalize_github_url(url: str | None) -> str | None:
    if not url or not isinstance(url, str):
        return None
    m = GITHUB_REPO_RE.search(url.strip())
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    if repo.endswith(".git"):
        repo = repo[:-4]
    return f"{owner}/{repo}".lower()


def collect_official_mcp_registry() -> set[str]:
    """Pull canonical GitHub repos from Official MCP Registry."""
    repos: set[str] = set()
    cursor = None
    endpoints = [
        "https://registry.modelcontextprotocol.io/v0.1/servers",
        "https://registry.modelcontextprotocol.io/v0/servers",
    ]
    working_base = None
    for ep in endpoints:
        try:
            d = http_json(f"{ep}?limit=100", timeout=20)
            if isinstance(d, dict) and ("servers" in d or "items" in d):
                working_base = ep
                break
        except Exception as e:
            print(f"[registry] probe {ep} failed: {e}", flush=True)

    if not working_base:
        print("[registry] No working endpoint found, continuing with GitHub + npm.", flush=True)
        return repos

    print(f"[registry] Using {working_base}", flush=True)
    pages = 0
    while pages < 30:
        url = f"{working_base}?limit=100"
        if cursor:
            url += f"&cursor={urllib.parse.quote(cursor)}"
        try:
            data = http_json(url, timeout=20)
        except Exception as e:
            print(f"[registry] page {pages} error: {e}", flush=True)
            break
        servers = data.get("servers") or data.get("items") or []
        if not servers:
            break
        for entry in servers:
            srv = entry.get("server", entry) if isinstance(entry, dict) else {}
            repo_obj = srv.get("repository") or {}
            cand = normalize_github_url(repo_obj.get("url") if isinstance(repo_obj, dict) else str(repo_obj))
            if cand:
                repos.add(cand)
        meta = data.get("metadata") or {}
        cursor = meta.get("nextCursor") or meta.get("next_cursor") or data.get("next_cursor")
        pages += 1
        if not cursor:
            break
        time.sleep(0.2)
    print(f"[registry] Collected {len(repos)} unique GitHub repos across {pages} pages.", flush=True)
    return repos


def collect_npm_mcp_repos() -> set[str]:
    """Pull GitHub repos from npm search for mcp-server packages."""
    repos: set[str] = set()
    for q in ["mcp-server", "model-context-protocol"]:
        for offset in (0, 250):
            url = f"https://registry.npmjs.org/-/v1/search?text={urllib.parse.quote(q)}&size=250&from={offset}"
            try:
                data = http_json(url, timeout=20)
            except Exception as e:
                print(f"[npm] query={q} offset={offset} err: {e}", flush=True)
                break
            objs = data.get("objects") or []
            if not objs:
                break
            for obj in objs:
                pkg = obj.get("package") or {}
                links = pkg.get("links") or {}
                cand = normalize_github_url(links.get("repository") or links.get("homepage"))
                if cand:
                    repos.add(cand)
            if len(objs) < 250:
                break
            time.sleep(0.25)
    print(f"[npm] Collected {len(repos)} unique GitHub repos.", flush=True)
    return repos


def collect_github_search(token: str) -> dict[str, dict]:
    """Multi-slice GitHub Search API queries to cleanly harvest >1,200 real MCP server repos."""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    queries = [
        # High-signal topic slices
        ("topic:mcp-server fork:false archived:false stars:>=100", 5),
        ("topic:mcp-server fork:false archived:false stars:30..99", 5),
        ("topic:mcp-server fork:false archived:false stars:15..29", 4),
        ("topic:mcp-server fork:false archived:false stars:8..14", 4),
        ("topic:mcp-server fork:false archived:false stars:5..7", 3),
        # Language-partitioned mcp-server name/description slices
        ('"mcp-server" in:name,description language:TypeScript fork:false archived:false stars:>=20', 4),
        ('"mcp-server" in:name,description language:Python fork:false archived:false stars:>=20', 4),
        ('"mcp-server" in:name,description language:Go fork:false archived:false stars:>=10', 2),
        ('"mcp-server" in:name,description language:Rust fork:false archived:false stars:>=10', 2),
        ('"mcp-server" in:name,description language:JavaScript fork:false archived:false stars:>=15', 3),
        # Broader MCP protocol topic with server keyword
        ("topic:model-context-protocol server in:name,description fork:false archived:false stars:>=20", 4),
        ("fastmcp in:name,description language:Python fork:false archived:false stars:>=15", 2),
    ]

    found: dict[str, dict] = {}
    for q, max_pages in queries:
        for page in range(1, max_pages + 1):
            url = (
                "https://api.github.com/search/repositories"
                f"?q={urllib.parse.quote(q)}&sort=stars&order=desc&per_page=100&page={page}"
            )
            try:
                data = http_json(url, headers=headers, timeout=25)
            except Exception as e:
                print(f"[gh-search] err q={q[:45]} p={page}: {e}", flush=True)
                break
            items = data.get("items") or []
            if not items:
                break
            for it in items:
                full = (it.get("full_name") or "").lower()
                if not full:
                    continue
                if full not in found:
                    found[full] = {
                        "repo": it["full_name"],
                        "repo_lower": full,
                        "html_url": it.get("html_url"),
                        "description": (it.get("description") or "").strip(),
                        "stars": int(it.get("stargazers_count") or 0),
                        "forks": int(it.get("forks_count") or 0),
                        "language": it.get("language"),
                        "size_kb": int(it.get("size") or 0),
                        "fork": bool(it.get("fork")),
                        "archived": bool(it.get("archived")),
                        "default_branch": it.get("default_branch") or "main",
                        "license": (it.get("license") or {}).get("spdx_id") if it.get("license") else None,
                        "pushed_at": it.get("pushed_at"),
                        "created_at": it.get("created_at"),
                        "topics": it.get("topics") or [],
                        "sources": {"github_search"},
                    }
                else:
                    found[full]["sources"].add("github_search")
            if len(items) < 100:
                break
            time.sleep(2.2)  # Stay cleanly below 30 search req/min
        print(f"[gh-search] After '{q[:48]}...' -> cumulative {len(found)} unique repos", flush=True)
    return found


def filter_candidate(rec: dict) -> tuple[bool, str]:
    if rec.get("fork"):
        return False, "fork"
    if rec.get("archived"):
        return False, "archived"
    if rec.get("language") not in ALLOWED_LANGUAGES:
        return False, f"lang:{rec.get('language')}"
    if (rec.get("size_kb") or 0) <= 10:
        return False, "tiny_size"
    repo_l = rec["repo_lower"]
    if EXCLUDE_NAME_PATTERNS.search(repo_l):
        return False, "excluded_name"
    desc = rec.get("description") or ""
    if EXCLUDE_DESC_PATTERNS.search(desc):
        return False, "excluded_desc"
    return True, "ok"


def batch_enrich_and_lock_shas(
    token: str,
    records: dict[str, dict],
    extra_repos: dict[str, set[str]],
    target_cap: int = 1350,
) -> list[dict]:
    """
    Use GitHub GraphQL API to:
    1) Enrich extra repos from Official MCP Registry / npm not already in GitHub Search results.
    2) Lock exact 40-char HEAD commit SHA (`defaultBranchRef.target.oid`) for every candidate repo.
    """
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    # Merge source tags into existing records
    missing_extra: list[str] = []
    for slug, srcs in extra_repos.items():
        if slug in records:
            records[slug]["sources"].update(srcs)
        else:
            missing_extra.append(slug)

    # First filter existing github_search records
    kept: dict[str, dict] = {}
    drop_reasons: dict[str, int] = {}
    for slug, rec in records.items():
        ok, reason = filter_candidate(rec)
        if ok:
            kept[slug] = rec
        else:
            drop_reasons[reason] = drop_reasons.get(reason, 0) + 1

    # Priority list for GraphQL lookup: all missing official registry/npm repos (up to 400) + all kept repos (sorted by stars desc, capped at target_cap)
    priority_missing = [s for s in missing_extra if not EXCLUDE_NAME_PATTERNS.search(s)][:400]
    sorted_kept = sorted(kept.keys(), key=lambda s: kept[s]["stars"], reverse=True)[:target_cap]
    all_to_query = list(dict.fromkeys(priority_missing + sorted_kept))
    print(f"[graphql] Querying {len(all_to_query)} repos in batches of 40 for metadata + HEAD SHA...", flush=True)

    locked: list[dict] = []
    batch_size = 40
    for idx in range(0, len(all_to_query), batch_size):
        batch = all_to_query[idx : idx + batch_size]
        fragments = []
        alias_map = {}
        for j, slug in enumerate(batch):
            if "/" not in slug:
                continue
            owner, name = slug.split("/", 1)
            owner_q = json.dumps(owner)
            name_q = json.dumps(name)
            alias = f"r{j}"
            alias_map[alias] = slug
            fragments.append(
                f'{alias}: repository(owner: {owner_q}, name: {name_q}) {{ '
                "nameWithOwner url description stargazerCount forkCount isFork isArchived isPrivate "
                "diskUsage pushedAt createdAt "
                "primaryLanguage { name } "
                "licenseInfo { spdxId } "
                "defaultBranchRef { name target { oid } } "
                "}"
            )
        query = "query { " + " ".join(fragments) + " }"
        payload = json.dumps({"query": query}).encode("utf-8")
        try:
            resp = http_json("https://api.github.com/graphql", headers=headers, data=payload, timeout=30)
        except Exception as e:
            print(f"[graphql] batch {idx} failed: {e}", flush=True)
            time.sleep(3)
            continue

        data = resp.get("data") or {}
        for alias, slug in alias_map.items():
            node = data.get(alias)
            if not node or node.get("isPrivate"):
                continue
            dbr = node.get("defaultBranchRef") or {}
            oid = (dbr.get("target") or {}).get("oid")
            if not oid or len(oid) != 40:
                continue
            rec = {
                "repo": node["nameWithOwner"],
                "repo_lower": node["nameWithOwner"].lower(),
                "html_url": node["url"],
                "description": (node.get("description") or "").strip(),
                "stars": int(node.get("stargazerCount") or 0),
                "forks": int(node.get("forkCount") or 0),
                "language": (node.get("primaryLanguage") or {}).get("name"),
                "size_kb": int(node.get("diskUsage") or 0),
                "fork": bool(node.get("isFork")),
                "archived": bool(node.get("isArchived")),
                "default_branch": dbr.get("name") or "main",
                "commit_sha": oid,
                "license": (node.get("licenseInfo") or {}).get("spdxId"),
                "pushed_at": node.get("pushed_at") or node.get("pushedAt"),
                "created_at": node.get("created_at") or node.get("createdAt"),
                "sources": sorted(
                    (records.get(slug, {}).get("sources") or set())
                    | (extra_repos.get(slug) or set())
                ),
            }
            ok, reason = filter_candidate(rec)
            if ok:
                locked.append(rec)
            else:
                drop_reasons[reason] = drop_reasons.get(reason, 0) + 1
        time.sleep(0.35)

    # Deduplicate by canonical repo_lower (in case of GitHub renames/redirects)
    dedup: dict[str, dict] = {}
    for rec in locked:
        k = rec["repo_lower"]
        if k not in dedup:
            dedup[k] = rec
        else:
            dedup[k]["sources"] = sorted(set(dedup[k]["sources"]) | set(rec["sources"]))

    final_list = sorted(dedup.values(), key=lambda x: (-x["stars"], x["repo_lower"]))
    print(f"[graphql] Final locked & filtered corpus size: {len(final_list)} (drop reasons: {drop_reasons})", flush=True)
    return final_list


def main() -> int:
    t0 = time.time()
    collected_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    token = get_gh_token()

    reg_repos = collect_official_mcp_registry()
    npm_repos = collect_npm_mcp_repos()
    gh_records = collect_github_search(token)

    extra_sources: dict[str, set[str]] = {}
    for s in reg_repos:
        extra_sources.setdefault(s, set()).add("official_mcp_registry")
    for s in npm_repos:
        extra_sources.setdefault(s, set()).add("npm_registry")

    corpus = batch_enrich_and_lock_shas(token, gh_records, extra_sources, target_cap=1350)

    # Write JSONL manifest
    with MANIFEST_PATH.open("w", encoding="utf-8") as f:
        for rec in corpus:
            out = dict(rec)
            out.pop("repo_lower", None)
            out["collected_at_utc"] = collected_at
            f.write(json.dumps(out, ensure_ascii=False) + "\n")

    # Summary stats
    by_lang: dict[str, int] = {}
    by_source: dict[str, int] = {}
    star_tiers = {"1000+": 0, "100-999": 0, "20-99": 0, "0-19": 0}
    for rec in corpus:
        lang = rec["language"] or "Unknown"
        by_lang[lang] = by_lang.get(lang, 0) + 1
        for src in rec["sources"]:
            by_source[src] = by_source.get(src, 0) + 1
        st = rec["stars"]
        if st >= 1000:
            star_tiers["1000+"] += 1
        elif st >= 100:
            star_tiers["100-999"] += 1
        elif st >= 20:
            star_tiers["20-99"] += 1
        else:
            star_tiers["0-19"] += 1

    stats = {
        "collected_at_utc": collected_at,
        "elapsed_sec": round(time.time() - t0, 1),
        "total_locked_repos": len(corpus),
        "raw_official_registry_repos": len(reg_repos),
        "raw_npm_repos": len(npm_repos),
        "raw_github_search_repos": len(gh_records),
        "by_language": by_lang,
        "by_source": by_source,
        "by_star_tier": star_tiers,
        "top_10_by_stars": [{"repo": r["repo"], "stars": r["stars"], "language": r["language"], "sha": r["commit_sha"][:10]} for r in corpus[:10]],
    }
    STATS_PATH.write_text(json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(stats, indent=2, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
