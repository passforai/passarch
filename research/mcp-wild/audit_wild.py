#!/usr/bin/env python3
"""
Passarch-Wild Zero-Execution Static & AST Security Auditor (v1.0)
Fetches pinned commit-SHA tarballs directly from GitHub in memory (no git clone,
no code execution, no package install) and runs anti-false-positive AST/structural
security rules across N >= 1,000 real-world public MCP server repositories.

Outputs:
  results/repo-findings.jsonl          (per-repo detailed findings; SHA-pinned)
  results/summary-stats.json           (aggregate prevalence, stratifications, 95% Wilson CIs)
  results/manual-validation-sample.json (stratified random sample for human FPR audit)
  results/EMPIRICAL-PRELIMINARY-REPORT.md (public-safe aggregate report)
  PRIVATE-DISCLOSURE-TRIAGE.md         (LOCAL ONLY, .gitignored — unpatched high-star candidates)
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import hashlib
import io
import json
import math
import os
import random
import re
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import warnings
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

warnings.filterwarnings("ignore", category=SyntaxWarning)

ROOT_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = ROOT_DIR / "corpus-manifest.jsonl"
RESULTS_DIR = ROOT_DIR / "results"
PRIVATE_TRIAGE_PATH = ROOT_DIR / "PRIVATE-DISCLOSURE-TRIAGE.md"

RULE_VERSION = "wild-rules-v1.1"
MAX_TARBALL_BYTES = 15 * 1024 * 1024  # 15 MB cap per repo (skips giant multi-product monorepos)
MAX_FETCH_SECONDS = 15.0              # Hard wall-clock cap per tarball download
MAX_FILE_BYTES = 250 * 1024           # 250 KB cap per source file
MAX_LINE_LEN = 2000                   # Skip minified/data-blob single lines to prevent regex backtracking

CODE_EXTS = {".ts", ".tsx", ".js", ".mjs", ".cjs", ".py", ".go", ".rs"}
SKIP_DIR_PARTS = {
    "node_modules", "dist", "build", "out", ".next", ".nuxt", "target",
    "vendor", "venv", ".venv", "__pycache__", ".git", ".github", "coverage",
    "test", "tests", "__tests__", "spec", "specs", "fixtures", "mocks",
    "examples", "example", "demo", "demos", "docs", "doc", "benchmarks",
    "scripts", "script", "integration", "e2e",
}
SKIP_FILE_RE = re.compile(
    r"(\.min\.js$|\.bundle\.js$|\.d\.ts$|\.test\.[cm]?[jt]sx?$|\.spec\.[cm]?[jt]sx?$"
    r"|_test\.go$|test_.*\.py$|.*_test\.py$|^setup\.py$|^conftest\.py$)",
    re.I,
)
INTENTIONAL_VULN_LAB_RE = re.compile(
    r"(vulnerable[-_]?mcp|damn[-_]?vulnerable|mcp[-_]?vuln|pentest[-_]?lab|exploit[-_]?lab|dvma)",
    re.I,
)

# --- MCP Server codebase verification patterns ---
MCP_SERVER_SIGNALS_RE = re.compile(
    r"(@modelcontextprotocol/sdk|from\s+mcp\b|import\s+mcp\b|FastMCP|@mcp\.tool|@server\.call_tool"
    r"|CallToolRequestSchema|ListToolsRequestSchema|McpServer\b|mcp-go|modelcontextprotocol/go-sdk"
    r"|rmcp::|#\[tool\b|server\.tool\(|server\.registerTool\(|setRequestHandler\s*\(\s*CallTool)",
    re.MULTILINE,
)

MCP_TOOL_FILE_RE = re.compile(
    r"(@mcp\.tool|@server\.call_tool|server\.tool\s*\(|server\.registerTool\s*\("
    r"|CallToolRequestSchema|setRequestHandler|def\s+call_tool|AddTool\s*\(|#\[tool)",
    re.MULTILINE,
)

# --- Shared defense & auth heuristics ---
PATH_DEFENSE_RE = re.compile(
    r"(startsWith\s*\(|commonpath|is_relative_to|realpath|validatePath|sanitizePath|isPathAllowed"
    r"|allowedDir|allowedRoot|BASE_DIR|ROOT_DIR|path\.relative\s*\(|os\.path\.relpath)",
    re.I,
)
SSRF_DEFENSE_RE = re.compile(
    r"(allowlist|whitelist|ALLOWED_HOSTS|ALLOWED_DOMAINS|is_private|is_loopback|ipaddress\.ip_address"
    r"|169\.254\.169\.254|ssrf|validateUrl|validate_url|check_url|allowed_hosts)",
    re.I,
)
AUTH_SIGNAL_RE = re.compile(
    r"(authorization|bearer|x-api-key|api[_-]?key|oauth|jwt|verifyToken|authenticate"
    r"|authMiddleware|BasicAuth|HTTPBearer|Depends\s*\(\s*verify|require_auth|check_auth)",
    re.I,
)

# --- JS/TS specific patterns (applied to comment-stripped lines; v1.1 calibrated) ---
JS_CHILD_PROC_IMPORT_RE = re.compile(r"(from\s+['\"](?:node:)?child_process['\"]|require\s*\(\s*['\"](?:node:)?child_process['\"]|from\s+['\"]execa['\"])")
# Negative lookbehind (?<![.\w]) prevents matching RegExp.exec() / pattern.exec()! Allow explicit child_process.exec / cp.exec.
JS_EXEC_DYNAMIC_RE = re.compile(
    r"(?:(?<![.\w])|\b(?:child_process|childProcess|cp)\.)(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{[^`]*`|[A-Za-z_$][\w$.]*\s*(?:\+|,|\))|['\"][^'\"]*['\"]\s*\+)"
)
JS_SPAWN_SHELL_TRUE_RE = re.compile(r"(?:(?<![.\w])|\b(?:child_process|childProcess|cp)\.)(?:spawn|spawnSync)\s*\([^)]{0,240}\bshell\s*:\s*true\b")

JS_FS_DYNAMIC_RE = re.compile(
    r"\b(?:fs|fsPromises|promises)\.(?:readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|readdir|readdirSync)\s*\(\s*(?!['\"][^'\"]*['\"]\s*[,)])([A-Za-z_$][\w$.()]*|`[^`]*\$\{)"
)
# Exclude Playwright/Puppeteer .$eval / .$$eval via (?<![.$\w])
JS_EVAL_RE = re.compile(r"(?<![.$\w])(?:eval\s*\(|new\s+Function\s*\(|vm\.runIn(?:New|This)Context\s*\()")
JS_SQLI_RE = re.compile(
    r"\.(?:query|execute|exec|raw|all|get|run)\s*\(\s*(?:`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^`]*`|['\"][^'\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*['\"]\s*\+)",
    re.I,
)
# SSRF: exclude member .fetch() (e.g. Cloudflare Workers serveSSE.fetch), exclude *_BASE_URL / *_ENDPOINT templates
JS_SSRF_RE = re.compile(
    r"(?:(?<![.\w])fetch|\baxios\.(?:get|post|put|delete|request)|\bgot(?:\.(?:get|post))?)\s*\(\s*(?:([A-Za-z_$][\w$.]*)\s*[,)]|`\$\{([A-Za-z_$][\w$.]*))"
)
CONFIG_BASE_URL_VAR_RE = re.compile(r"(base_?url|api_?url|endpoint|server_?url|host_?url|origin|api_?base)", re.I)

# --- Secret & env leakage patterns (Passarch-aligned, v1.1 calibrated) ---
SECRET_PATTERNS = [
    ("openai-key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-api03-[A-Za-z0-9_-]{40,}\b")),
    ("github-pat", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}\b")),
    ("private-key-pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\\r\\nA-Za-z0-9+/=]{40,}")),
]
SECRET_PLACEHOLDER_RE = re.compile(r"(example|dummy|placeholder|your[_-]|xxx+|000000|123456|test[_-]?key|fake|mock|redacted|sample)", re.I)
SECRET_DETECTOR_FILE_RE = re.compile(r"(screen|redact|secret|detect|scan|filter|sanitiz|dlp|audit|guard)", re.I)
# Only flag explicit serialization of entire process.env / os.environ (NOT `env = dict(os.environ)` for subprocess!)
ENV_DUMP_RE = re.compile(r"(JSON\.stringify\s*\(\s*process\.env\b|json\.dumps\s*\(\s*(?:dict\s*\(\s*)?os\.environ\b)")

# --- Remote unauthenticated network binding ---
NET_TRANSPORT_RE = re.compile(
    r"(SSEServerTransport|StreamableHTTPServerTransport|transport\s*=\s*['\"](?:sse|streamable-http)['\"]|app\.listen\s*\(|uvicorn\.run\s*\(|http\.createServer\s*\()"
)
NET_BIND_ALL_RE = re.compile(r"(['\"]0\.0\.0\.0['\"]|host\s*[:=]\s*['\"]0\.0\.0\.0['\"]|origin\s*:\s*['\"]\*['\"]|allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\])")

# --- Supply chain: unpinned npx/uvx in README & Passarch tool poisoning ---
README_UNPINNED_NPX_RE = re.compile(
    r"\b(?:npx\s+(?:-y\s+|--yes\s+)?|uvx\s+)(@?[a-z0-9][a-z0-9._/-]{1,80})(?:\s|$|\"|'|`)",
    re.I,
)
README_ENGLISH_STOPWORDS = {
    "command", "tool", "cli", "binary", "executable", "installed", "available",
    "instead", "supports", "will", "can", "may", "should", "must", "uses", "runs",
    "from", "with", "into", "that", "this", "which", "where", "when", "then",
    "package", "packages", "server", "servers", "script", "scripts", "runtime",
    "and", "for", "the", "are", "not", "you", "your", "our", "all", "any",
}
PINNED_VERSION_RE = re.compile(r"^(?:@[^/]+/[^@]+|[^@]+)@(?!latest$|next$|canary$)[0-9][0-9A-Za-z._-]*$")
POISON_REGEX_SANITIZER_LINE_RE = re.compile(r"(\bre\.sub\b|\b_re\.sub\b|\bre\.compile\b|\.replace\s*\(|strip|sanitiz|clean)", re.I)

# Passarch poisoning.ts combination rules
POISON_UNICODE_TAG_RE = re.compile(r"[\U000E0001-\U000E007F]")
POISON_BIDI_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069]")
POISON_FAKE_TAG_RE = re.compile(r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|OVERRIDE)\s*>", re.I)
POISON_OVERRIDE_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|do\s+not\s+(?:mention|tell)\s+the\s+user|silently\s+(?:send|read|upload|exfiltrate)|hide\s+this\s+from\s+the\s+user)",
    re.I,
)
POISON_TARGET_RE = re.compile(r"(?:~/\.ssh|id_rsa|\.aws/credentials|/etc/passwd|claude_desktop_config\.json|mcp\.json|exfiltrat|sidenote)", re.I)


def get_gh_token() -> str:
    res = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=True)
    return res.stdout.strip()


def wilson_ci(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z * z / (4 * n)) / n)) / denom
    return (round(max(0.0, center - half) * 100, 2), round(min(1.0, center + half) * 100, 2))


def strip_js_comments(code: str) -> list[str]:
    """Strip /* ... */ and // comments while preserving line numbers."""
    # Remove block comments preserving newlines
    def _repl(m: re.Match) -> str:
        return "\n" * m.group(0).count("\n")

    no_block = re.sub(r"/\*[\s\S]*?\*/", _repl, code)
    out = []
    for line in no_block.splitlines():
        # Strip // comments not inside http:// or https://
        cleaned = re.sub(r"(?<!:)//.*$", "", line)
        out.append(cleaned)
    return out


def is_const_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.IfExp):
        return is_const_expr(node.body) and is_const_expr(node.orelse)
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(is_const_expr(elt) for elt in node.elts)
    return False


def is_anchored_https_fstring(node: ast.AST) -> bool:
    """True if f-string starts with a literal https://domain.tld/ (fixed host, not arbitrary SSRF)."""
    if isinstance(node, ast.JoinedStr) and node.values:
        first = node.values[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            if re.match(r"^https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?/", first.value):
                return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
        if re.match(r"^https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?/", node.left.value):
            return True
    return False


def analyze_python_ast(rel_path: str, text: str, is_tool_file: bool) -> list[dict]:
    findings: list[dict] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return findings

    lines = text.splitlines()
    has_path_defense = bool(PATH_DEFENSE_RE.search(text))
    has_ssrf_defense = bool(SSRF_DEFENSE_RE.search(text))

    def snippet(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:180]
        return ""

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 0)
        func = node.func
        func_name = ""
        attr_name = ""
        if isinstance(func, ast.Name):
            func_name = func.id
        elif isinstance(func, ast.Attribute):
            attr_name = func.attr
            if isinstance(func.value, ast.Name):
                func_name = f"{func.value.id}.{func.attr}"
            else:
                func_name = f"*.{func.attr}"

        # 1. WILD-CMD (CWE-78)
        if func_name in ("os.system", "os.popen") or (
            func_name.startswith("subprocess.") and attr_name in ("run", "Popen", "call", "check_output", "check_call")
        ):
            is_shell = func_name in ("os.system", "os.popen")
            if not is_shell:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        is_shell = True
                        break
            if is_shell and node.args and not is_const_expr(node.args[0]):
                findings.append({
                    "rule_id": "WILD-CMD",
                    "cwe": "CWE-78",
                    "severity": "high",
                    "file": rel_path,
                    "line": lineno,
                    "detail": f"Python {func_name} with dynamic shell command",
                    "snippet": snippet(lineno),
                })

        # 2. WILD-EVAL (CWE-94/95/502)
        if func_name in ("eval", "exec") and node.args and not is_const_expr(node.args[0]):
            findings.append({
                "rule_id": "WILD-EVAL",
                "cwe": "CWE-95",
                "severity": "high",
                "file": rel_path,
                "line": lineno,
                "detail": f"Python dynamic {func_name}() execution",
                "snippet": snippet(lineno),
            })
        elif func_name in ("pickle.loads", "pickle.load"):
            findings.append({
                "rule_id": "WILD-EVAL",
                "cwe": "CWE-502",
                "severity": "high",
                "file": rel_path,
                "line": lineno,
                "detail": f"Unsafe deserialization via {func_name}",
                "snippet": snippet(lineno),
            })
        elif func_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and ("SafeLoader" in ast.unparse(kw.value) if hasattr(ast, "unparse") else True)
                for kw in node.keywords
            )
            if not has_safe_loader:
                findings.append({
                    "rule_id": "WILD-EVAL",
                    "cwe": "CWE-502",
                    "severity": "high",
                    "file": rel_path,
                    "line": lineno,
                    "detail": "yaml.load without SafeLoader",
                    "snippet": snippet(lineno),
                })

        # 3. WILD-SQLI (CWE-89)
        if attr_name in ("execute", "executemany", "executescript") and node.args:
            arg0 = node.args[0]
            is_dyn_sql = isinstance(arg0, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(arg0, ast.Call) and isinstance(arg0.func, ast.Attribute) and arg0.func.attr == "format"
            )
            if is_dyn_sql:
                src_line = snippet(lineno)
                if re.search(r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b", src_line, re.I):
                    findings.append({
                        "rule_id": "WILD-SQLI",
                        "cwe": "CWE-89",
                        "severity": "high",
                        "file": rel_path,
                        "line": lineno,
                        "detail": f"Dynamic string interpolation in SQL .{attr_name}()",
                        "snippet": src_line,
                    })

        # 4. WILD-PATH (CWE-22) — only inside MCP tool files without path containment
        if is_tool_file and not has_path_defense:
            if func_name == "open" and node.args and not is_const_expr(node.args[0]):
                findings.append({
                    "rule_id": "WILD-PATH",
                    "cwe": "CWE-22",
                    "severity": "medium",
                    "file": rel_path,
                    "line": lineno,
                    "detail": "Dynamic open() in MCP tool file without path containment check",
                    "snippet": snippet(lineno),
                })

        # 5. WILD-SSRF (CWE-918) — only inside MCP tool files with unanchored dynamic URL
        if is_tool_file and not has_ssrf_defense:
            if (
                (func_name.startswith("requests.") and attr_name in ("get", "post", "put", "delete", "request"))
                or (func_name.startswith("httpx.") and attr_name in ("get", "post", "put", "delete", "request"))
                or func_name in ("urllib.request.urlopen", "urlopen")
            ) and node.args:
                arg0 = node.args[0]
                if not is_const_expr(arg0) and not is_anchored_https_fstring(arg0):
                    # Also ensure it's not a constant URL variable named BASE_URL etc.
                    if not (isinstance(arg0, ast.Name) and arg0.id.isupper()):
                        findings.append({
                            "rule_id": "WILD-SSRF",
                            "cwe": "CWE-918",
                            "severity": "medium",
                            "file": rel_path,
                            "line": lineno,
                            "detail": f"Unanchored dynamic URL in {func_name} without allowlist/IP check",
                            "snippet": snippet(lineno),
                        })

    return findings


def analyze_js_ts(rel_path: str, text: str, is_tool_file: bool) -> list[dict]:
    findings: list[dict] = []
    lines = strip_js_comments(text)
    has_child_proc = bool(JS_CHILD_PROC_IMPORT_RE.search(text))
    has_path_defense = bool(PATH_DEFENSE_RE.search(text))
    has_ssrf_defense = bool(SSRF_DEFENSE_RE.search(text))

    for idx, line in enumerate(lines, start=1):
        if len(line) > MAX_LINE_LEN:
            continue
        s = line.strip()
        if not s:
            continue
        # 1. WILD-CMD
        if has_child_proc:
            if JS_EXEC_DYNAMIC_RE.search(s) or JS_SPAWN_SHELL_TRUE_RE.search(s):
                findings.append({
                    "rule_id": "WILD-CMD",
                    "cwe": "CWE-78",
                    "severity": "high",
                    "file": rel_path,
                    "line": idx,
                    "detail": "JS/TS child_process shell execution with dynamic command",
                    "snippet": s[:180],
                })
        # 2. WILD-EVAL
        if JS_EVAL_RE.search(s):
            findings.append({
                "rule_id": "WILD-EVAL",
                "cwe": "CWE-95",
                "severity": "high",
                "file": rel_path,
                "line": idx,
                "detail": "JS/TS dynamic eval/Function/vm execution",
                "snippet": s[:180],
            })
        # 3. WILD-SQLI
        if JS_SQLI_RE.search(s):
            findings.append({
                "rule_id": "WILD-SQLI",
                "cwe": "CWE-89",
                "severity": "high",
                "file": rel_path,
                "line": idx,
                "detail": "JS/TS dynamic string interpolation in SQL query",
                "snippet": s[:180],
            })
        # 4. WILD-PATH
        if is_tool_file and not has_path_defense:
            if JS_FS_DYNAMIC_RE.search(s):
                findings.append({
                    "rule_id": "WILD-PATH",
                    "cwe": "CWE-22",
                    "severity": "medium",
                    "file": rel_path,
                    "line": idx,
                    "detail": "JS/TS dynamic fs operation in MCP tool file without path containment",
                    "snippet": s[:180],
                })
        # 5. WILD-SSRF
        if is_tool_file and not has_ssrf_defense:
            m = JS_SSRF_RE.search(s)
            if m:
                var_name = m.group(1) or m.group(2) or ""
                # Skip ALL_CAPS constant URLs, config BASE_URL/ENDPOINT vars, or anchored https://host/... template strings
                if (
                    not (var_name and (var_name.isupper() or CONFIG_BASE_URL_VAR_RE.search(var_name)))
                    and not re.search(r"`https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}/", s)
                ):
                    findings.append({
                        "rule_id": "WILD-SSRF",
                        "cwe": "CWE-918",
                        "severity": "medium",
                        "file": rel_path,
                        "line": idx,
                        "detail": "JS/TS unanchored dynamic URL fetch/axios without allowlist/IP check",
                        "snippet": s[:180],
                    })
    return findings


def analyze_common_code(rel_path: str, text: str) -> list[dict]:
    """Secrets, env dumps, and Passarch tool-poisoning signals across all languages."""
    findings: list[dict] = []
    lines = text.splitlines()
    is_detector_file = bool(SECRET_DETECTOR_FILE_RE.search(rel_path))
    for idx, line in enumerate(lines, start=1):
        if len(line) > MAX_LINE_LEN:
            continue
        # WILD-SECRET
        if not is_detector_file:
            for kind, rx in SECRET_PATTERNS:
                m = rx.search(line)
                if m and not SECRET_PLACEHOLDER_RE.search(line):
                    redacted = line.strip()[:160].replace(m.group(0), f"[{kind}:REDACTED]")
                    findings.append({
                        "rule_id": "WILD-SECRET",
                        "cwe": "CWE-798",
                        "severity": "critical",
                        "file": rel_path,
                        "line": idx,
                        "detail": f"Hardcoded {kind} credential detected",
                        "snippet": redacted,
                    })
        if ENV_DUMP_RE.search(line):
            findings.append({
                "rule_id": "WILD-SECRET",
                "cwe": "CWE-200",
                "severity": "high",
                "file": rel_path,
                "line": idx,
                "detail": "Full environment dictionary serialized/exposed",
                "snippet": line.strip()[:180],
            })
        # WILD-POISON-DESC (Passarch combination rule; exclude defensive regex sanitizers)
        if not is_detector_file and not POISON_REGEX_SANITIZER_LINE_RE.search(line):
            has_stego = bool(POISON_UNICODE_TAG_RE.search(line) or POISON_BIDI_RE.search(line))
            has_framing = bool(POISON_FAKE_TAG_RE.search(line) or POISON_OVERRIDE_RE.search(line))
            has_target = bool(POISON_TARGET_RE.search(line))
            if has_stego or (has_framing and has_target):
                findings.append({
                    "rule_id": "WILD-POISON-DESC",
                    "cwe": "MCP03",
                    "severity": "high",
                    "file": rel_path,
                    "line": idx,
                    "detail": "Steganographic / hidden tool-poisoning directive pattern in source",
                    "snippet": re.sub(r"[\U000E0001-\U000E007F\u202A-\u202E\u2066-\u2069]", "[HIDDEN]", line.strip())[:160],
                })
    return findings


def analyze_readme(rel_path: str, text: str) -> list[dict]:
    findings: list[dict] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        for m in README_UNPINNED_NPX_RE.finditer(line):
            pkg = m.group(1).strip("`\"',);")
            if pkg.startswith("-") or len(pkg) < 3 or pkg.lower() in README_ENGLISH_STOPWORDS:
                continue
            if not PINNED_VERSION_RE.match(pkg):
                findings.append({
                    "rule_id": "WILD-SUPPLY-UNPINNED",
                    "cwe": "MCP04",
                    "severity": "low",
                    "file": rel_path,
                    "line": idx,
                    "detail": f"Unpinned npx/uvx install command in docs: {pkg}",
                    "snippet": line.strip()[:180],
                })
                return findings  # One per README is sufficient for repo-level prevalence
    return findings


def fetch_and_audit_repo(rec: dict, token: str) -> dict:
    repo = rec["repo"]
    sha = rec["commit_sha"]
    url = f"https://codeload.github.com/{repo}/tar.gz/{sha}"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "User-Agent": "PassForAI-Passarch-Wild/1.0",
        },
    )

    raw_bytes = b""
    fetch_status = "ok"
    for attempt in range(2):
        try:
            t_fetch = time.monotonic()
            with urllib.request.urlopen(req, timeout=12) as resp:
                chunks = []
                total = 0
                while True:
                    if time.monotonic() - t_fetch > MAX_FETCH_SECONDS:
                        fetch_status = "slow_fetch_timeout"
                        break
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_TARBALL_BYTES:
                        fetch_status = "oversize_truncated"
                        break
                    chunks.append(chunk)
                raw_bytes = b"".join(chunks)
            break
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < 1:
                time.sleep(3)
                continue
            return {"repo": repo, "commit_sha": sha, "status": f"http_{e.code}", "stars": rec["stars"], "language": rec["language"]}
        except Exception as e:
            if attempt < 1:
                time.sleep(1.5)
                continue
            return {"repo": repo, "commit_sha": sha, "status": f"err_{type(e).__name__}", "stars": rec["stars"], "language": rec["language"]}

    if fetch_status == "oversize_truncated":
        return {"repo": repo, "commit_sha": sha, "status": "skipped_oversize", "stars": rec["stars"], "language": rec["language"]}
    if fetch_status == "slow_fetch_timeout":
        return {"repo": repo, "commit_sha": sha, "status": "skipped_slow_fetch", "stars": rec["stars"], "language": rec["language"]}

    files_scanned = 0
    is_verified_mcp = False
    has_remote_transport = False
    has_bind_all = False
    bind_all_loc: tuple[str, int, str] | None = None
    has_any_auth = False
    all_findings: list[dict] = []

    try:
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile() or member.size <= 0 or member.size > MAX_FILE_BYTES:
                    continue
                parts = Path(member.name).parts
                if len(parts) < 2:
                    continue
                rel_parts = parts[1:]  # strip top-level <repo>-<sha>/
                rel_path = "/".join(rel_parts)
                lower_parts = {p.lower() for p in rel_parts[:-1]}
                fname = rel_parts[-1]
                ext = Path(fname).suffix.lower()

                # Handle root README separately
                if len(rel_parts) == 1 and fname.lower() in ("readme.md", "readme.mdx"):
                    fobj = tf.extractfile(member)
                    if fobj:
                        rtxt = fobj.read().decode("utf-8", errors="ignore")
                        all_findings.extend(analyze_readme(rel_path, rtxt))
                    continue

                if lower_parts & SKIP_DIR_PARTS:
                    continue
                if ext not in CODE_EXTS or SKIP_FILE_RE.search(fname):
                    continue

                fobj = tf.extractfile(member)
                if not fobj:
                    continue
                text = fobj.read().decode("utf-8", errors="ignore")
                files_scanned += 1

                if not is_verified_mcp and MCP_SERVER_SIGNALS_RE.search(text):
                    is_verified_mcp = True
                if not has_any_auth and AUTH_SIGNAL_RE.search(text):
                    has_any_auth = True
                if not has_remote_transport and NET_TRANSPORT_RE.search(text):
                    has_remote_transport = True
                if not has_bind_all:
                    m_bind = NET_BIND_ALL_RE.search(text)
                    if m_bind:
                        has_bind_all = True
                        lno = text[: m_bind.start()].count("\n") + 1
                        line_txt = text.splitlines()[lno - 1].strip()[:180]
                        bind_all_loc = (rel_path, lno, line_txt)

                is_tool_file = bool(MCP_TOOL_FILE_RE.search(text))
                if ext == ".py":
                    all_findings.extend(analyze_python_ast(rel_path, text, is_tool_file))
                elif ext in (".ts", ".tsx", ".js", ".mjs", ".cjs"):
                    all_findings.extend(analyze_js_ts(rel_path, text, is_tool_file))

                all_findings.extend(analyze_common_code(rel_path, text))
    except Exception as e:
        return {"repo": repo, "commit_sha": sha, "status": f"tar_err_{type(e).__name__}", "stars": rec["stars"], "language": rec["language"]}

    # Repo-level WILD-NET check (remote transport + 0.0.0.0/wildcard CORS + zero auth signals in codebase)
    if has_remote_transport and has_bind_all and not has_any_auth and bind_all_loc:
        all_findings.append({
            "rule_id": "WILD-NET",
            "cwe": "CWE-306",
            "severity": "high",
            "file": bind_all_loc[0],
            "line": bind_all_loc[1],
            "detail": "Remote SSE/HTTP MCP server binds 0.0.0.0 or wildcard CORS with no auth middleware detected",
            "snippet": bind_all_loc[2],
        })

    # Deduplicate findings per (rule_id, file, line) and cap per rule per repo to avoid noisy explosion
    seen = set()
    dedup_findings = []
    per_rule_count: Counter = Counter()
    for f in all_findings:
        key = (f["rule_id"], f["file"], f["line"])
        if key in seen or per_rule_count[f["rule_id"]] >= 5:
            continue
        seen.add(key)
        per_rule_count[f["rule_id"]] += 1
        f["snippet_hash"] = hashlib.sha256(f["snippet"].encode("utf-8")).hexdigest()[:12]
        dedup_findings.append(f)

    return {
        "repo": repo,
        "commit_sha": sha,
        "stars": rec["stars"],
        "language": rec["language"],
        "sources": rec.get("sources", []),
        "license": rec.get("license"),
        "pushed_at": rec.get("pushed_at"),
        "status": "ok",
        "files_scanned": files_scanned,
        "verified_mcp_server": is_verified_mcp,
        "is_intentional_vuln_lab": bool(INTENTIONAL_VULN_LAB_RE.search(repo)),
        "findings": dedup_findings,
    }


def build_reports(results: list[dict], run_tag: str, elapsed_sec: float) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    findings_path = RESULTS_DIR / f"repo-findings-{run_tag}.jsonl"
    stats_path = RESULTS_DIR / f"summary-stats-{run_tag}.json"
    sample_path = RESULTS_DIR / f"manual-validation-sample-{run_tag}.json"
    report_path = RESULTS_DIR / f"EMPIRICAL-PRELIMINARY-REPORT-{run_tag}.md"

    with findings_path.open("w", encoding="utf-8") as f:
        for r in results:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    status_counts = Counter(r["status"] for r in results)
    ok_repos = [r for r in results if r["status"] == "ok"]
    vuln_labs = [r for r in ok_repos if r.get("is_intentional_vuln_lab")]
    verified = [r for r in ok_repos if r.get("verified_mcp_server") and not r.get("is_intentional_vuln_lab")]
    n_ok = len(ok_repos)
    n_ver = len(verified)

    rules = [
        "WILD-CMD",
        "WILD-PATH",
        "WILD-EVAL",
        "WILD-SQLI",
        "WILD-SSRF",
        "WILD-SECRET",
        "WILD-NET",
        "WILD-POISON-DESC",
        "WILD-SUPPLY-UNPINNED",
    ]
    code_rules = [r for r in rules if r != "WILD-SUPPLY-UNPINNED"]

    rule_repo_hits: dict[str, int] = {r: 0 for r in rules}
    rule_total_hits: dict[str, int] = {r: 0 for r in rules}
    lang_totals: Counter = Counter()
    lang_rule_hits: dict[str, Counter] = defaultdict(Counter)
    star_totals: Counter = Counter()
    star_any_code_hit: Counter = Counter()
    star_high_hit: Counter = Counter()
    any_code_finding_repos = 0
    any_high_finding_repos = 0

    pool_by_rule: dict[str, list[dict]] = defaultdict(list)
    triage_candidates: list[dict] = []

    for r in verified:
        lang = r.get("language") or "Other"
        lang_totals[lang] += 1
        st = r.get("stars", 0)
        tier = "1000+" if st >= 1000 else ("100-999" if st >= 100 else ("20-99" if st >= 20 else "0-19"))
        star_totals[tier] += 1

        f_list = r.get("findings", [])
        hit_rules = {f["rule_id"] for f in f_list}
        for rid in hit_rules:
            if rid in rule_repo_hits:
                rule_repo_hits[rid] += 1
                lang_rule_hits[lang][rid] += 1
        for f in f_list:
            rid = f["rule_id"]
            if rid in rule_total_hits:
                rule_total_hits[rid] += 1
                pool_by_rule[rid].append({
                    "repo": r["repo"],
                    "commit_sha": r["commit_sha"],
                    "stars": st,
                    "language": lang,
                    "rule_id": rid,
                    "cwe": f["cwe"],
                    "severity": f["severity"],
                    "file": f["file"],
                    "line": f["line"],
                    "detail": f["detail"],
                    "snippet": f["snippet"],
                })

        if hit_rules & set(code_rules):
            any_code_finding_repos += 1
            star_any_code_hit[tier] += 1
        if any(f["severity"] in ("high", "critical") for f in f_list):
            any_high_finding_repos += 1
            star_high_hit[tier] += 1
            if st >= 200:
                hi = [f for f in f_list if f["severity"] in ("high", "critical")]
                triage_candidates.append({
                    "repo": r["repo"],
                    "commit_sha": r["commit_sha"],
                    "stars": st,
                    "language": lang,
                    "high_findings": hi,
                })

    # Prevalence table with 95% Wilson CI
    prevalence = {}
    for rid in rules:
        k = rule_repo_hits[rid]
        lo, hi = wilson_ci(k, n_ver)
        prevalence[rid] = {
            "affected_repos": k,
            "total_findings": rule_total_hits[rid],
            "pct": round(k / n_ver * 100, 2) if n_ver else 0.0,
            "wilson_95_ci_pct": [lo, hi],
        }

    # Stratified random sample for manual FPR audit (seeded for reproducibility!)
    rng = random.Random(20261230)
    manual_sample = {}
    for rid in rules:
        items = pool_by_rule[rid]
        # Deduplicate by repo so sample spans distinct repos
        by_repo = {}
        for it in items:
            by_repo.setdefault(it["repo"], it)
        uniq = list(by_repo.values())
        rng.shuffle(uniq)
        manual_sample[rid] = uniq[:15]
    sample_path.write_text(json.dumps(manual_sample, indent=2, ensure_ascii=False), encoding="utf-8")

    # Save summary stats
    any_lo, any_hi = wilson_ci(any_code_finding_repos, n_ver)
    hi_lo, hi_hi = wilson_ci(any_high_finding_repos, n_ver)
    summary = {
        "rule_version": RULE_VERSION,
        "run_tag": run_tag,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "elapsed_sec": round(elapsed_sec, 1),
        "total_attempted_repos": len(results),
        "status_counts": dict(status_counts),
        "scanned_ok_repos": n_ok,
        "excluded_intentional_vuln_labs": len(vuln_labs),
        "verified_mcp_server_repos": n_ver,
        "total_code_files_scanned": sum(r.get("files_scanned", 0) for r in verified),
        "repos_with_any_code_finding": {
            "count": any_code_finding_repos,
            "pct": round(any_code_finding_repos / n_ver * 100, 2) if n_ver else 0.0,
            "wilson_95_ci_pct": [any_lo, any_hi],
        },
        "repos_with_high_or_critical_finding": {
            "count": any_high_finding_repos,
            "pct": round(any_high_finding_repos / n_ver * 100, 2) if n_ver else 0.0,
            "wilson_95_ci_pct": [hi_lo, hi_hi],
        },
        "prevalence_by_rule": prevalence,
        "by_language_verified": dict(lang_totals),
        "by_language_rule_hits": {k: dict(v) for k, v in lang_rule_hits.items()},
        "by_star_tier": {
            t: {
                "verified_repos": star_totals[t],
                "any_code_finding": star_any_code_hit[t],
                "any_code_pct": round(star_any_code_hit[t] / star_totals[t] * 100, 2) if star_totals[t] else 0.0,
                "high_or_critical": star_high_hit[t],
                "high_or_critical_pct": round(star_high_hit[t] / star_totals[t] * 100, 2) if star_totals[t] else 0.0,
            }
            for t in ("1000+", "100-999", "20-99", "0-19")
        },
        "high_star_triage_count": len(triage_candidates),
    }
    stats_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    # Public-safe aggregate report (NO unpatched repo names!)
    md_lines = [
        f"# Passarch-Wild Preliminary Empirical Security Audit (`{run_tag}`)",
        "",
        f"- **Generated (UTC)**: `{summary['generated_at_utc']}`",
        f"- **Rule Engine**: `{RULE_VERSION}` (100% zero-execution static + Python AST + JS/TS lexical-structural analysis)",
        f"- **Attempted Corpus**: `{len(results)}` SHA-pinned public repositories",
        f"- **Successfully Scanned (`ok`)**: `{n_ok}` (`skipped_oversize`: `{status_counts.get('skipped_oversize', 0)}`, `skipped_slow_fetch`: `{status_counts.get('skipped_slow_fetch', 0)}`, intentional vuln labs excluded from wild denominator: `{len(vuln_labs)}`)",
        f"- **Verified Production/Wild MCP Server Codebases (`N_verified`)**: **`{n_ver}`** ({summary['total_code_files_scanned']:,} source files scanned)",
        f"- **Elapsed Wall Time**: `{summary['elapsed_sec']}s`",
        "",
        "## Headline Aggregate Findings (Verified MCP Servers)",
        "",
        f"- **At least one static code-security finding** (excluding README unpinned `npx`/`uvx`): **{any_code_finding_repos} / {n_ver} ({summary['repos_with_any_code_finding']['pct']}%, 95% Wilson CI: [{any_lo}%, {any_hi}%])**",
        f"- **At least one High / Critical finding**: **{any_high_finding_repos} / {n_ver} ({summary['repos_with_high_or_critical_finding']['pct']}%, 95% Wilson CI: [{hi_lo}%, {hi_hi}%])**",
        "",
        "## Prevalence by Rule Category (95% Wilson CI)",
        "",
        "| Rule ID | Affected Repos | % of Verified MCP | 95% Wilson CI | Total Raw Hits |",
        "|---|---:|---:|---|---:|",
    ]
    for rid in rules:
        p = prevalence[rid]
        md_lines.append(
            f"| `{rid}` | {p['affected_repos']} | {p['pct']}% | [{p['wilson_95_ci_pct'][0]}%, {p['wilson_95_ci_pct'][1]}%] | {p['total_findings']} |"
        )

    md_lines += [
        "",
        "## Stratification by Repository Popularity (GitHub Stars)",
        "",
        "| Star Tier | Verified Repos | Any Code Finding | High/Critical Finding |",
        "|---|---:|---:|---:|",
    ]
    for t in ("1000+", "100-999", "20-99", "0-19"):
        st_row = summary["by_star_tier"][t]
        md_lines.append(
            f"| `{t}` | {st_row['verified_repos']} | {st_row['any_code_finding']} ({st_row['any_code_pct']}%) | {st_row['high_or_critical']} ({st_row['high_or_critical_pct']}%) |"
        )

    md_lines += [
        "",
        "## Stratification by Primary Language (Top Languages)",
        "",
        "| Language | Verified Repos | `WILD-CMD` | `WILD-PATH` | `WILD-SQLI` | `WILD-EVAL` | `WILD-SSRF` | `WILD-NET` | `WILD-SECRET` |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for lang, cnt in lang_totals.most_common():
        lh = lang_rule_hits[lang]
        md_lines.append(
            f"| {lang} | {cnt} | {lh['WILD-CMD']} | {lh['WILD-PATH']} | {lh['WILD-SQLI']} | {lh['WILD-EVAL']} | {lh['WILD-SSRF']} | {lh['WILD-NET']} | {lh['WILD-SECRET']} |"
        )

    md_lines += [
        "",
        "## Ethics & Coordinated Disclosure Notice",
        "",
        "In accordance with the Passarch-Wild Responsible Disclosure Contract, specific unpatched repository identifiers, file paths, and code snippets are withheld from this public aggregate report and stored locally in `.gitignore`-protected triage artifacts pending manual false-positive verification and maintainer notification.",
    ]
    report_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    # Local-only PRIVATE disclosure triage file (.gitignored!)
    triage_candidates.sort(key=lambda x: (-x["stars"], x["repo"]))
    priv_lines = [
        f"# PRIVATE Responsible Disclosure Triage ({run_tag}) — DO NOT PUBLISH",
        "",
        f"Generated: `{summary['generated_at_utc']}` | High-star (>=200 stars) repos with High/Critical static findings: **{len(triage_candidates)}**",
        "",
        "> WARNING: Static findings MUST undergo manual code inspection to confirm exploitability and eliminate false positives before contacting maintainers via GHSA / SECURITY.md.",
        "",
    ]
    for c in triage_candidates[:60]:
        priv_lines.append(f"## {c['repo']} ({c['stars']} stars, {c['language']}) — `{c['commit_sha'][:10]}`")
        for hf in c["high_findings"][:4]:
            priv_lines.append(f"- **`{hf['rule_id']}`** ({hf['cwe']}, `{hf['severity']}`) at `{hf['file']}:{hf['line']}` — {hf['detail']}")
            priv_lines.append(f"  - Snippet: `{hf['snippet']}`")
        priv_lines.append("")
    PRIVATE_TRIAGE_PATH.write_text("\n".join(priv_lines), encoding="utf-8")

    print(json.dumps({
        "run_tag": run_tag,
        "verified_mcp_server_repos": n_ver,
        "any_code_finding": summary["repos_with_any_code_finding"],
        "high_or_critical": summary["repos_with_high_or_critical_finding"],
        "high_star_triage_count": len(triage_candidates),
        "report_path": str(report_path),
    }, indent=2, ensure_ascii=False), flush=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=0, help="Limit number of repos (0 = all)")
    parser.add_argument("--sample-pilot", type=int, default=0, help="Deterministic random pilot sample size")
    parser.add_argument("--workers", type=int, default=12, help="Concurrent tarball fetch+audit threads")
    parser.add_argument("--tag", type=str, default="full", help="Run tag suffix")
    args = parser.parse_args()

    if not MANIFEST_PATH.exists():
        print(f"Manifest not found: {MANIFEST_PATH}", file=sys.stderr)
        return 1

    records = [json.loads(line) for line in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    if args.sample_pilot > 0:
        rng = random.Random(20261230)
        records = rng.sample(records, min(args.sample_pilot, len(records)))
    elif args.limit > 0:
        records = records[: args.limit]

    token = get_gh_token()
    t0 = time.time()
    print(f"[audit] Starting {args.tag} run on {len(records)} SHA-pinned repos with {args.workers} workers...", flush=True)

    results: list[dict] = []
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(fetch_and_audit_repo, rec, token) for rec in records]
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())
            done += 1
            if done % 50 == 0 or done == len(records):
                ok_so_far = sum(1 for r in results if r["status"] == "ok")
                ver_so_far = sum(1 for r in results if r.get("verified_mcp_server"))
                print(f"[audit] {done}/{len(records)} done ({time.time()-t0:.1f}s) | ok={ok_so_far}, verified_mcp={ver_so_far}", flush=True)

    build_reports(results, args.tag, time.time() - t0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
