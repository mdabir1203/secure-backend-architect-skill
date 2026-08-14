#!/usr/bin/env python3
"""
secret-scan.py — scan a directory tree for likely-leaked secrets.

Fast, deterministic, no external dependencies. Designed to be run pre-commit
or in CI. Catches the common cases (AWS keys, GitHub PATs, Stripe keys,
generic high-entropy strings next to assignment). For production-grade
scanning, use gitleaks or trufflehog.

Usage:
    python secret-scan.py [path]            # default: current directory
    python secret-scan.py --json [path]     # JSON output for CI
    python secret-scan.py --quiet [path]    # exit code only
    python secret-scan.py --help

Exit codes:
    0  no findings
    1  findings present
    2  scan error
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

# --- Configuration -------------------------------------------------------

# Directories we never descend into.
SKIP_DIRS = {
    ".git", ".hg", ".svn",
    "node_modules", "target", "dist", "build", "out",
    ".venv", "venv", "env", ".env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".tox",
    ".idea", ".vscode",
    "vendor",  # Go vendor
    ".gradle", ".next", ".nuxt", ".svelte-kit",
    "Pods", ".terraform",
}

# File extensions we read. Everything else we skip (binary).
TEXT_EXTENSIONS = {
    ".py", ".pyi",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".rs",
    ".go",
    ".rb", ".rake",
    ".java", ".kt", ".kts", ".scala",
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hxx",
    ".cs", ".fs", ".vb",
    ".php",
    ".swift", ".m", ".mm",
    ".sh", ".bash", ".zsh", ".fish",
    ".ps1", ".psm1",
    ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf",
    ".env", ".envrc",
    ".html", ".htm", ".xml", ".svg", ".vue", ".svelte",
    ".md", ".rst", ".txt", ".adoc",
    ".sql",
    ".dockerfile",  # handled via filename match
    "Dockerfile",
    ".gitignore", ".gitattributes", ".dockerignore",
    "Makefile", "Rakefile", "Procfile",
    "",
}

# Patterns. Each pattern is (name, regex, severity).
# Severity: critical (definitely a secret) | warning (likely a secret) | info (worth a look)
PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    # --- Cloud providers ---
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical"),
    ("AWS Secret Key", re.compile(r"(?i)aws.{0,20}(?:secret|sk).{0,5}['\"][0-9a-zA-Z/+]{40}['\"]"), "critical"),
    ("GCP API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "critical"),
    ("GCP Service Account", re.compile(r'"type"\s*:\s*"service_account"'), "warning"),
    ("Azure Connection String", re.compile(r"DefaultEndpointsProtocol=https;AccountName=[^;\"']+;AccountKey=[^;\"']+;EndpointSuffix=core\.windows\.net"), "critical"),
    ("Heroku API Key", re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}.{0,30}heroku", re.IGNORECASE), "warning"),

    # --- Source control ---
    ("GitHub PAT (classic)", re.compile(r"\bghp_[0-9a-zA-Z]{36}\b"), "critical"),
    ("GitHub PAT (fine)", re.compile(r"\bgithub_pat_[0-9a-zA-Z_]{82}\b"), "critical"),
    ("GitHub OAuth", re.compile(r"\bgho_[0-9a-zA-Z]{36}\b"), "critical"),
    ("GitHub App token", re.compile(r"\b(ghu|ghs)_[0-9a-zA-Z]{36}\b"), "critical"),
    ("GitLab PAT", re.compile(r"\bglpat-[0-9a-zA-Z\-_]{20,}\b"), "critical"),
    ("Bitbucket App Password", re.compile(r"\bATBB[0-9a-zA-Z]{32}\b"), "critical"),

    # --- Payment ---
    ("Stripe Live Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"), "critical"),
    ("Stripe Test Key (less severe)", re.compile(r"\bsk_test_[0-9a-zA-Z]{24,}\b"), "warning"),
    ("Stripe Restricted", re.compile(r"\brk_live_[0-9a-zA-Z]{24,}\b"), "critical"),
    ("PayPal Braintree", re.compile(r"access_token\$.{16}\$[0-9a-f]{32}"), "critical"),

    # --- Communication ---
    ("Slack Token", re.compile(r"\bxox[abprs]-[0-9a-zA-Z\-]{10,}\b"), "critical"),
    ("Slack Webhook", re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9a-zA-Z]{24}"), "critical"),
    ("Discord Webhook", re.compile(r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[0-9a-zA-Z\-_]+"), "critical"),
    ("Twilio API Key", re.compile(r"\bSK[0-9a-fA-F]{32}\b"), "critical"),
    ("SendGrid API Key", re.compile(r"\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}\b"), "critical"),
    ("Mailgun API Key", re.compile(r"key-[0-9a-zA-Z]{32}"), "critical"),

    # --- Crypto / private keys ---
    ("RSA Private Key", re.compile(r"-----BEGIN RSA PRIVATE KEY-----"), "critical"),
    ("OpenSSH Private Key", re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----"), "critical"),
    ("EC Private Key", re.compile(r"-----BEGIN EC PRIVATE KEY-----"), "critical"),
    ("PGP Private Key", re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----"), "critical"),
    ("Generic Private Key", re.compile(r"-----BEGIN PRIVATE KEY-----"), "critical"),

    # --- JWTs ---
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "warning"),

    # --- DB connection strings with passwords ---
    ("DB URL with password",
     re.compile(r"(?i)(?:postgres|postgresql|mysql|mongodb|redis|amqp)(?:ql)?://[^\s:@/]+:[^\s@/]+@"), "critical"),

    # --- Generic high-entropy assignments ---
    # Looks for: variable = "long_random_string"  or  "key": "long_random_string"
    ("Generic high-entropy assignment",
     re.compile(r"""(?ix)
         (?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token|client[_-]?secret|private[_-]?key)
         \s*[:=]\s*['"]
         ([A-Za-z0-9+/_\-]{20,})
         ['"]
     """), "warning"),
]


# --- Heuristics ---------------------------------------------------------

@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    snippet: str

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
        }


def should_skip_dir(name: str) -> bool:
    # Explicit parens: this is "in SKIP_DIRS OR (starts with dot AND not .env/.envrc)".
    # Python parses `a or b and c` as `a or (b and c)`, which is what we want here,
    # but make it readable.
    if name in SKIP_DIRS:
        return True
    if name.startswith(".") and name not in {".env", ".envrc"}:
        return True
    return False


def is_text_file(path: Path) -> bool:
    if path.name in {"Dockerfile", "Makefile", "Rakefile", "Procfile", ".env", ".envrc", ".gitignore", ".dockerignore"}:
        return True
    if path.suffix.lower() in TEXT_EXTENSIONS:
        return True
    return False


def is_likely_test_or_example(path: Path, line: str) -> bool:
    """Suppress obvious test fixtures."""
    lower = line.lower()
    if any(t in lower for t in ("example", "placeholder", "your-key-here", "changeme", "xxxxxx", "00000000", "deadbeef")):
        return True
    # Common test fixtures by name
    if any(part in path.parts for part in ("test", "tests", "spec", "example", "examples", "fixtures", "__tests__")):
        return True
    if path.name.startswith("test_") or path.name.endswith("_test.py") or path.name.endswith(".test.ts") or path.name.endswith(".spec.ts"):
        return True
    return False


def scan_file(path: Path) -> Iterable[Finding]:
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return

    for rule_name, pattern, severity in PATTERNS:
        for match in pattern.finditer(content):
            # Compute line number
            line_no = content.count("\n", 0, match.start()) + 1
            # Extract snippet (the whole line)
            line_start = content.rfind("\n", 0, match.start()) + 1
            line_end = content.find("\n", match.end())
            if line_end == -1:
                line_end = len(content)
            snippet = content[line_start:line_end].strip()
            # Cap snippet for display
            if len(snippet) > 200:
                snippet = snippet[:197] + "..."

            if is_likely_test_or_example(path, snippet):
                continue

            # Suppress if the same secret-looking string is in a comment that
            # clearly indicates a placeholder. The high-entropy rule already
            # requires the keyword "password|secret|key|token" right next to it,
            # so real placeholders are usually tagged with "EXAMPLE" or similar.
            yield Finding(
                rule=rule_name,
                severity=severity,
                file=str(path),
                line=line_no,
                snippet=snippet,
            )


def walk(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        # In-place filter of dirnames to avoid descending into skipped dirs
        dirnames[:] = [d for d in dirnames if not should_skip_dir(d)]
        for name in filenames:
            p = Path(dirpath) / name
            if not is_text_file(p):
                continue
            yield p


def scan(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for p in walk(root):
        findings.extend(scan_file(p))
    return findings


# --- Output --------------------------------------------------------------

SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}

# ANSI colors; degrade gracefully on non-tty / Windows.
def _color(code: str) -> str:
    if not sys.stdout.isatty():
        return ""
    if sys.platform == "win32":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
        except Exception:
            pass
    return code

RED = _color("\033[31m")
YELLOW = _color("\033[33m")
CYAN = _color("\033[36m")
DIM = _color("\033[2m")
RESET = _color("\033[0m")

SEVERITY_COLOR = {"critical": RED, "warning": YELLOW, "info": CYAN}


def print_human(findings: list[Finding], root: Path) -> None:
    if not findings:
        print(f"{DIM}No findings. ✓{RESET}")
        return

    findings = sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file, f.line))
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1

    print(f"{RED}{len(findings)} potential secret(s) found:{RESET}")
    for sev, n in sorted(by_sev.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 9)):
        c = SEVERITY_COLOR.get(sev, "")
        print(f"  {c}{sev}{RESET}: {n}")
    print()
    for f in findings:
        c = SEVERITY_COLOR.get(f.severity, "")
        rel = os.path.relpath(f.file, root)
        print(f"  {c}[{f.severity.upper()}]{RESET} {f.rule}")
        print(f"    {DIM}{rel}:{f.line}{RESET}")
        print(f"    {f.snippet}")
        print()


def print_json(findings: list[Finding]) -> None:
    print(json.dumps([f.to_dict() for f in findings], indent=2))


# --- Entry point ---------------------------------------------------------

def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        description="Scan a directory tree for likely-leaked secrets.",
    )
    ap.add_argument("path", nargs="?", default=".", help="Root path to scan (default: current directory)")
    ap.add_argument("--json", action="store_true", help="Emit JSON for CI")
    ap.add_argument("--quiet", "-q", action="store_true", help="No output, exit code only")
    args = ap.parse_args(argv)

    root = Path(args.path).resolve()
    if not root.exists():
        print(f"error: {root} does not exist", file=sys.stderr)
        return 2

    try:
        findings = scan(root)
    except Exception as e:
        print(f"error: scan failed: {e}", file=sys.stderr)
        return 2

    if args.quiet:
        return 1 if findings else 0

    if args.json:
        print_json(findings)
    else:
        print_human(findings, root)

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
