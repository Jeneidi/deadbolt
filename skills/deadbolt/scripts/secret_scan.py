#!/usr/bin/env python3
"""Scan a tree, Git history, and built client bundle without printing secrets."""

import argparse
import base64
import collections
import hashlib
import json
import math
import re
import subprocess
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
MAX_FILE = 64 * 1024 * 1024
PREFIXES = re.compile(
    r"sk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}"
    r"|AIza[A-Za-z0-9_-]{35}"
    r"|AQ\.[A-Za-z0-9._-]{20,}"
    r"|sb_secret_[A-Za-z0-9_-]{20,}"
    r"|(?:gh[pousr]|ghs)_[A-Za-z0-9_.-]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[bpars]-[A-Za-z0-9-]{10,}"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}"
    r"|(?:sk|rk)_live_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9]{16,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{10,}"
)
SERVICE_ASSIGNMENT = re.compile(
    r"SUPABASE_SERVICE_ROLE(?:_KEY)?\s*[:=]\s*['\"]?([A-Za-z0-9._-]{20,})",
    re.IGNORECASE,
)
ENTROPY_TOKEN = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z0-9_+/=-]{32,256})(?![A-Za-z0-9_])")


def entropy(value):
    counts = collections.Counter(value)
    size = len(value)
    return -sum((count / size) * math.log2(count / size) for count in counts.values())


def is_entropy_candidate(value):
    if len(value) < 32 or len(value) > 256 or re.fullmatch(r"[0-9a-fA-F]+", value):
        return False
    if re.match(r"[A-Z][A-Z0-9_]{5,}/", value):
        return False
    groups = sum(bool(re.search(pattern, value)) for pattern in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[_+/=-]"))
    if groups < 3 or len(set(value)) < 10:
        return False
    lowered = value.lower()
    if any(word in lowered for word in ("placeholder", "example", "sys_canary", "other_user", "abcdefghijklmnopqrstuvwxyz")):
        return False
    return entropy(value) >= 4.5


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def jwt_role(value):
    try:
        part = value.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return payload.get("role")
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None


def scan_line(text, source, line_number, findings, seen):
    candidates = []
    for match in PREFIXES.finditer(text):
        value = match.group(0)
        kind = "Supabase service_role JWT" if value.startswith("eyJ") and jwt_role(value) == "service_role" else "key-prefix"
        candidates.append((kind, value))
    for match in SERVICE_ASSIGNMENT.finditer(text):
        candidates.append(("Supabase service-role assignment", match.group(1)))
    for match in ENTROPY_TOKEN.finditer(text):
        value = match.group(1)
        if is_entropy_candidate(value) and not PREFIXES.fullmatch(value):
            candidates.append(("high-entropy", value))
    for kind, value in candidates:
        key = (source, line_number, kind, fingerprint(value))
        if key in seen:
            continue
        seen.add(key)
        findings.append({
            "source": source,
            "line": line_number,
            "detector": kind,
            "length": len(value),
            "sha256": fingerprint(value),
        })


def scan_text(text, source, findings, seen):
    for number, line in enumerate(text.splitlines(), 1):
        scan_line(line, source, number, findings, seen)


def scan_tree(root, label, findings, seen, incomplete):
    scanned = 0
    for path in root.rglob("*"):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        try:
            size = path.stat().st_size
            if size > MAX_FILE:
                incomplete.append(f"file over {MAX_FILE} bytes: {path}")
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:4096]:
            continue
        scanned += 1
        scan_text(data.decode("utf-8", "ignore"), f"{label}:{path}", findings, seen)
    return scanned


def scan_history(root, findings, seen):
    command = ["git", "log", "-p", "--all", "--no-ext-diff", "--text"]
    try:
        result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, str(error)
    if result.returncode != 0:
        return False, result.stderr.strip() or "git log failed"
    commit = "unknown"
    old_file = "unknown"
    new_file = "unknown"
    old_line = 0
    new_line = 0
    for line in result.stdout.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1][:12]
        elif line.startswith("--- "):
            old_file = line[4:].removeprefix("a/")
        elif line.startswith("+++ "):
            new_file = line[4:].removeprefix("b/")
        elif line.startswith("@@"):
            match = re.search(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
            if match:
                old_line, new_line = map(int, match.groups())
        elif line.startswith("+"):
            scan_line(line[1:], f"git:{commit}:{new_file}", new_line, findings, seen)
            new_line += 1
        elif line.startswith("-"):
            scan_line(line[1:], f"git:{commit}:{old_file}", old_line, findings, seen)
            old_line += 1
        elif line.startswith(" "):
            old_line += 1
            new_line += 1
    return True, "all refs scanned"


def demo():
    sample = "aB3+/xY7_=" + "qP9mN2vK6" + "rT4wZ8cD5" + "fG1hJ0"
    assert not is_entropy_candidate("A" * 40) and is_entropy_candidate(sample)


def main():
    demo()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", default=".", help="working tree root")
    parser.add_argument("--history", action="store_true", help="scan git log -p across all refs")
    parser.add_argument("--bundle", action="append", default=[], help="built client directory, repeatable")
    args = parser.parse_args()

    root = Path(args.path).resolve()
    if not root.is_dir():
        parser.error("--path must be a directory")

    incomplete = []
    findings = []
    seen = set()
    coverage = {"working_tree_files": scan_tree(root, "tree", findings, seen, incomplete)}

    if args.history:
        ok, detail = scan_history(root, findings, seen)
        coverage["git_history"] = detail
        if not ok:
            incomplete.append(f"git history: {detail}")

    bundle_files = 0
    for bundle in args.bundle:
        bundle_path = Path(bundle)
        if not bundle_path.is_absolute():
            bundle_path = root / bundle_path
        if not bundle_path.is_dir():
            incomplete.append(f"bundle missing: {bundle_path}")
            continue
        bundle_files += scan_tree(bundle_path.resolve(), "bundle", findings, seen, incomplete)
    if args.bundle:
        coverage["bundle_files"] = bundle_files

    result = {
        "status": "FINDING" if findings else ("INCOMPLETE" if incomplete else "PASS"),
        "coverage": coverage,
        "findings": findings,
        "skipped": incomplete,
    }
    print(json.dumps(result, indent=2))
    raise SystemExit(1 if findings else (2 if incomplete else 0))


if __name__ == "__main__":
    main()
