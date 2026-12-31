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
import sys
import warnings
from pathlib import Path

from code_review import decode, own_files

try:
    import tomllib
except ModuleNotFoundError:
    tomllib = None

MAX_FILE = 64 * 1024 * 1024
BUILTIN_PATTERN_COUNT = 12
RULES_PATH = Path(__file__).parent.parent / "rules" / "gitleaks.toml"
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


def compile_regex(pattern):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", FutureWarning)
        return re.compile(pattern)


def compile_allowlist(raw):
    compiled = {"condition": raw.get("condition", "OR").upper(), "target": raw.get("regexTarget", "secret")}
    for key in ("paths", "regexes"):
        compiled[key] = []
        for pattern in raw.get(key, []):
            try:
                compiled[key].append(compile_regex(pattern))
            except re.error:
                if "(?i)" not in pattern:
                    continue
                try:
                    compiled[key].append(compile_regex("(?i:" + pattern.replace("(?i)", "") + ")"))
                except re.error:
                    pass
    compiled["stopwords"] = [word.lower() for word in raw.get("stopwords", [])]
    return compiled


def load_vendored_rules():
    if tomllib is None:
        return [], [], [], "vendored rules unavailable: tomllib requires Python 3.11+"
    try:
        if RULES_PATH.stat().st_size > MAX_FILE:
            raise ValueError(f"rules file over {MAX_FILE} bytes")
        with RULES_PATH.open("rb") as handle:
            config = tomllib.load(handle)
    except (OSError, ValueError) as error:
        return [], [], [], f"vendored rules unavailable: {error}"

    rules = []
    skipped = []
    for raw in config.get("rules", []):
        try:
            pattern = compile_regex(raw["regex"])
            secret_group = int(raw.get("secretGroup", 0))
            if secret_group > pattern.groups:
                raise ValueError(f"secretGroup {secret_group} exceeds {pattern.groups} groups")
            rules.append({
                "id": raw["id"],
                "description": raw["description"],
                "regex": pattern,
                "secret_group": secret_group,
                "entropy": float(raw.get("entropy", 0)),
                "keywords": tuple(keyword.lower() for keyword in raw.get("keywords", [])),
                "allowlists": [compile_allowlist(item) for item in raw.get("allowlists", [])],
            })
        except (KeyError, TypeError, ValueError, re.error) as error:
            skipped.append((raw.get("id", "unknown"), str(error)))

    global_raw = config.get("allowlist")
    global_allowlists = [compile_allowlist(global_raw)] if global_raw else []
    return rules, skipped, global_allowlists, None


def is_allowlisted(allowlists, source, line, match, secret):
    for allowlist in allowlists:
        target = {"line": line, "match": match}.get(allowlist["target"], secret)
        checks = []
        if allowlist["paths"]:
            checks.append(any(pattern.search(source) for pattern in allowlist["paths"]))
        if allowlist["regexes"]:
            checks.append(any(pattern.search(target) for pattern in allowlist["regexes"]))
        if allowlist["stopwords"]:
            lowered = secret.lower()
            checks.append(any(word in lowered for word in allowlist["stopwords"]))
        if checks and (all(checks) if allowlist["condition"] == "AND" else any(checks)):
            return True
    return False


def jwt_role(value):
    try:
        part = value.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return payload.get("role")
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None


def scan_line(text, source, line_number, findings, seen, vendored_rules=(), global_allowlists=()):
    if is_allowlisted(global_allowlists, source, text, "", ""):
        return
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
    lowered = text.lower()
    for rule in vendored_rules:
        if rule["keywords"] and not any(keyword in lowered for keyword in rule["keywords"]):
            continue
        for match in rule["regex"].finditer(text):
            groups = match.groups()
            value = match.group(rule["secret_group"]) if rule["secret_group"] else next((group for group in groups if group), match.group(0))
            if not value or (rule["entropy"] and entropy(value) <= rule["entropy"]):
                continue
            if is_allowlisted(global_allowlists, source, text, match.group(0), value):
                continue
            if is_allowlisted(rule["allowlists"], source, text, match.group(0), value):
                continue
            candidates.append((f"gitleaks:{rule['id']}", value))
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


def scan_text(text, source, findings, seen, vendored_rules, global_allowlists):
    for number, line in enumerate(text.splitlines(), 1):
        scan_line(line, source, number, findings, seen, vendored_rules, global_allowlists)


def scan_tree(root, label, findings, seen, incomplete, vendored_rules, global_allowlists, left_out=None):
    scanned, folders = 0, []
    for path in own_files(root, folders, enter={".next", ".nuxt", "vendor", "coverage"}, failed=lambda error: incomplete.append(f"unreadable folder: {error.filename}: {error.strerror}")):
        try:
            size = path.stat().st_size
            if size > MAX_FILE:
                incomplete.append(f"file over {MAX_FILE} bytes: {path}")
                continue
            data = path.read_bytes()
        except OSError as error:
            incomplete.append(f"unreadable: {path}: {error.strerror}")
            continue
        text = decode(data)
        if text is None:
            continue
        scanned += 1
        scan_text(text, f"{label}:{path}", findings, seen, vendored_rules, global_allowlists)
    incomplete += [f"symbolic link to a folder: {folder}" for folder in folders if Path(folder).is_symlink()]
    if left_out is not None:
        left_out += [folder for folder in folders if not Path(folder).is_symlink()]
    if not scanned:
        incomplete.append(f"no readable files in {root}")
    return scanned


def scan_history(root, findings, seen, vendored_rules, global_allowlists):
    command = ["git", "log", "-p", "--all", "--no-ext-diff", "--text"]
    try:
        result = subprocess.run(command, cwd=root, capture_output=True, text=True, errors="replace", timeout=120, check=False)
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
            scan_line(line[1:], f"git:{commit}:{new_file}", new_line, findings, seen, vendored_rules, global_allowlists)
            new_line += 1
        elif line.startswith("-"):
            scan_line(line[1:], f"git:{commit}:{old_file}", old_line, findings, seen, vendored_rules, global_allowlists)
            old_line += 1
        elif line.startswith(" "):
            old_line += 1
            new_line += 1
    return True, "all refs scanned"


def demo():
    sample = "aB3+/xY7_=" + "qP9mN2vK6" + "rT4wZ8cD5" + "fG1hJ0"
    assert not is_entropy_candidate("A" * 40) and is_entropy_candidate(sample)
    assert subprocess.run([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\x89PNG')"], capture_output=True, text=True, errors="replace", check=False).stdout.startswith("\ufffd")
    rules, skipped, global_allowlists, error = load_vendored_rules()
    if error:
        return rules, skipped, global_allowlists, error
    assert len(rules) > 100
    findings = []
    scan_line("aws_key = " + "AKIA" + "A2B3C4D5E6F7G2H3", "demo", 1, findings, set(), rules, global_allowlists)
    assert any(finding["detector"] == "gitleaks:aws-access-token" for finding in findings)
    findings = []
    scan_line("commit = " + "0123456789abcdef" * 2 + "01234567", "demo", 1, findings, set(), rules, global_allowlists)
    assert not findings
    return rules, skipped, global_allowlists, error


def main():
    vendored_rules, vendored_skipped, global_allowlists, rules_error = demo()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", default=".", help="working tree root")
    parser.add_argument("--history", action="store_true", help="scan git log -p across all refs")
    parser.add_argument("--bundle", action="append", default=[], help="built client directory, repeatable")
    args = parser.parse_args()

    root = Path(args.path).resolve()
    if not root.is_dir():
        parser.error("--path must be a directory")

    incomplete = []
    if rules_error:
        incomplete.append(rules_error)
    findings = []
    seen = set()
    left_out = []
    coverage = {"working_tree_files": scan_tree(root, "tree", findings, seen, incomplete, vendored_rules, global_allowlists, left_out), "installed_folders_left_out": left_out}

    if args.history:
        ok, detail = scan_history(root, findings, seen, vendored_rules, global_allowlists)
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
        bundle_files += scan_tree(bundle_path.resolve(), "bundle", findings, seen, incomplete, vendored_rules, global_allowlists, left_out)
    if args.bundle:
        coverage["bundle_files"] = bundle_files

    result = {
        "status": "FINDING" if findings else ("INCOMPLETE" if incomplete else "PASS"),
        "coverage": coverage,
        "rules": {
            "builtin_patterns": BUILTIN_PATTERN_COUNT,
            "vendored_rules_loaded": len(vendored_rules),
            "vendored_rules_skipped": len(vendored_skipped),
        },
        "findings": findings,
        "skipped": incomplete,
    }
    print(json.dumps(result, indent=2))
    raise SystemExit(1 if findings else (2 if incomplete else 0))


if __name__ == "__main__":
    main()
