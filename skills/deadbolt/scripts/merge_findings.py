#!/usr/bin/env python3
"""Normalize and deduplicate SARIF and OSV-Scanner findings.

Deduplication rule: findings merge when they share the same normalized CVE, or
when exact normalized file path, exact line, and a conservative rule class all
match. No line offset is allowed, and findings without either key stay separate.
"""

import argparse
import hashlib
import json
import re
import tempfile
from pathlib import Path


SEVERITIES = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
RULE_CLASSES = (
    ("sql-injection", r"(?:sql[-_. ]*injection|\bsqli\b|cwe[-_ ]?89\b)"),
    ("command-injection", r"(?:command[-_. ]*(?:line[-_. ]*)?injection|os[-_. ]*command[-_. ]*injection|shell[-_. ]*injection|cwe[-_ ]?78\b)"),
    ("path-traversal", r"(?:path[-_. ]*traversal|directory[-_. ]*traversal|cwe[-_ ]?22\b)"),
    ("cross-site-scripting", r"(?:cross[-_. ]*site[-_. ]*scripting|\bxss\b|cwe[-_ ]?79\b)"),
    ("server-side-request-forgery", r"(?:server[-_. ]*side[-_. ]*request[-_. ]*forgery|\bssrf\b|cwe[-_ ]?918\b)"),
    ("xml-external-entity", r"(?:xml[-_. ]*external[-_. ]*entit|\bxxe\b|cwe[-_ ]?611\b)"),
    ("unsafe-deserialization", r"(?:unsafe[-_. ]*deseriali|insecure[-_. ]*deseriali|cwe[-_ ]?502\b)"),
    ("hardcoded-secret", r"(?:hard[-_. ]*coded[-_. ]*(?:secret|credential|password|token|key)|hardcoded[-_. ]*(?:secret|credential|password|token|key)|generic[-_. ]*api[-_. ]*key|cwe[-_ ]?798\b)"),
    ("open-redirect", r"(?:open[-_. ]*redirect|url[-_. ]*redirection[-_. ]*to[-_. ]*untrusted|cwe[-_ ]?601\b)"),
)


def dictionaries(value):
    return value if isinstance(value, dict) else {}


def items(value):
    return value if isinstance(value, list) else []


def first_text(*values):
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def nested_text(value, key="text"):
    return first_text(dictionaries(value).get(key))


def find_cve(*values):
    stack = list(values)
    seen = 0
    while stack and seen < 10000:
        value = stack.pop()
        seen += 1
        if isinstance(value, str):
            match = CVE_RE.search(value)
            if match:
                return match.group(0).upper()
        elif isinstance(value, dict):
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
    return None


def severity_label(value, numeric=False):
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return None
    label = str(value).strip().upper().replace("_", "-")
    aliases = {
        "CRITICAL": "CRITICAL", "CRIT": "CRITICAL", "BLOCKER": "CRITICAL", "FATAL": "CRITICAL",
        "HIGH": "HIGH", "ERROR": "HIGH", "IMPORTANT": "HIGH",
        "MEDIUM": "MEDIUM", "MODERATE": "MEDIUM", "WARNING": "MEDIUM", "WARN": "MEDIUM",
        "LOW": "LOW", "NOTE": "LOW", "INFO": "LOW", "INFORMATIONAL": "LOW",
        "UNKNOWN": "UNKNOWN", "NONE": "UNKNOWN",
    }
    if label in aliases:
        return aliases[label]
    if numeric or label.startswith("SECURITY-SEVERITY/"):
        score = label.rsplit("/", 1)[-1]
        if re.fullmatch(r"\d+(?:\.\d+)?", score):
            number = float(score)
            if 9 <= number <= 10:
                return "CRITICAL"
            if 7 <= number < 9:
                return "HIGH"
            if 4 <= number < 7:
                return "MEDIUM"
            if 0 < number < 4:
                return "LOW"
    return None


def highest_severity(values):
    recognized = [value for value in values if value in SEVERITIES]
    return min(recognized, key=SEVERITIES.get) if recognized else "UNKNOWN"


def sarif_severity(result, rule):
    direct = []
    scores = []
    for owner in (dictionaries(result.get("properties")), dictionaries(rule.get("properties"))):
        for key in ("severity", "problem.severity"):
            direct.append(severity_label(owner.get(key)))
        for key in ("security-severity", "security_severity", "cvss", "cvssScore"):
            scores.append(severity_label(owner.get(key), numeric=True))
        for tag in items(owner.get("tags")):
            scores.append(severity_label(tag))
    explicit = highest_severity([value for value in direct + scores if value])
    if explicit != "UNKNOWN":
        return explicit
    default_level = dictionaries(rule.get("defaultConfiguration")).get("level")
    return severity_label(result.get("level")) or severity_label(default_level) or "UNKNOWN"


def normalize_path(value, repo_root):
    if not isinstance(value, str) or not value.strip():
        return None
    value = value.strip().replace("\\", "/")
    value = re.sub(r"^file://(?:localhost)?", "", value, flags=re.IGNORECASE)
    value = re.sub(r"%20", " ", value, flags=re.IGNORECASE)
    value = re.sub(r"/+", "/", value)
    root = repo_root.resolve().as_posix().rstrip("/")
    if value == root:
        value = "."
    elif value.startswith(root + "/"):
        value = value[len(root) + 1:]
    while value.startswith("./"):
        value = value[2:]
    absolute = value.startswith("/")
    parts = []
    for part in value.split("/"):
        if not part or part == ".":
            continue
        if part == ".." and parts and parts[-1] != "..":
            parts.pop()
        else:
            parts.append(part)
    normalized = "/".join(parts)
    return ("/" if absolute else "") + normalized if normalized else "."


def sarif_location(result, run, repo_root):
    locations = items(result.get("locations"))
    physical = dictionaries(dictionaries(locations[0]).get("physicalLocation")) if locations else {}
    artifact = dictionaries(physical.get("artifactLocation"))
    uri = artifact.get("uri")
    if not isinstance(uri, str) and isinstance(artifact.get("index"), int):
        artifacts = items(run.get("artifacts"))
        index = artifact["index"]
        if 0 <= index < len(artifacts):
            uri = dictionaries(dictionaries(artifacts[index]).get("location")).get("uri")
    line = dictionaries(physical.get("region")).get("startLine")
    if isinstance(line, str) and line.isdigit():
        line = int(line)
    if not isinstance(line, int) or isinstance(line, bool) or line < 1:
        line = None
    return normalize_path(uri, repo_root), line


def rule_class(finding):
    text = " ".join(str(finding.get(key) or "") for key in ("rule_id", "title")).lower()
    for name, pattern in RULE_CLASSES:
        if re.search(pattern, text):
            return name
    return None


def dedupe_key(finding):
    if finding["cve"]:
        return "cve", finding["cve"]
    category = rule_class(finding)
    if finding["file"] is not None and finding["line"] is not None and category:
        return "location", finding["file"], finding["line"], category
    return None


def add_fingerprint(finding):
    key = dedupe_key(finding) or (
        "unique", finding["tool"], finding["rule_id"], finding["title"],
        finding["file"], finding["line"], finding["cve"],
    )
    finding["fingerprint"] = hashlib.sha256(repr(key).encode("utf-8")).hexdigest()[:16]
    return finding


def sarif_findings(data, repo_root):
    findings = []
    for run in items(data.get("runs")):
        run = dictionaries(run)
        driver = dictionaries(dictionaries(run.get("tool")).get("driver"))
        tool = first_text(driver.get("name")) or "UNKNOWN"
        rules = {}
        for rule in items(driver.get("rules")):
            rule = dictionaries(rule)
            if isinstance(rule.get("id"), str):
                rules[rule["id"]] = rule
        for result in items(run.get("results")):
            result = dictionaries(result)
            rule_id = first_text(result.get("ruleId"))
            if rule_id is None and isinstance(result.get("ruleIndex"), int):
                index = result["ruleIndex"]
                driver_rules = items(driver.get("rules"))
                if 0 <= index < len(driver_rules):
                    rule_id = first_text(dictionaries(driver_rules[index]).get("id"))
            rule_id = rule_id or "UNKNOWN"
            rule = rules.get(rule_id, {})
            message = nested_text(result.get("message"))
            title = first_text(
                nested_text(rule.get("shortDescription")), rule.get("name"), message, rule_id
            ) or "UNKNOWN"
            file_name, line = sarif_location(result, run, repo_root)
            findings.append(add_fingerprint({
                "tool": tool,
                "rule_id": rule_id,
                "severity": sarif_severity(result, rule),
                "title": title,
                "file": file_name,
                "line": line,
                "cve": find_cve(rule_id, result, rule),
            }))
    return findings


def osv_severity(records):
    levels = []
    for record in records:
        record = dictionaries(record)
        for owner in (dictionaries(record.get("database_specific")), dictionaries(record.get("ecosystem_specific"))):
            levels.append(severity_label(owner.get("severity")))
        for entry in items(record.get("severity")):
            score = dictionaries(entry).get("score")
            levels.append(severity_label(score, numeric=True))
    return highest_severity([level for level in levels if level])


def osv_units(package):
    vulnerabilities = [dictionaries(value) for value in items(package.get("vulnerabilities"))]
    by_id = {value.get("id"): value for value in vulnerabilities if isinstance(value.get("id"), str)}
    grouped = set()
    units = []
    for group in items(package.get("groups")):
        ids = [value for value in items(dictionaries(group).get("ids")) if isinstance(value, str)]
        records = [by_id[value] for value in ids if value in by_id]
        if records:
            units.append(records)
            grouped.update(ids)
    units.extend([[value] for value in vulnerabilities if value.get("id") not in grouped])
    return units


def osv_findings(data, repo_root):
    findings = []
    for result in items(data.get("results")):
        result = dictionaries(result)
        source = dictionaries(result.get("source"))
        file_name = normalize_path(source.get("path"), repo_root)
        for package in items(result.get("packages")):
            package = dictionaries(package)
            package_data = dictionaries(package.get("package"))
            package_name = first_text(package_data.get("name"))
            for records in osv_units(package):
                primary = records[0]
                rule_id = first_text(primary.get("id")) or "UNKNOWN"
                summary = first_text(primary.get("summary"))
                title = summary or (f"{package_name}: {rule_id}" if package_name else rule_id)
                findings.append(add_fingerprint({
                    "tool": "OSV-Scanner",
                    "rule_id": rule_id,
                    "severity": osv_severity(records),
                    "title": title,
                    "file": file_name,
                    "line": None,
                    "cve": find_cve(records),
                }))
    return findings


def merge(findings):
    merged = {}
    for index, finding in enumerate(findings):
        key = dedupe_key(finding) or ("unique", index)
        if key not in merged:
            item = dict(finding)
            item["confirmed_by"] = [finding["tool"]]
            item["agreement_count"] = 1
            merged[key] = item
            continue
        item = merged[key]
        if SEVERITIES[finding["severity"]] < SEVERITIES[item["severity"]]:
            item["severity"] = finding["severity"]
        known = {tool.casefold() for tool in item["confirmed_by"]}
        if finding["tool"].casefold() not in known:
            item["confirmed_by"].append(finding["tool"])
            item["confirmed_by"].sort(key=str.casefold)
            item["agreement_count"] = len(item["confirmed_by"])
    return sorted(
        merged.values(),
        key=lambda item: (
            SEVERITIES[item["severity"]], -item["agreement_count"],
            item["file"] or "", item["line"] or 0, item["title"],
        ),
    )


def process_directory(input_dir, output_path=None):
    raw = []
    unparsed = 0
    output_resolved = output_path.resolve() if output_path else None
    paths = sorted(
        path for path in input_dir.rglob("*")
        if path.is_file() and path.suffix.lower() in {".json", ".sarif"}
    )
    for path in paths:
        if output_resolved is not None and path.resolve() == output_resolved:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("top level must be an object")
            if isinstance(data.get("runs"), list):
                raw.extend(sarif_findings(data, Path.cwd()))
            elif isinstance(data.get("results"), list):
                raw.extend(osv_findings(data, Path.cwd()))
            else:
                raise ValueError("unsupported scanner JSON")
        except (OSError, UnicodeError, ValueError, TypeError, IndexError, RecursionError):
            unparsed += 1
    merged = merge(raw)
    per_tool = {}
    for finding in raw:
        per_tool[finding["tool"]] = per_tool.get(finding["tool"], 0) + 1
    total = len(raw)
    summary = {
        "total_raw_findings": total,
        "merged_count": len(merged),
        "dedupe_ratio": round((total - len(merged)) / total, 4) if total else 0.0,
        "per_tool_counts": dict(sorted(per_tool.items(), key=lambda pair: pair[0].casefold())),
        "unparsed": unparsed,
    }
    return {"summary": summary, "findings": merged}


def text_summary(report):
    summary = report["summary"]
    lines = [
        f"Raw findings: {summary['total_raw_findings']}",
        f"Merged findings: {summary['merged_count']}",
        f"Deduplicated: {summary['dedupe_ratio']:.1%}",
        f"Unparsed files: {summary['unparsed']}",
    ]
    if summary["per_tool_counts"]:
        lines.append("Tools: " + ", ".join(
            f"{tool}={count}" for tool, count in summary["per_tool_counts"].items()
        ))
    for finding in report["findings"]:
        location = finding["file"] or "unknown location"
        if finding["line"] is not None:
            location += f":{finding['line']}"
        lines.append(
            f"[{finding['severity']}] {finding['title']} at {location}; "
            f"confirmed by {', '.join(finding['confirmed_by'])}"
        )
    return "\n".join(lines)


def demo():
    def sample(tool, severity, line, rule_id, message):
        return {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": tool}},
                "results": [{
                    "ruleId": rule_id,
                    "level": severity,
                    "message": {"text": message},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "./src/app.py"},
                        "region": {"startLine": line},
                    }}],
                }],
            }],
        }

    first = sarif_findings(sample("Semgrep", "warning", 10, "sql-injection", "CVE-2025-12345"), Path.cwd())
    second = sarif_findings(sample("Trivy", "error", 10, "CVE-2025-12345", "sql injection"), Path.cwd())
    separate_a = sarif_findings(sample("Semgrep", "note", 20, "xss", "cross-site scripting"), Path.cwd())
    separate_b = sarif_findings(sample("CodeQL", "error", 30, "js/xss", "cross-site scripting"), Path.cwd())
    merged = merge(first + second + separate_a + separate_b)
    cve = next(item for item in merged if item["cve"] == "CVE-2025-12345")
    assert len(merged) == 3
    assert cve["agreement_count"] == 2
    assert cve["severity"] == "HIGH"
    assert len([item for item in merged if item["cve"] is None]) == 2
    with tempfile.TemporaryDirectory() as directory:
        Path(directory, "broken.json").write_text("{{{", encoding="utf-8")
        assert process_directory(Path(directory))["summary"]["unparsed"] == 1


def main():
    demo()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="directory containing SARIF and OSV JSON")
    parser.add_argument("--output", type=Path, help="write normalized JSON here")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    args = parser.parse_args()
    if args.input is None and args.output is None:
        return
    if args.input is None or not args.input.is_dir():
        parser.error("--input must be a directory")
    if args.format == "json" and args.output is None:
        parser.error("--output is required for JSON format")
    report = process_directory(args.input, args.output)
    if args.format == "text":
        print(text_summary(report))
    else:
        try:
            args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        except OSError as error:
            parser.error(str(error))


if __name__ == "__main__":
    main()
