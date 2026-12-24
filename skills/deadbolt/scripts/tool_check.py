#!/usr/bin/env python3
"""Report optional Deadbolt tool availability."""

import argparse
import json
import shutil
from pathlib import Path


EXECUTABLES = {
    "Semgrep": "semgrep",
    "CodeQL": "codeql",
    "Bandit": "bandit",
    "Gitleaks": "gitleaks",
    "TruffleHog": "trufflehog",
    "detect-secrets": "detect-secrets",
    "OSV-Scanner": "osv-scanner",
    "Trivy": "trivy",
    "Syft": "syft",
    "GuardDog": "guarddog",
    "OWASP dep-scan": "docker",
    "ZAP": "docker",
    "Nuclei": "nuclei",
    "Dalfox": "dalfox",
    "Schemathesis": "st",
    "testssl.sh": "testssl.sh",
    "SSLyze": "sslyze",
    "CSP Evaluator": "csp_evaluator",
    "Katana": "katana",
    "ffuf": "ffuf",
    "gau": "gau",
    "promptfoo": "promptfoo",
    "garak": "garak",
    "augustus": "augustus",
    "spikee": "spikee",
    "Snyk Agent Scan": "snyk-agent-scan",
    "Cisco MCP Scanner": "mcp-scanner",
    "SkillSpector": "skillspector",
    "PurpleLlama": "llamafirewall",
    "NeMo Guardrails": "nemoguardrails",
    "AgentDojo": "agentdojo",
    "PIArena": "piarena",
}

COVERAGE = {
    "Semgrep": "no broad SAST rules",
    "CodeQL": "no deep dataflow SAST",
    "Bandit": "no Python-specific SAST",
    "Gitleaks": "no full-history secret scan",
    "TruffleHog": "no provider-verified secret scan",
    "detect-secrets": "no entropy-based secret scan",
    "OSV-Scanner": "no dependency CVE data",
    "Trivy": "no container or IaC scan",
    "Syft": "no software bill of materials",
    "GuardDog": "no malicious-package analysis",
    "OWASP dep-scan": "no dependency risk correlation",
    "ZAP": "no passive DAST baseline",
    "Nuclei": "no template-based exposure scan",
    "Dalfox": "no active XSS analysis",
    "Schemathesis": "no OpenAPI property testing",
    "testssl.sh": "no TLS cipher analysis",
    "SSLyze": "no second-opinion TLS scan",
    "CSP Evaluator": "no CSP policy analysis",
    "Katana": "no bounded endpoint discovery",
    "ffuf": "no forced-browsing discovery",
    "gau": "no historical URL discovery",
    "promptfoo": "no repeatable LLM red-team suite",
    "garak": "no LLM vulnerability probes",
    "augustus": "no prompt-injection payload scan",
    "spikee": "no automated LLM red teaming",
    "Snyk Agent Scan": "no MCP configuration scan",
    "Cisco MCP Scanner": "no MCP server scan",
    "SkillSpector": "no agent-skill source scan",
    "PurpleLlama": "no LLM firewall evaluation",
    "NeMo Guardrails": "no guardrail evaluation",
    "AgentDojo": "no agent attack benchmark",
    "PIArena": "no indirect-injection benchmark",
}

EXCLUDED = {
    "Checkov": "overlaps Trivy for IaC",
    "KICS": "overlaps Trivy for IaC",
    "tfsec": "scanning effort moved into Trivy",
    "Prowler": "requires a real cloud account",
    "ScoutSuite": "requires a real cloud account",
}


def inventory():
    table = Path(__file__).resolve().parent.parent / "references" / "tools.md"
    rows = []
    for line in table.read_text(encoding="utf-8").splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 8 or cells[0] in {"Tool", "---"} or set(cells[0]) == {"-"}:
            continue
        name, lane, _, _, _, _, install, _ = cells
        install = install[1:-1] if install.startswith("`") and install.endswith("`") else install
        if name in EXCLUDED:
            continue
        rows.append(
            {
                "name": name,
                "present": shutil.which(EXECUTABLES[name]) is not None,
                "install_command": install,
                "coverage_lost": COVERAGE[name],
                "lane": [part.strip() for part in lane.split(",")],
            }
        )
    return rows


def report():
    tools = inventory()
    missing = [tool for tool in tools if not tool["present"]]
    return {
        "tools": tools,
        "summary": {
            "present": len(tools) - len(missing),
            "missing": len(missing),
            "coverage_lost": [tool["coverage_lost"] for tool in missing],
        },
        "excluded": [{"name": name, "reason": reason} for name, reason in EXCLUDED.items()],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="emit JSON (default)")
    output.add_argument("--brief", action="store_true", help="emit one readable line per tool")
    args = parser.parse_args()
    data = report()
    if not args.brief:
        print(json.dumps(data, indent=2))
        return
    for tool in data["tools"]:
        status = "present" if tool["present"] else "missing"
        detail = "full coverage" if tool["present"] else tool["coverage_lost"]
        print(f"{tool['name']}: {status} ({detail}); install: {tool['install_command']}")
    for tool in data["excluded"]:
        print(f"{tool['name']}: excluded ({tool['reason']})")
    summary = data["summary"]
    print(f"Summary: {summary['present']} present, {summary['missing']} missing")


if __name__ == "__main__":
    main()
