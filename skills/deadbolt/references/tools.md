# Consolidated tool inventory

This table consolidates every keeper or recommended repository in lanes A through D. Metadata was verified in the supplied research on 2026-08-07. `Not supplied` is intentional: the lane did not provide an install command or account answer, so this skill does not invent one.

| Tool | Lane | GitHub URL | Stars | Last push | License | Install command | Needs account? |
|---|---|---|---:|---|---|---|---|
| Semgrep | A | https://github.com/semgrep/semgrep | 16,130 | 2026-08-06 | LGPL-2.1 | `python3 -m pip install --user semgrep` | No, metrics off |
| CodeQL | A | https://github.com/github/codeql | 9,911 | 2026-08-06 | MIT | `brew install --cask codeql` | No for local/public use, terms apply |
| Bandit | A | https://github.com/PyCQA/bandit | 8,198 | 2026-08-04 | Apache-2.0 | `python3 -m pip install --user bandit` | No, local |
| Gitleaks | A | https://github.com/gitleaks/gitleaks | 28,512 | 2026-07-29 | MIT | `brew install gitleaks` | No, local |
| TruffleHog | A | https://github.com/trufflesecurity/trufflehog | 27,335 | 2026-08-06 | AGPL-3.0 | `brew install trufflehog` | No, verification may call providers |
| detect-secrets | A | https://github.com/Yelp/detect-secrets | 4,610 | 2026-04-02 | Apache-2.0 | `python3 -m pip install --user detect-secrets` | No, local |
| OSV-Scanner | A | https://github.com/google/osv-scanner | 10,744 | 2026-08-06 | Apache-2.0 | `brew install osv-scanner` | No, OSV/deps.dev network |
| Trivy | A, D | https://github.com/aquasecurity/trivy | 37,286 | 2026-08-06 | Apache-2.0 | `brew install trivy` | No, DB download |
| Syft | A | https://github.com/anchore/syft | 9,363 | 2026-08-06 | Apache-2.0 | `brew install syft` | No, local |
| GuardDog | A | https://github.com/DataDog/guarddog | 1,180 | 2026-08-04 | Apache-2.0 | `uv tool install guarddog` | No, registry download |
| OWASP dep-scan | A | https://github.com/owasp-dep-scan/dep-scan | 1,276 | 2026-08-06 | MIT | `docker pull ghcr.io/owasp-dep-scan/dep-scan:latest` | No, container and DB downloads |
| ZAP | B | https://github.com/zaproxy/zaproxy | 15,541 | 2026-08-06 | Apache-2.0 | `docker pull ghcr.io/zaproxy/zaproxy:stable` | Not supplied |
| Nuclei | B | https://github.com/projectdiscovery/nuclei | 30,342 | 2026-08-05 | MIT | `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` | Not supplied |
| Dalfox | B | https://github.com/hahwul/dalfox | 5,207 | 2026-08-06 | MIT | `brew install dalfox` | Not supplied |
| Schemathesis | B | https://github.com/schemathesis/schemathesis | 3,509 | 2026-08-06 | MIT | `uv tool install schemathesis` | Not supplied |
| testssl.sh | B | https://github.com/testssl/testssl.sh | 9,155 | 2026-08-04 | GPL-2.0 | `brew install testssl` | Not supplied |
| SSLyze | B | https://github.com/nabla-c0d3/sslyze | 3,768 | 2026-07-29 | AGPL-3.0 | `python3 -m pip install --upgrade sslyze` | Not supplied |
| CSP Evaluator | B | https://github.com/google/csp-evaluator | 402 | 2026-05-26 | Apache-2.0 | `npm install csp_evaluator` | Not supplied |
| Katana | B | https://github.com/projectdiscovery/katana | 17,281 | 2026-08-05 | MIT | `go install github.com/projectdiscovery/katana/cmd/katana@latest` | Not supplied |
| ffuf | B | https://github.com/ffuf/ffuf | 16,499 | 2026-07-19 | MIT | `brew install ffuf` | Not supplied |
| gau | B | https://github.com/lc/gau | 5,056 | 2026-03-20 | MIT | `go install github.com/lc/gau/v2/cmd/gau@latest` | Not supplied |
| promptfoo | C | https://github.com/promptfoo/promptfoo | 24,016 | 2026-08-06 | MIT | `npm install -g promptfoo` | Not supplied |
| garak | C | https://github.com/NVIDIA/garak | 8,723 | 2026-08-04 | Apache-2.0 | `python -m pip install -U garak` | Not supplied |
| augustus | C | https://github.com/praetorian-inc/augustus | 269 | 2026-08-06 | Apache-2.0 | `go install github.com/praetorian-inc/augustus/cmd/augustus@latest` | Not supplied |
| spikee | C | https://github.com/ReversecLabs/spikee | 230 | 2026-07-13 | Apache-2.0 | `python -m pip install spikee` | Not supplied |
| Snyk Agent Scan | C | https://github.com/snyk/agent-scan | 2,880 | 2026-08-06 | Apache-2.0 | `uv tool install --python 3.13 snyk-agent-scan` | Not supplied |
| Cisco MCP Scanner | C | https://github.com/cisco-ai-defense/mcp-scanner | 1,010 | 2026-08-06 | Apache-2.0 | `uv tool install --python 3.13 cisco-ai-mcp-scanner` | Not supplied |
| SkillSpector | C | https://github.com/NVIDIA/SkillSpector | 14,302 | 2026-08-06 | Apache-2.0 | `uv tool install git+https://github.com/NVIDIA/skillspector.git` | Not supplied |
| PurpleLlama | C | https://github.com/meta-llama/PurpleLlama | 4,333 | 2026-08-06 | NOASSERTION | `python -m pip install llamafirewall && llamafirewall configure` | Not supplied |
| NeMo Guardrails | C | https://github.com/NVIDIA-NeMo/Guardrails | 6,881 | 2026-08-06 | NOASSERTION | `python -m pip install nemoguardrails` | Not supplied |
| AgentDojo | C | https://github.com/ethz-spylab/agentdojo | 721 | 2026-06-02 | MIT | `python -m pip install agentdojo` | Not supplied |
| PIArena | C | https://github.com/sleeepeer/PIArena | 44 | 2026-04-28 | MIT | `git clone https://github.com/sleeepeer/PIArena.git && cd PIArena && python -m pip install -r requirements.txt && python -m pip install -e . && cd agents/agentdojo && python -m pip install -e . && cd ../..` | Not supplied |
| Checkov | D | https://github.com/bridgecrewio/checkov | 8,918 | 2026-08-02 | Apache-2.0 | Not supplied | Not supplied |
| KICS | D | https://github.com/Checkmarx/kics | 2,682 | 2026-08-05 | Apache-2.0 | Not supplied | Not supplied |
| tfsec | D | https://github.com/aquasecurity/tfsec | 7,026 | 2026-03-25 | MIT | Not supplied | Not supplied |
| Prowler | D | https://github.com/prowler-cloud/prowler | 14,543 | 2026-08-06 | Apache-2.0 | Not supplied | Cloud account for target |
| ScoutSuite | D | https://github.com/nccgroup/ScoutSuite | 7,786 | 2025-09-23 | GPL-2.0 | Not supplied | Cloud account for target |

Lane D recommends Trivy only when IaC or container configuration exists. Checkov and KICS overlap it, tfsec has moved scanning effort into Trivy, and Prowler or ScoutSuite are overkill for Vercel or Supabase unless a real AWS, Azure, or GCP account is in scope.
