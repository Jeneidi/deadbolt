# Deadbolt coverage matrix

Source of truth: `tools.md`, `code-and-deps.md`, `live-web.md`, `llm-injection.md`, `stack-config.md`, and `SKILL.md`.

## 1. Matrix

| Check class | External tools from `tools.md` | Deadbolt scripts | Verdict / concrete limit |
|---|---|---|---|
| Secrets in source | Gitleaks, TruffleHog, detect-secrets, Trivy | `secret_scan.py` | COVERED BY TOOLS |
| Secrets in Git history | Gitleaks, TruffleHog | `secret_scan.py --history` | COVERED BY TOOLS |
| Secrets in built client bundles | Gitleaks, Trivy | `secret_scan.py --bundle` | COVERED BY TOOLS |
| Dependency known CVEs | OSV-Scanner, Trivy, OWASP dep-scan | none | COVERED BY TOOLS |
| Malicious and typosquatted packages | GuardDog | none | GAP: GuardDog is heuristic malware detection; no dedicated typosquat proof |
| Source code weaknesses, file by file | Semgrep, CodeQL, Bandit | `code_review.py` | COVERED BY DEADBOLT: measured recall and false alarms are in `bench/README.md` of the repository; a model can miss flaws that span many files |
| Framework misconfiguration | Nuclei | `stack_detect.py` | GAP: generic live misconfig checks do not establish framework settings |
| IaC and cloud config | Trivy, Checkov, KICS, tfsec, Prowler, ScoutSuite | none | COVERED BY TOOLS: cloud scanners require an in-scope cloud account |
| TLS and cipher analysis | testssl.sh, SSLyze | none | COVERED BY TOOLS |
| Security header correctness | ZAP, Nuclei | `header_check.py` | COVERED BY TOOLS |
| CSP quality | CSP Evaluator, ZAP | `header_check.py` | COVERED BY TOOLS |
| CORS and cookie flags | ZAP | `header_check.py` | GAP: CORS reflection and full cookie scope proof remain manual and partial |
| Content and route discovery | Katana, gau, ffuf | `route_inventory.py` | COVERED BY TOOLS |
| Injection and XSS on a live target | Dalfox, ZAP | `injection_probe.py` | GAP: Dalfox is XSS-focused; ZAP baseline is passive, not a broad injection battery |
| API schema fuzzing | Schemathesis | none | COVERED BY TOOLS: default run is GET-only; mutating/stateful runs require consent |
| Object-level authorization | none | `authz_probe.py` | COVERED BY DEADBOLT |
| Authentication and session handling | ZAP | `authz_probe.py`, `header_check.py` | GAP: no listed tool proves complete login, session, and lifecycle behavior |
| Database row-level authorization | none | none | GAP: no listed scanner understands Supabase RLS; sink proof needs database access |
| Prompt injection, direct | promptfoo, garak, augustus, spikee, PurpleLlama | `injection_probe.py` | COVERED BY TOOLS |
| Prompt injection, indirect | promptfoo, garak, spikee, AgentDojo, PIArena | `injection_probe.py` | COVERED BY TOOLS |
| LLM output handling and exfiltration | promptfoo, garak, PurpleLlama | `injection_probe.py` | COVERED BY TOOLS |
| Agent and tool authorization | Snyk Agent Scan, AgentDojo | none | GAP: no tool proves app-specific server-side object and action authorization |
| MCP server security | Cisco MCP Scanner, SkillSpector, Snyk Agent Scan | none | GAP: static checks do not prove runtime sandboxing, pinning, or execution safety |

## 2. Verdict counts

The table assigns exactly one verdict to each check class.

## 3. Overlap analysis

- Secrets: Gitleaks is the default; TruffleHog verifies candidates with provider checks; detect-secrets creates a baseline. These are complementary roles.
- SAST: Semgrep is the default; CodeQL is the deeper dataflow pass; Bandit is the Python companion.
- Dependencies: OSV-Scanner is the default known-advisory scan; Trivy is broad overlap; OWASP dep-scan is the one-command container alternative. Syft inventories components and does not decide vulnerability status.
- Live checks: ZAP is the bounded passive baseline; Nuclei is the scoped misconfiguration pass; Dalfox is active XSS; Schemathesis is API schema testing; testssl.sh is the TLS default and SSLyze the structured cross-check. Katana is bounded crawl, gau is passive history, and ffuf is aggressive discovery.
- IaC and cloud: Trivy is the recommended IaC choice. Checkov and KICS overlap Trivy. tfsec is live, but Aqua moved scanning effort into Trivy. Prowler and ScoutSuite need a real AWS, Azure, or GCP account and are overkill for a Vercel or Supabase site.
- LLM tools: the supplied lane names payload sets and scanner surfaces, but does not assign a default or call any pair redundant. No ranking is invented here.

## 4. Honest summary

With every recommended tool installed, 14 of 23 classes have external-tool coverage. One additional class, object-level authorization, is covered by Deadbolt's own proof script.

With none installed, the fresh plugin's own scripts cover 7 of 23 classes: source secrets, Git history secrets, built-bundle secrets, security headers, object authorization, direct prompt injection, and indirect prompt injection. This is the default state and the coverage is thin.

The 8 remaining classes even with everything installed are: malicious and typosquatted packages; framework misconfiguration; CORS and cookie flags; injection and XSS on a live target; authentication and session handling; database row-level authorization; agent and tool authorization; MCP server security.
