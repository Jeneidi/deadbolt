# Code, secrets, dependencies, and supply chain

Use from Phases 1 and 2. Commands assume the repository root. Create `reports/` only when the audit output path permits it. A finding is evidence for triage, not proof of exploitability.

## Contents

- Default selection
- Secret scanning
- Static analysis
- Dependency and malicious-package scanning
- Supply-chain manual review
- Optional corroboration
- Triage rules

## Default selection

Use installed tools only:

| Need | Default | Runner-up or complement |
|---|---|---|
| JS/TS and Python SAST | Semgrep | CodeQL for deeper project-wide dataflow; Bandit for Python |
| Current files, history, bundles | Gitleaks | TruffleHog to verify candidates; detect-secrets for baselines |
| Known dependency vulnerabilities | OSV-Scanner | Trivy for broad repository coverage |
| Intentional package malware | GuardDog | Manual manifest and install-script review |
| Component inventory | Syft | Trivy CycloneDX output |
| One containerized dependency pass | OWASP dep-scan | Use only when one command matters more than minimality |

Grype and Opengrep were dropped as redundant. Socket CLI was dropped from the no-account default because its strongest analysis is service-backed. njsscan was dropped for freshness. `npm audit` and `pip-audit` are cheap corroboration only: neither detects intentional malware.

## Secret scanning

Gitleaks scans all Git refs and the current directory, including generated output:

```sh
mkdir -p reports
gitleaks git --redact --no-banner --log-opts="--all" --report-format sarif --report-path reports/gitleaks-history.sarif .
gitleaks dir --redact --no-banner --max-decode-depth 2 --max-archive-depth 1 --report-format sarif --report-path reports/gitleaks-files.sarif .
```

Use TruffleHog only as a provider-aware second opinion. Verification creates outbound provider calls. Do not paste its JSON into logs.

```sh
trufflehog filesystem . --results=verified,unknown --json > reports/trufflehog-files.json
trufflehog git file://"$PWD" --results=verified,unknown --json > reports/trufflehog-git.json
```

Use detect-secrets to create a reviewable baseline, not as a history scanner:

```sh
detect-secrets scan . --all-files > reports/detect-secrets.baseline
```

Always run the bundled stdlib scanner first:

```sh
python3 scripts/secret_scan.py --path REPO --history --bundle REPO/.next/static
```

Never reveal a candidate. Record its location, detector, length, and short hash. For a confirmed leak, revoke or rotate first. Deleting source does not invalidate a leaked key.

## Static analysis

Semgrep is the default focused pass:

```sh
semgrep scan --config p/owasp-top-ten --config p/secrets --metrics=off --json --output reports/semgrep.json .
```

The registry configs download rules. `--metrics=off` prevents rule metrics. Confirm every source-to-sink path manually.

CodeQL is the slower deep dataflow pass:

```sh
codeql database create reports/codeql-js --language=javascript-typescript --source-root . && codeql database analyze reports/codeql-js codeql/javascript-queries:codeql-suites/javascript-security-and-quality.qls --format=sarif-latest --output=reports/codeql-js.sarif
codeql database create reports/codeql-py --language=python --source-root . && codeql database analyze reports/codeql-py codeql/python-queries:codeql-suites/python-security-and-quality.qls --format=sarif-latest --output=reports/codeql-py.sarif
```

Bandit is the Python-specific companion:

```sh
bandit -r . -f json -o reports/bandit.json --exclude ./.git,./node_modules,./.venv,./venv,./.next,./dist,./build
```

Use [code-patterns.md](code-patterns.md) to review the real boundary-to-sink path behind each alert. Local syntax alone cannot prove object authorization, tenancy, or reachability.

## Dependency and malicious-package scanning

OSV-Scanner is the default known-advisory scan across supported lockfiles and manifests:

```sh
osv-scanner scan source --recursive --format=json --output-file=reports/osv.json .
```

Trivy is the broad overlap when vulnerability, secret, misconfiguration, license, or SBOM coverage is useful:

```sh
trivy repo --scanners vuln,secret,misconfig --format json --output reports/trivy.json .
trivy fs --format cyclonedx --output reports/trivy.cdx.json .
```

Syft creates inventory but does not decide whether a component is vulnerable:

```sh
syft dir:. -o cyclonedx-json=reports/syft.cdx.json
trivy sbom reports/syft.cdx.json --format json --output reports/syft-vulns.json
```

GuardDog is the malicious-package default. Preserve its sandbox and do not add `--no-sandbox` casually.

```sh
test ! -f package.json || guarddog npm verify package.json --output-format=json > reports/guarddog-npm.json
test ! -f requirements.txt || guarddog pypi verify requirements.txt --output-format=json > reports/guarddog-pypi.json
```

Optional ecosystem corroboration:

```sh
test ! -f package-lock.json || npm audit --package-lock-only --json > reports/npm-audit.json
if test -f requirements.txt; then pip-audit -r requirements.txt --format=json > reports/pip-audit.json; fi
```

## Supply-chain manual review

Known-advisory tools cannot prove a package is benign. Review every manifest and lockfile for:

- A package name that is a one-character or scope variation of an expected dependency.
- Unexpected registry URLs, Git URLs, branches, tags, or mutable revisions.
- New or surprising `preinstall`, `install`, or `postinstall` scripts.
- Encoded payloads, subprocess execution, credential access, or outbound network behavior during installation.
- A package present in a manifest but absent from the lockfile, or a changed integrity value without an intentional upgrade.
- Unsupported or private lockfile formats that OSV-Scanner did not cover.

GuardDog findings are heuristic. Confirm the actual package source and install behavior before reporting a vulnerability.

## Optional corroboration

OWASP dep-scan is the one-command containerized alternative:

```sh
docker run --rm -v "$PWD:/app" ghcr.io/owasp-dep-scan/dep-scan:latest depscan --src /app --reports-dir /app/reports/dep-scan --profile research
```

Do not run overlapping tools merely to increase the count. Use a runner-up when the default cannot cover the language, manifest, or evidence question.

## Triage rules

- A scanner's severity is a lead. Rank the report by demonstrated impact and reachability.
- A secret prefix match is a candidate until the value and context prove it is credential material. A confirmed shipped credential is CRITICAL.
- A CVE match needs the installed version, affected range, reachable feature, and actual advisory evidence.
- A malicious-package alert needs source or install-script evidence. Similar naming alone is unverified.
- Preserve file and line, command and actual output, or another reproducible evidence trail for every confirmed finding.
- Any unavailable default tool or uncovered manifest is a skipped check and makes the relevant phase INCOMPLETE.
