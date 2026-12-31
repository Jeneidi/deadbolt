#!/bin/sh
# Run bounded audit helpers in phase order. Manual proof remains required.
set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=.
URL=
BUNDLE=
OPENAPI=
LLM_URL=
JSON_PATH=message
WORDLIST=
REPORT=
AGGRESSIVE=0
CODE_REVIEW=0
MAX_USD=1

usage() {
  printf '%s\n' \
    'Usage: run_audit.sh [options]' \
    '  --path PATH          repository root' \
    '  --url URL            owned live origin' \
    '  --bundle DIR         built client directory' \
    '  --openapi URL        OpenAPI document for GET-only Schemathesis' \
    '  --llm-url URL        authorized LLM endpoint' \
    '  --json-path PATH     request message field (default: message)' \
    '  --wordlist FILE      small ffuf wordlist, aggressive mode only' \
    '  --report FILE        output Markdown report' \
    '  --code-review        send the source to the model behind the claude command for review;' \
    '                       values in .env and key files are hidden, other passwords in source are not' \
    '  --max-usd N          spend cap for --code-review at list price (default: 1)' \
    '  --setup [ARGS]       run setup.sh with the remaining arguments and exit' \
    '  --aggressive         allow explicitly gated live checks' \
    '  --help               show this help'
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --path) ROOT=$2; shift 2 ;;
    --url) URL=$2; shift 2 ;;
    --bundle) BUNDLE=$2; shift 2 ;;
    --openapi) OPENAPI=$2; shift 2 ;;
    --llm-url) LLM_URL=$2; shift 2 ;;
    --json-path) JSON_PATH=$2; shift 2 ;;
    --wordlist) WORDLIST=$2; shift 2 ;;
    --report) REPORT=$2; shift 2 ;;
    --code-review) CODE_REVIEW=1; shift ;;
    --max-usd) MAX_USD=$2; shift 2 ;;
    --setup) shift; exec sh "$SCRIPT_DIR/setup.sh" "$@" ;;
    --aggressive) AGGRESSIVE=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ ! -d "$ROOT" ]; then
  printf 'Not a directory: %s\n' "$ROOT" >&2
  exit 2
fi
ROOT=$(CDPATH= cd -- "$ROOT" && pwd)

TOOL_JSON=$(python3 "$SCRIPT_DIR/tool_check.py") || exit 2
TOOL_BRIEF=$(python3 "$SCRIPT_DIR/tool_check.py" --brief) || exit 2
MISSING_TOOLS=$(printf '%s' "$TOOL_JSON" | python3 -c 'import json, sys; print(json.load(sys.stdin)["summary"]["missing"])') || exit 2
printf 'Deadbolt dependency coverage\n%s\n' "$TOOL_BRIEF"
if [ "$MISSING_TOOLS" -gt 0 ]; then
  printf 'Continue with reduced coverage. Install supported missing tools with: sh %s/setup.sh --group all --yes\n' "$SCRIPT_DIR"
fi

if [ -z "$REPORT" ]; then
  REPORT="$ROOT/deadbolt-report-$(date +%Y%m%d-%H%M%S).md"
fi
if [ -e "$REPORT" ]; then
  printf 'Refusing to overwrite existing report: %s\n' "$REPORT" >&2
  exit 2
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/deadbolt.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
ROUTES="$WORK/routes.json"

{
  printf '# Deadbolt Execution Report\n\n'
  printf '**Executive verdict:** INCOMPLETE\n\n'
  printf '**Phase coverage:** deterministic local and bounded live helpers only. Manual route classification, database proof, impact triage, and side-effect log review remain required.\n\n'
  printf '**Repository:** `%s`\n\n' "$ROOT"
  if [ -n "$URL" ]; then printf '**Owned live URL:** `%s`\n\n' "$URL"; fi
  printf 'A zero exit from one command proves only the check named beside it. Output of the secret scanners is never copied into this report. The code review hides values that look like secrets, but read this report before you share it.\n'
  printf '\n## Dependency coverage\n\n```text\n%s\n```\n' "$TOOL_BRIEF"
} > "$REPORT"

section() {
  printf '\n## %s\n\n' "$1" >> "$REPORT"
}

skip() {
  printf -- '- SKIPPED: %s\n' "$1" >> "$REPORT"
}

run_safe() {
  title=$1
  shift
  output="$WORK/command.out"
  "$@" > "$output" 2>&1
  code=$?
  printf '### %s\n\n' "$title" >> "$REPORT"
  printf 'Exit: `%s`\n\n```text\n' "$code" >> "$REPORT"
  sed -n '1,400p' "$output" >> "$REPORT"
  printf '\n```\n\n' >> "$REPORT"
  lines=$(wc -l < "$output" | tr -d ' ')
  if [ "$lines" -gt 400 ]; then printf 'INCOMPLETE COPY: %s of %s lines shown. Run the command by itself to see the rest.\n\n' 400 "$lines" >> "$REPORT"; fi
  return 0
}

run_sensitive() {
  title=$1
  shift
  output="$WORK/command.out"
  "$@" > "$output" 2>&1
  code=$?
  bytes=$(wc -c < "$output" | tr -d ' ')
  printf '### %s\n\n' "$title" >> "$REPORT"
  printf 'Exit: `%s`. Output bytes: `%s`. Raw output withheld because it may contain credentials.\n\n' "$code" "$bytes" >> "$REPORT"
  return 0
}

section 'Phase 0: Scope and stack'
run_safe 'Stack detection' python3 "$SCRIPT_DIR/stack_detect.py" --path "$ROOT"
skip 'Ownership confirmation and production versus staging must be recorded by the invoking agent.'

section 'Phase 1: Secrets'
if [ -n "$BUNDLE" ]; then
  run_safe 'Working tree, Git history, and bundle scanner' python3 "$SCRIPT_DIR/secret_scan.py" --path "$ROOT" --history --bundle "$BUNDLE"
else
  run_safe 'Working tree and Git history scanner' python3 "$SCRIPT_DIR/secret_scan.py" --path "$ROOT" --history
  if [ -f "$ROOT/package.json" ] && command -v npm >/dev/null 2>&1; then
    run_safe 'Existing application build' sh -c 'cd "$1" && npm run build' sh "$ROOT"
    bundle_found=0
    for candidate in "$ROOT/.next/static" "$ROOT/dist" "$ROOT/build"; do
      if [ -d "$candidate" ]; then
        bundle_found=1
        run_safe "Built client bundle: $candidate" python3 "$SCRIPT_DIR/secret_scan.py" --path "$ROOT" --bundle "$candidate"
      fi
    done
    if [ "$bundle_found" -eq 0 ]; then skip 'Build produced no .next/static, dist, or build directory.'; fi
  else
    skip 'Built client bundle was not supplied and an npm build was not available.'
  fi
fi
if command -v gitleaks >/dev/null 2>&1; then
  (cd "$ROOT" && gitleaks git --redact --no-banner --log-opts="--all" --report-format sarif --report-path "$WORK/gitleaks-history.sarif" .) > "$WORK/command.out" 2>&1
  code=$?
  printf '### Gitleaks full history\n\nExit: `%s`. SARIF withheld from the report because findings can be sensitive.\n\n' "$code" >> "$REPORT"
  (cd "$ROOT" && gitleaks dir --redact --no-banner --max-decode-depth 2 --max-archive-depth 1 --report-format sarif --report-path "$WORK/gitleaks-files.sarif" .) > "$WORK/command.out" 2>&1
  code=$?
  printf '### Gitleaks current files\n\nExit: `%s`. SARIF withheld from the report because findings can be sensitive.\n\n' "$code" >> "$REPORT"
else
  skip 'Gitleaks is not installed.'
fi
if command -v trufflehog >/dev/null 2>&1; then
  run_sensitive 'TruffleHog filesystem' sh -c 'cd "$1" && trufflehog filesystem . --results=verified,unknown --json' sh "$ROOT"
  run_sensitive 'TruffleHog Git history' trufflehog git "file://$ROOT" --results=verified,unknown --json
else
  skip 'TruffleHog is not installed.'
fi
if command -v detect-secrets >/dev/null 2>&1; then
  run_sensitive 'detect-secrets baseline' sh -c 'cd "$1" && detect-secrets scan . --all-files' sh "$ROOT"
else
  skip 'detect-secrets is not installed.'
fi

section 'Phase 2: Static analysis and dependencies'
if [ "$CODE_REVIEW" -eq 1 ]; then
  run_safe 'Code review of every source file' python3 "$SCRIPT_DIR/code_review.py" --path "$ROOT" --max-usd "$MAX_USD" --sarif "$WORK/code-review.sarif" --text
else
  skip 'The code review of every source file needs --code-review, because it sends the source to a model provider.'
fi
if command -v semgrep >/dev/null 2>&1; then
  run_sensitive 'Semgrep OWASP and secrets rules' sh -c 'cd "$1" && semgrep scan --config p/owasp-top-ten --config p/secrets --metrics=off --json .' sh "$ROOT"
else
  skip 'Semgrep is not installed.'
fi
if command -v codeql >/dev/null 2>&1; then
  skip 'CodeQL is installed, but language-specific database creation requires stack-aware manual selection. See references/code-and-deps.md.'
else
  skip 'CodeQL is not installed.'
fi
if command -v bandit >/dev/null 2>&1 && [ -f "$ROOT/requirements.txt" -o -f "$ROOT/pyproject.toml" ]; then
  run_safe 'Bandit Python scan' bandit -r "$ROOT" -f json --exclude "$ROOT/.git,$ROOT/node_modules,$ROOT/.venv,$ROOT/venv,$ROOT/.next,$ROOT/dist,$ROOT/build"
else
  skip 'Bandit is unavailable or no Python manifest was detected.'
fi
if command -v osv-scanner >/dev/null 2>&1; then
  run_safe 'OSV dependency scan' osv-scanner scan source --recursive --format=json "$ROOT"
else
  skip 'OSV-Scanner is not installed.'
fi
if command -v trivy >/dev/null 2>&1; then
  run_sensitive 'Trivy repository scan' trivy repo --scanners vuln,secret,misconfig --format json "$ROOT"
else
  skip 'Trivy is not installed.'
fi
if command -v syft >/dev/null 2>&1; then
  run_safe 'Syft component inventory' syft "dir:$ROOT" -o cyclonedx-json
else
  skip 'Syft is not installed.'
fi
if command -v guarddog >/dev/null 2>&1; then
  if [ -f "$ROOT/package.json" ]; then run_safe 'GuardDog npm' guarddog npm verify "$ROOT/package.json" --output-format=json; fi
  if [ -f "$ROOT/requirements.txt" ]; then run_safe 'GuardDog PyPI' guarddog pypi verify "$ROOT/requirements.txt" --output-format=json; fi
else
  skip 'GuardDog is not installed.'
fi

section 'Phase 3: Access control'
python3 "$SCRIPT_DIR/route_inventory.py" --path "$ROOT" --output "$ROUTES" > "$WORK/command.out" 2>&1
code=$?
printf '### Route inventory\n\nExit: `%s`.\n\n```json\n' "$code" >> "$REPORT"
sed -n '1,800p' "$ROUTES" >> "$REPORT"
printf '\n```\n\n' >> "$REPORT"
if [ -n "$URL" ]; then
  run_safe 'Anonymous authorization probes' python3 "$SCRIPT_DIR/authz_probe.py" --routes "$ROUTES" --base-url "$URL"
else
  skip 'No live URL was supplied, so authorization probes could not run.'
fi
skip 'Every route still needs intentional public or protected classification plus user A and user B object IDs and credentials.'

section 'Phase 4: Backend data layer'
if command -v supabase >/dev/null 2>&1 && [ -d "$ROOT/supabase" ]; then
  run_safe 'Supabase database lint' sh -c 'cd "$1" && supabase db lint --linked --schema public --level warning --fail-on warning' sh "$ROOT"
else
  skip 'Supabase CLI is unavailable or no Supabase directory was detected.'
fi
if command -v firebase >/dev/null 2>&1 && [ -f "$ROOT/firebase.json" ]; then
  skip 'Firebase is installed. Emulator authorization tests require the repository test command and configured disposable data, so run the exact command in references/stack-config.md after review.'
else
  skip 'Firebase tooling or configuration was not detected.'
fi
skip 'Run the supplied Supabase SQL or equivalent database authorization proof with authorized database access.'

section 'Phase 5: Live surface'
if [ -n "$URL" ]; then
  run_safe 'Header correctness' python3 "$SCRIPT_DIR/header_check.py" --url "$URL"
  if command -v nuclei >/dev/null 2>&1; then run_safe 'Nuclei scoped pass' nuclei -u "$URL" -tags misconfig,exposure,tech -pt http -etags dos,fuzz,intrusive -ni -rl 2 -bs 1 -c 1 -timeout 10 -retries 0 -no-color; else skip 'Nuclei is not installed.'; fi
  if command -v katana >/dev/null 2>&1; then run_safe 'Katana bounded discovery' katana -u "$URL" -d 2 -ct 30s -c 1 -p 1 -rl 2 -retry 0 -timeout 10 -mdp 100 -jc -iqp -dr -duc -silent; else skip 'Katana is not installed.'; fi
  if command -v testssl.sh >/dev/null 2>&1; then run_safe 'testssl.sh fast pass' testssl.sh --fast --warnings batch --color 0 "$URL"; else skip 'testssl.sh is not installed.'; fi
  if [ "$AGGRESSIVE" -eq 1 ] && command -v dalfox >/dev/null 2>&1; then run_safe 'Dalfox active XSS pass' dalfox scan "$URL" --worker 1 --delay 1000 --rate-limit 1 --timeout 10 --retries 0 --skip-headless --skip-bav; else skip 'Dalfox requires --aggressive and an installed binary.'; fi
  if [ "$AGGRESSIVE" -eq 1 ] && [ -n "$WORDLIST" ] && command -v ffuf >/dev/null 2>&1; then run_safe 'ffuf bounded discovery' ffuf -w "$WORDLIST" -u "$URL/FUZZ" -X GET -t 1 -rate 2 -maxtime 60 -timeout 10 -mc 200,204,301,302,307,401,403 -of json; else skip 'ffuf requires --aggressive, --wordlist, and an installed binary.'; fi
  if [ -n "$OPENAPI" ] && command -v st >/dev/null 2>&1; then run_safe 'Schemathesis GET-only pass' st run "$OPENAPI" --url "$URL" --workers 1 --include-method GET --phases examples,fuzzing --max-examples 5 --rate-limit 1/s --request-timeout 10 --request-retries 0 --max-redirects 0 --generation-database :memory: --output-sanitize true; else skip 'Schemathesis requires --openapi and the st command.'; fi
  skip 'ZAP is not auto-run because the runner never pulls a missing container image. Run the supplied baseline command only when the stable image already exists.'
else
  skip 'No live URL was supplied. Headers, TLS, CORS, exposure probes, and DAST did not run.'
fi

section 'Phase 6: LLM and prompt injection'
if [ -n "$LLM_URL" ] && [ "$AGGRESSIVE" -eq 1 ]; then
  run_safe 'Injection payload battery' python3 "$SCRIPT_DIR/injection_probe.py" --aggressive --url "$LLM_URL" --method POST --json-path "$JSON_PATH"
else
  skip 'Live injection battery requires --llm-url and explicit --aggressive consent.'
fi
if [ -f "$ROOT/.mcp.json" ] && command -v snyk-agent-scan >/dev/null 2>&1; then
  run_safe 'Snyk Agent Scan' snyk-agent-scan "$ROOT/.mcp.json"
else
  skip 'Snyk Agent Scan or .mcp.json was not detected.'
fi
if command -v skillspector >/dev/null 2>&1; then
  run_safe 'SkillSpector source scan' skillspector scan "$ROOT" --no-llm --format markdown
else
  skip 'SkillSpector is not installed.'
fi
skip 'Static LLM boundary review and side-effect log inspection remain manual.'

if test -f "$SCRIPT_DIR/merge_findings.py"; then
  run_safe 'Consolidated SARIF findings' python3 "$SCRIPT_DIR/merge_findings.py" --input "$WORK" --output "$WORK/findings.json"
else
  skip 'SARIF consolidation helper is not available.'
fi

section 'Phase 7: Report gate'
printf '%s\n' \
  '- Verdict remains INCOMPLETE until an agent classifies every route, reviews every command output, runs applicable data-layer proof, verifies each LLM side-effect channel, and ranks demonstrated impact.' \
  '- Do not claim zero vulnerabilities from this execution report alone.' >> "$REPORT"

printf '%s\n' "$REPORT"
