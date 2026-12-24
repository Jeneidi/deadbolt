#!/bin/sh
# Install optional Deadbolt engines only after explicit consent.
set -u

GROUP=core
YES=0

usage() {
  printf '%s\n' \
    'Usage: setup.sh [--group core|llm|all] [--yes]' \
    '  --group GROUP  core web tools, llm additions, or all (default: core)' \
    '  --yes          perform installs; without it, print the plan only' \
    '  --help         show this help'
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --group)
      [ "$#" -ge 2 ] || { printf '%s\n' 'Missing value for --group' >&2; exit 2; }
      GROUP=$2
      shift 2
      ;;
    --yes) YES=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$GROUP" in
  core|llm|all) ;;
  *) printf 'Invalid group: %s\n' "$GROUP" >&2; exit 2 ;;
esac

CORE_BREW='gitleaks|gitleaks trufflehog|trufflehog osv-scanner|osv-scanner trivy|trivy syft|syft dalfox|dalfox testssl.sh|testssl ffuf|ffuf'
CORE_PIP='semgrep|semgrep bandit|bandit detect-secrets|detect-secrets sslyze|sslyze'
CORE_GO='nuclei|github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest katana|github.com/projectdiscovery/katana/cmd/katana@latest gau|github.com/lc/gau/v2/cmd/gau@latest'
LLM_NPM='promptfoo|promptfoo'
LLM_PIP='garak|garak spikee|spikee llamafirewall|llamafirewall nemoguardrails|nemoguardrails agentdojo|agentdojo'
LLM_GO='augustus|github.com/praetorian-inc/augustus/cmd/augustus@latest'

BREW_SPECS=
PIP_SPECS=
GO_SPECS=
NPM_SPECS=
case "$GROUP" in
  core)
    BREW_SPECS=$CORE_BREW; PIP_SPECS=$CORE_PIP; GO_SPECS=$CORE_GO
    ;;
  llm)
    PIP_SPECS=$LLM_PIP; GO_SPECS=$LLM_GO; NPM_SPECS=$LLM_NPM
    ;;
  all)
    BREW_SPECS=$CORE_BREW
    PIP_SPECS="$CORE_PIP $LLM_PIP"
    GO_SPECS="$CORE_GO $LLM_GO"
    NPM_SPECS=$LLM_NPM
    ;;
esac

INSTALLED=0
SKIPPED=0
FAILED=0
CURRENT_SPECS=
CURRENT_PACKAGES=
CURRENT_COUNT=0

collect_missing() {
  CURRENT_SPECS=
  CURRENT_PACKAGES=
  CURRENT_COUNT=0
  for spec in $1; do
    binary=${spec%%|*}
    package=${spec#*|}
    if command -v "$binary" >/dev/null 2>&1; then
      SKIPPED=$((SKIPPED + 1))
    else
      CURRENT_SPECS="$CURRENT_SPECS $spec"
      CURRENT_PACKAGES="$CURRENT_PACKAGES $package"
      CURRENT_COUNT=$((CURRENT_COUNT + 1))
    fi
  done
}

show_plan() {
  manager=$1
  shift
  [ "$CURRENT_COUNT" -gt 0 ] || return
  printf '%s:\n' "$manager"
  if [ "$manager" = go ]; then
    for package in $CURRENT_PACKAGES; do printf '  go install %s\n' "$package"; done
  else
    printf '  %s%s\n' "$*" "$CURRENT_PACKAGES"
  fi
}

classify_batch() {
  for spec in $CURRENT_SPECS; do
    binary=${spec%%|*}
    if command -v "$binary" >/dev/null 2>&1; then
      INSTALLED=$((INSTALLED + 1))
    else
      FAILED=$((FAILED + 1))
    fi
  done
}

run_batch() {
  manager=$1
  specs=$2
  shift 2
  [ -n "$specs" ] || return
  collect_missing "$specs"
  [ "$CURRENT_COUNT" -gt 0 ] || return
  if [ "$YES" -eq 0 ]; then
    show_plan "$manager" "$@"
    return
  fi
  if ! command -v "$1" >/dev/null 2>&1; then
    printf 'Skipping %s group: package manager %s is unavailable.\n' "$manager" "$1" >&2
    SKIPPED=$((SKIPPED + CURRENT_COUNT))
    return
  fi
  "$@" $CURRENT_PACKAGES || printf '%s\n' "$manager install command failed." >&2
  classify_batch
}

run_go() {
  [ -n "$GO_SPECS" ] || return
  collect_missing "$GO_SPECS"
  [ "$CURRENT_COUNT" -gt 0 ] || return
  if [ "$YES" -eq 0 ]; then
    show_plan go
    return
  fi
  if ! command -v go >/dev/null 2>&1; then
    printf '%s\n' 'Skipping go group: package manager go is unavailable.' >&2
    SKIPPED=$((SKIPPED + CURRENT_COUNT))
    return
  fi
  for spec in $CURRENT_SPECS; do
    binary=${spec%%|*}
    package=${spec#*|}
    if go install "$package" && command -v "$binary" >/dev/null 2>&1; then
      INSTALLED=$((INSTALLED + 1))
    else
      printf 'Failed: go install %s\n' "$package" >&2
      FAILED=$((FAILED + 1))
    fi
  done
}

printf 'Deadbolt setup plan: %s\n' "$GROUP"
run_batch brew "$BREW_SPECS" brew install
run_batch pip "$PIP_SPECS" python3 -m pip install --user
run_batch npm "$NPM_SPECS" npm install -g
run_go
printf 'Summary: installed=%s skipped=%s failed=%s\n' "$INSTALLED" "$SKIPPED" "$FAILED"

[ "$FAILED" -eq 0 ]
