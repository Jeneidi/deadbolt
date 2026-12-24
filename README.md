# Deadbolt

Deadbolt is a Claude Code and Codex skill for checking a website before launch. It scans for exposed keys, checks access controls and tests for prompt injection.
In an [offline replay](tests/http-results.jsonl), the injection check marked all 40 HTTP errors incomplete. The previous version marked all 40 safe.
This measures error handling only. No live site or model was tested.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="Deadbolt" width="72" height="72">
  </picture>
</p>

## Install in Claude Code

```text
/plugin marketplace add Jeneidi/deadbolt
/plugin install deadbolt@deadbolt
```

## Install in Codex

Use a Codex version with plugin marketplace support.

```sh
codex plugin marketplace add Jeneidi/deadbolt
codex plugin add deadbolt@deadbolt
```

From a clone, [`./install-codex.sh`](install-codex.sh) runs both commands.

## What runs automatically

Python scripts look for secrets in source files, Git history and supplied browser builds. They list routes and check HTTP headers. The [shell runner](skills/deadbolt/scripts/run_audit.sh) also calls available [external tools](skills/deadbolt/references/tools.md) and records skips and exit codes. Its report always says `INCOMPLETE`. A zero exit does not clear the site.

The [skill](skills/deadbolt/SKILL.md) guides the rest of the audit. Confirm ownership and scope, classify each route and supply disposable accounts for access checks. Review dependencies, database permissions and model activity logs. The [final report](skills/deadbolt/report-template.md) calls for evidence, a fix and a retest command for each confirmed finding.

## Limits and safety

- Only test sites you own or have permission to test. Prefer staging. Live injection tests, mutating requests and active discovery with Dalfox or ffuf require explicit `--aggressive` consent.
- Inspect build scripts before running them. The runner can execute the project's build and copy output into its report. Check for sensitive data before sharing.
- Check file coverage separately. The secret scanner reports `INCOMPLETE` when it cannot read a file or finds none, and lists what it skipped. It ignores binary files. Route discovery and stack detection rely on patterns and can miss code.
- Verify login redirects and hidden resources manually. A response without a matching injection marker cannot rule out a tool call or data change.

A confirmed high or critical finding warrants `VULNERABLE`. Missing required evidence rules out `CLEAN`. Only a full audit with all applicable checks complete and no high or critical findings qualifies for `CLEAN`. List any remaining findings.

## Reproduce the error check

```sh
python3 -B -m unittest discover -s tests
```

The [test](tests/test_audit.py) uses one fixed prompt and every 4xx and 5xx status in Python 3.14's `http.HTTPStatus`. Each simulated response contains the status phrase. The [raw results](tests/http-results.jsonl) pair the same inputs, reports and exit codes from commit `d002525` and the current helper. The test replays the current helper and checks it against those records. Separate controls cover a normal reply and a returned test marker. Detection accuracy and audit duration are unmeasured.
