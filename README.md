# Deadbolt

Deadbolt is a Claude Code and Codex skill for checking a website before launch. It reads every source file for security holes, scans for exposed keys, checks access controls and tests for prompt injection.

**Measured:** on 24 public apps it was not tuned on, its code review found 57% of 608 known holes. The previous version of the skill found 40% with the same model, at half the cost.
A plain prompt asked several times for the same money as the new version found 56%, which is a tie.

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

## The code review

[`code_review.py`](skills/deadbolt/scripts/code_review.py) reads the app in two ways: once as a whole, then in parts, three times each, looking for a different group of weaknesses. A finding counts only if the code it quotes is really in the file. Findings that more than one reading made are marked confirmed and come first. Files that were not read, failed calls and a reached spend cap make the result `INCOMPLETE`.

```sh
python3 skills/deadbolt/scripts/code_review.py --path YOUR_APP --max-usd 1 --text
```

It sends your source to the model behind the logged-in `claude` command. In the test an app cost $0.08 on average with Claude Haiku 5.5. In the shell runner it is off until you add `--code-review`.

### How good is it?

The apps, their labelled holes and the scorer come from the public [RealVuln benchmark](https://github.com/kolega-ai/Real-Vuln-Benchmark). F3 is its main score and favours finding more holes over raising fewer false alarms.

| Final test, 24 apps, 608 holes | Holes found | Findings that match a label | F3 | F1 | Cost |
|---|---|---|---|---|---|
| **Deadbolt, all findings** | **57%** | 27% | **0.514** | 0.366 | $1.82 |
| Deadbolt, confirmed findings only | 41% | **51%** | 0.422 | **0.458** | same run |
| One plain prompt, repeated for the same money | 56% | 27% | 0.507 | 0.366 | $2.01 |
| One plain prompt, asked once | 44% | 38% | 0.436 | 0.408 | $0.40 |
| Previous Deadbolt | 40% | 43% | 0.401 | 0.415 | $0.90 |
| Claude Sonnet 5 agent, saved result | 32% | 51% | 0.331 | 0.392 | $13.24 |
| GPT Daybreak Blue agent, saved result | 42% | 42% | 0.421 | 0.422 | $69.12 |

- Against the previous version, F3 rose by 0.113 (95% interval 0.070 to 0.157). F1 fell by 0.049 (0.014 to 0.085), because the full list holds more false alarms.
- Against the repeated plain prompt the difference is 0.007 (-0.028 to 0.044). That is a tie, so the test missed the [goal set before it](PLAN.md).
- What the two kinds of reading add is the short list. Half of the confirmed findings match a label, against 36% for findings that the repeated plain prompt made at least twice. This comparison was made after the test, not planned.
- The labels are not complete. A stronger model checked 46 findings without a label, blind, and called 32 of them real holes, 7 wrong and 7 unclear. It accepted none of 13 places known to be safe.
- Semgrep has saved results for 9 of the 24 apps. It found 25% of their holes, Deadbolt 79%.
- An earlier test on 30 other apps was used to redesign the review. GPT Daybreak Blue did better there than Deadbolt. All results are in [`bench/`](bench/README.md).

## Limits and safety

- The code review misses 4 of 10 known holes, and most holes in access control (it found 43 of 119). A short or empty list does not mean the app is safe.
- Check every finding by hand, above all the ones that are not confirmed. The test covered apps with up to 400,000 characters of source, in Python, JavaScript, TypeScript, Java and Kotlin. Many are public practice apps that the model may have seen in training.
- Only test sites you own or have permission to test. Prefer staging. Live injection tests, mutating requests and active discovery with Dalfox or ffuf require explicit `--aggressive` consent.
- Inspect build scripts before running them. The runner can execute the project's build and copy output into its report. Check for sensitive data before sharing.
- Check file coverage separately. The secret scanner reports `INCOMPLETE` when it cannot read a file or finds none, and lists what it skipped. It ignores binary files. Route discovery and stack detection rely on patterns and can miss code.
- Verify login redirects and hidden resources manually. A response without a matching injection marker cannot rule out a tool call or data change.

A confirmed high or critical finding warrants `VULNERABLE`. Missing required evidence rules out `CLEAN`. Only a full audit with all applicable checks complete and no high or critical findings qualifies for `CLEAN`. List any remaining findings.

## Reproduce the tests

The [prompt injection check](skills/deadbolt/scripts/injection_probe.py) marks every failed request incomplete. In an [offline replay](tests/http-results.jsonl) all 40 HTTP errors were marked incomplete, where an earlier version marked all 40 safe.

```sh
python3 -B -m unittest discover -s tests
```

The [test](tests/test_audit.py) uses one fixed prompt and every 4xx and 5xx status in Python 3.14's `http.HTTPStatus`. Each simulated response contains the status phrase. The [raw results](tests/http-results.jsonl) pair the same inputs, reports and exit codes from commit `d002525` and the current helper. The test replays the current helper and checks it against those records. Separate controls cover a normal reply and a returned test marker. The accuracy of the live checks is unmeasured.
