# Deadbolt

Deadbolt is a Claude Code and Codex skill for checking a website before launch. It reads every source file for security holes, scans for exposed keys, checks access controls and tests for prompt injection.

**Measured:** on 27 public apps it was not tuned on, 50% of the code review's findings match a labelled hole. For the same prompt without Deadbolt's triage it is 30%, for the previous version 45%.
It finds 46% of the 1,042 labelled holes. The plain prompt finds 52%, the previous version 36%.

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

[`code_review.py`](skills/deadbolt/scripts/code_review.py) works in three steps:

1. A model reads the whole app and lists every weakness it sees.
2. A claim counts only if the code it quotes is really in the file.
3. The triage, a small model trained on 56,564 claims about 176 other apps, gives each claim the chance that it matches what reviewers reported. Likely claims become the findings. The rest go to a second list, so nothing is hidden.

Files that were not read, failed or damaged answers and a reached spend cap make the result `INCOMPLETE`. Files that are not source are counted by type.

```sh
python3 skills/deadbolt/scripts/code_review.py --path YOUR_APP --max-usd 1 --text
```

It sends your source to the model behind the logged-in `claude` command. In the test an app cost $0.05 on average with Claude Haiku 5.5. In the shell runner it is off until you add `--code-review`.

### How good is it?

The apps, their labelled holes and the scorer come from the public [RealVuln benchmark](https://github.com/kolega-ai/Real-Vuln-Benchmark). F1 is the primary measure here: it balances holes found against false alarms. F3 is the benchmark's own main score and favours long lists.

| Final test, 27 apps, 1,042 holes | F1 | F3 | Findings that match a label | Holes found | Cost |
|---|---|---|---|---|---|
| GPT Daybreak Blue agent, saved result | 0.621 | 0.659 | 58% | 67% | $153.30 |
| Kolega DevSec Max, saved result | 0.552 | 0.788 | 40% | 88% | not stated |
| **Deadbolt** | 0.478 | 0.463 | 50% | 46% | $1.30 |
| DeepSeek V4.1 Flash agent, saved result | 0.439 | 0.432 | 45% | 43% | $1.96 |
| Previous Deadbolt | 0.402 | 0.372 | 45% | 36% | $1.33 |
| Plain prompt, claims it calls medium or worse | 0.397 | 0.473 | 33% | 50% | $1.30 |
| Claude Sonnet 5 agent, saved result | 0.397 | 0.381 | 42% | 38% | $39.00 |
| Plain prompt, without the triage | 0.381 | 0.486 | 30% | 52% | $1.30 |
| Tracehunt Lite, saved result | 0.367 | 0.599 | 25% | 71% | $6.68 |

Kolega publishes the benchmark, and its tool is in it.

- Against the plain prompt at the same cost, F1 rose by 0.097 (95% interval 0.079 to 0.114). Against the previous version it rose by 0.076 (0.034 to 0.117). That met the [goal set before the test](PLAN.md).
- The price is recall. The triage moves 1 in 8 of the labelled holes the prompt found to the second list. F3 falls by 0.024 (0.006 to 0.045).
- On the 8 apps written by people, up to 1.6 million characters, every number is much lower: 23% of the holes found, 25% of the findings match. There the lead over the previous version is not clear (0.019, -0.025 to 0.066).
- **The triage learned what reviewers write down, not what is true.** A stronger model checked claims without a label, blind. It accepted 13 of 20 from the findings and 14 of 20 from the second list. It also accepted 8 of 11 labelled findings and none of 10 safe places.
- Semgrep has saved results for 19 of the 27 apps. It found 12% of their holes, Deadbolt 54%.
- Three earlier versions missed the goals set for them. All rounds are in [`bench/`](bench/README.md).

## Limits and safety

- The code review misses more than half of the known holes, and 7 of 10 in access control (it found 59 of 206). A short or empty list does not mean the app is safe.
- Check every finding by hand, and look through the second list. Cross-site scripting needs most care: the triage moved 12 of the 25 labelled holes of that kind there. The test covered apps in Python, TypeScript and Java, 19 of them generated by AI tools with holes put in. Many of the others are public practice apps that the model may have seen in training.
- The triage may not help on kinds of apps it has not seen. In an earlier round, trained on almost no generated apps, it gave no gain on them.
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

The code review can be scored again from saved answers, without a model: see [`bench/`](bench/README.md).

The [test](tests/test_audit.py) uses one fixed prompt and every 4xx and 5xx status in Python 3.14's `http.HTTPStatus`. Each simulated response contains the status phrase. The [raw results](tests/http-results.jsonl) pair the same inputs, reports and exit codes from commit `d002525` and the current helper. The test replays the current helper and checks it against those records. Separate controls cover a normal reply and a returned test marker. The accuracy of the live checks is unmeasured: no running site and no clean app was tested.
