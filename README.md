# Deadbolt

Deadbolt is a Claude Code and Codex skill for checking a website before launch. It reads the app's own source for security holes, scans for exposed keys, checks access controls and tests for prompt injection.

**Measured** on 17 held-out public apps with 737 labelled holes, all with the same model:

| | F1 | Holes found | Findings that match a label |
|---|---|---|---|
| **Deadbolt** | 0.43 | 40% | 47% |
| Plain prompt, only medium or worse (best simple rival) | 0.33 | 47% | 26% |
| Previous Deadbolt, repeated for at least the same money | 0.32 | 31% | 35% |

**Most of the gain comes from generated apps.** 13 of the 17 were made by AI tools with holes put in. On the 4 written by people Deadbolt found 18% of the holes, no more than the repeated previous version, and its lead over the filtered plain prompt is not proven. The labels come from one team: a match means agreement with it, not proof. A second run with the code as it ships now scored F1 0.42, against 0.31 for the filtered plain prompt.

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
3. The triage, a small model trained on 64,992 claims about 186 other apps, gives each claim the chance that it matches what reviewers reported. Likely claims become the findings. The rest go to a second list, and claims about tests, migrations and docs to a third, so nothing is hidden.

**What it does not read.** Installed or generated code is left out and listed: folders such as `node_modules` and `.next`, a `vendor`, `env` or `coverage` folder that holds the file its tool leaves there, minified files that say so in their name, and copies of well-known libraries that open with the library's own banner (name, version, licence). Data, images, styles and texts are not source and are counted by type.
A name or a licence comment alone never makes it skip a file. Any other source file that was not read (over 400 kB, unreadable, a link, bundled code without a sign of it in the name) makes the result `INCOMPLETE`, and so do failed or damaged answers and a reached spend cap. That happened on 3 of the 17 test apps.

```sh
python3 skills/deadbolt/scripts/code_review.py --path YOUR_APP --max-usd 1 --text
```

**What leaves your machine.** Your source goes to the model behind the logged-in `claude` command. Files made to hold secrets (`.env`, `*.pem`, `*.key`, credentials and the like) go too, but with their names only: each value is replaced by its length. Private key blocks are hidden in every file. A password written into any other file, such as `server.js` or `application.properties`, is sent as it stands. To look for secrets without sending anything, use `secret_scan.py`.

In the test an app cost $0.10 on average with Claude Haiku 5.5. In the shell runner it is off until you add `--code-review`.

### How good is it?

The apps, their labelled holes and the scorer come from the public [RealVuln benchmark](https://github.com/kolega-ai/Real-Vuln-Benchmark). F1 is the primary measure here: it balances holes found against false alarms. F3 is the benchmark's own main score and favours long lists. The first two versions were judged on F3 and missed their goals. The measure was changed to F1 before the third test, and on F3 the plain prompt still beats Deadbolt.

| Final test, 17 apps, 737 holes | F1 | F3 | Findings that match a label | Holes found | Cost |
|---|---|---|---|---|---|
| **Deadbolt** | 0.431 | 0.405 | 47% | 40% | $1.69 |
| DeepSeek V4.1 Flash agent, saved result | 0.396 | 0.355 | 46% | 35% | $1.65 |
| GPT Daybreak Blue agent, saved result | 0.375 | 0.357 | 40% | 35% | $158.42 |
| Tracehunt Lite, saved result | 0.360 | 0.511 | 26% | 57% | $2.64 |
| Kolega DevSec Max, saved result | 0.352 | 0.663 | 22% | 85% | not stated |
| Plain prompt, only medium or worse, no test files | 0.334 | 0.434 | 26% | 47% | $1.69 |
| Previous Deadbolt, repeated to cost at least as much | 0.324 | 0.309 | 35% | 31% | $2.14 |
| Claude Sonnet 5 agent, saved result | 0.316 | 0.288 | 36% | 28% | $45.00 |
| Plain prompt, without the triage | 0.312 | 0.445 | 23% | 50% | $1.69 |
| Previous Deadbolt, run once | 0.297 | 0.251 | 39% | 24% | $0.87 |

Kolega publishes the benchmark, and its tool is in it.

- F1 rose by 0.120 against the plain prompt (95% interval 0.094 to 0.141), by 0.097 against its best simple filter (0.074 to 0.116) and by 0.107 against the repeated previous version (0.064 to 0.153). That met the [goal set before the test](PLAN.md).
- **Second run.** After this test the values in `.env` and key files were hidden from the model, which changed one file in 6 of the 17 apps. The changed version then read all 17 again: F1 0.418, against 0.314 for the filtered plain prompt (0.104, 0.080 to 0.125) and 0.324 for the repeated previous version (0.094, 0.052 to 0.135). On the 6 changed apps F1 was 0.472 after 0.471, so hiding the values cost nothing there. Nothing was tuned on this run, but the apps were no longer new.
- The price is recall. The triage moves 1 in 5 of the labelled holes the prompt found to the second list. F3 falls by 0.040 (0.019 to 0.063).
- In the test before this one, on 27 other apps, GPT Daybreak Blue (F1 0.621) and Kolega DevSec Max (0.552) did better than Deadbolt (0.478). Which tool is best depends on the apps. Here the lead over GPT Daybreak Blue is not clear (0.056, -0.035 to 0.137), and the one over DeepSeek is small (0.035, 0.003 to 0.067) and not clear in the second run (0.022, -0.014 to 0.058).
- **The triage learned what reviewers write down, not what is true.** In that earlier test a stronger model checked claims without a label, blind. It accepted 13 of 20 from the findings and 14 of 20 from the second list.
- Semgrep has saved results for 7 of the 17 apps. It found 14% of their holes, Deadbolt 56%.

**Apps written by people are much harder.** The 4 in the test are Java apps of 3 to 4 million characters:

| 4 apps by people, 191 holes | F1 | F3 | Findings that match a label | Holes found | Cost |
|---|---|---|---|---|---|
| GPT Daybreak Blue agent, saved result | 0.219 | 0.185 | 29% | 18% | $49.43 |
| DeepSeek V4.1 Flash agent, saved result | 0.199 | 0.168 | 26% | 16% | $0.52 |
| **Deadbolt** | 0.197 | 0.186 | 21% | 18% | $0.96 |
| Previous Deadbolt, repeated to cost at least as much | 0.194 | 0.185 | 21% | 18% | $1.11 |
| Tracehunt Lite, saved result | 0.191 | 0.258 | 14% | 28% | $0.45 |
| Kolega DevSec Max, saved result | 0.173 | 0.434 | 10% | 70% | not stated |
| Plain prompt, only medium or worse, no test files | 0.170 | 0.269 | 12% | 31% | $0.96 |
| Plain prompt, without the triage | 0.152 | 0.273 | 10% | 34% | $0.96 |
| Previous Deadbolt, run once | 0.135 | 0.096 | 28% | 9% | $0.19 |
| Claude Sonnet 5 agent, saved result | 0.116 | 0.115 | 12% | 12% | $19.12 |

There Deadbolt clearly beats only the plain prompt and the Claude Sonnet 5 agent. Its leads over the severity filter (0.027, -0.007 to 0.059) and the previous version (0.062, -0.007 to 0.119; repeated 0.003, -0.027 to 0.035) are not proven, and DeepSeek does as well for about half the money. Against one run of the previous version it finds twice as many holes, with a smaller share of its findings right (21% against 28%). In the second run Deadbolt had F1 0.171 on these 4 apps, below the repeated previous version. The 8 such apps of the test before gave the same picture: 23% of the holes against 16%, 25% of the findings right against 35%.

All five rounds, also the three that missed their goals, are in [`bench/`](bench/README.md).

## Limits and safety

- The code review misses 6 of 10 known holes, and 5 of 6 in access control (it found 32 of 199). A short or empty list does not mean the app is safe.
- Check every finding by hand, and look through the second list. In the test before this one the triage moved 12 of 25 labelled cross-site scripting holes there. The tests covered apps in Python, TypeScript and Java. 13 of the 17 were generated by AI tools with holes put in. The other methods were run once.
- The triage may not help on kinds of apps it has not seen. In an earlier round, trained on almost no generated apps, it gave no gain on them.
- Only test sites you own or have permission to test. Prefer staging. Live injection tests, mutating requests and active discovery with Dalfox or ffuf require explicit `--aggressive` consent.
- Inspect build scripts before running them. The runner can execute the project's build and copy output into its report. Check for sensitive data before sharing.
- Check file coverage separately. The secret scanner reports `INCOMPLETE` when it cannot read a file or folder, meets a linked folder or finds no files. It lists those and the dependency folders it left out. It ignores binary files. Route discovery and stack detection rely on patterns and can miss code.
- Verify login redirects and hidden resources manually. A response without a matching injection marker cannot rule out a tool call or data change.

A confirmed high or critical finding warrants `VULNERABLE`. Missing required evidence rules out `CLEAN`. Only a full audit with all applicable checks complete and no high or critical findings qualifies for `CLEAN`. List any remaining findings.

## Reproduce the tests

The [prompt injection check](skills/deadbolt/scripts/injection_probe.py) marks every failed request incomplete. In an [offline replay](tests/http-results.jsonl) all 40 HTTP errors were marked incomplete, where an earlier version marked all 40 safe.

```sh
python3 -B -m unittest discover -s tests
```

The code review can be scored again from saved answers, without a model: see [`bench/`](bench/README.md).

The [test](tests/test_audit.py) uses one fixed prompt and every 4xx and 5xx status in Python 3.14's `http.HTTPStatus`. Each simulated response contains the status phrase. The [raw results](tests/http-results.jsonl) pair the same inputs, reports and exit codes from commit `d002525` and the current helper. The test replays the current helper and checks it against those records. Separate controls cover a normal reply and a returned test marker. The accuracy of the live checks is unmeasured: no running site and no clean app was tested. A test on real fixed vulnerabilities, before and after the fix, is still missing.
