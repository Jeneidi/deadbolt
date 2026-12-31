# How the code review was measured

The plan, with every change and when it was made, is in [PLAN.md](../PLAN.md). Apps, labels and scorer: [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark) at commit `d376b96` (Apache-2.0). Its publisher, Kolega, also makes a scanner that is in the tables. The apps are downloaded, not copied here, and never executed.

## Score the final test again, without a model

```sh
python3 bench/bench.py fetch      # about 2 GB, apps at pinned commits
python3 bench/bench.py unpack     # the saved claims of the last three tests
python3 bench/bench.py score --people-and-generated --by-class --arms reading+triage,reading,reading+medium,old,old-equal,old-equal+2,reading+domain,claude-sonnet-5-cc-agentic-v1,deepseek-v4.1-flash-agentic-v1,gpt-daybreak-blue-codex-cli,kolega-devsec-max-v0.1.0,tracehunt-lite-preview-v0.1.0
python3 bench/bench.py score --only realvuln --arms reading+triage,reading,reading+medium,old,old-equal,deepseek-v4.1-flash-agentic-v1   # the 4 apps by people
python3 bench/bench.py score --shared --arms reading+triage,semgrep                             # the 7 apps that Semgrep has
```

`reading` is the plain prompt: one reading of the whole app. `reading+triage` is Deadbolt. `old` is the previous version (`bca56dc`), `old-equal` the same repeated until it cost at least as much as Deadbolt on that app.

The second run, made with the code as it ships after the values in secret files were hidden from the model (PLAN.md, last part), is the arm `reading-2`:

```sh
python3 bench/bench.py score --people-and-generated --by-class --arms reading-2+triage,reading-2,reading-2+medium,old,old-equal,reading+triage   # results-test-second-run.json
```

## Run it again with the model (about $5)

```sh
python3 bench/bench.py run --arm reading     # then old, then old-equal
```

`run` skips apps that already have a result, so use a new `--data` folder. Model answers differ from run to run. Deadbolt and the plain prompt were run twice on the final test, the other methods once.

## Train the triage again

```sh
python3 bench/train_triage.py --check     # scores on the 122 earlier apps, app and business domain held out
python3 bench/train_triage.py             # writes the same triage.json, no random numbers
```

## Parts of the data

| Part | Apps | Use | Outcome |
|---|---|---|---|
| `dev` | 17 | Tuning | |
| `round1` | 30 | Final test of the first method | No clear lead over one plain prompt on F3 |
| `round2` | 24 | Final test of the second | A tie with the plain prompt repeated for the same money |
| `round3` | 24 | Final test of the third: four readings and the triage | No clear lead over the repeated plain prompt cut to claims made by at least 4 rounds (F1 0.560 against 0.536) |
| `round4` | 27 | Final test of the fourth: one reading and the triage | Met its goal (F1 0.478 against 0.402 for the previous version). Then the rule for which files are read was found to be wrong and was changed |
| `test` | 17 | Final test of the method that ships, scored once | Met its goal |

After each change the apps became development data and new ones were drawn. 4 of the 17 were written by people, 13 generated. The same team labelled all parts and the training apps.

After scoring, one thing was corrected, in favour of the rivals: some agents leave out the first folder of a path, so all their findings in an app counted as wrong. Such paths are now completed for every method. That raised the previous version from F1 0.270 to 0.297 (repeated: 0.301 to 0.324) and DeepSeek from 0.342 to 0.396. Deadbolt's score did not change.

## Final test by kind of app

| 4 written by people, 191 holes | F1 | F3 | Findings that match a label | Holes found | Cost |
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

| 13 generated, 546 holes | F1 | F3 | Findings that match a label | Holes found | Cost |
|---|---|---|---|---|---|
| **Deadbolt** | 0.514 | 0.482 | 56% | 47% | $0.73 |
| Kolega DevSec Max, saved result | 0.489 | 0.773 | 33% | 90% | not stated |
| DeepSeek V4.1 Flash agent, saved result | 0.459 | 0.419 | 52% | 41% | $1.13 |
| GPT Daybreak Blue agent, saved result | 0.420 | 0.415 | 43% | 41% | $108.99 |
| Plain prompt, only medium or worse, no test files | 0.419 | 0.499 | 35% | 52% | $0.73 |
| Tracehunt Lite, saved result | 0.414 | 0.598 | 30% | 67% | $2.20 |
| Plain prompt, without the triage | 0.402 | 0.515 | 32% | 55% | $0.73 |
| Claude Sonnet 5 agent, saved result | 0.397 | 0.351 | 47% | 34% | $25.88 |
| Previous Deadbolt, repeated to cost at least as much | 0.370 | 0.352 | 40% | 35% | $1.03 |
| Previous Deadbolt, run once | 0.340 | 0.303 | 40% | 29% | $0.68 |

On the 4 apps by people the intervals rest on 4 units, so read them as rough. On one app the saved list of GPT Daybreak Blue is exactly the label list.

## Found by class, final test

| Class | Labels | Deadbolt | Plain prompt | Previous Deadbolt, repeated | Kolega DevSec Max |
|---|---|---|---|---|---|
| Injection | 106 | 75 | 82 | 69 | 101 |
| Cross-site scripting | 11 | 11 | 11 | 6 | 11 |
| Files, outgoing requests, redirects, deserialization | 80 | 56 | 59 | 43 | 80 |
| Access control | 199 | 32 | 53 | 22 | 127 |
| Login, sessions, request forgery | 88 | 34 | 46 | 21 | 86 |
| Secrets and cryptography | 97 | 40 | 51 | 28 | 82 |
| Data exposure, configuration, other | 156 | 46 | 65 | 36 | 140 |

No label is in a file that Deadbolt did not read, and none is in tests, migrations or docs.

## What the triage learned

- It does not lean on the business domain. Trained without the domain of each generated app it reached F1 0.434, against 0.431.
- It needs examples of the same kind of app. In round 3 a triage trained on 79 apps, only 9 of them generated, gave no gain on the generated ones.
- It tells what reviewers write down, not what is true. In the blind check after round 4 `claude-sonnet-5-6` accepted 13 of 20 findings without a label and 14 of 20 such claims from the second list. Controls: 8 of 11 labelled findings accepted, 0 of 10 safe places.

## What did not work

- Reading in parts of 150,000 characters instead of 500,000 (round 5, 2 large development apps). It found more, with so many more false alarms that F1 did not rise.
- A second reading that argues against every finding (round 1). It dropped real holes almost as often as false ones.
- Three more readings of the app in parts, each for other weaknesses (rounds 1 to 3). They found more, with many more false alarms.
- A second model pass that settles or rewrites the claims, and asking the model for its own chance that a claim is right (development apps only).

## Files

- `results-round1.json` to `results-round4.json`, `results-test.json`: every score, per app and per class. The code that scored an earlier round is in the commit named in PLAN.md or in the file.
- `results-test-second-run.json`: the second run.
- `results-round2-check.json`, `results-round4-check.json`: the blind checks, with answers and reasons. 23 of 84 planned questions were not asked in the last one because of the spend cap.
- `saved-claims.json.gz`: the claims of each method run in rounds 3 and 4, in the final test and in its second run.
- `readings-train.json.gz`: our own readings of the 122 earlier apps, for training.
- `triage-by-domain.json.gz`: for each business domain of the final test a triage trained without it.
