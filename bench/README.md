# How the code review was measured

The plan, with every change and when it was made, is in [PLAN.md](../PLAN.md). Apps, labels and scorer: [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark) at commit `d376b96` (Apache-2.0). Its publisher, Kolega, also makes a scanner that is in the tables. The apps are downloaded, not copied here, and never executed.

## Score the final test again, without a model

```sh
python3 bench/bench.py fetch      # about 2 GB, apps at pinned commits
python3 bench/bench.py unpack     # the saved claims of the last two tests
python3 bench/bench.py score --arms reading+triage,reading,reading+medium,old,reading+domain,claude-sonnet-5-cc-agentic-v1,deepseek-v4.1-flash-agentic-v1,gpt-daybreak-blue-codex-cli,kolega-devsec-max-v0.1.0,tracehunt-lite-preview-v0.1.0 --people-and-generated --by-class
python3 bench/bench.py score --only realvuln --arms reading+triage,reading,reading+medium,old   # the 8 apps by people
python3 bench/bench.py score --shared --arms reading+triage,semgrep                             # the 19 apps that Semgrep has
```

`reading` is the plain prompt: one reading of the whole app. `reading+triage` is Deadbolt.

## Run it again with the model (about $3)

```sh
python3 bench/bench.py run --arm reading     # then old
```

`run` skips apps that already have a result, so use a new `--data` folder. Model answers differ from run to run. Only one run was made.

## Train the triage again

```sh
python3 bench/train_triage.py --check     # scores on the 95 earlier apps, app and business domain held out
python3 bench/train_triage.py             # writes the same triage.json, no random numbers
```

## Parts of the data

| Part | Apps | Use | Outcome |
|---|---|---|---|
| `dev` | 17 | Tuning | |
| `round1` | 30 | Final test of the first method | No clear lead over one plain prompt on F3 |
| `round2` | 24 | Final test of the second | A tie with the plain prompt repeated for the same money |
| `round3` | 24 | Final test of the third: four readings and the triage | No clear lead over the repeated plain prompt cut to claims made by at least 4 rounds (F1 0.560 against 0.536) |
| `test` | 27 | Final test of the method that ships, scored once | Met its goal |

After each missed goal the apps became development data and new ones were drawn. 8 of the 27 were written by people, 19 generated. The same team labelled all parts and the training apps. In round 3 the method that ships was seen after scoring to do better (F1 0.598) than the best repeated plain prompt (0.536), which cost almost six times as much. That comparison was not planned, and was not repeated on the final test.

## Final test by kind of app, F1 (F3)

| | Deadbolt | Plain prompt | Previous Deadbolt | Kolega DevSec Max | GPT Daybreak Blue |
|---|---|---|---|---|---|
| 8 written by people | 0.238 (0.229) | 0.201 (0.301) | 0.218 (0.168) | 0.419 (0.690) | 0.522 (0.560) |
| 19 generated | 0.594 (0.576) | 0.505 (0.584) | 0.468 (0.465) | 0.641 (0.841) | 0.670 (0.707) |

On the apps written by people Deadbolt's F1 lead is 0.036 over the plain prompt (95% interval 0.015 to 0.055) and 0.019 over its previous version (-0.025 to 0.066). There it also cost more than the previous version, $0.78 against $0.31, because it reads everything. On two apps the saved list of GPT Daybreak Blue is exactly the label list.

## Found by class, final test

| Class | Labels | Deadbolt | Plain prompt | Previous Deadbolt | Kolega DevSec Max |
|---|---|---|---|---|---|
| Injection | 143 | 119 | 119 | 103 | 135 |
| Cross-site scripting | 33 | 13 | 25 | 13 | 31 |
| Files, requests, redirects, deserialization | 130 | 90 | 94 | 66 | 123 |
| Access control | 206 | 59 | 73 | 49 | 145 |
| Login, sessions, request forgery | 136 | 41 | 48 | 29 | 131 |
| Secrets and cryptography | 155 | 71 | 87 | 51 | 133 |
| Data exposure, configuration, other | 239 | 85 | 98 | 69 | 222 |

## What the triage learned

- It does not lean on the business domain. Trained without the domain of each generated app it reached F1 0.472, against 0.478.
- It needs examples of the same kind of app. In round 3 a triage trained on 79 apps, only 9 of them generated, gave no gain on the generated ones.
- It tells what reviewers write down, not what is true. In the blind check `claude-sonnet-5-6` accepted 13 of 20 findings without a label and 14 of 20 such claims from the second list. Controls: 8 of 11 labelled findings accepted, 0 of 10 safe places.

## What did not work

- A second reading that argues against every finding (round 1). It dropped real holes almost as often as false ones.
- Three more readings of the app in parts, each for other weaknesses (rounds 1 to 3). They found more, with many more false alarms.
- A second model pass that settles or rewrites the claims, and asking the model for its own chance that a claim is right (development apps only).

## Files

- `results-round1.json`, `results-round2.json`, `results-round3.json`, `results-test.json`: every score, per app and per class. The code that scored an earlier round is in the commit named in PLAN.md or in the file.
- `results-round2-check.json`, `results-check.json`: the blind checks, with answers and reasons. 23 of 84 planned questions were not asked in the last one because of the spend cap.
- `saved-claims.json.gz`: the claims of each method run in round 3 and in the final test.
- `readings-train.json.gz`: our own readings of the 95 earlier apps, for training.
- `triage-by-domain.json.gz`: for each business domain of the final test a triage trained without it.
