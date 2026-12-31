# How the code review was measured

The plan, with every change and when it was made, is in [PLAN.md](../PLAN.md). Apps, labels and scorer: [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark) at commit `d376b96` (Apache-2.0). The apps are downloaded, not copied here, and never executed.

## Score the final test again, without a model

```sh
python3 bench/bench.py fetch      # about 2 GB, apps at pinned commits
python3 bench/bench.py unpack     # the saved findings of the final test
python3 bench/bench.py score --part test --arms deadbolt,plain-equal,plain,old,close-only,deadbolt+2,plain-equal+2 --people-and-generated --by-class
```

## Run it again with the model (about $5)

```sh
python3 bench/bench.py run --part test --arm deadbolt     # then plain-equal, plain, old
```

`run` skips apps that already have a result, so use a new `--data` folder. Model answers differ from run to run. Only one run was made.

## Parts of the data

| Part | Apps | Use |
|---|---|---|
| `dev` | 17 | Tuning |
| `round1` | 30 | First final test. The first method did not clearly beat one plain prompt, so these apps then served to design the second method |
| `test` | 24 | Final test of the second method, run once. 16 apps written by people, 8 generated |

The final test has 657 labels, and the benchmark itself leaves 49 of them out of scoring. The same people labelled all three parts.

## Final test, F3 by kind of app

| | Deadbolt | Plain prompt, same money | Previous Deadbolt |
|---|---|---|---|
| 16 written by people | 0.502 | 0.445 | 0.355 |
| 8 generated | 0.523 | 0.552 | 0.433 |

The two groups point in different directions and are small, so neither lead is claimed.

## Found by class, final test

| Class | Labels | Deadbolt | Plain prompt, same money | Previous Deadbolt |
|---|---|---|---|---|
| Injection | 90 | 80 | 76 | 66 |
| Cross-site scripting | 24 | 21 | 21 | 18 |
| Files, requests, redirects, deserialization | 74 | 52 | 56 | 45 |
| Access control | 119 | 43 | 31 | 15 |
| Login, sessions, request forgery | 86 | 59 | 61 | 33 |
| Secrets and cryptography | 80 | 44 | 41 | 31 |
| Data exposure, configuration, other | 135 | 49 | 55 | 34 |

## One part removed

Without the wide reading F3 falls by 0.040 (95% interval 0.022 to 0.056). With only the wide reading, asked once, it falls by 0.078 (0.053 to 0.108). Both versions also cost less.

## What did not work

- A second reading that argues against every finding. In round 1 it dropped real holes almost as often as false ones and lowered F3 by 0.033 (0.010 to 0.059).
- Joining repeated findings lowered F3 by 0.026 (0.009 to 0.043) in round 1.

## Files

- `results-round1.json`, `results-final.json`: every score, per app and per class.
- `results-check.json`: the blind check of findings without a label, by `claude-sonnet-5-6`. 4 of the 50 planned were not asked because of the spend cap. It also said yes to 18 of 20 findings that match a label and to none of 13 safe places. Its answers and reasons are included.
- `saved-final.json`: the findings of each method run here.
