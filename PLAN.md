# Plan for the code review test

Written and committed before any final test app was opened, sampled or scored. Only names, sizes, languages and label counts were seen.

## What is measured
Can Deadbolt find the real security holes in a web app from its source, and how many false alarms does it raise?
Apps and labels come from [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark) at commit `d376b96` (Apache-2.0). Its authors labelled the weaknesses. Its own matcher does the scoring: same file, accepted CWE, within 10 lines, one match per label.

- Primary measure: F3, the benchmark's own main score. It counts recall nine times as much as precision, because a missed hole costs more than a false alarm.
- Always shown beside it: F1, precision, recall, hits on safe code that looks dangerous, and list price.

## Baseline
Deadbolt as published at `bca56dc`. It had no measured finding power. Its text guides an agent, and its scripts only look for secrets and list routes.

## Split
`bench/split.py` picks apps by a hash of their name, from Python and JavaScript or TypeScript apps with 10,000 to 300,000 bytes of source.

- Development: 17 apps with 429 labels. Everything was tuned on these: the prompts, the pack size, which classes count as advice, which repeats are joined.
- Final test: 30 apps. 23 were written by people, one third of that group having gone to development. 7 are generated apps, one from each of 7 business domains. The other 3 domains are in development, so no domain is in both.
- Not hidden: the kinds of weakness and the labelling habits are the same in both parts, since one team labelled all apps. Many of the apps written by people are public and old, so any model may have seen them in training. The generated apps are from September 2026. Results are shown for both groups.

## Methods, all on the same 30 apps
1. `deadbolt`: `code_review.py` with its defaults and `claude-haiku-5-5`.
2. `old`: the published skill, code phases only, same model, with file reading tools and its helper scripts' output.
3. `plain`: one strong prompt with the whole app, same model, one call.
4. `plain3`: the same prompt asked three times and merged, which costs about as much as `deadbolt`.
5. `agent`: RealVuln's own published prompt for a file-reading agent, same model.
6. Saved results that ship with the benchmark: Semgrep, and the same published prompt with Claude Sonnet 5.

## What counts as a win
The 95% interval of the F3 difference is above zero against `old`, against the better of `plain` and `plain3`, against `agent` and against Semgrep. F1 must not be lower than any of them. The interval resamples 30 groups: each app written by people, and each business domain.

Parts removed one at a time, reported whatever they show: without the second reading, and without joining repeats. Both reuse the same model answers.

After the test, a stronger model (`claude-sonnet-5-6`) reads a random sample of 100 Deadbolt findings that match no label, mixed with 50 that do match, without being told which is which. Up to 50 places that the benchmark marks as safe although they look dangerous are mixed in too, to see whether this reader just says yes. This shows how many "false alarms" are gaps in the labels.

One run. If the method changes after this, these apps are spent and a new test is drawn.

Spend cap: $15 at list price for everything, development included.

## Amendment during the first run, before any result was scored
One app had finished when the run was stopped, because the second app (`realvuln-vulnnodeapp`) made 151 packs: it carries 6.5 MB of browser plugins under `public/plugins`. One rule was added: inside a folder of served files, `plugins`, `lib` and `libs` hold other people's scripts, so they are left out and listed. Only folder names and sizes were looked at. The rule changes the file list of that one app and of no other app in either part. The spend cap also became stricter, which changes no result.

## Second amendment, before any same-model rival was scored
Three rounds of the plain prompt cost less than Deadbolt after all: one round is about $0.013 per app and Deadbolt about $0.065. So `plain5`, five rounds merged, was added as the equal-cost rival. `plain` and `plain3` are still reported.

# Second round

## Why there is one
Round 1 is spent. On its 30 apps the first method (three close readings of each pack, then a second reading that argued against every finding) reached F3 0.586. The old skill reached 0.458 and Semgrep 0.162. But one plain prompt reached 0.564 for less than a quarter of the money: a difference of +0.022, 95% interval -0.032 to +0.076. By the rule above that is not a win. All numbers are in `bench/results-round1.json`.

The answers showed why:
- The second reading was a poor judge. Of the findings that only the close readings made, 21% of those it kept matched a label and 16% of those it dropped. It threw away nearly as many real ones as false ones.
- Joining repeats and setting all hardening advice aside cost recall.
- Whether two different kinds of reading agree says far more. Findings made by both matched a label 62% of the time, findings made by one kind 21%.

## The new method
One wide reading of the whole app, plus the three close readings of each pack. The second reading and the joining are gone. A finding made by more than one reading is marked confirmed and listed first. A finding made by one reading only goes to the notes if it is general hardening advice or of low severity. JSP, Razor, FreeMarker, `.properties` files and a few XML settings files are now read too. This was chosen on the 17 development apps and the 30 apps of round 1, so its numbers on those apps are not a test.

## The final test
24 apps that no round has touched, picked by `bench/split.py` from names, sizes and languages, before any label or source line was read. Only sizes, file counts and label counts were seen.
- 16 apps written by people: every unused one with 2,000 to 400,000 characters of source. 7 are in Java, a language that no earlier app used. Several are very small.
- 8 generated Java apps of at most 250,000 characters, one per business domain. The 3 domains that no round has used come first. The other 5 domains were used before, in other languages.
- 657 labels. Bigger apps are left out because of cost, so nothing here says how the method does on them.

## Methods
1. `deadbolt`: the new method with its defaults and `claude-haiku-5-5`.
2. `plain-equal`, the main rival: the wide prompt alone, asked again and again and merged, until it has spent at least as much on that app as Deadbolt did. Its first answer is the same one Deadbolt uses, so the two differ only in what the rest of the money buys.
3. `plain`: the wide prompt once. `old`: the published skill, as before.
4. The saved results of other tools that ship with the benchmark. Semgrep has none for Java, so it is compared on the other apps only.
`agent` is not run again, to stay under the cap. In round 1 it was below the new method's F3 and above its F1.

## What counts as a win
The 95% interval of the F3 difference is above zero against `plain-equal` and against `old`. F1, precision and recall are always shown beside it. One prompt asked once is expected to keep the best F1, because Deadbolt trades precision for recall, and the README will say so. The interval resamples 24 groups, one per app here.

One part is removed at a time: only the wide reading (that is `plain`) and only the close readings. Both reuse the same answers.

Then the blind check from the first plan, made smaller to stay under the cap: 50 findings without a label, 20 with one, and up to 20 safe places.

## Result, added after the final test
Not a win by the rule above. F3 against `old`: +0.113 (0.070 to 0.157). Against `plain-equal`: +0.007 (-0.028 to 0.044), a tie. F1 is lower than `old` by 0.049 (0.014 to 0.085). The method was not changed after this. No third round was run, because a fair one did not fit under the spend cap.
Correction: 608 of the 657 labels are scored. The benchmark marks the other 49 as not settled.
Looked at only afterwards: findings made by at least two readings (`deadbolt+2`, `plain-equal+2`).

# Third round

## Why there is one
A fresh reviewer rejected round 2, rightly, for three reasons:
- The gain over a plain prompt repeated for the same money was a tie. Its 24 apps are spent.
- The README left out the two saved tools that do better than Deadbolt on those apps. They are now in every table.
- The review said COMPLETE although it had cut long lines, skipped files of unknown types and dropped damaged answer rows without a word. Now long lines are sent whole, every text file is read unless its type is known not to be source, files that are not source are counted by type, links to folders are listed, and a damaged row makes the answer a failed one.

## What was tried on the development apps
All numbers are from apps of earlier rounds.
- A second reader that settles every claim with the whole app in view (Claude Haiku 5.5, 6 apps): it called 79% of the claims real. F1 0.556 before, 0.564 after.
- An editor that writes the final report from all claims, one finding per root cause (Claude Haiku 5.5, 9 apps): F1 0.490 before, 0.526 after at its best cut. Keeping claims made by two readings gave 0.503.
- A plain prompt with Claude Sonnet 5.6 (6 apps): F1 0.512 at 14 times the price of one Haiku reading, so Haiku stays.
- A trained triage: F1 0.412 before, 0.575 after, on 71 apps, each scored by a triage that saw neither the app nor its business domain. Keeping claims made by two readings gave 0.515. This is the method below.

## The new method
The readings are the same as in round 2. New is the triage: a small logistic regression that gives every claim the chance that a person who checks it would accept it. It looks at the class, the words of the claim, the type and role of the file, the severity, and which readings made the claim. It does not see code or file names. A sign counts only if it occurs in at least 10 apps.

It learned from 58,065 claims about 179 apps, none of them in the final test: claims of language models whose results ship with RealVuln, and Deadbolt's own readings of the 71 earlier apps. The vendor's own scanners are not used. A claim counts as right if it matches a label. Claims with a chance of at least 0.25 are the findings, the rest go to a second list, so nothing is hidden.

Known weakness: the people who labelled the training apps also labelled the test apps. So the triage may learn what they tend to write down, not only what is true.

## The primary measure changes, and why
Rounds 1 and 2 used F3. F3 rises whenever a claim with a chance of about 6% or more is added, so it rewards long lists: in round 2 the best F3 came from lists in which 73% of the entries matched no label. A person has to check every entry. So the primary measure is now **F1 of the findings list**. F3, recall and precision are shown beside it everywhere, also where they are worse. This was decided after F3 had failed twice and before any app of the new test was read.

## The new final test
`bench/split.py` drew 24 apps that no round has used, from names, sizes and languages. Only sizes and label counts were seen.
- 4 written by people: every unused one with up to 700,000 characters. Of the other 20, 19 are bigger, up to 28 million characters, and one is a zip file. Nothing here says how the method does on those.
- 20 generated apps from 10 business domains: one in Python and one in TypeScript or Java for each, up to 400,000 characters. Every domain was used before, in other apps. `triage-strict.json` is trained without any app of these domains, to see whether that helps the shipped triage.

## Methods on the same 24 apps, all with Claude Haiku 5.5
1. `readings+triage`: Deadbolt.
2. `plain-equal`: the plain prompt with the whole app, asked again and again and merged until it has cost at least as much as Deadbolt on that app. Also only its claims made by at least 2, 3, 4 and 5 rounds. The version with the best F1 on the test itself is the rival that counts.
3. `plain`: the plain prompt once. (Two apps, altoroj and pygoat, turned out too long for one prompt. The model refused them, which would have left both plain methods with nothing there. So they are cut into the same two parts as in Deadbolt's wide reading. Changed before anything was scored.)
4. `old`: the published skill (`bca56dc`), run once. `old-equal`: run again and merged until it has cost at least as much as Deadbolt on that app, if the money allows. (Changed from "a second time" while Deadbolt was still reading and before anything was scored.)
5. All tools whose results ship with the benchmark for all 24 apps, whatever they show, and Semgrep.

## What counts as a win
The 95% interval of the F1 difference is above zero against every version of `plain-equal`, against `plain`, `old` and `old-equal`. The interval resamples 14 groups: 4 apps and 10 business domains.

Parts removed, reported whatever they show: Deadbolt's readings without the triage (all claims, and claims made by at least 2 readings), the triage on the plain prompt's claims, and the strict triage.

Then a blind check by Claude Sonnet 5.6 as in round 2, now for both sides: findings without a label from Deadbolt and from the best version of `plain-equal`, the claims that the triage put on the second list, labelled findings, and safe places. As many as the money allows.

One run. Spend cap for this round: $15 at list price, development included.

## Round 3 result: the win rule was missed again
On its 24 apps, now spent, Deadbolt reached F1 0.560. The plain prompt, repeated for the same money and cut to claims made by at least 4 rounds, reached 0.536. The difference is 0.024 (95% interval -0.012 to 0.053). `old-equal` was stopped after a few calls to save money, because the method changed.

What the parts show (`bench/results-round3.json`):
- The gain comes from the triage, not from the extra readings. The triage on the plain prompt's repeated claims does as well (0.554).
- The triage on **one** plain reading did best of all: F1 0.598, against 0.512 for the same reading without it and 0.536 for the best repeated version, which cost almost six times as much. This was seen after scoring, so it needs a new test.
- The triage trained without any app of the ten business domains gave nothing on one reading (0.511). Only 9 of its 79 training apps were generated, so it knew little about such apps.

# Fourth round

## The method
One reading of the whole app with the plain prompt, then the triage. The three close readings are gone, which makes the review five times cheaper and the code shorter. The triage is trained again on 56,564 claims about the 176 apps outside the new test. Its own readings now cover all 95 spent apps. The cut of 0.25 stays.

## What the spent apps say
Each of the 95 apps is scored by a triage that saw neither the app nor its business domain (`train_triage.py --check`):

| | F1 | F3 | Precision | Recall |
|---|---|---|---|---|
| One plain reading | 0.504 | 0.555 | 0.452 | 0.570 |
| The same, only claims it calls MEDIUM or worse | 0.515 | 0.529 | 0.499 | 0.532 |
| The same with the triage | 0.573 | 0.534 | 0.631 | 0.525 |

The gain in F1 is 0.065 on the 54 apps written by people and 0.074 on the 41 generated ones. F3 falls, because the triage also drops some real holes. They stay on the second list.

A rival tried on 14 of these apps: the plain prompt also asks the model for its own chance that a reviewer would accept each claim. Its best cut reached F1 0.489, the plain prompt 0.491 and the triage 0.537.

## The new final test
`bench/split.py` drew 27 apps that no round has used, by names and sizes: every unused app written by people with up to 2,000,000 characters (8, among them Juice Shop and WebGoat), and for each of 10 business domains one generated Python app and one in another language, up to 400,000 characters. One domain has only the first. The 11 bigger apps written by people and one zip file are left out for cost. Other tools' claims about all 27 are left out of the training too.

## Methods on the same 27 apps
1. `reading+triage`: Deadbolt.
2. `reading`: the plain prompt. It is the same answer without the triage, so it costs the same and only the triage makes a difference.
3. `reading+medium`: the plain prompt, only claims it calls MEDIUM or worse. The best free filter on the spent apps.
4. `old`: the published skill (`bca56dc`) with the same model, run once. It cost more than one reading in every round, so it has no handicap in money.
5. All tools whose results ship with the benchmark for all 27 apps, whatever they show, and Semgrep if it has them.

## What counts as a win
Primary measure: F1 of the findings list, as in round 3. The 95% interval of the difference is above zero against each of `reading`, `reading+medium` and `old`. It resamples 17 groups: 10 business domains, 7 apps or families of apps written by people (the two Juice Shops count as one).

Reported whatever it shows: F3, recall and precision, apps by people and generated apps apart, and `reading+domain`, where each generated app is scored by a triage that never saw its business domain.

Then the blind check by Claude Sonnet 5.6: findings without a label, claims without a label on the second list, labelled findings and safe places, as many as the money allows.

One run. The $15 cap covers rounds 3 and 4 together. About $10.9 is spent when this is written.

## Round 4 result: the win rule was met
`bench/results-test.json`, scored once at commit `f2d61f8`, 27 apps, 1,042 labelled holes. Deadbolt reached F1 0.478.

| Against | F1 | Difference | 95% interval |
|---|---|---|---|
| Plain prompt | 0.381 | +0.097 | 0.079 to 0.114 |
| Plain prompt, MEDIUM or worse | 0.397 | +0.081 | 0.062 to 0.097 |
| Old skill | 0.402 | +0.076 | 0.034 to 0.117 |

- F3 fell by 0.024 (0.006 to 0.045) against the plain prompt and rose by 0.091 (0.052 to 0.130) against the old skill.
- The plan said that the old skill always costs more than one reading. Over all 27 apps that held, barely ($1.33 against $1.30). On the 8 apps written by people it cost less ($0.31 against $0.78), and there the lead over it is not clear.
- The blind check does not support reading the gain as "more true findings": the judge accepted claims without a label from the second list as often as from the findings (14 and 13 of 20). The gain is agreement with what the labelling team reported.
- Added after scoring, for reading results only: `--shared` in `bench.py`.

# Fifth round

## Why there is one
A fresh reviewer confirmed the numbers of round 4 and rejected the tool for two reasons:
- The review said COMPLETE and "0 findings" for an app whose `server.js` runs commands from the request, because the file began with a licence comment, or was called `bootstrap.js`, or stood in a folder called `env` or `build`. It guessed from names that such files are not the owner's. In one test app it had also skipped the pages of the sellers, in a folder called `vendor`.
- The README opened with a precision lead over the old skill that is not proven.

The fix changes what the model reads, so the 27 apps of round 4 are spent (`round4` in `split.json`). Their results stay in `bench/results-round4.json`.

## What changed in the method
- Everything is read except what has a certain sign that it was installed or generated: folders such as `node_modules`, a `vendor` or `env` folder that also holds the file its tool leaves there, minified files that say so in their name, and unchanged copies of well-known libraries. What is skipped for any other reason makes the result INCOMPLETE.
- So tests, migrations and docs are now read. They come last, and claims about them go to a list of their own. On 6 large development apps they brought 233 more claims without a label and none with one.
- The triage is trained again on 64,992 claims about the 186 apps outside the new test. The 27 apps of round 4 are now in the training. The cut of 0.25 stays.

Tried on 2 to 6 of the large apps of round 4 and dropped:
- Parts of 150,000 characters instead of 500,000: a third more cost, recall 0.49 instead of 0.31, precision 0.12 instead of 0.18, F1 after the triage no better (0.219 against 0.230).
- A sign for the size of the app, and no sign for the number of alike claims: no difference in F1 on the 122 spent apps.

## What the spent apps say
Each of the 122 apps is scored by a triage that saw neither the app nor its business domain (`train_triage.py --check`). Most of these readings were made before the fix.

| F1 | All 122 | 62 by people | 60 generated |
|---|---|---|---|
| Plain prompt | 0.455 | 0.378 | 0.517 |
| Plain prompt, MEDIUM or worse, without tests, migrations and docs | 0.479 | 0.419 | 0.523 |
| Deadbolt | 0.552 | 0.482 | 0.600 |

On the 6 large apps by people that were read again, the triage of round 4 did not beat that filter clearly (0.228 against 0.225). So no clear lead is expected on large apps by people.

## The new final test
`bench/split.py` drew 17 apps that no round has used, by names and sizes. Only sizes and label counts were seen.
- 4 written by people: every unused one with up to 5,000,000 characters (lamp-cloud, mall, SecurityShepherd, shopizer; all Java). The 7 left out have 11 to 58 million characters, and one more is a zip file.
- 13 generated apps, one for each business domain, up to 1,300,000 characters. 3 of the domains occur in one earlier round only.
Other tools' claims about these 17 apps are not in the training either.

## Methods on the same 17 apps, all with Claude Haiku 5.5
1. `reading+triage`: Deadbolt.
2. `reading`: the plain prompt, the same answers without the triage.
3. `reading+medium`: the same, only claims it calls MEDIUM or worse, and without those in tests, migrations and docs. The best free filter.
4. `old`: the published skill (`bca56dc`), run once.
5. `old-equal`: the same, run again and joined until it has cost at least as much as Deadbolt on that app. Also only its claims made by at least 2 runs (`old-equal+2`).
6. All tools whose results ship with the benchmark for all 17 apps, whatever they show, and Semgrep if it has them.

## What counts as a win
Primary measure: F1 of the findings list, as in rounds 3 and 4. The 95% interval of the difference is above zero against each of the methods 2 to 5. It resamples 17 groups, one per app.

Reported whatever they show: F3, precision and recall with intervals, apps by people and generated apps apart, and `reading+domain`.
No new blind check: the triage works as before, and round 4 already showed that it follows the labels, not the truth.

One run. Spend cap $15 at list price for this round, development included. About $1.60 is spent when this is written.

## Amendment while the rivals were still running, before anything was scored
Two of the 17 apps came out INCOMPLETE for one source file each that holds a stray zero byte and so was taken for binary. Such a file is now read if it is otherwise valid text (the secret scan passed over such files without a word, and now reads them too). Only the names in the coverage list were looked at. The rule adds those two files and changes nothing else in the 17 apps. Both apps were read again.

## Round 5 result: the win rule was met
`bench/results-test.json`, 17 apps, 737 labelled holes. Deadbolt reached F1 0.431 for $1.69.

| Against | F1 | Difference | 95% interval |
|---|---|---|---|
| Plain prompt | 0.312 | +0.120 | 0.094 to 0.141 |
| Plain prompt, MEDIUM or worse, no test files | 0.334 | +0.097 | 0.074 to 0.116 |
| Old skill, once | 0.297 | +0.134 | 0.084 to 0.184 |
| Old skill, repeated for $2.14 | 0.324 | +0.107 | 0.064 to 0.153 |
| The same, claims made by at least 2 runs | 0.144 | +0.287 | 0.192 to 0.391 |

- Precision against the old skill run once: +0.084 (0.015 to 0.150). Recall: +0.157 (0.107 to 0.206).
- F3 fell by 0.040 (0.019 to 0.063) against the plain prompt.
- On the 4 apps written by people only the lead over the plain prompt is clear. The repeated old skill is as good there (0.194 against 0.197).
- `reading+domain` reached 0.434, so the business domain does not matter.
- Changed after scoring: paths that lack the first folder are now completed for every method. The old skill had left it out for a whole app, and DeepSeek for two. Before that the old skill had F1 0.270 (repeated: 0.301) and DeepSeek 0.342. Deadbolt's own score is the same either way.

# After round 5: secret values are hidden from the model
A review of the finished branch found that the code review sent `.env` and key files whole. Now the model sees the names in such files and the length of each value, never the value. Private key blocks are hidden in every file. This was done for safety. No score was looked at to choose it.

- It changes what the model reads in 6 of the 17 test apps, by one file each: `.env` in SecurityShepherd, `.env.example` in 5 generated apps. No label is in these files.
- A library copy is now left out only if it opens with the library's own banner. That changes nothing in the 17 apps.

The headline stays the first run, which was made before this change. To see whether hiding the values costs anything, and how much one run differs from the next, the shipped code reads the same 17 apps once more. The triage and its cut stay as they are. This test is spent, so the second run is a check and not a new proof. It is reported whatever it shows, and nothing will be changed because of it. Cost about $1.70.

## Result of the second run
`bench/results-test-second-run.json`, $1.71 at list price.

| | First run | Second run, as shipped |
|---|---|---|
| Deadbolt, F1 | 0.431 | 0.418 |
| Plain prompt, MEDIUM or worse, no test files | 0.334 | 0.314 |
| Plain prompt | 0.312 | 0.296 |
| Deadbolt, 4 apps by people | 0.197 | 0.171 |
| Deadbolt, 13 generated apps | 0.514 | 0.498 |

- Second run against the filter +0.104 (0.080 to 0.125), against the old skill repeated +0.094 (0.052 to 0.135), against the old skill once +0.121 (0.074 to 0.166).
- On the 6 apps with hidden values F1 was 0.471 and then 0.472. On the 11 apps whose input did not change it was 0.413 and then 0.394, so that difference comes from the model's own variation.
- On apps by people the second run is below the repeated old skill (0.171 against 0.194, not clear).
