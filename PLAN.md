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
