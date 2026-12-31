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
