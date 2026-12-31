#!/usr/bin/env python3
"""Train the triage of the code review: how likely is it that a person who checks a claim will accept it?

  train_triage.py --data bench/data            write skills/deadbolt/scripts/triage.json
  train_triage.py --data bench/data --strict   write bench/triage-strict.json, trained without the business domains of the final test
  train_triage.py --data bench/data --check    score our own readings on apps, and domains, that the triage was not trained on

Examples come from apps outside the final test. Two sources:
- claims of the language models whose results ship with RealVuln. The vendor's own scanners and rule-based scanners are left out.
- readings-train.json.gz: Deadbolt's own readings of the development, round 1 and round 2 apps.
A claim is right if the benchmark's matcher accepts it for a labelled weakness. The model is a logistic regression over the
signs in code_review.signs(). Standard library only; takes a few minutes.
"""

import argparse
import collections
import gzip
import json
import math
import re
from pathlib import Path

import bench
import code_review

NOT_USED = re.compile(r"kolega|semgrep|snyk|sonar|rowan|tracehunt|-(low|medium|xhigh|max|ultra|orig)$")
CUT = 0.25  # a claim is listed as a finding from this chance on; chosen on the training apps for a good F1 with little loss of F3
MIN_APPS = 10  # a sign must occur in this many apps, so names of one app or business domain cannot carry weight
OWN = 10.0  # weight of one of our own claims against one of another tool
RIDGE = 33.0


def judge(data, name):
    """Return a function that says whether a claim is right, wrong (False) or not settled by the benchmark (None)."""
    NormalisedFinding, normalise_path, _, matcher = bench.tools(data)
    entries = matcher.load_ground_truth(str(data / "rvb/ground-truth" / name / "ground-truth.json"))["findings"]
    real = [e for e in entries if e["is_vulnerable"] and not matcher.is_non_scoring(e)]
    open_ = [e for e in entries if matcher.is_non_scoring(e)]

    def answer(claim):
        f = NormalisedFinding(normalise_path(claim["file"]), claim["cwe"], claim["line"], None, None, None, None, "")
        if any(matcher._finding_matches_gt(f, e) for e in real):
            return True
        return None if any(matcher._finding_within_gt_locations(f, e) for e in open_) else False
    return answer


def others(data, name):
    """Claims of other language models on one app."""
    parser = bench.tools(data)[2]
    for folder in sorted((data / "rvb/scan-results" / name).iterdir()):
        files = sorted(p for p in folder.glob("*.json") if not p.name.endswith("metrics.json"))
        if NOT_USED.search(folder.name) or not files:
            continue
        for f in parser(folder.name, repo_slug=name).parse(str(files[0])):
            if f.line and re.fullmatch(r"CWE-\d+", f.cwe or ""):
                yield {"file": f.file, "line": f.line, "cwe": f.cwe, "title": f.message or ""}


def examples(data, names, readings):
    """[(app, signs, right, weight, own claim or None)]. One app has at most the weight of 300 claims of other tools."""
    rows = []
    for name in names:
        right = judge(data, name)
        theirs = [(claim, right(claim)) for claim in others(data, name)]
        theirs = [(claim, ok) for claim, ok in theirs if ok is not None]
        rows += [(name, code_review.signs(claim), ok, min(1.0, 300 / len(theirs)), None) for claim, ok in theirs]
        ours = readings.get(name, [])
        rows += [(name, code_review.signs(claim, ours), bool(right(claim)), 0.0 if right(claim) is None else OWN, claim) for claim in ours]
    return rows


def fit(rows, passes=12):
    """Logistic regression with a ridge penalty, by coordinate descent. No random numbers, so the result is always the same."""
    rows = [row for row in rows if row[3]]
    apps = collections.defaultdict(set)
    for name, signs, *_ in rows:
        for sign in signs:
            apps[sign].add(name)
    where = {sign: [] for sign in sorted(apps) if len(apps[sign]) >= MIN_APPS}
    for index, row in enumerate(rows):
        for sign in row[1]:
            if sign in where:
                where[sign].append(index)
    where = {"": list(range(len(rows))), **where}  # "" is the base rate, without a penalty
    weight, target, score, value = [r[3] for r in rows], [float(r[2]) for r in rows], [0.0] * len(rows), dict.fromkeys(where, 0.0)
    for _ in range(passes):
        for sign, members in where.items():
            slope, bend = (RIDGE * value[sign], RIDGE) if sign else (0.0, 1e-9)
            for i in members:
                p = 1 / (1 + math.exp(-score[i]))
                slope += weight[i] * (p - target[i])
                bend += weight[i] * p * (1 - p)
            step = max(-1.0, min(1.0, slope / bend))
            value[sign] -= step
            for i in members:
                score[i] -= step
    base = value.pop("")
    return {"cut": CUT, "base": round(base, 4), "weights": {sign: round(v, 3) for sign, v in value.items() if abs(v) >= 0.005}}


def check(data, rows, readings):
    """Eight parts by business domain: every app is scored by a triage that saw neither it nor its domain."""
    names, groups = sorted(readings), sorted({bench.group(n) for n in readings}, key=lambda g: bench.hashlib.md5(g.encode()).hexdigest())
    listed = {}
    for part in range(8):
        hidden = set(groups[part::8])
        model = fit([row for row in rows if bench.group(row[0]) not in hidden])
        listed |= {n: code_review.triage([dict(c) for c in readings[n]], model) for n in names if bench.group(n) in hidden}
    NormalisedFinding, normalise_path, _, matcher = bench.tools(data)

    def total(pick):
        out = []
        for name in names:
            truth = matcher.load_ground_truth(str(data / "rvb/ground-truth" / name / "ground-truth.json"))
            found = [NormalisedFinding(normalise_path(c["file"]), c["cwe"], c["line"], None, None, None, None, "") for c in pick(name)]
            tally = collections.Counter(m.classification for m in matcher.match_findings(found, truth))
            out.append({"tp": tally["TP"], "fp": tally["FP"], "fn": tally["FN"]})
        return bench.rates(out)

    kinds = {f"triage from {cut}": (lambda n, cut=cut: [c for c in listed[n] if c["chance"] >= cut]) for cut in (0.15, 0.2, 0.25, 0.3, 0.35, 0.4)}
    kinds |= {f"seen by {k} or more readings": (lambda n, k=k: [c for c in readings[n] if len(c["by"]) >= k]) for k in (1, 2, 3)}
    for label, pick in kinds.items():
        t = total(pick)
        print(f"{label:28} F1 {t['f1']:.3f}  F3 {t['f3']:.3f}  precision {t['precision']:.3f}  recall {t['recall']:.3f}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=bench.HERE / "data")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = args.data.resolve()
    test = json.loads((bench.HERE / "split.json").read_text())["test"]
    known = json.loads((data / "rvb/benchmark-manifest.json").read_text())["repos"]
    hidden = {bench.group(n) for n in test}
    names = sorted(n for n in known if n not in test and not (args.strict and bench.group(n) in hidden))
    readings = json.loads(gzip.decompress((bench.HERE / "readings-train.json.gz").read_bytes()))
    rows = examples(data, names, readings)
    print(f"{len(names)} apps, {len(rows)} claims, {sum(r[2] for r in rows)} of them right")
    if args.check:
        return check(data, rows, readings)
    model = fit(rows)
    target = bench.HERE / "triage-strict.json" if args.strict else Path(code_review.__file__).with_name("triage.json")
    target.write_text(json.dumps(model, indent=0, sort_keys=True) + "\n")
    print(f"{target.name}: {len(model['weights'])} weights")


if __name__ == "__main__":
    main()
