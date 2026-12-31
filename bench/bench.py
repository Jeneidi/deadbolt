#!/usr/bin/env python3
"""Run and score review methods on the RealVuln apps (labels and scorer: kolega-ai/Real-Vuln-Benchmark, Apache-2.0).

  bench.py fetch                         download the benchmark and the apps at their pinned commits
  bench.py run   --part dev --arm deadbolt
  bench.py score --part dev --arms deadbolt,plain,semgrep
  bench.py unpack                        put the saved findings of the final test in place, so scoring needs no model

In `score`, an arm followed by +2 keeps only findings that at least 2 readings made.

Nothing from an app is ever executed. Files are read as text only.
"""

import argparse
import collections
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "skills/deadbolt/scripts"))
import code_review  # noqa: E402

BENCH_URL = "https://github.com/kolega-ai/Real-Vuln-Benchmark"
BENCH_COMMIT = "d376b96b64337de19e01e17a51ddb2f54814f432"
MODEL = "claude-haiku-5-5"
GENERATED = re.compile(r"^vc-.+-seeded-v\d-([a-z]+-[a-z]+)-")


def git(folder, *args):
    subprocess.run(["git", "-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null", "-C", str(folder), *args], check=True)


def clone(url, commit, folder):
    if not re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+", url) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise SystemExit(f"refusing to fetch {url!r}")
    if (folder / ".git/ok").exists():
        return
    folder.mkdir(parents=True, exist_ok=True)
    git(folder, "init", "-q")
    git(folder, "fetch", "-q", "--depth", "1", url, commit)
    git(folder, "checkout", "-q", "FETCH_HEAD")
    (folder / ".git/ok").touch()


def fetch(data):
    clone(BENCH_URL, BENCH_COMMIT, data / "rvb")
    for name, entry in json.loads((data / "rvb/benchmark-manifest.json").read_text())["repos"].items():
        if entry["language"] in ("python", "javascript", "typescript", "java"):
            clone(entry["repo_url"].removesuffix(".git").rstrip("/"), entry["commit_sha"], data / "repos" / name)


# ---- methods ---------------------------------------------------------------------------------------------

class Recorder:
    """Saves every model answer by the hash of its request, so a stopped run resumes and scoring is free."""

    def __init__(self, folder):
        self.folder, self.lock, self.asked = folder, threading.Lock(), collections.Counter()
        folder.mkdir(parents=True, exist_ok=True)

    def ask(self, system, prompt):
        stable = re.sub(r"(</?CODE) [0-9a-f]{12}>", r"\1>", prompt)
        key = hashlib.sha256(f"{MODEL}\n{system}\n{stable}".encode()).hexdigest()[:24]
        with self.lock:
            again = self.asked[key]  # a repeat after an unreadable answer must reach the model
            self.asked[key] += 1
        path = self.folder / (key + (f"-{again}" if again else "") + ".json")
        if path.exists():
            saved = json.loads(path.read_text())
            return saved["text"], saved["cost"]
        began = time.time()
        text, cost = code_review.ask_claude(MODEL, system, prompt)
        path.write_text(json.dumps({"text": text, "cost": cost, "seconds": round(time.time() - began, 1), "chars": len(prompt)}))
        return text, cost


def arm_deadbolt(root, ask, **options):
    report = code_review.review(root, ask, max_usd=5, jobs=2, **options)
    return report["findings"], report["cost_usd"], {k: report[k] for k in ("status", "coverage", "claims_without_matching_code")} | {"notes": report["notes"]}


def arm_plain(root, ask, rounds=1, spend=0.0):
    """The simplest rival: one prompt with the whole app, asked `rounds` times and then until `spend` is reached; answers are merged."""
    files, _, _ = code_review.collect(root)
    text = "".join(code_review.render(name, lines) for name, lines in files.items())
    found, cost, problems = [], 0.0, []
    turn = 0
    while turn < rounds or cost < spend and turn < 40 and not problems:
        prompt = f"<CODE 000000000000>\n{text}</CODE 000000000000>\n\n{code_review.WIDE}" + "\n" * turn
        turn += 1
        for attempt in (1, 2):
            try:
                answer, spent = ask(code_review.SYSTEM, prompt)
                cost += spent
                found += [f for f in (code_review.locate(r, files) for r in code_review.read_objects(answer)) if f]
                break
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
                cost += getattr(error, "cost", 0)
                prompt += "\n"
                if attempt == 2:
                    problems.append(str(error)[:200])
    return code_review.dedupe(found), cost, {"status": "INCOMPLETE" if problems else "COMPLETE", "coverage": {"problems": problems, "rounds": turn}}


def arm_plain_equal(root, ask):
    """The simplest rival at equal cost: whole rounds until it has spent at least what Deadbolt spent on this app."""
    saved = json.loads((root.parent.parent / "results/deadbolt" / f"{root.name}.json").read_text())
    return arm_plain(root, ask, spend=saved["cost_usd"])


ANSWER = """When finished, your last message must hold only the findings, one JSON object per line:
{"file":"path from the repository root","line":123,"cwe":"CWE-89","severity":"CRITICAL|HIGH|MEDIUM|LOW","title":"short name"}
End with the line {"done":true}."""


def agent(root, prompt, extra=()):
    """One agent session of Claude Code that can read the app and nothing else."""
    env = {**os.environ, "CLAUDE_CODE_DISABLE_TERMINAL_TITLE": "1"}
    command = ["claude", "-p", "--model", MODEL, "--tools", "Read,Grep,Glob", "--allowedTools", "Read,Grep,Glob", "--setting-sources", "",
               "--strict-mcp-config", "--no-session-persistence", "--output-format", "json", *extra]
    done = subprocess.run(command, input=prompt, capture_output=True, text=True, timeout=1500, cwd=root, env=env, check=False)
    data = json.loads(done.stdout)
    found = []
    rows = code_review.read_objects(str(data.get("result", "")))
    for row in rows:
        cwe = re.search(r"CWE-\d+", str(row.get("cwe", "")).upper())
        if cwe and str(row.get("line", "")).isdigit():
            name = str(row.get("file", "")).removeprefix(str(root) + "/").removeprefix("./")
            found.append({"file": name, "line": int(row["line"]), "cwe": cwe[0], "title": str(row.get("title", ""))[:120]})
    return code_review.dedupe(found), float(data["total_cost_usd"]), {"status": "COMPLETE", "turns": data.get("num_turns")}


def retry(work):
    for attempt in (1, 2):
        try:
            return work()
        except (ValueError, KeyError, subprocess.SubprocessError) as error:
            if attempt == 2:
                return [], 0.0, {"status": "FAILED", "coverage": {"problems": [repr(error)[:200]]}}


def arm_old(root, ask):
    """The skill as published at bca56dc, limited to its code phases, driven by the same model."""
    with tempfile.TemporaryDirectory(prefix="deadbolt-old-") as folder:
        archive = subprocess.run(["git", "-C", str(HERE.parent), "archive", "bca56dc", "skills/deadbolt"], capture_output=True, check=True).stdout
        subprocess.run(["tar", "-x", "-C", folder], input=archive, check=True)
        skill = Path(folder, "skills/deadbolt")
        reports = []
        for script, options in (("stack_detect.py", []), ("secret_scan.py", []), ("route_inventory.py", [])):
            done = subprocess.run([sys.executable, "-B", str(skill / "scripts" / script), "--path", str(root), *options], capture_output=True, text=True, check=False)
            reports.append(f"## {script}, exit {done.returncode}\n{(done.stdout + done.stderr)[:30_000]}")
        prompt = (
            "/deadbolt\nRun the deadbolt audit described below on the repository in the current folder. I own it. Default mode, no aggressive checks.\n"
            f"Only the source is available: no live URL, no build, no database. Do the code review parts of phases 1 to 6. The skill folder is {skill}. "
            "Its helper scripts already ran and their output is below. Do not write files.\n\n"
            + (skill / "SKILL.md").read_text() + "\n\n# Helper output\n" + "\n\n".join(reports) + "\n\n" + ANSWER
        )
        return retry(lambda: agent(root, prompt, ("--add-dir", str(skill))))


def arm_agent(root, ask):
    """The benchmark's own published prompt for a file-reading agent, with the shorter answer format."""
    base = root.parent.parent / "rvb/llm-bench"
    families = json.loads((root.parent.parent / "rvb/config/cwe-families.json").read_text())["families"]
    language = json.loads((root.parent.parent / "rvb/benchmark-manifest.json").read_text())["repos"][root.name]["language"]
    text = (base / f"prompts/system-prompt{'' if language == 'python' else '-tsjs'}.md").read_text().split("## Output Format")[0]
    text = text.replace("{cwe_families}", "\n".join(f"- {f['label']}: {', '.join(f['cwes'])}" for f in families.values()))
    return retry(lambda: agent(root, text + "\n\n" + ANSWER))


ARMS = {"deadbolt": arm_deadbolt, "plain": arm_plain, "plain-equal": arm_plain_equal, "old": arm_old, "agent": arm_agent}


def run(args):
    split = json.loads((HERE / "split.json").read_text())
    names = [n for n in split[args.part] if not args.only or args.only in n]
    recorder = Recorder(args.data / "answers")
    out = args.data / "results" / args.arm
    out.mkdir(parents=True, exist_ok=True)
    options = json.loads(args.options)
    method = ARMS[args.method or args.arm]
    for name in names:
        path = out / f"{name}.json"
        if path.exists() and not args.again:
            continue
        began = time.time()
        findings, cost, info = method(args.data / "repos" / name, recorder.ask, **options)
        path.write_text(json.dumps({"findings": findings, "cost_usd": cost, "info": info}))
        print(f"{name}: {len(findings)} findings, ${cost:.4f}, {time.time() - began:.0f}s", info.get("status", ""), (info.get("coverage") or {}).get("problems", ""), flush=True)


# ---- scoring ---------------------------------------------------------------------------------------------

CLASSES = {
    "Injection (SQL, NoSQL, command, code, template, XML)": {78, 77, 88, 89, 90, 91, 93, 94, 95, 113, 116, 117, 564, 611, 643, 776, 917, 943, 1236, 1321, 1336},
    "Cross-site scripting": {79, 80, 83, 87},
    "Files, outgoing requests, redirects, deserialization": {22, 23, 36, 73, 434, 441, 502, 601, 829, 918},
    "Access control": {264, 269, 280, 284, 285, 306, 425, 552, 565, 602, 639, 807, 840, 841, 862, 863, 915},
    "Login, sessions, request forgery": {287, 288, 290, 294, 304, 307, 345, 346, 347, 352, 384, 521, 613, 614, 620, 640, 799, 1004, 1275},
    "Secrets and cryptography": {256, 257, 259, 261, 295, 310, 311, 312, 319, 321, 326, 327, 328, 330, 331, 335, 337, 338, 353, 522, 523, 759, 760, 798, 916},
}


def matched(data, name, arm):
    """Match one app's findings to its labels with the benchmark's own matcher."""
    sys.path.insert(0, str(data / "rvb"))
    from parsers.base import NormalisedFinding, normalise_path
    from parsers.semgrep import SemgrepParser
    from scorer.matcher import load_ground_truth, match_findings

    truth = load_ground_truth(str(data / "rvb/ground-truth" / name / "ground-truth.json"))
    arm, _, votes = arm.partition("+")
    own = data / "results" / arm / f"{name}.json"
    cost = 0.0
    if own.exists():
        saved = json.loads(own.read_text())
        cost = saved["cost_usd"]
        findings = [NormalisedFinding(normalise_path(f["file"]), f["cwe"], f["line"], None, None, None, f.get("title"), arm) for f in saved["findings"] if f["votes"] >= int(votes or 1)]
    else:
        files = sorted(p for p in (data / "rvb/scan-results" / name / arm).glob("*.json") if not p.name.endswith("metrics.json"))
        if not files:
            raise SystemExit(f"no result of {arm} for {name}")
        findings = SemgrepParser(arm, repo_slug=name).parse(str(files[0]))
        metrics = sorted((data / "rvb/scan-results" / name / arm).glob("*.metrics.json"))
        cost = (json.loads(metrics[0].read_text()).get("cost_usd") or 0) if metrics else 0
    return match_findings(findings, truth), cost


def counts(data, name, arm):
    matches, cost = matched(data, name, arm)
    tally = collections.Counter(m.classification for m in matches)
    traps = sum(m.classification == "FP" and m.ground_truth_id is not None for m in matches)
    return {"tp": tally["TP"], "fp": tally["FP"], "fn": tally["FN"], "traps_hit": traps, "traps": traps + tally["TN"], "cost": cost}


def by_class(data, names, arm):
    """Found and labelled weaknesses per class."""
    table = {label: [0, 0] for label in [*CLASSES, "Data exposure, configuration, other"]}
    for name in names:
        for m in matched(data, name, arm)[0]:
            if m.classification in ("TP", "FN"):
                number = int(m.ground_truth_entry["primary_cwe"].split("-")[1])
                label = next((k for k, v in CLASSES.items() if number in v), "Data exposure, configuration, other")
                table[label][0] += m.classification == "TP"
                table[label][1] += 1
    return table


def rates(rows):
    t = {k: sum(r[k] for r in rows) for k in rows[0]}
    p = t["tp"] / (t["tp"] + t["fp"]) if t["tp"] + t["fp"] else 0.0
    r = t["tp"] / (t["tp"] + t["fn"]) if t["tp"] + t["fn"] else 0.0
    return {"f1": 2 * p * r / (p + r) if p + r else 0.0, "f3": 10 * p * r / (9 * p + r) if p + r else 0.0, "precision": p, "recall": r, **t}


def group(name):
    match = GENERATED.match(name)
    return match[1] if match else name


def interval(a, b, names, key, draws=10_000):
    """95% interval of the difference a - b, resampling groups of related apps."""
    groups = collections.defaultdict(list)
    for index, name in enumerate(names):
        groups[group(name)].append(index)
    groups, rng, out = list(groups.values()), random.Random(7), []
    for _ in range(draws):
        pick = [i for g in rng.choices(groups, k=len(groups)) for i in g]
        out.append(rates([a[i] for i in pick])[key] - rates([b[i] for i in pick])[key])
    out.sort()
    return out[int(draws * 0.025)], out[int(draws * 0.975) - 1]


def score(args):
    split = json.loads((HERE / "split.json").read_text())
    names = [n for n in split[args.part] if not args.only or args.only in n]
    arms = args.arms.split(",")
    table = {arm: [counts(args.data, n, arm) for n in names] for arm in arms}
    result = {"part": args.part, "apps": len(names), "groups": len({group(n) for n in names}), "arms": {}, "differences": {}}
    for arm, rows in table.items():
        result["arms"][arm] = t = rates(rows)
        print(f"{arm:34} F1 {t['f1']:.3f}  F3 {t['f3']:.3f}  precision {t['precision']:.3f}  recall {t['recall']:.3f}  TP {t['tp']} FP {t['fp']} FN {t['fn']}  traps {t['traps_hit']}/{t['traps']}  ${t['cost']:.2f}")
    if not args.no_interval:
        for arm in arms[1:]:
            result["differences"][f"{arms[0]} - {arm}"] = d = {}
            for key in ("f1", "f3", "recall", "precision"):
                low, high = interval(table[arms[0]], table[arm], names, key)
                d[key] = [rates(table[arms[0]])[key] - rates(table[arm])[key], low, high]
            print(f"{arms[0]} minus {arm}: " + ", ".join(f"{k} {v[0]:+.3f} [{v[1]:+.3f}, {v[2]:+.3f}]" for k, v in d.items()))
    if args.by_class:
        result["found_by_class"] = {arm: by_class(args.data, names, arm) for arm in arms}
        for label in result["found_by_class"][arms[0]]:
            print(f"{label:54}", *(f"{a[:12]} {result['found_by_class'][a][label][0]}/{result['found_by_class'][a][label][1]}" for a in arms))
    if args.people_and_generated:
        for label, wanted in (("people", False), ("generated", True)):
            result[label] = {}
            for arm in arms:
                result[label][arm] = t = rates([row for n, row in zip(names, table[arm]) if bool(GENERATED.match(n)) == wanted])
                print(f"{label:10} {arm:34} F1 {t['f1']:.3f}  F3 {t['f3']:.3f}  precision {t['precision']:.3f}  recall {t['recall']:.3f}")
    if args.per_app:
        for i, name in enumerate(names):
            print(f"{name[:60]:60}", *(f"{a[:12]} {table[a][i]['tp']}/{table[a][i]['fp']}/{table[a][i]['fn']}" for a in arms))
    if args.output:
        result["apps_detail"] = {arm: dict(zip(names, rows)) for arm, rows in table.items()}
        Path(args.output).write_text(json.dumps(result, indent=1) + "\n")


def unpack(args):
    """Copy bench/saved-final.json into the results folder, one file per app and method."""
    for arm, apps in json.loads((HERE / "saved-final.json").read_text()).items():
        (args.data / "results" / arm).mkdir(parents=True, exist_ok=True)
        for name, saved in apps.items():
            path = args.data / "results" / arm / f"{name}.json"
            if not path.exists():
                path.write_text(json.dumps(saved))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("fetch", "run", "score", "unpack"))
    parser.add_argument("--data", type=Path, default=HERE / "data", help="download folder (default: bench/data)")
    parser.add_argument("--part", choices=("dev", "round1", "test"), default="dev")
    parser.add_argument("--arm", default="deadbolt")
    parser.add_argument("--method", help="method to use when --arm is only a label")
    parser.add_argument("--options", default="{}", help="JSON options for the method")
    parser.add_argument("--arms", default="deadbolt")
    parser.add_argument("--only", help="apps whose name contains this")
    parser.add_argument("--again", action="store_true")
    parser.add_argument("--no-interval", action="store_true")
    parser.add_argument("--per-app", action="store_true")
    parser.add_argument("--by-class", action="store_true")
    parser.add_argument("--people-and-generated", action="store_true")
    parser.add_argument("--output")
    args = parser.parse_args()
    args.data = args.data.resolve()
    {"fetch": lambda a: fetch(a.data), "run": run, "score": score, "unpack": unpack}[args.action](args)


if __name__ == "__main__":
    main()
