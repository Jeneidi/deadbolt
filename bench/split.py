#!/usr/bin/env python3
"""Pick development and test apps by hash or by a size rule, before any label or source line is read.

  split.py REPOS_FOLDER > split.json

Round 1: apps written by people are split one by one. Generated apps are split by business
domain, because apps built from the same specification resemble each other.
Final test: apps that no earlier round touched. See PLAN.md for why there are two rounds.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills/deadbolt/scripts"))
import code_review  # noqa: E402

SEED = "deadbolt-2026-12-30"
LOW, HIGH = 10_000, 300_000  # bytes of source; keeps one run of every method affordable
CODE = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".html", ".ejs", ".hbs", ".pug", ".jinja", ".jinja2", ".svelte"}
SKIP = {"node_modules", ".git", "dist", "build", "vendor", "migrations", "static", "public", "tests", "test", "__tests__", ".next", "venv", "docs"}
GENERATED = re.compile(r"^vc-(.+)-seeded-(v\d)-([a-z]+-[a-z]+)-(.+)$")


def rank(name):
    return hashlib.sha256(f"{SEED}:{name}".encode()).hexdigest()


def size(root):
    total = 0
    for path in root.rglob("*"):
        parts = set(path.relative_to(root).parts)
        if path.is_symlink() or not path.is_file() or parts & SKIP or path.suffix not in CODE:
            continue
        if not re.search(r"\.(min|d|spec|test)\.", path.name):
            total += path.stat().st_size
    return total


def split(repos_dir):
    known = json.loads((Path(repos_dir).parent / "rvb/benchmark-manifest.json").read_text())["repos"]
    sizes = {p.name: size(p) for p in sorted(Path(repos_dir).iterdir()) if p.is_dir() and known[p.name]["language"] != "java"}
    names = [name for name, count in sizes.items() if LOW <= count <= HIGH]
    people = sorted((n for n in names if not GENERATED.match(n)), key=rank)
    cut = len(people) // 3
    out = {"dev": people[:cut], "test": people[cut:]}
    domains = sorted({GENERATED.match(n)[3] for n in names if GENERATED.match(n)}, key=rank)
    for index, domain in enumerate(domains):
        picks = sorted((n for n in names if GENERATED.match(n) and GENERATED.match(n)[3] == domain), key=rank)
        # Development: one Python app (v2) and one TypeScript app (v3) per domain, topped up to two.
        chosen = [next((n for n in picks if GENERATED.match(n)[2] == v), None) for v in ("v2", "v3")]
        chosen = [n for n in chosen if n]
        chosen += [n for n in picks if n not in chosen][: 2 - len(chosen)]
        # Test: one app per domain, Python and TypeScript in turn where the domain has both.
        out["dev" if index < 3 else "test"] += chosen if index < 3 else [chosen[index % 2]]
    out["round1"] = out.pop("test")
    out["test"] = final(Path(repos_dir), out["dev"] + out["round1"])
    return {"seed": SEED, **out}


def final(repos_dir, used):
    """Every unused app written by people, and one generated Java app for each of 8 domains, the 3 unused domains first."""
    fits = {}
    for path in sorted(repos_dir.iterdir()):
        if path.name not in used and (not GENERATED.match(path.name) or GENERATED.match(path.name)[2] == "v4"):
            count = sum(len(line) + 1 for lines in code_review.collect(path)[0].values() for line in lines)
            if 2_000 <= count <= (250_000 if GENERATED.match(path.name) else 400_000):
                fits[path.name] = count
    domain = {n: GENERATED.match(n)[3] for n in fits if GENERATED.match(n)}
    seen = {GENERATED.match(n)[3] for n in used if GENERATED.match(n)}
    order = sorted(set(domain.values()), key=lambda d: (d in seen, rank(d)))[:8]
    return sorted(n for n in fits if n not in domain) + [min((n for n in domain if domain[n] == d), key=rank) for d in order]


if __name__ == "__main__":
    print(json.dumps(split(sys.argv[1]), indent=1))
