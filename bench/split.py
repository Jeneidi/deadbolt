#!/usr/bin/env python3
"""Pick development and final test apps by hash, before any label is read.

Apps written by people are split one by one. Generated apps are split by business
domain, because apps built from the same specification resemble each other.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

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
    sizes = {p.name: size(p) for p in sorted(Path(repos_dir).iterdir()) if p.is_dir()}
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
    return {"seed": SEED, "bytes": {n: sizes[n] for part in out.values() for n in part}, **out}


if __name__ == "__main__":
    print(json.dumps(split(sys.argv[1]), indent=1))
