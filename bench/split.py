#!/usr/bin/env python3
"""Draw the final test from apps that no earlier round used, by size and a hash of the name, before any label or source line is read.

  split.py bench/data/repos > new.json && mv new.json bench/split.json

The earlier parts (dev, round1, round2, round3) are kept as they stand in split.json. The code that drew them is this file at commits 9002651 and ee948d8.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "skills/deadbolt/scripts"))
import code_review  # noqa: E402

SEED = "deadbolt-round-4"
GENERATED = re.compile(r"^vc-(.+)-seeded-(v\d)-([a-z]+-[a-z]+)-(.+)$")


def rank(name):
    return hashlib.sha256(f"{SEED}:{name}".encode()).hexdigest()


def size(root):
    return sum(len(line) + 1 for lines in code_review.collect(root)[0].values() for line in lines)


def draw(repos, used):
    """Every unused app written by people up to 2,000,000 characters. For each business domain one generated Python app and one in another language, up to 400,000."""
    sizes = {p.name: size(p) for p in sorted(repos.iterdir()) if p.name not in used}
    test = [n for n, count in sizes.items() if not GENERATED.match(n) and 0 < count <= 2_000_000]
    fits = sorted((n for n, count in sizes.items() if GENERATED.match(n) and count <= 400_000), key=rank)
    for domain in sorted({GENERATED.match(n)[3] for n in fits}):
        here = [n for n in fits if GENERATED.match(n)[3] == domain]
        test += [n for n in here if GENERATED.match(n)[2] == "v2"][:1] + [n for n in here if GENERATED.match(n)[2] != "v2"][:1]
    return test


if __name__ == "__main__":
    old = json.loads((HERE / "split.json").read_text())
    earlier = {part: old[part] for part in ("dev", "round1", "round2", "round3")}
    print(json.dumps({"seed": SEED, **earlier, "test": draw(Path(sys.argv[1]), set(sum(earlier.values(), [])))}, indent=1))
