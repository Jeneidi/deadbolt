"""Checks for the arithmetic of the benchmark."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bench"))
import bench  # noqa: E402


class Scores(unittest.TestCase):
    def test_rates(self):
        got = bench.rates([{"tp": 3, "fp": 1, "fn": 0}, {"tp": 0, "fp": 2, "fn": 3}])
        self.assertEqual((got["precision"], got["recall"], got["f1"], got["f3"]), (0.5, 0.5, 0.5, 0.5))
        self.assertAlmostEqual(bench.rates([{"tp": 1, "fp": 0, "fn": 1}])["f3"], 10 / 19)
        self.assertEqual(bench.rates([{"tp": 0, "fp": 0, "fn": 4}])["f3"], 0)

    def test_generated_apps_of_one_domain_are_resampled_together(self):
        self.assertEqual(bench.group("vc-codex-seeded-v2-hr-payroll-django"), bench.group("vc-kimi-code-seeded-v3-hr-payroll-express"))
        self.assertEqual(bench.group("realvuln-juice-shop-goof"), bench.group("realvuln-juice-shop"))
        self.assertNotEqual(bench.group("realvuln-dvja"), bench.group("realvuln-dvna"))

    def test_no_app_is_in_two_parts(self):
        import json
        split = json.loads((bench.HERE / "split.json").read_text())
        names = sum((split[part] for part in ("dev", "round1", "round2", "round3", "round4", "test")), [])
        self.assertEqual((len(names), len(set(names))), (139, 139))

    def test_no_final_test_app_is_in_the_training_readings(self):
        import gzip
        import json
        split = json.loads((bench.HERE / "split.json").read_text())
        trained = set(json.loads(gzip.decompress((bench.HERE / "readings-train.json.gz").read_bytes())))
        self.assertEqual(trained, set(sum((split[part] for part in ("dev", "round1", "round2", "round3", "round4")), [])))

    def test_a_path_without_its_first_folders_is_completed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            for name in ("shop/app/a.py", "shop/app/b.py", "old/app/b.py"):
                (Path(folder) / name).parent.mkdir(parents=True, exist_ok=True)
                (Path(folder) / name).write_text("x")
            got = [bench.full_path(Path(folder), file) for file in ("app/a.py", "app/b.py", "shop/app/b.py", "p.py")]
        self.assertEqual(got, ["shop/app/a.py", "app/b.py", "shop/app/b.py", "p.py"])

    def test_endings_pick_from_the_same_reading(self):
        import json
        import tempfile
        claims = [{"file": "a.py", "line": n, "cwe": cwe, "severity": severity, "title": title, "why": ""}
                  for n, (cwe, severity, title) in enumerate((("CWE-89", "CRITICAL", "SQL injection"), ("CWE-778", "LOW", "No audit log")), 1)]
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "results/reading").mkdir(parents=True)
            (Path(folder) / "results/reading/app.json").write_text(json.dumps({"findings": claims, "cost_usd": 0.1}))
            got = {arm: [c["cwe"] for c in bench.own_result(Path(folder), "app", arm)[0]] for arm in ("reading", "reading+medium", "reading+triage")}
        self.assertEqual(got, {"reading": ["CWE-89", "CWE-778"], "reading+medium": ["CWE-89"], "reading+triage": ["CWE-89"]})


if __name__ == "__main__":
    unittest.main()
