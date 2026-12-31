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
        self.assertEqual(bench.group("realvuln-dvja"), "realvuln-dvja")

    def test_no_app_is_in_two_parts(self):
        import json
        split = json.loads((bench.HERE / "split.json").read_text())
        names = split["dev"] + split["round1"] + split["test"]
        self.assertEqual((len(names), len(set(names))), (71, 71))


if __name__ == "__main__":
    unittest.main()
