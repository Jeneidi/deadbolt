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
        names = split["dev"] + split["round1"] + split["round2"] + split["test"]
        self.assertEqual((len(names), len(set(names))), (95, 95))

    def test_no_final_test_app_is_in_the_training_readings(self):
        import gzip
        import json
        split = json.loads((bench.HERE / "split.json").read_text())
        trained = set(json.loads(gzip.decompress((bench.HERE / "readings-train.json.gz").read_bytes())))
        self.assertEqual(trained, set(split["dev"] + split["round1"] + split["round2"]))

    def test_rival_counts_each_round_once(self):
        import tempfile
        row = '{"file":"a.py","line":1,"quote":"eval(x)","cwe":"CWE-94","severity":"HIGH","title":"t","why":"w","fix":"f"}\n'
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "a.py").write_text("eval(x)\n")
            claims, cost, info = bench.arm_plain(Path(folder), lambda system, prompt: (row + row + '{"done":true}', 0.01), spend=0.025)
        self.assertEqual((claims[0]["by"], round(cost, 3), info["rounds"]), (["wide", "repeat 2", "repeat 3"], 0.03, 3))

    def test_old_skill_is_repeated_until_it_cost_as_much(self):
        import json
        import tempfile
        from unittest import mock
        claim = {"file": "a.py", "line": 1, "cwe": "CWE-94"}
        with tempfile.TemporaryDirectory() as folder:
            for arm, cost in (("readings", 0.05), ("old", 0.02)):
                (Path(folder) / "results" / arm).mkdir(parents=True)
                (Path(folder) / "results" / arm / "app.json").write_text(json.dumps({"findings": [claim], "cost_usd": cost, "info": {"status": "COMPLETE"}}))
            with mock.patch.object(bench, "arm_old", return_value=([claim], 0.02, {"status": "COMPLETE"})):
                claims, cost, info = bench.arm_old_equal(Path(folder) / "repos/app", None)
        self.assertEqual((claims[0]["by"], round(cost, 2), info["rounds"]), (["run 1", "run 2", "run 3"], 0.06, 3))


if __name__ == "__main__":
    unittest.main()
