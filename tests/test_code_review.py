"""Checks for the model code review, with a scripted stand-in for the model."""

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills/deadbolt/scripts"))
import code_review as cr  # noqa: E402

APP = "import os\n\ndef ping(request):\n    os.system('ping ' + request.args['host'])\n    return 'ok'\n"
DONE = '\n{"done":true}'


def claim(**changes):
    row = {"file": "app.py", "line": 4, "quote": "os.system('ping ' + request.args['host'])", "cwe": "CWE-78",
           "severity": "CRITICAL", "title": "Command injection", "why": "any caller runs commands", "fix": "use a list"}
    return json.dumps({**row, **changes})


class Review(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        (self.root / "app.py").write_text(APP)

    def run_with(self, answer, **options):
        return cr.review(self.root, lambda system, prompt: (answer, 0.001), **options)

    def test_quote_decides_the_line(self):
        report = self.run_with(claim(line=40) + DONE)
        self.assertEqual([(f["file"], f["line"], f["cwe"], f["votes"]) for f in report["findings"]], [("app.py", 4, "CWE-78", 4)])
        self.assertEqual(report["status"], "COMPLETE")

    def test_invented_code_or_file_is_not_a_finding(self):
        for bad in ({"quote": "eval(request.args['x'])"}, {"file": "other.py"}, {"file": "../app.py"}, {"cwe": "SQL"}, {"line": None}, {"quote": ""}):
            report = self.run_with(claim(**bad) + DONE)
            self.assertEqual((report["findings"], report["claims_without_matching_code"]), ([], 4), bad)

    def test_unreadable_answer_is_incomplete_not_clean(self):
        for answer in ("", "No problems found.", claim(), "[]"):
            report = self.run_with(answer)
            self.assertEqual((report["status"], len(report["coverage"]["problems"])), ("INCOMPLETE", 4), answer)

    def test_confirmed_needs_two_separate_readings(self):
        def ask(system, prompt):
            wide = "\n".join([claim(), claim(line=3), claim(cwe="CWE-306")]) + DONE  # says the same thing twice
            return (wide if prompt.endswith(cr.WIDE) else claim() + DONE if cr.LENSES["input"] in prompt else '{"done":true}'), 0.001
        report = cr.review(self.root, ask)
        self.assertEqual([(f["cwe"], f["votes"], f["confirmed"]) for f in report["findings"]], [("CWE-78", 2, True), ("CWE-306", 1, False)])
        self.assertEqual([f["votes"] for f in cr.review(self.root, ask, close=False)["findings"]], [1, 1])

    def test_advice_or_low_severity_from_one_reading_is_a_note(self):
        for change in ({"cwe": "CWE-613"}, {"severity": "LOW"}):
            def ask(system, prompt):
                return (claim(**change) + DONE if prompt.endswith(cr.WIDE) else '{"done":true}'), 0.001
            report = cr.review(self.root, ask)
            self.assertEqual((report["findings"], len(report["notes"])), ([], 1), change)
            self.assertEqual(len(self.run_with(claim(**change) + DONE)["findings"]), 1, change)

    def test_every_line_is_in_exactly_one_pack(self):
        files = {f"f{n}.py": [f"line {i}" for i in range(n * 37)] for n in range(1, 9)}
        files["long.py"] = ["x" * 5000, "y"]
        seen = [(name, i) for pack in cr.make_packs(files, 1000) for name, start, end in pack for i in range(start, end)]
        self.assertEqual(sorted(seen), sorted((name, i) for name, lines in files.items() for i in range(len(lines))))

    def test_what_is_left_out_is_listed(self):
        (self.root / "jquery.ui.js").write_text("/*! jQuery UI v1.2.3 */\nvar a;\n")
        (self.root / "widget.js").write_text("/*! Widget v1.2.3 | MIT */\nvar a;\n")
        for folder in ("lib", "public/plugins/chart"):
            (self.root / folder).mkdir(parents=True)
            (self.root / folder / "a.js").write_text("var a;\n")
        (self.root / "huge.py").write_text("a = 1\n" * 80_000)
        report = self.run_with('{"done":true}')
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertEqual(report["coverage"]["not_read"][0][0], "huge.py")
        self.assertIn("widget.js", report["coverage"]["left_out"])
        self.assertIn("public/plugins/", report["coverage"]["left_out"])
        self.assertNotIn("lib/", report["coverage"]["left_out"])
        self.assertIn("jquery.ui.js", report["coverage"]["left_out"])

    def test_empty_folder_is_incomplete(self):
        (self.root / "app.py").unlink()
        self.assertEqual(self.run_with('{"done":true}')["status"], "INCOMPLETE")

    def test_spend_cap_counts_running_calls(self):
        spent, lock = [], threading.Lock()

        def ask(system, prompt):
            with lock:
                spent.append(0.012)
            return '{"done":true}', 0.012
        for n in range(30):
            (self.root / f"m{n}.py").write_text(APP * 20)
        report = cr.review(self.root, ask, max_usd=0.05, jobs=8, pack_chars=2000, shared_chars=0)
        self.assertLessEqual(sum(spent), 0.05)
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertIn("spend cap", report["coverage"]["problems"][0])

    def test_control_characters_are_removed(self):
        report = self.run_with(claim(title="bad\u001b[31m\u202etitle") + DONE)
        self.assertTrue(report["findings"][0]["title"].isprintable())

    def test_sarif_is_read_by_the_merger(self):
        import merge_findings
        out = self.root / "sarif"
        out.mkdir()
        (out / "review.sarif").write_text(json.dumps(cr.sarif(self.run_with(claim() + DONE))))
        self.assertTrue(hasattr(merge_findings, "main"))
        import subprocess
        target = self.root / "merged.json"
        subprocess.run([sys.executable, "-B", str(Path(cr.__file__).with_name("merge_findings.py")), "--input", str(out), "--output", str(target)], check=True, capture_output=True)
        self.assertIn("CWE-78", target.read_text())


if __name__ == "__main__":
    unittest.main()
