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
ALL = {"cut": 0.0, "base": 0.0, "weights": {}}  # a triage that calls everything a finding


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
        return cr.review(self.root, lambda system, prompt: (answer, 0.001), model=ALL, **options)

    def test_quote_decides_the_line(self):
        report = self.run_with(claim(line=40) + DONE)
        self.assertEqual([(f["file"], f["line"], f["cwe"], len(f["by"])) for f in report["findings"]], [("app.py", 4, "CWE-78", 4)])
        self.assertEqual(report["status"], "COMPLETE")

    def test_invented_code_or_file_is_not_a_finding(self):
        for bad in ({"quote": "eval(request.args['x'])"}, {"file": "other.py"}, {"file": "../app.py"}, {"cwe": "SQL"}, {"line": None}, {"quote": ""}):
            report = self.run_with(claim(**bad) + DONE)
            self.assertEqual((report["claims"], report["claims_without_matching_code"]), ([], 4), bad)

    def test_unreadable_answer_is_incomplete_not_clean(self):
        for answer in ("", "No problems found.", claim(), "[]"):
            report = self.run_with(answer)
            self.assertEqual((report["status"], len(report["coverage"]["problems"])), ("INCOMPLETE", 4), answer)

    def test_damaged_line_is_retried_and_then_reported(self):
        broken = claim() + '\n{"file":app.py,"line":4}' + DONE
        asked = []

        def ask(system, prompt):
            asked.append(prompt)
            return broken, 0.001
        report = cr.review(self.root, ask, model=ALL)
        self.assertEqual((len(asked), report["status"], len(report["coverage"]["problems"])), (8, "INCOMPLETE", 4))
        self.assertEqual(len(report["findings"]), 1)  # what could be read is kept

    def test_bare_quote_marks_inside_the_quote_are_repaired(self):
        (self.root / "app.py").write_text('\tresponse.set("X-Frame", "no")\n')
        line = '{"file":"app.py","line":1,"quote":"\tresponse.set("X-Frame", "no")","cwe":"CWE-1021","severity":"LOW","title":"t","why":"w","fix":"f"}'
        report = self.run_with(line + DONE)
        self.assertEqual((report["status"], len(report["claims"])), ("COMPLETE", 1))

    def test_votes_count_separate_readings_once(self):
        def ask(system, prompt):
            wide = "\n".join([claim(), claim(line=3), claim(cwe="CWE-306")]) + DONE  # says the same thing twice
            return (wide if prompt.endswith(cr.WIDE) else claim() + DONE if cr.LENSES["input"] in prompt else '{"done":true}'), 0.001
        report = cr.review(self.root, ask, model=ALL)
        self.assertEqual({f["cwe"]: f["by"] for f in report["claims"]}, {"CWE-78": ["wide", "input"], "CWE-306": ["wide"]})

    def test_triage_splits_the_list_and_loses_nothing(self):
        model = {"cut": 0.5, "base": -1.0, "weights": {"class CWE-78": 3.0}}
        rows = "\n".join([claim(), claim(cwe="CWE-77", title="Same line, same family"), claim(cwe="CWE-778", title="No log")]) + DONE
        report = cr.review(self.root, lambda system, prompt: (rows, 0.001), model=model)
        self.assertEqual([(f["cwe"], f["chance"], f["also"]) for f in report["findings"]], [("CWE-78", 0.881, ["CWE-77 Same line, same family"])])
        self.assertEqual([f["cwe"] for f in report["less_likely"]], ["CWE-778"])
        text = cr.as_text(report)
        self.assertTrue(all(part in text for part in ("88% CRITICAL", "Same line, same family", "LESS LIKELY", "No log")))

    def test_shipped_triage_prefers_a_real_hole_to_advice(self):
        rows = "\n".join([claim(), claim(line=5, quote="return 'ok'", cwe="CWE-778", severity="LOW", title="No audit log", why="nothing is logged")]) + DONE
        report = cr.review(self.root, lambda system, prompt: (rows, 0.001))
        chance = {f["cwe"]: f["chance"] for f in report["claims"]}
        self.assertGreater(chance["CWE-78"], 0.5)
        self.assertGreater(chance["CWE-78"], chance["CWE-778"] + 0.3)

    def test_nothing_is_cut_off(self):
        (self.root / "app.py").write_text("a = 1; " * 600 + "os.system(input())\n")
        seen = []

        def ask(system, prompt):
            seen.append(prompt)
            return '{"done":true}', 0.001
        self.assertEqual(cr.review(self.root, ask, model=ALL)["status"], "COMPLETE")
        self.assertTrue(all("os.system(input())" in prompt for prompt in seen))

    def test_other_languages_are_read_and_the_rest_is_reported(self):
        for name in ("main.rs", "run.sh", "deploy.yaml", "Jenkinsfile", "notice.js"):
            (self.root / name).write_text("secret = 'abc'\n")
        (self.root / "data.json").write_text("{}")
        (self.root / "LICENSE").write_text("MIT")
        (self.root / "blob.bin").write_bytes(b"\0\1")
        (self.root / "key.py").write_text("k = '" + "A" * 5000 + "'; os.system(input())\n")
        report = self.run_with('{"done":true}')
        self.assertEqual((report["coverage"]["files_read"], report["status"]), (7, "COMPLETE"))
        self.assertEqual(report["coverage"]["not_source"], {".bin (binary)": 1, ".json": 1, "LICENSE": 1})
        self.assertIn("key.py:1 (encoded data, start shown)", report["coverage"]["left_out"])
        self.assertIn("os.system(input())", cr.collect(self.root)[0]["key.py"][0])
        (self.root / "linked").symlink_to(self.root.parent)
        report = self.run_with('{"done":true}')
        self.assertEqual((report["coverage"]["not_read"], report["status"]), ([("linked/", "symbolic link to a folder")], "INCOMPLETE"))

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
