"""Checks for the model code review, with a scripted stand-in for the model."""

import json
import sys
import tempfile
import time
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
        self.assertEqual([(f["file"], f["line"], f["cwe"]) for f in report["findings"]], [("app.py", 4, "CWE-78")])
        self.assertEqual(report["status"], "COMPLETE")

    def test_invented_code_or_file_is_not_a_finding(self):
        for bad in ({"quote": "eval(request.args['x'])"}, {"file": "other.py"}, {"file": "../app.py"}, {"cwe": "SQL"}, {"line": None}, {"quote": ""}):
            report = self.run_with(claim(**bad) + DONE)
            self.assertEqual((report["claims"], report["claims_without_matching_code"]), ([], 1), bad)

    def test_unreadable_answer_is_incomplete_not_clean(self):
        for answer in ("", "No problems found.", claim(), "[]"):
            report = self.run_with(answer)
            self.assertEqual((report["status"], len(report["coverage"]["problems"])), ("INCOMPLETE", 1), answer)

    def test_damaged_line_is_retried_and_then_reported(self):
        broken = claim() + '\n{"file":app.py,"line":4}' + DONE
        asked = []

        def ask(system, prompt):
            asked.append(prompt)
            return broken, 0.001
        report = cr.review(self.root, ask, model=ALL)
        self.assertEqual((len(asked), report["status"], len(report["coverage"]["problems"])), (2, "INCOMPLETE", 1))
        self.assertEqual(len(report["findings"]), 1)  # what could be read is kept

    def test_bare_quote_marks_inside_the_quote_are_repaired(self):
        (self.root / "app.py").write_text('\tresponse.set("X-Frame", "no")\n')
        line = '{"file":"app.py","line":1,"quote":"\tresponse.set("X-Frame", "no")","cwe":"CWE-1021","severity":"LOW","title":"t","why":"w","fix":"f"}'
        report = self.run_with(line + DONE)
        self.assertEqual((report["status"], len(report["claims"])), ("COMPLETE", 1))

    def test_the_same_claim_made_twice_is_one(self):
        report = self.run_with("\n".join([claim(), claim(line=3), claim(cwe="CWE-306")]) + DONE)
        self.assertEqual([f["cwe"] for f in report["claims"]], ["CWE-78", "CWE-306"])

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
        (self.root / "blob.bin").write_bytes(b"\0\xff")
        (self.root / "key.py").write_text("k = '" + "A" * 5000 + "'; os.system(input())\n")
        report = self.run_with('{"done":true}')
        self.assertEqual((report["coverage"]["files_read"], report["status"]), (7, "COMPLETE"))
        self.assertEqual(report["coverage"]["not_source"], {".bin (binary)": 1, ".json": 1, "LICENSE": 1, "encoded data after its start, key.py:1": 1})
        self.assertIn("os.system(input())", cr.collect(self.root)[0]["key.py"][0])
        (self.root / "linked").symlink_to(self.root.parent)
        report = self.run_with('{"done":true}')
        self.assertEqual((report["coverage"]["not_read"], report["status"]), ([("linked/", "symbolic link to a folder")], "INCOMPLETE"))

    def test_every_line_is_in_exactly_one_pack(self):
        files = {f"f{n}.py": [f"line {i}" for i in range(n * 37)] for n in range(1, 9)}
        files["long.py"] = ["x" * 5000, "y"]
        seen = [(name, i) for pack in cr.make_packs(files, 1000) for name, start, end in pack for i in range(start, end)]
        self.assertEqual(sorted(seen), sorted((name, i) for name, lines in files.items() for i in range(len(lines))))

    def test_own_code_is_read_whatever_it_is_called(self):
        """Names and licence banners that also occur in libraries. Skipping any of these once gave COMPLETE with nothing found."""
        shop = "const { exec } = require('child_process');\napp.get('/ping', (req, res) => exec('ping ' + req.query.host));\n"
        names = ["bootstrap.js", "react-server.js", "angular.config.js", "bootstrapdb.js", "server.min.js", "app.bundle.js", "types.d.ts", "conftest.py", "test_login.py",
                 *(f"{folder}/all.js" for folder in ("config/env", "env", "build", "out", "dist", "coverage", "test", "tests", "docs", "migrations", "src/vendor", "public/plugins", "static/lib"))]
        for name in names:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(shop)
        (self.root / "server.js").write_text("/** @license MIT, My Shop 1.0.0 */\n" + shop)
        (self.root / "react.js").write_text("/*! React shop 1.0.0 | MIT licence */\n" + shop)
        (self.root / "wide.js").write_text(shop, encoding="utf-16")
        (self.root / "zero.js").write_text("const SEPARATOR = '\0';\n" + shop)
        seen = []

        def ask(system, prompt):
            seen.append(prompt)
            return '{"done":true}', 0.001
        report = cr.review(self.root, ask, model=ALL)
        self.assertEqual((report["status"], report["coverage"]["left_out"]), ("COMPLETE", []))
        for name in [*names, "server.js", "react.js", "wide.js", "zero.js", "app.py"]:
            self.assertIn(f"=== {name} ===", seen[0])
        self.assertEqual(seen[0].count("req.query.host"), len(names) + 4)

    def test_own_code_is_read_under_a_banner_that_only_names_a_library(self):
        """Each of these once gave COMPLETE with nothing found."""
        body = "var a;\n" * 4000 + "app.get('/ping', (req, res) => exec('ping ' + req.query.host));\n"
        for banner in ("// Chart 4.4 wrapper for our dashboard, MIT licence\n", "/* Chart 4.4 */\n", "/* Our charts, licence MIT, made with Chart wrapper v4.4 */\n", "var x = 1; /* Chart.js v4.4, MIT license */\n"):
            self.assertFalse(cr.is_library("chart.js", banner + body), banner)
        for banner in ("/*!\n * Chart.js v2.9.2\n * Released under the MIT License\n */\n", "/*! chart v4.4.0 (c) Chart.js Contributors */\n"):
            self.assertTrue(cr.is_library("chart.js", banner + body), banner)

    def test_values_in_secret_files_never_reach_the_model(self):
        body = "MIIEabcD1+/xHUSH5\n" * 20 + "SFVTSAHUSHx1==\n"
        key = "-----BEGIN RSA PRI" "VATE KEY-----\n" + body + "-----END RSA PRI" "VATE KEY-----\n"
        for name, text in {
            ".env": f"# OLD_KEY=HUSH1\nexport STRIPE_KEY=\"HUSH2\" # HUSH\nDEBUG=true\nEMPTY=\nPIN=9471\nTWO='HUSH3\nHUSH4=HUSH'\nPEM=\"{key}\"\nLAST_NAME=HUSH6\r\nHUSH\n",
            ".env.example": "API_TOKEN=HUSH", "db.env": "DB_PASSWORD: HUSH", "tls/key.pem": key, "tls/app.key": body, "id_rsa": key, ".pgpass": "host:5432:db:user:HUSH",
            ".git-credentials": "https://user:HUSH@host", ".netrc": "machine host login user password HUSH", ".npmrc": "//registry/:_authToken=HUSH",
            "secrets.json": '{"a": "HUSH",\n"b": {\n"c": "HUSH"},\n"d": [\n"HUSH"]}', "k8s/db-secret.yaml": "data:\n  - token: HUSH\n  note: |\n    HUSH\n",
            "account.json": json.dumps({"private_key": key}), "server.js": f"const key = `{key}`;\nexec(req.query.host);\n",
        }.items():
            (self.root / name).parent.mkdir(exist_ok=True)
            (self.root / name).write_text(text)
            self.assertEqual(text.count("\n"), cr.hide_secrets(Path(name).name, text).count("\n"), name)  # line numbers stay true
        seen = []

        def ask(system, prompt):
            seen.append(prompt)
            return claim(file=".env", line=2, quote="export STRIPE_KEY=[value hidden, 12 characters]", cwe="CWE-798") + DONE, 0.001
        report = cr.review(self.root, ask, model=ALL)
        self.assertNotIn("HUSH", seen[0])
        self.assertNotIn("9471", seen[0])
        for kept in ("STRIPE_KEY=[value hidden, ", "DEBUG=true", "LAST_NAME=[value hidden, 5 characters]", "BEGIN RSA PRI" "VATE KEY", "DB_PASSWORD", "exec(req.query.host)", "=== tls/app.key ==="):
            self.assertIn(kept, seen[0])
        self.assertEqual(sum(note.startswith("values hidden from the model, ") for note in report["coverage"]["not_source"]), 14)

    def test_other_names_of_secret_files_are_hidden_too(self):
        for name in (".env.sh", ".env.php", ".env-production", ".env_local", "client_secret_123.json", "my-service-account.json"):
            self.assertNotIn("HUSH", cr.hide_secrets(name, '"client_secret": "HUSH1"\n' if name.endswith("json") else "export STRIPE_KEY=HUSH1\n"), name)

    def test_a_secret_the_model_quotes_is_not_in_any_output(self):
        (self.root / "database.json").write_text('{"password": "S3cr3t-prod", "secret": "letters"}\n')
        (self.root / "db.js").write_text('const password = request.body.password;\nconnect("mysql://root:Hunter22@db");\n')
        row = claim(file="database.json", line=1, quote='{"password": "S3cr3t-prod", "secret": "letters"}', cwe="CWE-798", title="Password S3cr3t-prod in letters",
                    why="'letters' and Hunter22 are readable", fix="Use request.body.password, not S3cr3t-prod")
        report = cr.review(self.root, lambda system, prompt: (row + DONE, 0.001), model=ALL)
        report.pop("claims")
        for text in (json.dumps(report), cr.as_text(report), json.dumps(cr.sarif(report))):
            self.assertNotIn("S3cr3t", text)
            self.assertNotIn("Hunter22", text)
            self.assertNotIn("'letters'", text)
        self.assertIn("in letters", report["findings"][0]["title"])
        self.assertIn("request.body.password", report["findings"][0]["fix"])

    def test_redaction_of_cut_text_and_of_hostile_files(self):
        redact = cr.redactor({"db.yml": ["password: aaaa-1111-aaaa-1111"]})
        self.assertEqual(redact("the value is aaaa-1111-aa"), "the value is [value hidden]")
        self.assertEqual(redact("nothing to hide"), "nothing to hide")
        start = time.monotonic()
        cr.redactor({"a.yaml": ["token." * 66_000], "b.py": ["password" + " " * 390_000], "c.yaml": ["secret'" * 55_000]})
        self.assertLess(time.monotonic() - start, 5)

    def test_code_is_never_hidden(self):
        """A check for a private key is not a private key, and a script about secrets is code."""
        code = "if (k.startsWith('-----BEGIN PRI" "VATE KEY-----')) {\n  exec(req.query.host); // " + "x" * 80 + "\n}\nreturn k.endsWith('-----END PRI" "VATE KEY-----');\n"
        self.assertEqual(cr.hide_secrets("a.js", code), code)
        self.assertEqual(cr.hide_secrets("secrets.py", "KEY = load()\n"), "KEY = load()\n")

    def test_source_that_was_not_read_is_never_complete(self):
        packed = "var a=1;" * 2000 + "\n"
        for name, content in (("main.js", packed.encode()), ("huge.py", b"a = 1\n" * 80_000), ("odd.js", b"exec(host)\0\x80\n")):
            path = self.root / name
            path.write_bytes(content)
            report = self.run_with('{"done":true}')
            self.assertEqual((report["status"], [n for n, _ in report["coverage"]["not_read"]]), ("INCOMPLETE", [name]))
            path.unlink()

    def test_only_installed_or_generated_code_is_left_out_and_it_is_listed(self):
        packed = "var a=1;" * 2000 + "\n"
        for name, content in {
            "node_modules/x/index.js": "x", "venv/pyvenv.cfg": "home = /usr", "venv/bin/activate_this.py": "x", "vendor/autoload.php": "<?php", "coverage/lcov.info": "x",
            "coverage/prettify.js": "x", "public/app.min.js": packed, "public/raphael-min.js": packed, "public/jquery.js": "/*! jQuery JavaScript Library v3.7.1\n * Released under the MIT license */\n" + "var a;\n" * 4000,
        }.items():
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name).write_text(content)
        report = self.run_with('{"done":true}')
        self.assertEqual((report["status"], report["coverage"]["files_read"]), ("COMPLETE", 1))
        self.assertEqual(report["coverage"]["left_out"], ["coverage/", "node_modules/", "vendor/", "venv/", "public/app.min.js", "public/jquery.js", "public/raphael-min.js"])
        self.assertIn("7 installed or generated", cr.as_text(report).splitlines()[0])

    def test_claims_about_tests_get_their_own_list(self):
        (self.root / "tests").mkdir()
        (self.root / "tests/server.py").write_text(APP)
        seen = []

        def ask(system, prompt):
            seen.append(prompt)
            return claim() + "\n" + claim(file="tests/server.py") + DONE, 0.001
        report = cr.review(self.root, ask, model=ALL)
        self.assertEqual([[f["file"] for f in report[key]] for key in ("findings", "less_likely", "in_support_files")], [["app.py"], [], ["tests/server.py"]])
        self.assertIn("IN TESTS, MIGRATIONS OR DOCS] CWE-78 tests/server.py:4", cr.as_text(report))
        self.assertLess(seen[0].index("=== app.py"), seen[0].index("=== tests/server.py"))

    def test_empty_folder_is_incomplete(self):
        (self.root / "app.py").unlink()
        self.assertEqual(self.run_with('{"done":true}')["status"], "INCOMPLETE")

    def test_spend_cap_counts_running_calls(self):
        spent, lock = [], threading.Lock()

        def ask(system, prompt):
            with lock:
                spent.append(0.03)
            return '{"done":true}', 0.03
        for n in range(30):
            (self.root / f"m{n}.py").write_text(APP * 20)
        report = cr.review(self.root, ask, max_usd=0.1, jobs=8, part_chars=2000)
        self.assertTrue(0 < sum(spent) <= 0.1)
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
