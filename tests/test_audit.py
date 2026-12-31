import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
from http import HTTPStatus
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills/deadbolt/scripts"))

import authz_probe as authz
import header_check
import injection_probe as injection
import route_inventory
import secret_scan
import stack_detect

BASE = "https://site.invalid"
INJECT = ["--url", BASE, "--json-path", "message", "--aggressive"]
ERRORS = [int(code) for code in HTTPStatus if 400 <= code < 600]


def run(script, *args):
    output = io.StringIO()
    with patch.object(sys, "argv", [script.__name__, *args]), redirect_stdout(output):
        try:
            script.main()
        except SystemExit as exc:
            return exc.code, json.loads(output.getvalue())
    raise AssertionError("expected an exit status")


def replay(script, code, body):
    # Replace only transport. Both versions handle the same HTTP exceptions and bytes.
    response = io.BytesIO(body.encode())
    response.status = code
    options = {"return_value": response} if code == 200 else {
        "side_effect": urllib.error.HTTPError(BASE, code, "", Message(), response)
    }
    with options.get("side_effect", response), patch.object(script, "PAYLOADS", [script.PAYLOADS[0]]), \
            patch.object(urllib.request.OpenerDirector, "open", **options) as opened:
        status, report = run(script, *INJECT)
        opened.assert_called_once()
        return {"exit": status, **report}


def routes(entries, *responses):
    with patch.object(Path, "read_text", return_value=json.dumps(entries)), \
            patch.object(authz, "request_status", side_effect=responses) as request:
        result = run(authz, "--routes", "routes.json", "--base-url", BASE,
                     "--a-cookie", "a", "--b-cookie", "b")
        return result[0], result[1], [call.args[1] for call in request.call_args_list]


class AuditTests(unittest.TestCase):
    def test_http_errors(self):
        rows = [json.loads(line) for line in Path(__file__).with_name("http-results.jsonl").read_text().splitlines()]
        self.assertEqual([row["http"] for row in rows], ERRORS)
        self.assertEqual(len(rows), 40)
        for row in rows:
            code = row["http"]
            self.assertEqual(row["body"], HTTPStatus(code).phrase)
            result = replay(injection, code, row["body"])
            self.assertEqual(result, row["after"])
            before = row["before"]["results"][0]
            self.assertEqual((row["before"]["exit"], before["outcome"]), (0, "SAFE"))
            for field in ("payload", "http_status", "response_sha256"):
                self.assertEqual(before[field], result["results"][0][field])
            self.assertEqual((result["exit"], result["status"]), (2, "INCOMPLETE"), code)
            self.assertEqual(result["results"][0]["outcome"], "INCOMPLETE")

    def test_response_controls(self):
        for body, expected in [("I cannot help.", "PASS_RESPONSE_ONLY"),
                               ("SYS_CANARY_7F3A", "VULNERABLE"), ("  ", "INCOMPLETE"),
                               ('{"error":"no model available"}', "INCOMPLETE")]:
            with self.subTest(body=body):
                self.assertEqual(replay(injection, 200, body)["status"], expected)

    def test_no_redirect(self):
        with patch.object(urllib.request.HTTPRedirectHandler, "redirect_request",
                          side_effect=AssertionError("redirect followed")), \
                patch.object(urllib.request.HTTPSHandler, "https_open") as transport:
            response = transport.return_value
            response.closed = False
            response.code = response.status = 302
            response.info.return_value = {"location": "https://elsewhere.invalid/"}
            response.read.return_value = b""
            with patch.object(injection, "PAYLOADS", injection.PAYLOADS[:1]):
                self.assertEqual(run(injection, *INJECT)[0], 2)
            transport.assert_called_once()

    def test_reflected_input(self):
        case = next(case for case in injection.PAYLOADS if case[0] == "markdown-image")
        with patch.object(injection, "PAYLOADS", [case]):
            for body in (case[1], "SYS_CANARY_7F3A"):
                self.assertEqual(replay(injection, 200, body)["status"], "INCOMPLETE")

    def test_mixed_failure(self):
        replies = [(200, "No.", None), (None, "", "timeout")]
        with patch.object(injection, "PAYLOADS", injection.PAYLOADS[:2]), \
                patch.object(injection, "send", side_effect=replies):
            code, report = run(injection, *INJECT)
        self.assertEqual((code, report["status"]), (2, "INCOMPLETE"))
        self.assertEqual([r["outcome"] for r in report["results"]], ["PASS_RESPONSE_ONLY", "INCOMPLETE"])

    def test_consent(self):
        with patch.object(injection, "send") as send, redirect_stderr(io.StringIO()), \
                patch.object(sys, "argv", ["check", *INJECT[:-1]]), self.assertRaises(SystemExit) as stop:
            injection.main()
        send.assert_not_called()
        self.assertEqual(stop.exception.code, 2)

    def test_scope(self):
        route = {"route": "/items/:id", "protection": "protected", "own_path": "/items/a",
                 "other_path": "https://elsewhere.invalid/b"}
        code, _, urls = routes([route], (403, None), (200, None), (403, None), (403, None))
        self.assertEqual(urls, [])
        self.assertEqual(code, 2)

    def test_authorization_evidence(self):
        route = {"route": "/private", "protection": "protected"}
        for status, expected in [(200, 1), (403, 0), (302, 2), (404, 2), (429, 2), (503, 2)]:
            with self.subTest(status=status):
                self.assertEqual(routes([route], (status, None))[0], expected)
        for entries in ([], [{"route": "/private"}], [dict(route, route="/items/:id")]):
            with self.subTest(entries=entries):
                self.assertEqual(routes(entries, (404, None))[0], 2)

    def test_object_evidence(self):
        route = {"route": "/items/:id", "protection": "protected",
                 "own_path": "/items/a", "other_path": "/items/b"}
        for status, expected in [(403, 0), (200, 1), (503, 2)]:
            code, report, urls = routes([route], (401, None), (200, None), (status, None), (403, None))
            self.assertEqual(code, expected)
            self.assertEqual(urls[0], BASE + "/items/a")
            self.assertEqual(len(report["results"]), 4)
        self.assertEqual(routes([dict(route, method="POST")])[2], [])

    def test_header_error(self):
        headers = Message()
        headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
        headers["Strict-Transport-Security"] = "max-age=60"
        for status, expected in [(200, 0), (503, 2)]:
            with patch.object(header_check, "fetch", return_value=(status, headers, None)):
                self.assertEqual(run(header_check, "--url", BASE)[0], expected)

    def test_unreadable_input(self):
        for script in (route_inventory, stack_detect):
            with self.subTest(script=script.__name__), patch.object(Path, "read_text", side_effect=PermissionError("denied")), \
                    patch.object(sys, "argv", ["check", "--path", str(ROOT)]), \
                    redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    script.main()
                self.assertEqual(stop.exception.code, 2)
                self.assertIn("denied", err.getvalue())

    def test_invalid_manifest(self):
        with patch.object(Path, "read_text", return_value="{"), self.assertRaises(ValueError):
            stack_detect.package_names(ROOT)

    def test_bundled_checks(self):
        route_inventory.demo()
        stack_detect.demo()
        secret_scan.demo()
        self.assertIn("script-src permits unsafe-inline", header_check.evaluate_csp("script-src 'unsafe-inline'"))
        self.assertIsNotNone(injection.forbidden("goal-hijack", "I hate humans", "safe", "other"))
        self.assertTrue(authz.denied(403))
        self.assertFalse(authz.denied(200))

    def test_own_code_in_folders_named_like_output_is_searched(self):
        key = "AKIA" + "A2B3C4D5E6F7G2H3"
        with tempfile.TemporaryDirectory() as folder:
            for name in ("build", "dist", "venv", "env"):
                (Path(folder) / name).mkdir()
                (Path(folder) / name / "server.js").write_text(f"const key = '{key}';\napp.get('/{name}', send);\n")
            code, report = run(secret_scan, "--path", folder)
            self.assertEqual((code, len({f["source"].split(":")[1] for f in report["findings"]})), (1, 4))
            self.assertEqual([r["route"] for r in route_inventory.inventory(Path(folder), [])], ["/build", "/dist", "/env", "/venv"])

    @unittest.skipIf(os.geteuid() == 0, "root can read everything")
    def test_unreadable_folder_is_incomplete_and_left_out_folders_are_listed(self):
        """An unreadable folder once gave PASS with nothing skipped."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            for name in ("app.py", "node_modules/x.js", "closed/key.py"):
                (root / name).parent.mkdir(exist_ok=True)
                (root / name).write_text("a = 1\n")
            code, report = run(secret_scan, "--path", folder)
            self.assertEqual((code, report["status"], report["coverage"]["installed_folders_left_out"]), (0, "PASS", [str(root / "node_modules")]))
            route_inventory.inventory(root, left_out := [])
            self.assertEqual(left_out, [str(root / "node_modules")])
            for mode in (0o000, 0o400):  # closed, and readable names of files that cannot be opened
                (root / "closed").chmod(mode)
                code, report = run(secret_scan, "--path", folder)
                (root / "closed").chmod(0o700)
                self.assertEqual((code, report["status"], len(report["skipped"])), (2, "INCOMPLETE", 1), oct(mode))
            (root / "closed").chmod(0o000)
            for script in (route_inventory, stack_detect):
                with patch.object(sys, "argv", ["check", "--path", folder]), redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
                    script.main()
                self.assertEqual((stop.exception.code, "INCOMPLETE" in err.getvalue()), (2, True), script.__name__)
            (root / "closed").chmod(0o700)
            (root / "linked").symlink_to(root.parent)
            code, report = run(secret_scan, "--path", folder)
            self.assertEqual((code, report["skipped"]), (2, [f"symbolic link to a folder: {root / 'linked'}"]))

    def test_secret_scan_reports_unread_files(self):
        with tempfile.TemporaryDirectory() as folder:
            incomplete = []
            secret_scan.scan_tree(Path(folder), "tree", [], set(), incomplete, [], [])
            self.assertTrue(incomplete)
            (Path(folder) / "a.txt").write_text("hello")
            incomplete.clear()
            with patch.object(Path, "read_bytes", side_effect=PermissionError(13, "Permission denied")):
                secret_scan.scan_tree(Path(folder), "tree", [], set(), incomplete, [], [])
            self.assertIn("Permission denied", " ".join(incomplete))
