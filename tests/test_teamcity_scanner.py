#!/usr/bin/env python3
"""Tests for teamcity_scanner.py.

Covers version parsing and grading (including the 2026.1.6 /
2026.2.2 one-patch-behind traps, the bare-version trap, the
2026.3-is-the-fix trap, legacy 9.x / 10.x versions, the patch
plugin and its 2021.2 floor, and the later-line rule), live
probing against mock TeamCity servers (version disclosed
vulnerable, version disclosed patched, version hidden, Cloud
host, non-TeamCity page, unreachable host), the /app/agents
reachability note, local install inspection (startup log line,
missing log, no version line), log hunting (non-empty token
flagged, empty token disregarded, plain and gzipped logs),
inventory mode and CLI exit codes.
"""

import gzip
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import teamcity_scanner as scanner

CVE = "CVE-2026-136858"


def grade(text, patch_plugin=False):
    version = scanner.parse_version(text)
    return scanner.grade_version(version, patch_plugin)


class TestGrading(unittest.TestCase):
    def test_fixed_releases_are_patched(self):
        for text in ("2026.1.7", "2026.2.3", "2026.3", "2026.3.1",
                     "2026.1.8", "2026.2.4"):
            verdict, _ = grade(text)
            self.assertEqual(verdict, "PATCHED", text)

    def test_one_patch_behind_is_vulnerable(self):
        for text in ("2026.1.6", "2026.2.2", "2026.1.0", "2026.2.0"):
            verdict, _ = grade(text)
            self.assertEqual(verdict, "VULNERABLE", text)

    def test_older_lines_are_vulnerable(self):
        for text in ("2025.11.7", "2025.11.0", "2024.03", "2023.05.1",
                     "2021.2", "2020.2.3"):
            verdict, _ = grade(text)
            self.assertEqual(verdict, "VULNERABLE", text)

    def test_legacy_versions_are_vulnerable(self):
        for text in ("10.0", "9.1.6"):
            verdict, reason = grade(text)
            self.assertEqual(verdict, "VULNERABLE", text)
            self.assertIn("legacy", reason)

    def test_bare_version_on_patched_lines_is_unknown(self):
        for text in ("2026.1", "2026.2"):
            verdict, _ = grade(text)
            self.assertEqual(verdict, "UNKNOWN", text)

    def test_bare_2026_3_is_patched(self):
        # 2026.3 is itself the fixed release, so a bare 2026.3
        # needs no patch number to grade.
        verdict, _ = grade("2026.3")
        self.assertEqual(verdict, "PATCHED")

    def test_later_line_is_patched(self):
        for text in ("2026.4", "2027.1.0"):
            verdict, _ = grade(text)
            self.assertEqual(verdict, "PATCHED", text)

    def test_patch_plugin_mitigates_eligible_versions(self):
        verdict, reason = grade("2026.1.6", patch_plugin=True)
        self.assertEqual(verdict, "MITIGATED")
        self.assertIn("plugin", reason)
        verdict, _ = grade("2021.2", patch_plugin=True)
        self.assertEqual(verdict, "MITIGATED")

    def test_patch_plugin_does_not_cover_old_versions(self):
        verdict, reason = grade("2020.2.3", patch_plugin=True)
        self.assertEqual(verdict, "VULNERABLE")
        self.assertIn("2021.2", reason)
        verdict, _ = grade("9.1.6", patch_plugin=True)
        self.assertEqual(verdict, "VULNERABLE")

    def test_plugin_flag_does_not_change_patched(self):
        verdict, _ = grade("2026.1.7", patch_plugin=True)
        self.assertEqual(verdict, "PATCHED")

    def test_unparseable_version(self):
        self.assertIsNone(scanner.parse_version("not a version"))
        self.assertIsNone(scanner.parse_version(""))
        verdict, _ = scanner.grade_version(None)
        self.assertEqual(verdict, "UNKNOWN")

    def test_version_with_build_suffix(self):
        version = scanner.parse_version("2026.1.6 (build 123456)")
        self.assertEqual(version.tuple, (2026, 1, 6))
        verdict, _ = scanner.grade_version(version)
        self.assertEqual(verdict, "VULNERABLE")


def make_handler(mode):
    """Build a mock TeamCity (or non-TeamCity) handler.

    Modes: vuln (login page names 2026.1.6), patched (names
    2026.1.7), hidden (TeamCity login page, no version),
    non_teamcity, cloud (Cloud login page).
    """
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/app/agents":
                self._send(404, b"Not Found")
                return
            if self.path == "/app/rest/server":
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if mode == "non_teamcity":
                body = (b"<html><head><title>Some Other Product"
                        b"</title></head><body>hello</body></html>")
                self._send(200, body)
                return
            if mode == "vuln":
                footer = ("<div>TeamCity 2026.1.6 (build 123456)</div>")
            elif mode == "patched":
                footer = ("<div>TeamCity 2026.1.7 (build 123789)</div>")
            elif mode == "cloud":
                footer = ("<div>TeamCity 2026.1.6 (build 123456)</div>")
            else:  # hidden
                footer = "<div>Welcome</div>"
            body = ("<html><head><title>TeamCity</title></head><body>"
                    "<form>login</form>%s</body></html>" % footer).encode()
            self._send(200, body)

        def _send(self, status, body):
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("TeamCity-Node-Id", "MAIN_SERVER")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def serve(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


class TestProbing(unittest.TestCase):
    def test_vulnerable_login_page(self):
        server, base = serve(make_handler("vuln"))
        try:
            result = scanner.probe_url(base)
            self.assertEqual(result["verdict"], "VULNERABLE")
            self.assertEqual(result["version"], "2026.1.6")
            self.assertTrue(result["agents_endpoint"]["reachable"])
            self.assertEqual(result["agents_endpoint"]["http_status"], 404)
        finally:
            server.shutdown()

    def test_patched_login_page(self):
        server, base = serve(make_handler("patched"))
        try:
            result = scanner.probe_url(base)
            self.assertEqual(result["verdict"], "PATCHED")
            self.assertEqual(result["version"], "2026.1.7")
        finally:
            server.shutdown()

    def test_hidden_version_is_unknown(self):
        server, base = serve(make_handler("hidden"))
        try:
            result = scanner.probe_url(base)
            self.assertEqual(result["verdict"], "UNKNOWN")
            self.assertIn("does not disclose", result["reason"])
            self.assertEqual(result["rest_status"], 401)
        finally:
            server.shutdown()

    def test_non_teamcity_page_is_unknown(self):
        server, base = serve(make_handler("non_teamcity"))
        try:
            result = scanner.probe_url(base)
            self.assertEqual(result["verdict"], "UNKNOWN")
            self.assertIn("does not look like", result["reason"])
        finally:
            server.shutdown()

    def test_unreachable_host_is_unknown(self):
        result = scanner.probe_url("http://127.0.0.1:1")
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("could not reach", result["reason"])

    def test_cloud_host_is_not_affected(self):
        result = scanner.probe_url("https://ci-example.teamcity.com")
        self.assertEqual(result["verdict"], "NOT-AFFECTED")
        self.assertIn("Cloud", result["reason"])

    def test_cloud_flag(self):
        server, base = serve(make_handler("vuln"))
        try:
            result = scanner.probe_url(base, cloud=True)
            self.assertEqual(result["verdict"], "NOT-AFFECTED")
        finally:
            server.shutdown()


LOG_FIXTURE = """\
[2026-12-02 10:00:00,000] INFO - jetbrains.buildServer.STARTUP - TeamCity version: 2026.1.6 (build 123456), data format version 994
[2026-12-03 11:22:33,100] INFO - jetbrains.buildServer.AGENT - Registration of the agent 1, agent name "agent-01", from the address 10.0.0.5
[2026-12-03 11:22:34,200] WARN - jetbrains.buildServer.AGENT - Agent registration rejected: attempt to register as agent 1, of the existing agent, but different authorization token "abc123def456"
[2026-12-03 11:22:35,300] WARN - jetbrains.buildServer.AGENT - Agent registration rejected: attempt to register as agent 1, of the existing agent, but different authorization token ""
[2026-12-03 12:00:00,000] INFO - jetbrains.buildServer.STARTUP - TeamCity version: 2026.1.7 (build 123789), data format version 994
"""

CLEAN_LOG = """\
[2026-12-02 10:00:00,000] INFO - jetbrains.buildServer.STARTUP - TeamCity version: 2026.1.7 (build 123789), data format version 994
[2026-12-03 11:22:35,300] WARN - jetbrains.buildServer.AGENT - Agent registration rejected: attempt to register as agent 1, of the existing agent, but different authorization token ""
"""


class TestLocalAndLogs(unittest.TestCase):
    def test_local_dir_reads_newest_startup_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp) / "logs"
            logs.mkdir()
            (logs / "teamcity-server.log").write_text(LOG_FIXTURE)
            result = scanner.grade_local(tmp)
            # The last startup line is 2026.1.7, so it grades PATCHED.
            self.assertEqual(result["verdict"], "PATCHED")
            self.assertEqual(result["version"], "2026.1.7")
            self.assertEqual(result["build"], "123789")

    def test_local_dir_missing_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = scanner.grade_local(tmp)
            self.assertEqual(result["verdict"], "UNKNOWN")
            self.assertIn("no teamcity-server.log", result["reason"])

    def test_local_dir_no_version_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "teamcity-server.log").write_text("nothing here\n")
            result = scanner.grade_local(tmp)
            self.assertEqual(result["verdict"], "UNKNOWN")

    def test_log_hunt_flags_nonempty_token_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "teamcity-server.log"
            path.write_text(LOG_FIXTURE)
            attempts, empty = scanner.hunt_log_file(path)
            self.assertEqual(len(attempts), 1)
            self.assertIn("abc123def456", attempts[0][1])
            self.assertEqual(empty, 1)

    def test_log_hunt_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "teamcity-server.log"
            path.write_text(CLEAN_LOG)
            attempts, empty = scanner.hunt_log_file(path)
            self.assertEqual(attempts, [])
            self.assertEqual(empty, 1)

    def test_log_hunt_gzipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "teamcity-server.log.gz"
            with gzip.open(path, "wt") as handle:
                handle.write(LOG_FIXTURE)
            attempts, empty = scanner.hunt_log_file(path)
            self.assertEqual(len(attempts), 1)
            self.assertEqual(empty, 1)

    def test_log_dir_hunt(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "teamcity-server.log").write_text(CLEAN_LOG)
            (Path(tmp) / "teamcity-server.log.1").write_text(LOG_FIXTURE)
            attempts, empty, files = scanner.hunt_log_dir(tmp)
            self.assertEqual(len(attempts), 1)
            self.assertEqual(empty, 2)
            self.assertEqual(files, 2)

    def test_log_dir_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            attempts, empty, files = scanner.hunt_log_dir(tmp)
            self.assertIsNone(attempts)
            self.assertEqual(files, 0)


class TestInventoryAndCli(unittest.TestCase):
    def test_inventory_mixed(self):
        server, base = serve(make_handler("vuln"))
        try:
            entries = [
                {"host": "ci-prod", "url": base},
                {"host": "ci-old", "version": "2025.11.7"},
                {"host": "ci-new", "version": "2026.3"},
            ]
            results = scanner.grade_inventory(entries)
            self.assertEqual(
                [r["verdict"] for r in results],
                ["VULNERABLE", "VULNERABLE", "PATCHED"],
            )
        finally:
            server.shutdown()

    def test_cli_exit_codes(self):
        self.assertEqual(scanner.main(["--version", "2026.1.7"]), 0)
        self.assertEqual(scanner.main(["--version", "2026.1.6"]), 1)
        self.assertEqual(scanner.main(["--version", "2026.1"]), 2)
        self.assertEqual(scanner.main(["--version", "garbage"]), 3)
        self.assertEqual(scanner.main([]), 3)
        self.assertEqual(scanner.main(["--list"]), 0)

    def test_cli_json_output(self):
        import io
        from contextlib import redirect_stdout
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = scanner.main(["--version", "2026.2.3", "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads(buffer.getvalue())
        self.assertEqual(parsed["verdict"], "PATCHED")

    def test_cli_log_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "teamcity-server.log"
            path.write_text(LOG_FIXTURE)
            self.assertEqual(scanner.main(["--log", str(path)]), 1)
            clean = Path(tmp) / "clean.log"
            clean.write_text(CLEAN_LOG)
            self.assertEqual(scanner.main(["--log", str(clean)]), 2)


if __name__ == "__main__":
    unittest.main()
