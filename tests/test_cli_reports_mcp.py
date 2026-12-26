"""Unit tests for CLI, report formatters (text/json/markdown/html/sarif), baselines, git diff, and MCP server."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from remmap_api_audit.baseline import (
    filter_baseline,
    filter_ignores,
    finding_fingerprint,
    load_baseline,
    load_ignore_file,
    write_baseline,
)
from remmap_api_audit.cli import main as cli_main
from remmap_api_audit.engine import audit_file
from remmap_api_audit.mcp_server import handle_request
from remmap_api_audit.report import format_html, format_json, format_markdown, format_sarif, format_text

REPO_ROOT = Path(__file__).resolve().parent.parent
VULN_SPEC = REPO_ROOT / "examples" / "vulnerable-openapi.yaml"
HARDENED_SPEC = REPO_ROOT / "examples" / "hardened-openapi.yaml"
JSON_SPEC = REPO_ROOT / "examples" / "openapi-3.1.json"


class TestReportFormatters(unittest.TestCase):
    def setUp(self) -> None:
        self.res = audit_file(VULN_SPEC)
        self.files = [
            {
                "path": str(VULN_SPEC),
                "format": self.res.fmt,
                "openapi_version": self.res.openapi_version,
                "operations": self.res.operation_count,
                "findings": len(self.res.findings),
            }
        ]

    def test_text_format(self) -> None:
        out = format_text(self.res.findings, files=self.files)
        self.assertIn("remmap-api-audit 0.2.0", out)
        self.assertIn("API003", out)
        self.assertIn("API017", out)

    def test_json_format(self) -> None:
        out = format_json(self.res.findings, files=self.files)
        data = json.loads(out)
        self.assertEqual(data["tool"], "remmap-api-audit")
        self.assertEqual(data["summary"]["total"], len(self.res.findings))
        self.assertGreater(data["summary"]["error"], 0)

    def test_markdown_format(self) -> None:
        out = format_markdown(self.res.findings, files=self.files)
        self.assertIn("# remmap-api-audit Report", out)
        self.assertIn("| Severity | Rule | Location |", out)
        self.assertIn("API010", out)

    def test_html_format_standalone_and_escaped(self) -> None:
        out = format_html(self.res.findings, files=self.files)
        self.assertIn("<!DOCTYPE html>", out)
        self.assertIn("<style>", out)
        self.assertNotIn("https://cdn", out)
        self.assertIn("API003", out)
        self.assertIn("badge-error", out)

    def test_sarif_210_with_fixes(self) -> None:
        out = format_sarif(self.res.findings)
        sarif = json.loads(out)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "remmap-api-audit")
        self.assertGreater(len(run["tool"]["driver"]["rules"]), 10)
        self.assertEqual(len(run["results"]), len(self.res.findings))
        first = run["results"][0]
        self.assertIn("fixes", first)
        self.assertIn("locations", first)
        self.assertIn("owasp", first["properties"])


class TestBaselineIgnoresAndGitDiff(unittest.TestCase):
    def test_baseline_roundtrip_and_suppression(self) -> None:
        res = audit_file(JSON_SPEC)
        self.assertGreater(len(res.findings), 0)
        with tempfile.TemporaryDirectory() as td:
            bp = Path(td) / "baseline.json"
            write_baseline(bp, res.findings)
            fps = load_baseline(bp)
            self.assertEqual(len(fps), len({finding_fingerprint(f) for f in res.findings}))
            kept, suppressed = filter_baseline(res.findings, fps)
            self.assertEqual(kept, [])
            self.assertEqual(suppressed, len(res.findings))

    def test_ignore_file_text_and_json(self) -> None:
        res = audit_file(JSON_SPEC)
        with tempfile.TemporaryDirectory() as td:
            ig_txt = Path(td) / ".api-ignore"
            ig_txt.write_text("# comment\nAPI019\nAPI010:openapi-3.1.json\n", encoding="utf-8")
            rules = load_ignore_file(ig_txt)
            kept, suppressed = filter_ignores(res.findings, rules)
            self.assertGreaterEqual(suppressed, 2)
            self.assertNotIn("API019", {f.rule_id for f in kept})
            self.assertNotIn("API010", {f.rule_id for f in kept})

            ig_json = Path(td) / "ignore.json"
            ig_json.write_text(json.dumps({"ignore": ["API017"]}), encoding="utf-8")
            rules_j = load_ignore_file(ig_json)
            kept_j, sup_j = filter_ignores(res.findings, rules_j)
            self.assertEqual(sup_j, 1)
            self.assertNotIn("API017", {f.rule_id for f in kept_j})

    def test_cli_changed_since_git_ref(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "contact@remmap.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "RemMap Team"], cwd=repo, check=True)
            a = repo / "a.yaml"
            b = repo / "b.yaml"
            a.write_text(VULN_SPEC.read_text(encoding="utf-8"), encoding="utf-8")
            b.write_text(HARDENED_SPEC.read_text(encoding="utf-8"), encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "initial"], cwd=repo, check=True)

            # Modify only b.yaml (hardened) -> a.yaml (vulnerable) should be skipped by --changed-since HEAD
            b.write_text(HARDENED_SPEC.read_text(encoding="utf-8") + "\n# touched\n", encoding="utf-8")
            buf = io.StringIO()
            old_cwd = Path.cwd()
            try:
                import os
                os.chdir(repo)
                with redirect_stdout(buf):
                    rc = cli_main(["audit", ".", "--changed-since", "HEAD", "--format", "json", "--fail-on", "error"])
            finally:
                os.chdir(old_cwd)
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(len(payload["files"]), 1)
            self.assertTrue(payload["files"][0]["path"].endswith("b.yaml"))


class TestCLI(unittest.TestCase):
    def test_cli_list_rules_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["list-rules", "--format", "json"])
        self.assertEqual(rc, 0)
        rules = json.loads(buf.getvalue())
        self.assertEqual(len(rules), 35)

    def test_cli_fail_on_and_rule_filters(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_err = cli_main(["audit", str(VULN_SPEC), "--fail-on", "error"])
        self.assertEqual(rc_err, 1)

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc_none = cli_main(["audit", str(VULN_SPEC), "--fail-on", "none", "--only-rules", "API003", "--format", "json"])
        self.assertEqual(rc_none, 0)
        d = json.loads(buf2.getvalue())
        self.assertEqual({f["rule_id"] for f in d["findings"]}, {"API003"})

    def test_cli_write_and_apply_baseline_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bp = Path(td) / "base.json"
            out_sarif = Path(td) / "out.sarif"
            rc1 = cli_main(["audit", str(JSON_SPEC), "--write-baseline", str(bp), "--format", "sarif", "--output", str(out_sarif), "--fail-on", "none"])
            self.assertEqual(rc1, 0)
            self.assertTrue(bp.is_file())
            self.assertEqual(json.loads(out_sarif.read_text(encoding="utf-8"))["version"], "2.1.0")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc2 = cli_main(["audit", str(JSON_SPEC), "--baseline", str(bp), "--fail-on", "info"])
            self.assertEqual(rc2, 0)
            self.assertIn("baseline_suppressed=", buf.getvalue())

    def test_cli_directory_discovery_ignores_non_openapi_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "package.json").write_text('{"name": "not-openapi"}', encoding="utf-8")
            (p / "api.json").write_text(JSON_SPEC.read_text(encoding="utf-8"), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["audit", str(p), "--format", "json", "--fail-on", "none"])
            self.assertEqual(rc, 0)
            d = json.loads(buf.getvalue())
            self.assertEqual(len(d["files"]), 1)
            self.assertTrue(d["files"][0]["path"].endswith("api.json"))


class TestMCPServer(unittest.TestCase):
    def test_initialize_and_tools_list(self) -> None:
        init = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert init is not None
        self.assertEqual(init["result"]["serverInfo"]["name"], "remmap-api-audit")
        self.assertIsNone(handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))

        tl = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert tl is not None
        names = [t["name"] for t in tl["result"]["tools"]]
        self.assertEqual(names, ["audit_openapi_spec", "audit_openapi_file", "fix_openapi_spec", "list_rules"])

    def test_mcp_audit_spec_and_file_and_list_rules(self) -> None:
        r1 = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "audit_openapi_spec", "arguments": {"spec": JSON_SPEC.read_text(encoding="utf-8")}},
            }
        )
        assert r1 is not None
        self.assertFalse(r1["result"]["isError"])
        p1 = json.loads(r1["result"]["content"][0]["text"])
        self.assertEqual(p1["openapi_version"], "3.1.0")
        self.assertGreater(p1["summary"]["error"], 0)

        r2 = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "audit_openapi_file", "arguments": {"path": str(HARDENED_SPEC)}},
            }
        )
        assert r2 is not None
        p2 = json.loads(r2["result"]["content"][0]["text"])
        self.assertEqual(p2["summary"]["total"], 0)

        r3 = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "list_rules", "arguments": {}},
            }
        )
        assert r3 is not None
        p3 = json.loads(r3["result"]["content"][0]["text"])
        self.assertEqual(p3["count"], 35)

    def test_mcp_error_handling(self) -> None:
        r_bad = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "audit_openapi_file", "arguments": {"path": "/nonexistent/spec.yaml"}},
            }
        )
        assert r_bad is not None
        self.assertTrue(r_bad["result"]["isError"])

        r_unk = handle_request({"jsonrpc": "2.0", "id": 7, "method": "unknown/method"})
        assert r_unk is not None
        self.assertEqual(r_unk["error"]["code"], -32601)


if __name__ == "__main__":
    unittest.main()
