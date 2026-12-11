"""Contract checks for the minimized, read-only MCP case projection."""
import asyncio
import importlib.util
import json
import sys
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

MCP = importlib.util.find_spec("mcp") is not None
CASE = {
    "case_id": "test-case", "status": "completed", "execution": {"no_egress": True},
    "email": {"subject": "private text", "from": "local-part@example.invalid"},
    "score": {"score": 99, "decision": "Malicious"}, "assessment_view": {"display_score": 99},
    "authentication": {"from_domain": "EXAMPLE.INVALID", "reported_records": [
        {"methods": [{"method": "dkim", "result": "pass"}]}],
        "dkim": {"verification": {"status": "not_evaluated", "result": "pass"}}},
    "coverage": {"stages": {"network_enrichment": {"status": "skipped", "reason": "offline"}}},
    "url_evidence": [{"url": "https://example.invalid/path?secret=token",
                      "status": "completed", "provenance": "observed"}],
    "attachments": [{"filename": "private.pdf", "size": 20, "sha256": "a" * 64}],
    "executive_report": "private body",
}


@unittest.skipUnless(MCP, "PAW optional MCP extra is not installed")
class EvidenceMCPContracts(unittest.TestCase):
    def assert_projection(self, out):
        self.assertEqual(out["authentication"]["from_domain"], "example.invalid")
        dkim = next(row for row in out["authentication"]["methods"] if row["method"] == "dkim")
        self.assertEqual(dkim["header_claims"][0]["result"], "pass")
        self.assertIsNone(dkim["paw_check"]["result"])
        self.assertEqual(out["controls"][0]["status"], "skipped")
        self.assertEqual(out["url_observations"][0]["host"], "example.invalid")
        self.assertEqual(out["attachments"][0]["sha256"], "a" * 64)
        self.assertNotIn("score", out)
        self.assertNotIn("assessment_view", out)
        for private in ("Malicious", "private text", "local-part@example.invalid", "secret=token",
                        "private.pdf", "private body"):
            self.assertNotIn(private, json.dumps(out))

    def test_projection_preserves_missing_vs_empty_and_caps(self):
        from paw.evidence_mcp import project
        self.assert_projection(project(CASE))
        self.assertFalse(project({})["url_inventory_available"])
        self.assertTrue(project({"url_evidence": []})["url_inventory_available"])
        capped = project(dict(CASE, url_evidence=CASE["url_evidence"] * 70))
        self.assertEqual(capped["url_observations_total"], 70)
        self.assertEqual(len(capped["url_observations"]), 64)

    def test_real_stdio_protocol_and_only_loopback_case_read(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        requests = []

        class CaseHandler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                requests.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(CASE).encode())

        with ThreadingHTTPServer(("127.0.0.1", 0), CaseHandler) as server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()

            async def check():
                params = StdioServerParameters(
                    command=sys.executable,
                    args=["-m", "paw.evidence_mcp", "--port", str(server.server_port)],
                    cwd=str(Path(__file__).resolve().parents[1]),
                )
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        tools = (await session.list_tools()).tools
                        self.assertEqual([tool.name for tool in tools], ["paw_case_evidence"])
                        self.assertTrue(tools[0].annotations.readOnlyHint)
                        invalid = await session.call_tool("paw_case_evidence", {"case_id": "../etc/passwd"})
                        self.assertTrue(invalid.isError)
                        result = await session.call_tool("paw_case_evidence", {"case_id": "test-case"})
                        self.assertFalse(result.isError, result)
                        self.assert_projection(result.structuredContent)
            try:
                asyncio.run(asyncio.wait_for(check(), timeout=20))
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(requests, ["/api/cases/test-case"])


if __name__ == "__main__":
    unittest.main()
