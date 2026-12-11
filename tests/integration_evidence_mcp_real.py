"""Generate one real offline email case, then read it via real MCP stdio."""
import asyncio
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO = Path(__file__).resolve().parents[1]
MESSAGE = (
    b"From: Sender <sender@example.invalid>\r\n"
    b"To: Receiver <receiver@example.invalid>\r\n"
    b"Subject: PAW synthetic evidence case\r\n"
    b"Authentication-Results: mx.example.invalid; dkim=pass header.d=example.invalid\r\n"
    b"\r\nImportant: synthetic reference 456789. URL: https://example.invalid/path?synthetic=only\r\n"
    b"Second URL: https://192.0.2.45/private-path?synthetic=secret\r\n"
)


def hashes(directory):
    return {str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in directory.rglob("*") if p.is_file()}


async def request(port, case_id):
    params = StdioServerParameters(command=sys.executable,
                                   args=["-m", "paw.evidence_mcp", "--port", str(port)],
                                   cwd=str(REPO))
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            reply = await session.call_tool("paw_case_evidence", {"case_id": case_id})
            assert not reply.isError, reply
            return reply.structuredContent


def main():
    with tempfile.TemporaryDirectory(prefix="paw-mcp-real-") as directory:
        root = Path(directory)
        sample = root / "synthetic.eml"
        sample.write_bytes(MESSAGE)
        env = dict(os.environ, PAW_DATA_DIR=str(root), PYTHONPATH=str(REPO))
        run = subprocess.run([sys.executable, "-m", "paw", "full", str(sample), "--no-egress"],
                             cwd=root, env=env, capture_output=True, timeout=60)
        assert run.returncode == 0, (run.stdout, run.stderr)
        case, = [p for p in (root / "cases").glob("case-*") if p.is_dir()]
        assert (case / "input.eml").read_bytes() == MESSAGE
        before = hashes(case)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        with (root / "api.log").open("wb") as log:
            api = subprocess.Popen([sys.executable, "-m", "uvicorn", "paw.web.api:app",
                                    "--host", "127.0.0.1", "--port", str(port)],
                                   cwd=REPO, env=env, stdout=log, stderr=log)
            try:
                with httpx.Client(trust_env=False) as client:
                    for _ in range(100):
                        try:
                            if client.get(f"http://127.0.0.1:{port}/health", timeout=1).is_success:
                                break
                        except httpx.RequestError:
                            time.sleep(.1)
                    else:
                        raise AssertionError((root / "api.log").read_text())
                out = asyncio.run(asyncio.wait_for(request(port, case.name), timeout=15))
                assert out["execution_status"] == "completed" and out["no_egress_recorded"]
                dkim = next(method for method in out["authentication"]["methods"] if method["method"] == "dkim")
                assert dkim["header_claims"][0]["result"] == "pass"
                assert dkim["paw_check"]["status"] == "not_evaluated"
                assert "score" not in out
                assert any(row["host"] == "example.invalid" for row in out["url_observations"])
                obs = out["observations"]
                assert any(item["type"] == "urgency_phrase" and item["markers"] == ["important"]
                           for item in obs["content"]["items"]), obs["content"]
                assert any(item["type"] == "ip_in_url" and item["host"] == "192.0.2.45"
                           for item in obs["urls"]["items"]), obs["urls"]
                assert "456789" not in repr(obs) and "synthetic=secret" not in repr(out)
                assert before == hashes(case), "MCP read modified a case artifact"
                screenshot = os.environ.get("PAW_SYNTHETIC_SCREENSHOT")
                if screenshot:
                    from playwright.sync_api import expect, sync_playwright
                    with sync_playwright() as pw:
                        browser = pw.chromium.launch(
                            executable_path=os.environ.get("PAW_TEST_CHROMIUM"),
                            args=["--disable-background-networking", "--disable-sync"])
                        page = browser.new_page(viewport={"width": 1440, "height": 1050})
                        page.goto(f"http://127.0.0.1:{port}")
                        page.get_by_role("button", name="PAW synthetic evidence case", exact=False).click()
                        expect(page.get_by_role("heading", name="PAW synthetic evidence case")).to_be_visible()
                        expect(page.locator("#content-observations")).to_contain_text("Formulazione urgente")
                        expect(page.locator("#url-observations")).to_contain_text("192.0.2.45")
                        expect(page.locator("#url-observations")).not_to_contain_text("private-path")
                        page.locator("#url-observations summary").first.click()
                        expect(page.locator("#url-observations code").first).to_contain_text("suspicion_indicators")
                        page.locator("#verify-case").click()
                        expect(page.locator("#case-integrity")).to_have_text("Verificata")
                        page.screenshot(path=screenshot, full_page=True)
                        browser.close()
            finally:
                api.terminate()
                try:
                    api.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    api.kill()
                    api.wait(timeout=5)
        print("PASS: real PAW offline worker -> local case API -> MCP stdio; evidence bytes unchanged")


if __name__ == "__main__":
    main()
