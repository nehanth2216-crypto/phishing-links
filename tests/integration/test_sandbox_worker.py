"""Integration tests for the sandbox worker auth, SSRF rejection, and validating proxy."""

from __future__ import annotations

import asyncio

from fastapi.testclient import TestClient

import sandbox.app as sandbox_app
from sandbox.proxy import ValidatingProxy


def test_sandbox_app_requires_token_and_blocks_ssrf(monkeypatch) -> None:
    monkeypatch.setattr(sandbox_app, "_TOKEN", "super-secret-sandbox-token")
    client = TestClient(sandbox_app.app)

    assert client.get("/health").status_code == 401
    assert client.get("/health", headers={"X-Sandbox-Token": "wrong"}).status_code == 401
    assert client.get("/health", headers={"X-Sandbox-Token": "super-secret-sandbox-token"}).status_code == 200

    for bad_url in (
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.2/",
        "http://[::1]/",
        "file:///etc/passwd",
    ):
        resp = client.post(
            "/inspect",
            json={"url": bad_url},
            headers={"X-Sandbox-Token": "super-secret-sandbox-token"},
        )
        assert resp.status_code == 403, f"Expected 403 for {bad_url}, got {resp.status_code}"


def test_validating_proxy_blocks_loopback_and_metadata_connect() -> None:
    async def _run() -> list[bytes]:
        proxy = ValidatingProxy(connect_timeout=2.0)
        port = await proxy.start()
        responses: list[bytes] = []
        try:
            for target in ("127.0.0.1:443", "169.254.169.254:80", "10.0.0.1:443"):
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
                await writer.drain()
                data = await reader.read(4096)
                responses.append(data)
                writer.close()
                await writer.wait_closed()
        finally:
            await proxy.close()
        return responses

    responses = asyncio.run(_run())
    for raw in responses:
        assert raw.startswith(b"HTTP/1.1 403 Forbidden"), raw
