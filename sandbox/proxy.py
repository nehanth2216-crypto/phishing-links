"""Ephemeral loopback HTTP/CONNECT validating forward proxy to stop DNS rebinding.

Chromium routes 100% of HTTP/HTTPS traffic through this proxy with direct DNS
disabled (``--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1``).
Every request, redirect hop, and subresource resolves DNS ONCE here, checks
ALL returned IPs via ``ssrf.resolve_and_validate_host()``, and connects TCP
directly to the validated IP literal.
"""

from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

from sandbox.ssrf import ALLOWED_PORTS, SSRFBlockedError, resolve_and_validate_host

_HEADER_LIMIT = 64 * 1024
_RELAY_BUFFER = 32 * 1024


class ValidatingProxy:
    """Per-request loopback forward proxy bound strictly to ``127.0.0.1``."""

    def __init__(self, *, connect_timeout: float = 4.0) -> None:
        self._connect_timeout = connect_timeout
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self.blocked_reasons: list[str] = []

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, host="127.0.0.1", port=0)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return self.port

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _pipe(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(_RELAY_BUFFER)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except (OSError, ConnectionError, asyncio.CancelledError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _send_error(self, writer: asyncio.StreamWriter, status_line: str, message: str) -> None:
        body = message.encode("utf-8")
        resp = (
            f"HTTP/1.1 {status_line}\r\n"
            f"Content-Type: text/plain\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body
        writer.write(resp)
        await writer.drain()

    async def _connect_validated(self, host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if port not in ALLOWED_PORTS:
            raise SSRFBlockedError(f"Blocked non-web port: {port}")
        # Resolve once and validate EVERY returned IP before opening TCP to the IP literal.
        ips = await asyncio.to_thread(resolve_and_validate_host, host, port)
        last_err: Exception | None = None
        for ip_literal in ips:
            try:
                return await asyncio.wait_for(
                    asyncio.open_connection(ip_literal, port),
                    timeout=self._connect_timeout,
                )
            except (OSError, asyncio.TimeoutError) as exc:
                last_err = exc
        raise OSError(f"Failed connecting to validated IP for {host!r}: {last_err}")

    async def _handle_connect(
        self,
        target: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        if target.startswith("["):
            closing = target.find("]")
            if closing == -1 or closing + 2 >= len(target) or target[closing + 1] != ":":
                await self._send_error(client_writer, "400 Bad Request", "Malformed CONNECT target.")
                return
            host = target[1:closing]
            port_str = target[closing + 2 :]
        elif ":" in target:
            host, port_str = target.rsplit(":", 1)
        else:
            host, port_str = target, "443"

        if not port_str.isdigit():
            await self._send_error(client_writer, "400 Bad Request", "Invalid CONNECT port.")
            return
        port = int(port_str)

        try:
            remote_reader, remote_writer = await self._connect_validated(host, port)
        except SSRFBlockedError as exc:
            self.blocked_reasons.append(str(exc))
            await self._send_error(client_writer, "403 Forbidden", str(exc))
            return
        except OSError as exc:
            await self._send_error(client_writer, "502 Bad Gateway", str(exc))
            return

        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()
        await asyncio.gather(
            self._pipe(client_reader, remote_writer),
            self._pipe(remote_reader, client_writer),
        )

    async def _handle_http_forward(
        self,
        method: str,
        target: str,
        version: str,
        header_lines: list[bytes],
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        parsed = urlsplit(target)
        if parsed.scheme.lower() != "http" or not parsed.hostname:
            await self._send_error(client_writer, "403 Forbidden", "Only HTTP absolute-URI requests are allowed.")
            return
        port = parsed.port or 80
        host = parsed.hostname
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        try:
            remote_reader, remote_writer = await self._connect_validated(host, port)
        except SSRFBlockedError as exc:
            self.blocked_reasons.append(str(exc))
            await self._send_error(client_writer, "403 Forbidden", str(exc))
            return
        except OSError as exc:
            await self._send_error(client_writer, "502 Bad Gateway", str(exc))
            return

        filtered_headers = [
            line for line in header_lines if not line.lower().startswith((b"proxy-connection:", b"connection:"))
        ]
        out_head = (
            f"{method} {path} {version}\r\n".encode("ascii")
            + b"\r\n".join(filtered_headers)
            + b"\r\nConnection: close\r\n\r\n"
        )
        remote_writer.write(out_head)
        await remote_writer.drain()

        await asyncio.gather(
            self._pipe(client_reader, remote_writer),
            self._pipe(remote_reader, client_writer),
        )

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
            if len(raw_head) > _HEADER_LIMIT:
                await self._send_error(writer, "431 Request Header Fields Too Large", "Headers too large.")
                return
            lines = raw_head[:-4].split(b"\r\n")
            if not lines:
                return
            req_line = lines[0].decode("latin-1").split(" ")
            if len(req_line) != 3:
                await self._send_error(writer, "400 Bad Request", "Invalid request line.")
                return
            method, target, version = req_line
            if method.upper() == "CONNECT":
                await self._handle_connect(target, reader, writer)
            else:
                await self._handle_http_forward(method, target, version, lines[1:], reader, writer)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, OSError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
