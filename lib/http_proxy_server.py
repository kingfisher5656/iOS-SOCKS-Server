"""Lightweight async HTTP/HTTPS CONNECT proxy handler (zero http.server/email import overhead)."""

import asyncio
import logging

from . import status
from .proxy_server import (
    AsyncProxyHandler,
    AsyncProxyServer,
    SocketAddress,
    Socks5AddressType,
    safe_close_writer,
)

logger = logging.getLogger("http")

HEADER_TIMEOUT = 30.0
MAX_HEADER_LINES = 256
MAX_LINE_BYTES = 65536

_STATUS_PHRASES = {
    200: "OK",
    400: "Bad Request",
    431: "Request Header Fields Too Large",
    501: "Not Implemented",
    502: "Bad Gateway",
}

_ALLOWED_VERBS = frozenset(("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"))


def split_host_port(authority: str, default_port: int) -> SocketAddress:
    """Split "host", "host:port", "[IPv6]" or "[IPv6]:port"; ValueError if invalid."""
    if not authority or any(ch in authority for ch in ("/", "?", "#", "@", " ", "\t", "\r", "\n")):
        raise ValueError("bad address %r" % authority)
    if authority.startswith("["):
        end = authority.find("]")
        if end <= 1:
            raise ValueError("bad address %r" % authority)
        host = authority[1:end].lower()
        rest = authority[end + 1 :]
        if not rest:
            return host, default_port
        if not rest.startswith(":") or len(rest) == 1:
            raise ValueError("bad address %r" % authority)
        port_str = rest[1:]
    elif ":" in authority:
        host, port_str = authority.rsplit(":", 1)
        if not host or ":" in host or not port_str:
            raise ValueError("bad address %r" % authority)
        host = host.lower()
    else:
        return authority.lower(), default_port

    if not port_str.isdigit():
        raise ValueError("bad address %r" % authority)
    port = int(port_str)
    if not (0 <= port <= 65535):
        raise ValueError("bad address %r" % authority)
    return host, port


def _parse_proxy_url(raw_url: str) -> tuple[str, str, str]:
    """Parse an absolute proxy URL into `(scheme, netloc, target_path)`."""
    if "#" in raw_url:
        raise ValueError("fragment not allowed")
    idx = raw_url.find("://")
    if idx <= 0:
        raise ValueError("missing scheme")
    scheme = raw_url[:idx].lower()
    rest = raw_url[idx + 3 :]
    slash = rest.find("/")
    semi = rest.find(";")
    qmark = rest.find("?")
    cut_points = [p for p in (slash, semi, qmark) if p >= 0]
    if cut_points:
        cut = min(cut_points)
        netloc = rest[:cut]
        target_path = rest[cut:]
        if not target_path.startswith("/"):
            target_path = "/" + target_path
    else:
        netloc = rest
        target_path = "/"
    if not netloc:
        raise ValueError("missing netloc")
    return scheme, netloc, target_path


class AsyncHTTPProxyHandler(AsyncProxyHandler):
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        server: "AsyncProxyServer",
    ):
        super().__init__(reader, writer, server)
        self.command = ""
        self.path = ""
        self.request_version = "HTTP/1.1"
        self.headers: list[tuple[str, str]] = []

    def send_error(self, code: int, message: str | None = None) -> None:
        phrase = _STATUS_PHRASES.get(code, "Error")
        detail = message or phrase
        logger.error("%s: code %d, message %s", self.log_tag, code, detail)
        body = ("%d %s: %s\n" % (code, phrase, detail)).encode("utf-8", "replace")
        head = (
            "HTTP/1.1 %d %s\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "Content-Length: %d\r\n"
            "Connection: close\r\n\r\n" % (code, phrase, len(body))
        ).encode("ascii")
        self.writer.write(head if self.command == "HEAD" else head + body)

    async def handle(self) -> None:
        try:
            try:
                raw_requestline = await asyncio.wait_for(
                    self.reader.readline(), timeout=HEADER_TIMEOUT
                )
            except asyncio.TimeoutError:
                return
            if not raw_requestline:
                return
            if len(raw_requestline) > MAX_LINE_BYTES:
                self.send_error(400, "Request line too long")
                await self.writer.drain()
                return

            try:
                req_line = raw_requestline.decode("iso-8859-1").rstrip("\r\n")
            except UnicodeDecodeError:
                self.send_error(400, "Bad request syntax")
                await self.writer.drain()
                return

            words = req_line.split()
            if len(words) != 3 or not words[2].startswith("HTTP/"):
                self.send_error(400, "Bad request syntax (%r)" % req_line)
                await self.writer.drain()
                return

            self.command, self.path, self.request_version = words

            headers: list[tuple[str, str]] = []
            lines_read = 0
            while True:
                try:
                    line = await asyncio.wait_for(
                        self.reader.readline(), timeout=HEADER_TIMEOUT
                    )
                except asyncio.TimeoutError:
                    return
                if line in (b"\r\n", b"\n", b""):
                    break
                lines_read += 1
                if lines_read > MAX_HEADER_LINES or len(line) > MAX_LINE_BYTES:
                    self.send_error(431)
                    await self.writer.drain()
                    return
                text = line.decode("iso-8859-1").rstrip("\r\n")
                colon = text.find(":")
                if colon > 0:
                    headers.append((text[:colon].strip(), text[colon + 1 :].strip()))
            self.headers = headers

            if self.command == "CONNECT":
                await self.do_CONNECT()
            elif self.command in _ALLOWED_VERBS:
                await self.do_verb()
            else:
                self.send_error(501, "Unsupported method (%r)" % self.command)
                await self.writer.drain()
                return

            if not self.writer.is_closing():
                await self.writer.drain()
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            pass
        except Exception as e:
            logger.error("%s: %s: %s", self.log_tag, type(e).__name__, e)
        finally:
            await safe_close_writer(self.writer)

    async def do_CONNECT(self) -> None:
        try:
            address = split_host_port(self.path, 443)
        except ValueError:
            self.send_error(400, "bad address %s" % self.path)
            return

        try:
            connection = await self.server.tcp_connect(
                Socks5AddressType.DOMAIN, address
            )
        except Exception as e:
            self.send_error(
                502,
                "Unable to connect to host %s: %s: %s" % (address, type(e).__name__, e),
            )
            return

        try:
            self.writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await self.writer.drain()
            await self.tcp_forward(connection)
        finally:
            await safe_close_writer(connection[1])

    async def do_verb(self) -> None:
        try:
            scm, netloc, target_path = _parse_proxy_url(self.path)
        except ValueError:
            self.send_error(400, "bad url %s" % self.path)
            return
        if scm == "http":
            default_port = 80
        elif scm == "https":
            default_port = 443
        else:
            self.send_error(400, "bad scheme %s" % scm)
            return

        try:
            address = split_host_port(netloc, default_port)
        except ValueError:
            self.send_error(400, "bad url %s" % self.path)
            return

        try:
            connection = await self.server.tcp_connect(
                Socks5AddressType.DOMAIN, address
            )
        except Exception as e:
            self.send_error(
                502,
                "Unable to connect to host %s: %s: %s" % (address, type(e).__name__, e),
            )
            return

        try:
            logger.info("%s: %s %s %s", self.log_tag, self.command, self.path, self.request_version)
            _, s_writer = connection
            parts = ["%s %s %s\r\n" % (self.command, target_path, self.request_version)]
            for k, v in self.headers:
                kl = k.lower()
                if kl in ("connection", "proxy-connection"):
                    continue
                parts.append("%s: %s\r\n" % (k, v))
            parts.append("Connection: close\r\n\r\n")
            s_writer.write("".join(parts).encode("latin-1", "replace"))
            await s_writer.drain()

            # Simple proxy: forward upstream response and close connection at the end.
            await self.tcp_forward(connection)
        finally:
            await safe_close_writer(connection[1])


if __name__ == "__main__":
    # Testing purposes only
    stats = status.StatusMonitor("HTTP Server", interval=1)
    logging.getLogger().addHandler(stats)

    async def main() -> None:
        server = AsyncProxyServer(
            AsyncHTTPProxyHandler, listen_port=9877, traffic_stats=stats
        )
        await server.start()
        asyncio.create_task(server.run())
        await stats.render_forever()

    asyncio.run(main())
