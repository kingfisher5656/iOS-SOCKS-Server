import asyncio
import copy
import io
import logging
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from urllib import parse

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


def split_host_port(authority: str, default_port: int) -> SocketAddress:
    """Split "host", "host:port", "[IPv6]" or "[IPv6]:port"; ValueError if invalid."""
    parts = parse.urlsplit("//" + authority)
    host = parts.hostname
    if not host or parts.path or parts.query or parts.fragment:
        raise ValueError("bad address %r" % authority)
    port = parts.port
    return host, default_port if port is None else port


class AsyncHTTPProxyHandler(AsyncProxyHandler, BaseHTTPRequestHandler):
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        server: "AsyncProxyServer",
    ):
        AsyncProxyHandler.__init__(self, reader, writer, server)
        # Skip BaseHTTPRequestHandler.__init__ since it automatically calls setup/handle/finish.
        self.wfile = writer

    async def handle(self) -> None:
        try:
            try:
                self.raw_requestline = await asyncio.wait_for(
                    self.reader.readline(), timeout=HEADER_TIMEOUT
                )
            except asyncio.TimeoutError:
                return
            if not self.raw_requestline:
                return

            # Read headers non-blockingly into an in-memory rfile for parse_request().
            headers = bytearray()
            lines_read = 0
            while True:
                try:
                    line = await asyncio.wait_for(
                        self.reader.readline(), timeout=HEADER_TIMEOUT
                    )
                except asyncio.TimeoutError:
                    return
                headers += line
                if line in (b"\r\n", b"\n", b""):
                    break
                lines_read += 1
                if lines_read > MAX_HEADER_LINES:
                    self.request_version = "HTTP/1.1"
                    self.send_error(HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE)
                    await self.writer.drain()
                    return
            self.rfile = io.BytesIO(headers)

            if not self.parse_request():
                try:
                    await self.writer.drain()
                except OSError:
                    pass
                return

            mname = "do_" + self.command
            if not hasattr(self, mname):
                self.send_error(
                    HTTPStatus.NOT_IMPLEMENTED, "Unsupported method (%r)" % self.command
                )
                await self.writer.drain()
                return

            await getattr(self, mname)()
            if not self.writer.is_closing():
                await self.writer.drain()
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            pass
        except Exception as e:
            logger.error("%s: %s: %s", self.log_tag, type(e).__name__, e)
        finally:
            await safe_close_writer(self.writer)

    def log_error(self, format, *args):
        logger.error("%s: " + format, self.log_tag, *args)

    def log_message(self, format, *args):
        logger.info("%s: " + format, self.log_tag, *args)

    async def do_CONNECT(self) -> None:
        try:
            address = split_host_port(self.path, 443)
        except ValueError:
            self.send_error(HTTPStatus.BAD_REQUEST, "bad address %s" % self.path)
            return

        try:
            connection = await self.server.tcp_connect(
                Socks5AddressType.DOMAIN, address
            )
        except Exception as e:
            self.send_error(
                HTTPStatus.BAD_GATEWAY,
                "Unable to connect to host %s: %s: %s" % (address, type(e).__name__, e),
            )
            return

        try:
            self.send_response(200, "Connection established")
            self.end_headers()
            await self.writer.drain()
            await self.tcp_forward(connection)
        finally:
            await safe_close_writer(connection[1])

    async def do_verb(self) -> None:
        try:
            (scm, netloc, path, params, query, fragment) = parse.urlparse(
                self.path, "http"
            )
        except ValueError:
            self.send_error(HTTPStatus.BAD_REQUEST, "bad url %s" % self.path)
            return
        if scm == "http":
            default_port = 80
        elif scm == "https":
            default_port = 443
        else:
            self.send_error(HTTPStatus.BAD_REQUEST, "bad scheme %s" % scm)
            return

        if fragment or not netloc:
            self.send_error(HTTPStatus.BAD_REQUEST, "bad url %s" % self.path)
            return

        try:
            address = split_host_port(netloc, default_port)
        except ValueError:
            self.send_error(HTTPStatus.BAD_REQUEST, "bad url %s" % self.path)
            return

        try:
            connection = await self.server.tcp_connect(
                Socks5AddressType.DOMAIN, address
            )
        except Exception as e:
            self.send_error(
                HTTPStatus.BAD_GATEWAY,
                "Unable to connect to host %s: %s: %s" % (address, type(e).__name__, e),
            )
            return

        try:
            self.log_request()

            _, s_writer = connection
            headers = copy.copy(self.headers)
            del headers["Connection"]
            headers["Connection"] = "close"
            del headers["Proxy-Connection"]
            target_path = parse.urlunparse(("", "", path or "/", params, query, ""))
            parts = ["%s %s %s\r\n" % (self.command, target_path, self.request_version)]
            parts.extend("%s: %s\r\n" % (k, v) for k, v in headers.items())
            parts.append("\r\n")
            s_writer.write("".join(parts).encode("utf-8"))
            await s_writer.drain()

            # Simple proxy: forward upstream response and close connection at the end.
            await self.tcp_forward(connection)
        finally:
            await safe_close_writer(connection[1])

    do_GET = do_verb
    do_HEAD = do_verb
    do_POST = do_verb
    do_PUT = do_verb
    do_PATCH = do_verb
    do_DELETE = do_verb
    do_OPTIONS = do_verb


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
