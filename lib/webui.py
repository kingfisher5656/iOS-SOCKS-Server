"""Lightweight iOS Settings-style local Web UI and control API for iOS-SOCKS-Server.

Security model (matches BariStore's `web.py`):
- Listens only on `127.0.0.1:<port>`.
- Every dashboard/API route requires a random 128-bit hex path key (`/<key>/...`).
- Checks `Host` header against `127.0.0.1:<port>` / `localhost:<port>` to prevent
  DNS rebinding.
- Uses a zero-dependency interruptible HTTP/1.0 server (`socketpair` + `selectors`)
  so startup avoids importing `http.server`/`email`/`shutil`/`urllib.request`,
  idle servers incur zero periodic wakeups, and shutdown completes immediately.
"""

import errno
import functools
import json
import logging
import os
import selectors
import socket
import threading
import time
from typing import Any, Callable

from . import VERSION

logger = logging.getLogger("webui")

HEAD_WAIT = 15
MAX_HEAD_BYTES = 16384
MAX_HEAD_LINES = 128
MAX_BODY_BYTES = 65536
DROPPED = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout)

_HTTP_REASONS = {
    200: "OK",
    204: "No Content",
    301: "Moved Permanently",
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Payload Too Large",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
}


@functools.lru_cache(maxsize=8)
def _cached_qr_svg(target: str) -> str:
    from . import qr

    return qr.to_svg(target)


def _parse_query(query: str) -> dict[str, list[str]]:
    """Minimal query-string parser (avoids importing urllib.parse at startup)."""
    out: dict[str, list[str]] = {}
    if not query:
        return out
    for part in query.split("&"):
        if not part:
            continue
        k, eq, v = part.partition("=")
        out.setdefault(k, []).append(v if eq else "")
    return out


class HTTPRequest:
    """Parsed HTTP/1.x request passed to an `InterruptibleHTTPServer` handler."""

    __slots__ = ("method", "path", "headers", "body", "client_address", "content_length")

    def __init__(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
        client_address: tuple[Any, ...],
        content_length: int,
    ) -> None:
        self.method = method
        self.path = path
        self.headers = headers
        self.body = body
        self.client_address = client_address
        self.content_length = content_length

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


class InterruptibleHTTPServer:
    """Lightweight threaded HTTP/1.0 server with zero idle polling via a local socketpair."""

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_fn: Callable[[HTTPRequest], tuple[int, bytes | str, str, list[tuple[str, str]]]],
        *,
        timeout: float = HEAD_WAIT,
        max_body: int = MAX_BODY_BYTES,
        log_name: str = "webui",
    ) -> None:
        self.server_address = server_address
        self._handler_fn = handler_fn
        self._timeout = timeout
        self._max_body = max_body
        self._logger = logging.getLogger(log_name)
        self._wake_lock = threading.Lock()
        self._wake_r: socket.socket | None = None
        self._wake_w: socket.socket | None = None
        self._stop_requested = False
        self._served_done = threading.Event()
        self._served_done.set()

        host, port = server_address
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, port))
            sock.listen(64)
            sock.setblocking(False)
        except BaseException:
            sock.close()
            raise
        self.socket = sock

        try:
            r, w = socket.socketpair()
            r.setblocking(False)
            w.setblocking(False)
            self._wake_r = r
            self._wake_w = w
        except OSError:
            self._wake_r = None
            self._wake_w = None

    def _send_raw(
        self,
        conn: socket.socket,
        code: int,
        body: bytes | str = b"",
        content_type: str = "text/plain; charset=utf-8",
        extra: list[tuple[str, str]] | tuple[tuple[str, str], ...] = (),
        *,
        head_only: bool = False,
    ) -> None:
        raw = body.encode("utf-8") if isinstance(body, str) else body
        reason = _HTTP_REASONS.get(code, "OK")
        lines = [
            "HTTP/1.0 %d %s\r\n" % (code, reason),
            "Content-Type: %s\r\n" % content_type,
            "Content-Length: %d\r\n" % len(raw),
        ]
        for k, v in extra:
            lines.append("%s: %s\r\n" % (k, v))
        lines.append("\r\n")
        head = "".join(lines).encode("latin-1", "replace")
        conn.sendall(head if head_only else head + raw)

    def _handle_client(self, conn: socket.socket, client_address: tuple[Any, ...]) -> None:
        try:
            conn.settimeout(self._timeout)
            buf = bytearray()
            sep_idx = -1
            sep_len = 4
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
                idx = buf.find(b"\r\n\r\n")
                if idx >= 0:
                    sep_idx = idx
                    sep_len = 4
                    break
                idx = buf.find(b"\n\n")
                if idx >= 0:
                    sep_idx = idx
                    sep_len = 2
                    break
                if len(buf) > MAX_HEAD_BYTES:
                    self._send_raw(conn, 431)
                    return

            head_bytes = bytes(buf[:sep_idx])
            rest = bytes(buf[sep_idx + sep_len :])
            raw_lines = head_bytes.splitlines()
            if not raw_lines:
                return
            if len(raw_lines) > MAX_HEAD_LINES:
                self._send_raw(conn, 431)
                return

            req_parts = raw_lines[0].decode("iso-8859-1").split()
            if len(req_parts) != 3 or not req_parts[2].startswith("HTTP/"):
                self._send_raw(conn, 400)
                return
            method, path = req_parts[0], req_parts[1]

            headers: dict[str, str] = {}
            for raw_line in raw_lines[1:]:
                text = raw_line.decode("iso-8859-1")
                colon = text.find(":")
                if colon > 0:
                    headers[text[:colon].strip().lower()] = text[colon + 1 :].strip()

            cl_raw = headers.get("content-length")
            content_length = 0
            if cl_raw is not None:
                try:
                    content_length = int(cl_raw)
                except ValueError:
                    self._send_raw(conn, 400)
                    return
                if content_length < 0 or content_length > self._max_body:
                    self._send_raw(conn, 413)
                    return

            body = b""
            if content_length > 0:
                if len(rest) >= content_length:
                    body = rest[:content_length]
                else:
                    body_buf = bytearray(rest)
                    while len(body_buf) < content_length:
                        part = conn.recv(min(16384, content_length - len(body_buf)))
                        if not part:
                            return
                        body_buf.extend(part)
                    body = bytes(body_buf)

            req = HTTPRequest(method, path, headers, body, client_address, content_length)
            code, resp_body, ctype, extra = self._handler_fn(req)
            self._send_raw(
                conn,
                code,
                resp_body,
                ctype,
                extra,
                head_only=(method == "HEAD"),
            )
        except DROPPED:
            pass
        except OSError as exc:
            self._logger.debug("http error: %s", exc)
        except Exception as exc:
            self._logger.debug("http handler error: %s", exc)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        with self._wake_lock:
            if self._stop_requested:
                return
            wake_r = self._wake_r
            self._served_done.clear()

        selector = selectors.DefaultSelector()
        try:
            selector.register(self.socket, selectors.EVENT_READ)
            if wake_r is not None:
                selector.register(wake_r, selectors.EVENT_READ)
            timeout = None if wake_r is not None else poll_interval
            while not self._stop_requested:
                try:
                    ready = selector.select(timeout=timeout)
                except (OSError, ValueError):
                    if self._stop_requested:
                        break
                    raise
                if self._stop_requested:
                    break
                for key, _ in ready:
                    if wake_r is not None and key.fileobj is wake_r:
                        try:
                            wake_r.recv(64)
                        except OSError:
                            pass
                        if self._stop_requested:
                            break
                    elif key.fileobj is self.socket:
                        fatal_sock = False
                        while not self._stop_requested:
                            try:
                                conn, addr = self.socket.accept()
                            except BlockingIOError:
                                break
                            except OSError as exc:
                                if exc.errno in (errno.EMFILE, errno.ENFILE):
                                    time.sleep(0.05)
                                    break
                                if exc.errno in (errno.EBADF, errno.EINVAL, errno.ENOTSOCK, errno.ENOTCONN):
                                    fatal_sock = True
                                    break
                                break
                            try:
                                threading.Thread(
                                    target=self._handle_client,
                                    args=(conn, addr),
                                    daemon=True,
                                ).start()
                            except RuntimeError as exc:
                                self._logger.debug("http worker start failed: %s", exc)
                                try:
                                    conn.close()
                                except OSError:
                                    pass
                        if fatal_sock:
                            return
        finally:
            try:
                selector.close()
            except Exception:
                pass
            self._served_done.set()

    def shutdown(self) -> None:
        with self._wake_lock:
            self._stop_requested = True
            wake_w = self._wake_w
        if wake_w is not None:
            try:
                wake_w.send(b"\x01")
            except OSError:
                pass
        self._served_done.wait(timeout=5.0)

    def server_close(self) -> None:
        try:
            self.socket.close()
        except OSError:
            pass
        with self._wake_lock:
            wake_r, self._wake_r = self._wake_r, None
            wake_w, self._wake_w = self._wake_w, None
        for sock in (wake_r, wake_w):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


InterruptibleThreadingHTTPServer = InterruptibleHTTPServer


def pick_port(preferred: int | None = None) -> int:
    """Return `preferred` if free on 127.0.0.1, else a random high port."""
    def _free(p: int) -> bool:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", p))
            return True
        except OSError:
            return False
        finally:
            s.close()

    if preferred and 1024 <= preferred <= 65535 and _free(preferred):
        return preferred
    for _ in range(64):
        p = 49200 + int.from_bytes(os.urandom(2), "big") % 12000
        if p != 62078 and _free(p):
            return p
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ask_running(
    port: int,
    key: str,
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = 2.0,
) -> dict[str, Any] | None:
    """Query a running instance's loopback API over raw socket; returns JSON dict or None."""
    try:
        target = "/%s/%s" % (key, path.lstrip("/"))
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            req = (
                "POST %s HTTP/1.0\r\n"
                "Host: 127.0.0.1:%d\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: %d\r\n\r\n" % (target, port, len(raw_body))
            ).encode("ascii") + raw_body
        else:
            req = (
                "GET %s HTTP/1.0\r\n"
                "Host: 127.0.0.1:%d\r\n\r\n" % (target, port)
            ).encode("ascii")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(("127.0.0.1", port))
            s.sendall(req)
            chunks = bytearray()
            while len(chunks) < 2 * 1024 * 1024:
                part = s.recv(8192)
                if not part:
                    break
                chunks.extend(part)
        sep = chunks.find(b"\r\n\r\n")
        if sep < 0:
            return None
        status_line = bytes(chunks[: chunks.find(b"\r\n")]).decode("iso-8859-1")
        parts = status_line.split()
        if len(parts) < 2 or parts[1] != "200":
            return None
        return json.loads(bytes(chunks[sep + 4 :]).decode("utf-8"))
    except Exception:
        return None


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<title>SOCKS5 Proxy</title>
<style>
:root {
  --bg: #F2F2F7; --card: #FFFFFF; --text: #0B0D12; --muted: #6C6C73;
  --line: #DCDCE2; --chip: #E9E9EF; --track: #D1D1D6; --press: #E5E5EA;
  --acc: #15337F; --btn: #15337F; --soft: #E7ECF8;
  --good: #1F9D55; --good-bg: #E6F7EE;
  --warn: #B86B00; --warn-bg: #FFF4E5;
  --bad: #D93025; --bad-bg: #FDECEB;
  --ic-connect: #0A84FF; --ic-settings: #636366;
  --chev: #B0B0B8;
  color-scheme: light dark;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #000000; --card: #1C1C1E; --text: #F5F5F7; --muted: #8E8E93;
    --line: #2C2C2E; --chip: #1C1C1E; --track: #39393D; --press: #2C2C2E;
    --acc: #8CA8FF; --btn: #3456D4; --soft: #1B2544;
    --good: #34C759; --good-bg: #0F2918;
    --warn: #FF9F0A; --warn-bg: #2C1F0A;
    --bad: #FF453A; --bad-bg: #321312;
    --ic-connect: #0A84FF; --ic-settings: #636366;
    --chev: #5A5A60;
  }
}
* { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
html, body {
  margin: 0; height: 100%; background: var(--bg); color: var(--text);
  font: 15px/1.4 -apple-system, BlinkMacSystemFont, "SF Pro Text", system-ui, sans-serif;
  -webkit-text-size-adjust: 100%; -webkit-font-smoothing: antialiased;
  touch-action: manipulation; overflow: hidden;
}

/* iOS Settings Stack Drill-Down */
.Stack {
  height: 100dvh;
  display: grid;
  grid-auto-flow: column;
  grid-auto-columns: 100%;
  grid-template-rows: 100%;
  overflow-x: auto;
  overflow-y: hidden;
  scroll-snap-type: x mandatory;
  overscroll-behavior-x: none;
  scrollbar-width: none;
}
.Stack::-webkit-scrollbar { display: none; }
@media (prefers-reduced-motion: no-preference) {
  .Stack { scroll-behavior: smooth; }
}
.Stack-view {
  scroll-snap-align: start;
  scroll-snap-stop: always;
  overflow: hidden;
}
.Stack-viewContent {
  width: 100%; height: 100%;
  background: var(--bg); color: var(--text);
  overflow-y: auto; -webkit-overflow-scrolling: touch;
  outline: none;
}
@supports (animation-timeline: view()) {
  .Stack-viewContent {
    animation: stack-parallax linear both;
    animation-timeline: view(inline);
    animation-range: exit 0% exit 100%;
  }
  @keyframes stack-parallax {
    to { transform: translateX(30%); filter: brightness(0.84); }
  }
}

.page-body {
  max-width: 600px; margin: 0 auto;
  padding: calc(10px + env(safe-area-inset-top)) calc(16px + env(safe-area-inset-right)) calc(24px + env(safe-area-inset-bottom)) calc(16px + env(safe-area-inset-left));
}
.sub-body {
  max-width: 600px; margin: 0 auto;
  padding: 6px calc(16px + env(safe-area-inset-right)) calc(28px + env(safe-area-inset-bottom)) calc(16px + env(safe-area-inset-left));
}

/* Sticky Submenu Navigation Bar */
.nav-bar {
  position: sticky; top: 0; z-index: 10;
  background: var(--bg);
  border-bottom: 0.5px solid var(--line);
  padding: calc(8px + env(safe-area-inset-top)) calc(12px + env(safe-area-inset-right)) 10px calc(8px + env(safe-area-inset-left));
}
.nav-bar-inner {
  max-width: 600px; margin: 0 auto;
  display: grid; grid-template-columns: 1fr auto 1fr; align-items: center; gap: 6px;
}
.nav-bar h2 {
  margin: 0; font-size: 17px; font-weight: 650; text-align: center;
  letter-spacing: -0.01em; white-space: nowrap;
}
button.back {
  justify-self: start; display: inline-flex; align-items: center; gap: 2px;
  background: transparent; color: var(--acc); padding: 6px 8px 6px 4px;
  font-size: 16px; font-weight: 500; border-radius: 8px;
}
button.back svg { width: 20px; height: 20px; flex: none; }

header.home-head {
  display: flex; align-items: baseline; justify-content: space-between;
  gap: 10px; margin: 4px 4px 12px;
}
h1 { margin: 0; font-size: 28px; font-weight: 750; letter-spacing: -0.02em; }
.ver { font-size: 13px; color: var(--muted); font-weight: 500; white-space: nowrap; }

.banner {
  display: none; padding: 10px 14px; border-radius: 12px; margin-bottom: 12px;
  background: var(--warn-bg); color: var(--warn); font-weight: 600; font-size: 13.5px;
}
.banner.show { display: block; }

.pills { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 14px; }
.pill {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 6px 11px; border-radius: 999px; font-size: 13px; font-weight: 600;
  background: var(--chip); color: var(--text);
}
.pill.good { background: var(--good-bg); color: var(--good); }
.pill.warn { background: var(--warn-bg); color: var(--warn); }
.pill.bad { background: var(--bad-bg); color: var(--bad); }
.dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; flex: none; }

.sec {
  margin: 16px 0 6px 8px; font-size: 12px; font-weight: 650;
  text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted);
}
.sec.first { margin-top: 8px; }
.card { background: var(--card); border-radius: 14px; overflow: hidden; }
.row {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 12px 14px; position: relative;
}
.row + .row::before, .nav-row + .nav-row::before {
  content: ""; position: absolute; top: 0; left: 14px; right: 0; height: 0.5px; background: var(--line);
}
.nav-row + .nav-row::before { left: 56px; }
.row.dim .label, .row.dim .sub { opacity: 0.52; }
.row-col { flex: 1; min-width: 0; }
.label { font-size: 15px; font-weight: 550; }
.sub { font-size: 12.5px; color: var(--muted); margin-top: 2px; line-height: 1.35; }

/* iOS Settings Disclosure Rows */
a.nav-row {
  display: flex; align-items: center; gap: 12px;
  padding: 12px 14px; position: relative;
  text-decoration: none; color: inherit; cursor: pointer;
}
a.nav-row:active { background: var(--press); }
.ic-badge {
  width: 30px; height: 30px; border-radius: 7.5px; flex: none;
  display: flex; align-items: center; justify-content: center; color: #FFFFFF;
}
.ic-badge.connect { background: var(--ic-connect); }
.ic-badge.settings { background: var(--ic-settings); }
.ic-badge svg { width: 18px; height: 18px; display: block; }
.chev { width: 16px; height: 16px; color: var(--chev); flex: none; }

/* Tap-to-copy Address Rows */
.copy-row { cursor: pointer; }
.copy-row:active { background: var(--press); }
code.addr {
  display: block; font: 12.5px/1.3 ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--acc); margin-top: 2px; overflow-wrap: anywhere;
  -webkit-user-select: text; user-select: text;
}

button {
  font: inherit; border: 0; cursor: pointer; border-radius: 9px;
  padding: 7px 11px; font-weight: 600; font-size: 13.5px;
  background: var(--soft); color: var(--acc); flex: none;
}
button:active { opacity: 0.72; }
button:disabled { opacity: 0.5; cursor: default; }
button.cp { padding: 6px 10px; font-size: 12.5px; border-radius: 8px; }
button.primary { background: var(--btn); color: #FFFFFF; }
button.danger { background: var(--bad-bg); color: var(--bad); width: 100%; padding: 12px; font-size: 15px; border-radius: 14px; }

.stats-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 0.5px; background: var(--line); }
.stat { background: var(--card); padding: 11px 14px; }
.stat-k { font-size: 12px; color: var(--muted); font-weight: 550; }
.stat-v { font-size: 19px; font-weight: 700; margin-top: 2px; font-variant-numeric: tabular-nums; }

.seg {
  display: grid; grid-template-columns: repeat(3, 1fr); gap: 3px;
  background: var(--bg); padding: 3px; border-radius: 10px; width: 100%;
}
.seg.two { grid-template-columns: repeat(2, 1fr); }
.seg button {
  background: transparent; color: var(--muted); padding: 7px 6px;
  border-radius: 8px; font-size: 13px; font-weight: 600;
}
.seg button.on { background: var(--card); color: var(--text); }

.qr-wrap { display: flex; flex-direction: column; align-items: center; padding: 14px; gap: 10px; }
.qr-box {
  width: 192px; height: 192px; padding: 8px; border-radius: 14px; background: #FFFFFF;
  border: 1px solid var(--line); display: flex; align-items: center; justify-content: center;
}
.qr-box img { width: 100%; height: 100%; display: block; image-rendering: pixelated; }

.switch {
  position: relative; width: 48px; height: 28px; flex: none; display: inline-block;
}
.switch input { opacity: 0; width: 0; height: 0; position: absolute; }
.slider {
  position: absolute; inset: 0; border-radius: 999px; background: var(--track);
  transition: background-color 0.2s;
}
.slider::after {
  content: ""; position: absolute; left: 2px; top: 2px; width: 24px; height: 24px;
  border-radius: 50%; background: #FFFFFF; transition: transform 0.2s;
}
.switch input:checked + .slider { background: var(--good); }
.switch input:checked + .slider::after { transform: translateX(20px); }

.input-row { display: flex; gap: 8px; width: 100%; margin-top: 6px; }
input[type="text"] {
  flex: 1; min-width: 0; font: 13.5px/1.3 ui-monospace, SFMono-Regular, Menlo, monospace;
  padding: 8px 10px; border-radius: 10px; border: 1px solid var(--line);
  background: var(--bg); color: var(--text);
}
.logs {
  padding: 10px 14px; font: 12px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--muted); white-space: pre-wrap; word-break: break-word;
  max-height: 130px; overflow-y: auto; border-top: 0.5px solid var(--line);
  -webkit-user-select: text; user-select: text;
}
.hint { margin: 8px 8px 0; font-size: 12.5px; color: var(--muted); line-height: 1.4; }
.toast {
  position: fixed; left: 50%; bottom: calc(20px + env(safe-area-inset-bottom));
  transform: translateX(-50%) translateY(16px);
  background: #2C2C2E; color: #FFFFFF; padding: 9px 16px; border-radius: 999px;
  font-size: 13.5px; font-weight: 600; opacity: 0; pointer-events: none;
  transition: opacity 0.2s, transform 0.2s; z-index: 30; white-space: nowrap;
}
.toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }
.closed-view { display: none; text-align: center; padding: 64px 20px; }
.closed-view.show { display: block; }
.Stack.hidden { display: none; }
</style>
</head>
<body>
<div class="Stack" id="stack">
  <!-- Root View: Home -->
  <div class="Stack-view" id="view-home" data-route="home">
    <div class="Stack-viewContent" tabindex="-1">
      <div class="page-body">
        <header class="home-head">
          <h1>SOCKS5 Proxy</h1>
          <span class="ver" id="ver">v--</span>
        </header>

        <div class="banner" id="reconn" role="status">Reconnecting to proxy…</div>
        <div class="banner" id="pause-banner" role="status"></div>

        <div class="pills">
          <span class="pill good" id="pill-status"><span class="dot"></span><span id="status-txt">Running</span></span>
          <span class="pill" id="pill-keepalive"><span class="dot"></span><span id="ka-txt">Keepalive…</span></span>
          <span class="pill" id="pill-net"><span id="net-txt">Detecting network…</span></span>
          <span class="pill" id="pill-ts" style="display:none"><span id="ts-txt">Tailscale</span></span>
        </div>

        <div class="sec first">Live Traffic</div>
        <section class="card">
          <div class="stats-grid">
            <div class="stat"><div class="stat-k">Download</div><div class="stat-v" id="st-in">0.00 Mbps</div></div>
            <div class="stat"><div class="stat-k">Upload</div><div class="stat-v" id="st-out">0.00 Mbps</div></div>
            <div class="stat"><div class="stat-k">Active Connections</div><div class="stat-v" id="st-conn">0</div></div>
            <div class="stat"><div class="stat-k">Total Transferred</div><div class="stat-v" id="st-tot">0.00 MB</div></div>
          </div>
          <div class="logs" id="logs" style="display:none"></div>
        </section>

        <div class="sec">Menu</div>
        <section class="card">
          <a class="nav-row" href="#connect" data-drill="connect" id="nav-connect">
            <span class="ic-badge connect" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="19.5" r="1" fill="currentColor"/></svg>
            </span>
            <div class="row-col">
              <div class="label">Connect Devices</div>
              <div class="sub" id="menu-connect-sub">Clash Mi QR, PAC &amp; Proxy</div>
            </div>
            <svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 18l6-6-6-6"/></svg>
          </a>
          <a class="nav-row" href="#settings" data-drill="settings" id="nav-settings">
            <span class="ic-badge settings" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.08a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
            </span>
            <div class="row-col">
              <div class="label">Settings</div>
              <div class="sub" id="menu-settings-sub">Keepalive, Routing, Shortcut &amp; Updates</div>
            </div>
            <svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 18l6-6-6-6"/></svg>
          </a>
        </section>

        <div style="margin-top:16px">
          <button type="button" class="danger" onclick="stopProxy()">Stop Proxy</button>
        </div>
        <p class="hint" id="foot-hint">You can switch apps or lock your phone while Keepalive is active.</p>
      </div>
    </div>
  </div>
</div>

<!-- Detached Submenu Templates (mounted into .Stack on drill-down, preserved across visits) -->
<div hidden>
  <!-- Submenu: Connect Devices -->
  <div class="Stack-view" id="view-connect" data-route="connect">
    <div class="Stack-viewContent" tabindex="-1">
      <div class="nav-bar">
        <div class="nav-bar-inner">
          <button type="button" class="back" aria-label="Back to SOCKS5 Proxy">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 18l-6-6 6-6"/></svg>
            <span>Back</span>
          </button>
          <h2>Connect Devices</h2>
          <span></span>
        </div>
      </div>
      <div class="sub-body">
        <div class="sec first">Clash Mi Setup</div>
        <section class="card">
          <div class="qr-wrap">
            <div class="seg two" role="group" aria-label="Clash Mi QR Mode">
              <button type="button" id="qr-clash" class="on" onclick="setQrMode('clash')">Scan in Clash Mi</button>
              <button type="button" id="qr-page" onclick="setQrMode('page')">1-Click Page (Camera)</button>
            </div>
            <div class="qr-box"><img id="qr-img" alt="Clash Mi QR Code"></div>
            <div class="sub" id="qr-hint" style="text-align:center">In Clash Mi tap + › Scan QR Code to import the YAML profile directly.</div>
          </div>
          <div class="row copy-row" onclick="copyText('clash-yaml')">
            <div class="row-col">
              <div class="label">Clash Mi Profile URL</div>
              <code class="addr" id="clash-yaml">--</code>
            </div>
            <button type="button" class="cp" onclick="event.stopPropagation();copyText('clash-yaml')">Copy</button>
          </div>
          <div class="row copy-row" onclick="copyText('clash-page')">
            <div class="row-col">
              <div class="label">1-Click Setup Page (All OS)</div>
              <code class="addr" id="clash-page">--</code>
            </div>
            <button type="button" class="cp" onclick="event.stopPropagation();copyText('clash-page')">Copy</button>
          </div>
        </section>

        <div class="sec">Manual Proxy &amp; PAC</div>
        <section class="card">
          <div class="row copy-row" onclick="copyText('pac-url')">
            <div class="row-col">
              <div class="label">PAC URL (Recommended)</div>
              <code class="addr" id="pac-url">--</code>
            </div>
            <button type="button" class="cp" onclick="event.stopPropagation();copyText('pac-url')">Copy</button>
          </div>
          <div class="row copy-row" onclick="copyText('socks-addr')">
            <div class="row-col">
              <div class="label">SOCKS5 Proxy</div>
              <code class="addr" id="socks-addr">--</code>
            </div>
            <button type="button" class="cp" onclick="event.stopPropagation();copyText('socks-addr')">Copy</button>
          </div>
          <div class="row copy-row" onclick="copyText('http-addr')">
            <div class="row-col">
              <div class="label">HTTP Proxy (Android / Fallback)</div>
              <code class="addr" id="http-addr">--</code>
            </div>
            <button type="button" class="cp" onclick="event.stopPropagation();copyText('http-addr')">Copy</button>
          </div>
        </section>
        <p class="hint" id="net-hint">Tap any address to copy. Works before or after joining Personal Hotspot.</p>
      </div>
    </div>
  </div>

  <!-- Submenu: Settings -->
  <div class="Stack-view" id="view-settings" data-route="settings">
    <div class="Stack-viewContent" tabindex="-1">
      <div class="nav-bar">
        <div class="nav-bar-inner">
          <button type="button" class="back" aria-label="Back to SOCKS5 Proxy">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 18l-6-6 6-6"/></svg>
            <span>Back</span>
          </button>
          <h2>Settings</h2>
          <span></span>
        </div>
      </div>
      <div class="sub-body">
        <div class="sec first">Power &amp; Keepalive</div>
        <section class="card">
          <div class="row">
            <div class="row-col">
              <div class="label">Background Keepalive</div>
              <div class="sub" id="ka-sub">Silent mixed audio keeps proxy alive in background</div>
            </div>
            <label class="switch" aria-label="Background Keepalive">
              <input type="checkbox" id="opt-ka" onchange="saveSetting({keepalive: this.checked})">
              <span class="slider"></span>
            </label>
          </div>
          <div class="row">
            <div class="row-col">
              <div class="label">Auto-Stop Without Hotspot</div>
              <div class="sub" id="hs-auto-sub">Pause when Hotspot turns off; resume in foreground</div>
            </div>
            <label class="switch" aria-label="Auto-Stop Without Hotspot">
              <input type="checkbox" id="opt-hs-auto" onchange="saveSetting({auto_stop_without_hotspot: this.checked})">
              <span class="slider"></span>
            </label>
          </div>
        </section>

        <div class="sec">Network &amp; Routing</div>
        <section class="card">
          <div class="row" style="flex-direction:column;align-items:stretch">
            <div class="label">Outgoing Routing</div>
            <div class="seg" role="group" aria-label="Outgoing Routing" style="margin-top:6px">
              <button type="button" id="rt-auto" onclick="saveSetting({outgoing_routing:'auto'})">Auto</button>
              <button type="button" id="rt-system" onclick="saveSetting({outgoing_routing:'system'})">System</button>
              <button type="button" id="rt-pinned" onclick="saveSetting({outgoing_routing:'pinned'})">Pinned</button>
            </div>
            <div class="sub" id="rt-sub">Auto pins cellular on shared Wi-Fi; uses iOS routing on Hotspot.</div>
          </div>
          <div class="row" id="row-vpn">
            <div class="row-col">
              <div class="label">Use Phone VPN (Pinned Mode)</div>
              <div class="sub">Route through non-Tailscale VPN when pinned</div>
            </div>
            <label class="switch" aria-label="Use Phone VPN">
              <input type="checkbox" id="opt-vpn" onchange="saveSetting({use_phone_vpn: this.checked})">
              <span class="slider"></span>
            </label>
          </div>
          <div class="row" style="flex-direction:column;align-items:stretch">
            <div class="label">Tailscale Subnet Routes</div>
            <div class="sub">CIDRs sent through proxy (e.g. 192.168.1.0/24)</div>
            <div class="input-row">
              <input type="text" id="opt-routes" placeholder="192.168.1.0/24, 10.0.0.0/24" autocomplete="off" autocapitalize="off" spellcheck="false">
              <button type="button" class="primary" onclick="saveRoutes()">Save</button>
            </div>
          </div>
        </section>

        <div class="sec">Shortcut &amp; Updates</div>
        <section class="card">
          <div class="row">
            <div class="row-col">
              <div class="label" id="sc-label">iOS Shortcut</div>
              <div class="sub" id="sc-sub">1-tap launch &amp; auto Personal Hotspot</div>
            </div>
            <button type="button" id="sc-btn" onclick="openShortcut()">Add</button>
          </div>
          <div class="row">
            <div class="row-col">
              <div class="label">Check for Update</div>
              <div class="sub" id="upd-sub">Check GitHub for a newer version</div>
            </div>
            <button type="button" id="upd-btn" onclick="checkUpdate()">Check</button>
          </div>
        </section>
        <p class="hint" id="settings-foot"></p>
      </div>
    </div>
  </div>
</div>

<div class="closed-view" id="closed">
  <h2>Proxy Stopped</h2>
  <p class="sub">Run <code>socks5</code> in a-Shell to start it again.</p>
</div>

<div class="toast" id="toast" role="status" aria-live="polite"></div>

<script>
const stack = document.getElementById('stack');
const homeView = document.getElementById('view-home');
const subViews = {
  connect: document.getElementById('view-connect'),
  settings: document.getElementById('view-settings'),
};
const staging = subViews.connect.parentElement;

let activeRoute = 'home';
let currentDepth = 0;
let navTarget = null;
let toastTimer = null;
let failCount = 0;
let stopped = false;
let routesDirty = false;
let pendingUpdate = false;
let qrMode = 'clash';
let lastQrPayload = '';
let lastState = null;
let pollTimer = null;
let polling = false;
const returnFocus = new WeakMap();

const elCache = Object.create(null);
function $(id) { return elCache[id] || (elCache[id] = document.getElementById(id)); }
function setText(id, val) { const el = $(id); if (el && el.textContent !== val) el.textContent = val; }
function setClass(id, val) { const el = $(id); if (el && el.className !== val) el.className = val; }
function setChecked(id, val) { const el = $(id); if (el && el.checked !== val) el.checked = val; }
function setDisplay(id, val) { const el = $(id); if (el && el.style.display !== val) el.style.display = val; }

function routeFromHash() {
  const h = (location.hash || '').replace(/^#/, '');
  return h === 'connect' || h === 'settings' ? h : 'home';
}

function activeViewEl() {
  return activeRoute === 'home' ? homeView : subViews[activeRoute];
}

function mountSubView(route) {
  const view = subViews[route];
  if (!view) return null;
  for (const [name, v] of Object.entries(subViews)) {
    if (name !== route && v.parentElement === stack) {
      v.removeAttribute('inert');
      staging.appendChild(v);
    }
  }
  if (view.parentElement !== stack) {
    stack.appendChild(view);
  }
  return view;
}

function onActiveViewChanged(currentView) {
  if (!currentView) return;
  const route = currentView.dataset.route || 'home';
  if (navTarget && route !== navTarget) return;
  if (navTarget === route) navTarget = null;
  const focusWasInStack = stack.contains(document.activeElement);

  activeRoute = route;
  for (const child of [...stack.children]) {
    if (child === currentView) {
      child.removeAttribute('inert');
    } else if (route === 'home' && child !== homeView) {
      child.removeAttribute('inert');
      staging.appendChild(child);
    } else {
      child.setAttribute('inert', '');
    }
  }

  if (route === 'home' && currentDepth > 0) {
    currentDepth = 0;
    history.back();
  } else if (route === 'home' && location.hash) {
    history.replaceState({ depth: 0, route: 'home' }, '', location.pathname + location.search);
  }

  const titles = { home: 'SOCKS5 Proxy', connect: 'Connect Devices', settings: 'Settings' };
  const title = titles[route] || 'SOCKS5 Proxy';
  if (document.title !== title) document.title = title;

  if (lastState) {
    renderRoute(lastState, route);
  }
  schedulePoll();

  const stored = returnFocus.get(currentView);
  if (stored && stored.isConnected && stack.contains(stored)) {
    stored.focus({ preventScroll: true });
    returnFocus.delete(currentView);
  } else if (route !== 'home') {
    const backBtn = currentView.querySelector('.back');
    if (backBtn) backBtn.focus({ preventScroll: true });
  } else if (focusWasInStack && !currentView.contains(document.activeElement)) {
    const content = currentView.querySelector('.Stack-viewContent');
    if (content) content.focus({ preventScroll: true });
  }
}

function drillDown(route, triggerEl) {
  const view = mountSubView(route);
  if (!view) return;
  if (triggerEl) returnFocus.set(homeView, triggerEl);
  if (lastState) renderRoute(lastState, route);
  const content = view.querySelector('.Stack-viewContent');
  if (content) content.scrollTop = 0;

  navTarget = route;
  currentDepth = 1;
  history.pushState({ depth: 1, route }, '', '#' + route);
  activeRoute = route;
  stack.scrollTo({ left: stack.clientWidth, behavior: 'auto' });
  if (!('onscrollsnapchange' in HTMLElement.prototype)) {
    setTimeout(() => {
      if (navTarget === route && Math.round(stack.scrollLeft / Math.max(1, stack.clientWidth)) === 1) {
        onActiveViewChanged(view);
      }
    }, 360);
  }
}

function goBack() {
  if (activeRoute === 'home') return;
  navTarget = 'home';
  if (currentDepth > 0) {
    history.back();
  } else {
    history.replaceState({ depth: 0, route: 'home' }, '', location.pathname + location.search);
    stack.scrollTo({ left: 0, behavior: 'auto' });
    if (!('onscrollsnapchange' in HTMLElement.prototype)) {
      setTimeout(() => {
        if (navTarget === 'home' && Math.round(stack.scrollLeft / Math.max(1, stack.clientWidth)) === 0) {
          onActiveViewChanged(homeView);
        }
      }, 360);
    }
  }
}

stack.addEventListener('touchstart', () => { navTarget = null; }, { passive: true });
stack.addEventListener('pointerdown', () => { navTarget = null; }, { passive: true });

stack.addEventListener('click', (e) => {
  if (e.target.closest('.back')) {
    goBack();
    return;
  }
  const link = e.target.closest('a[data-drill]');
  if (!link || !stack.contains(link)) return;
  if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
  e.preventDefault();
  drillDown(link.dataset.drill, link);
});

window.addEventListener('popstate', (event) => {
  const route = (event.state && event.state.route) || routeFromHash();
  currentDepth = (event.state && typeof event.state.depth === 'number') ? event.state.depth : 0;
  navTarget = route;
  if (route === 'home') {
    if (Math.round(stack.scrollLeft / Math.max(1, stack.clientWidth)) !== 0) {
      stack.scrollTo({ left: 0, behavior: 'auto' });
    } else {
      onActiveViewChanged(homeView);
    }
  } else {
    const view = mountSubView(route);
    if (lastState) renderRoute(lastState, route);
    const toIdx = [...stack.children].indexOf(view);
    const fromIdx = Math.round(stack.scrollLeft / Math.max(1, stack.clientWidth));
    if (toIdx !== fromIdx) {
      stack.scrollTo({ left: toIdx * stack.clientWidth, behavior: 'instant' });
    }
    onActiveViewChanged(view);
  }
});

if ('onscrollsnapchange' in HTMLElement.prototype) {
  stack.addEventListener('scrollsnapchange', (event) => {
    if (event.snapTargetInline) onActiveViewChanged(event.snapTargetInline);
  });
} else {
  const viewObserver = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (entry.intersectionRatio >= 0.98) {
        onActiveViewChanged(entry.target);
      }
    }
  }, { root: stack, threshold: 0.98 });
  new MutationObserver((mutations) => {
    for (const m of mutations) {
      for (const node of m.addedNodes) {
        if (node.classList && node.classList.contains('Stack-view')) viewObserver.observe(node);
      }
      for (const node of m.removedNodes) {
        if (node.classList && node.classList.contains('Stack-view')) viewObserver.unobserve(node);
      }
    }
  }).observe(stack, { childList: true });
  viewObserver.observe(homeView);
}

window.addEventListener('resize', () => {
  const idx = activeRoute === 'home' ? 0 : 1;
  stack.scrollTo({ left: idx * stack.clientWidth, behavior: 'instant' });
});

// Initialize route from URL hash (supports deep link / WKWebView reload)
(function initNav() {
  const initial = routeFromHash();
  if (initial !== 'home') {
    const view = mountSubView(initial);
    currentDepth = 0;
    history.replaceState({ depth: 0, route: initial }, '');
    stack.scrollTo({ left: stack.clientWidth, behavior: 'instant' });
    onActiveViewChanged(view);
  } else {
    history.replaceState({ depth: 0, route: 'home' }, '');
    onActiveViewChanged(homeView);
  }
})();

function setQrMode(mode) {
  qrMode = mode === 'page' ? 'page' : 'clash';
  $('qr-clash').classList.toggle('on', qrMode === 'clash');
  $('qr-page').classList.toggle('on', qrMode === 'page');
  setText('qr-hint', qrMode === 'clash'
    ? 'In Clash Mi tap + › Scan QR Code to import the YAML profile directly.'
    : 'Scan with any camera (or open the URL on desktop) for 1-click Clash Mi install.');
  lastQrPayload = '';
  if (lastState) updateQr(lastState);
}

function updateQr(s) {
  if (activeRoute !== 'connect') return;
  const payload = qrMode === 'clash' ? (s.urls.clash_yaml || '') : (s.urls.clash_page || '');
  if (payload && payload !== lastQrPayload) {
    lastQrPayload = payload;
    $('qr-img').src = 'api/qr?kind=' + qrMode + '&v=' + encodeURIComponent(payload);
  }
}

const routesInput = $('opt-routes');
routesInput.addEventListener('input', () => { routesDirty = true; });

function showToast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 2200);
}

function fmtBytes(b) {
  if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
  return (b / 1048576).toFixed(2) + ' MB';
}

function fmtUptime(sec) {
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  if (h > 0) return h + 'h ' + m + 'm';
  if (m > 0) return m + 'm ' + s + 's';
  return s + 's';
}

async function postAction(payload) {
  const r = await fetch('api/action', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  });
  return r.json();
}

async function copyText(id) {
  const text = $(id).textContent;
  try {
    const res = await postAction({action: 'copy', text});
    if (res.ok) { showToast('Copied to clipboard'); return; }
  } catch (e) {}
  try {
    await navigator.clipboard.writeText(text);
    showToast('Copied to clipboard');
  } catch (e) {
    showToast('Select text to copy');
  }
}

async function saveSetting(patch) {
  try {
    const res = await postAction({action: 'settings', settings: patch});
    if (res.ok) {
      showToast(res.message || 'Saved');
      poll();
    } else {
      showToast(res.message || 'Could not save');
    }
  } catch (e) {
    showToast('Failed to save');
  }
}

async function saveRoutes() {
  const raw = routesInput.value.split(',').map(s => s.trim()).filter(Boolean);
  routesDirty = false;
  await saveSetting({tailnet_routes: raw});
}

async function openShortcut() {
  try {
    const res = await postAction({action: 'open_shortcut'});
    if (res.ok) {
      if (res.opened) {
        showToast('Opening Shortcuts…');
      } else if (res.url) {
        const a = document.createElement('a');
        a.href = res.url;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.click();
      }
    } else {
      showToast(res.message || 'Could not open Shortcut');
    }
  } catch (e) {
    showToast('Could not open Shortcut');
  }
}

async function checkUpdate() {
  const btn = $('upd-btn');
  const sub = $('upd-sub');
  if (pendingUpdate) {
    btn.disabled = true;
    sub.textContent = 'Downloading & installing update…';
    try {
      const res = await postAction({action: 'update'});
      if (res.ok) {
        sub.textContent = res.message || 'Updated! Restart socks5 to use the new version.';
        showToast(res.message || 'Updated');
        pendingUpdate = false;
        btn.textContent = 'Done';
      } else {
        sub.textContent = res.message || 'Update failed';
        btn.disabled = false;
      }
    } catch (e) {
      sub.textContent = 'Update failed';
      btn.disabled = false;
    }
    return;
  }
  btn.disabled = true;
  sub.textContent = 'Checking GitHub…';
  try {
    const res = await postAction({action: 'check_update'});
    if (res.ok && res.newer) {
      sub.textContent = 'Version ' + res.newer + ' is available.';
      btn.textContent = 'Update';
      pendingUpdate = true;
    } else if (res.ok) {
      sub.textContent = res.message || 'Already up to date.';
    } else {
      sub.textContent = res.message || 'Could not check for updates.';
    }
  } catch (e) {
    sub.textContent = 'Could not check for updates.';
  }
  btn.disabled = false;
}

async function stopProxy() {
  try {
    const res = await postAction({action: 'quit'});
    if (!res || !res.ok) {
      showToast((res && res.message) || 'Could not stop proxy — try again');
      return;
    }
  } catch (e) {
    showToast('Could not reach proxy — try again');
    return;
  }
  stopped = true;
  clearTimeout(pollTimer);
  stack.classList.add('hidden');
  $('closed').classList.add('show');
}

function renderHome(s) {
  setText('ver', 'v' + s.version + ' · ' + s.app_name);

  const proxy = s.proxy || {};
  const paused = !!proxy.paused;
  if (paused) {
    setClass('pill-status', 'pill warn');
    setText('status-txt', proxy.waiting_for_foreground
      ? 'Paused · Open ' + s.app_name
      : 'Paused · Waiting for Hotspot');
    let bmsg = proxy.waiting_for_foreground
      ? 'Personal Hotspot is active. Keep ' + s.app_name + ' in the foreground to resume.'
      : 'Proxy and keepalive are paused while Personal Hotspot is off.';
    if (proxy.last_error) bmsg += ' (Resume error: ' + proxy.last_error + ')';
    setText('pause-banner', bmsg);
    $('pause-banner').classList.add('show');
  } else {
    setClass('pill-status', 'pill good');
    setText('status-txt', 'Running · ' + fmtUptime(s.stats.uptime_seconds));
    $('pause-banner').classList.remove('show');
  }

  if (s.keepalive.active) {
    setClass('pill-keepalive', 'pill good');
    setText('ka-txt', 'Keepalive: Active');
  } else if (paused && s.settings.keepalive) {
    setClass('pill-keepalive', 'pill warn');
    setText('ka-txt', 'Keepalive: Paused');
  } else if (s.keepalive.enabled && s.keepalive.starting) {
    setClass('pill-keepalive', 'pill');
    setText('ka-txt', 'Keepalive: Starting…');
  } else if (s.keepalive.enabled) {
    setClass('pill-keepalive', 'pill warn');
    setText('ka-txt', 'Keepalive: Unavailable');
  } else {
    setClass('pill-keepalive', 'pill');
    setText('ka-txt', 'Keepalive: Off');
  }

  if (s.network.kind === 'hotspot') {
    setClass('pill-net', 'pill good');
    setText('net-txt', 'Hotspot · ' + s.network.proxy_host);
  } else if (s.network.kind === 'wifi') {
    setClass('pill-net', 'pill');
    setText('net-txt', 'Wi-Fi · ' + s.network.proxy_host);
  } else {
    setClass('pill-net', 'pill warn');
    setText('net-txt', 'Waiting for Hotspot…');
  }

  if (s.network.tailscale_iface) {
    setDisplay('pill-ts', 'inline-flex');
    if (s.network.outgoing_routing === 'system') {
      setClass('pill-ts', 'pill good');
      setText('ts-txt', 'Tailscale ON');
    } else {
      setClass('pill-ts', 'pill warn');
      setText('ts-txt', 'Tailscale (Pinned)');
    }
  } else {
    setDisplay('pill-ts', 'none');
  }

  setText('st-in', s.stats.in_mbps.toFixed(2) + ' Mbps');
  setText('st-out', s.stats.out_mbps.toFixed(2) + ' Mbps');
  setText('st-conn', String(s.stats.connections));
  setText('st-tot', fmtBytes(s.stats.total_bytes));

  if (s.stats.messages && s.stats.messages.length) {
    setDisplay('logs', 'block');
    setText('logs', (s.stats.errors ? 'Errors: ' + s.stats.errors + '\n' : '') + s.stats.messages.slice(-5).join('\n'));
  } else {
    setDisplay('logs', 'none');
  }

  setText('menu-connect-sub', s.network.proxy_host + ' · Clash Mi QR, PAC & Proxy');
  const rtName = s.settings.outgoing_routing.charAt(0).toUpperCase() + s.settings.outgoing_routing.slice(1);
  const kaLbl = s.settings.keepalive ? 'Keepalive On' : 'Keepalive Off';
  setText('menu-settings-sub', rtName + ' · ' + kaLbl + ' · Shortcut');
}

function renderConnect(s) {
  setText('pac-url', s.urls.pac);
  setText('socks-addr', s.urls.socks);
  setText('http-addr', s.urls.http);
  if (s.urls.clash_page) setText('clash-page', s.urls.clash_page);
  if (s.urls.clash_yaml) setText('clash-yaml', s.urls.clash_yaml);
  updateQr(s);
  let hint = s.network.routing_label + ' · DNS: ' + (s.network.use_system_dns ? 'iOS system' : 'cellular custom');
  if (s.network.recoveries > 0) hint += ' · ' + s.network.recoveries + ' recoveries';
  setText('net-hint', hint);
}

function renderSettings(s) {
  const paused = !!(s.proxy && s.proxy.paused);
  if (s.keepalive.active) {
    setText('ka-sub', 'Silent mixed audio running' + (s.keepalive.restarts ? ' (' + s.keepalive.restarts + ' recoveries)' : ''));
  } else if (paused && s.settings.keepalive) {
    setText('ka-sub', 'Paused while Hotspot is off — resumes in foreground');
  } else if (s.keepalive.enabled && s.keepalive.starting) {
    setText('ka-sub', 'Starting silent mixed audio…');
  } else if (s.keepalive.enabled) {
    setText('ka-sub', s.keepalive.error || 'Only active on iOS (a-Shell / a-Shell mini)');
  } else {
    setText('ka-sub', 'iOS may suspend a-Shell in the background');
  }

  setChecked('opt-ka', !!s.settings.keepalive);
  setChecked('opt-hs-auto', !!s.settings.auto_stop_without_hotspot);
  setChecked('opt-vpn', !!s.settings.use_phone_vpn);
  $('row-vpn').classList.toggle('dim', s.network.outgoing_routing !== 'pinned');

  for (const m of ['auto', 'system', 'pinned']) {
    $('rt-' + m).classList.toggle('on', s.settings.outgoing_routing === m);
  }
  const rtSub = {
    auto: 'Pins cellular on shared Wi-Fi; uses iOS routing on Hotspot (Tailscale works).',
    system: 'iOS routes each connection (Hotspot, Tailscale & VPNs).',
    pinned: 'Binds outgoing traffic to cellular (or non-Tailscale VPN) even on Wi-Fi.'
  };
  setText('rt-sub', rtSub[s.settings.outgoing_routing] || '');
  if (!routesDirty && document.activeElement !== routesInput) {
    const val = (s.settings.tailnet_routes || []).join(', ');
    if (routesInput.value !== val) routesInput.value = val;
  }

  const scApp = s.shortcut_label || s.app_name || 'a-Shell';
  setText('sc-label', 'iOS Shortcut (' + scApp + ')');
  setText('sc-sub', 'Turns on Personal Hotspot and launches proxy');
  setText('settings-foot', 'iOS-SOCKS-Server v' + s.version + ' · ' + s.app_name + ' · ' + s.network.routing_label);
}

function renderRoute(s, route) {
  if (route === 'home') renderHome(s);
  else if (route === 'connect') renderConnect(s);
  else if (route === 'settings') renderSettings(s);
}

function schedulePoll() {
  clearTimeout(pollTimer);
  if (stopped || document.hidden) return;
  const startingKa = !!(lastState && lastState.keepalive && lastState.keepalive.starting);
  const interval = startingKa ? 300 : (activeRoute === 'home' ? 1000 : 3000);
  pollTimer = setTimeout(poll, interval);
}

async function poll() {
  if (stopped || polling || document.hidden) return;
  polling = true;
  clearTimeout(pollTimer);
  try {
    const r = await fetch('api/state', {cache: 'no-store'});
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const data = await r.json();
    if (document.hidden || stopped) return;
    failCount = 0;
    $('reconn').classList.remove('show');
    lastState = data;
    renderRoute(data, activeRoute);
  } catch (e) {
    failCount += 1;
    if (failCount >= 2 && !stopped && !document.hidden) {
      $('reconn').classList.add('show');
    }
  } finally {
    polling = false;
    schedulePoll();
  }
}

function notifyHidden(left) {
  if (stopped) return;
  const url = left ? 'api/hidden?left=1' : 'api/hidden';
  if (!left && window.fetch) {
    fetch(url, {method: 'POST', keepalive: true}).catch(() => {
      try { navigator.sendBeacon(url); } catch (e) {}
    });
    return;
  }
  try { navigator.sendBeacon(url); } catch (e) {}
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    clearTimeout(pollTimer);
    notifyHidden(false);
    return;
  }
  poll();
});
window.addEventListener('pageshow', () => {
  if (!document.hidden) poll();
});
window.addEventListener('pagehide', () => {
  clearTimeout(pollTimer);
  notifyHidden(true);
});

const INIT_STATE = /*__INIT_STATE__*/null;
if (INIT_STATE && typeof INIT_STATE === 'object' && INIT_STATE.network) {
  lastState = INIT_STATE;
  renderRoute(INIT_STATE, activeRoute);
}
poll();
</script>
</body>
</html>
"""

_HTML_HEAD_BYTES, _HTML_TAIL_BYTES = DASHBOARD_HTML.encode("utf-8").split(
    b"/*__INIT_STATE__*/null", 1
)


_COMMON_HEADERS = (
    ("Cache-Control", "no-store"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
)


class WebUI:
    """Loopback dashboard & control server with fast suspension recovery and blank-page reload."""

    def __init__(
        self,
        port: int,
        key: str,
        get_state: Callable[[], dict[str, Any]],
        on_action: Callable[[dict[str, Any]], dict[str, Any]],
        *,
        on_reopen: Callable[[], Any] | None = None,
        on_wake: Callable[[], Any] | None = None,
        foreground_probe: Callable[[], bool | None] | None = None,
        watch_tick: float = 0.25,
        suspend_gap: float = 2.0,
        probe_interval: float = 3.0,
        fg_poll_interval: float = 1.0,
        page_wait: float = 1.8,
        cui_idle: float = 3.0,
    ) -> None:
        self.port = port
        self.key = key
        self.get_state = get_state
        self.on_action = on_action
        self._on_reopen = on_reopen
        self._on_wake = on_wake
        self._foreground_probe = foreground_probe
        self.watch_tick = max(0.02, float(watch_tick))
        self.suspend_gap = max(0.1, float(suspend_gap))
        self.probe_interval = max(0.05, float(probe_interval))
        self.fg_poll_interval = max(self.watch_tick, float(fg_poll_interval))
        self.page_wait = max(0.05, float(page_wait))
        self.cui_idle = max(0.05, float(cui_idle))

        self._server: InterruptibleHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._watch_thread: threading.Thread | None = None
        self._stopped = threading.Event()
        self._guard = threading.Lock()
        self._lock = threading.Lock()
        self._shown_at: float = 0.0
        self._hidden_since: float | None = None
        self._last_ok_at: float = 0.0
        self._ui_open: bool = False
        self._ping_req = (
            "GET /%s/api/ping HTTP/1.0\r\nHost: 127.0.0.1:%d\r\n\r\n"
            % (self.key, self.port)
        ).encode("ascii")

    def mark_ui_opened(self) -> None:
        """Record that the dashboard was explicitly opened in a-Shell's browser."""
        with self._lock:
            self._ui_open = True
            self._hidden_since = None

    def mark_ui_closed(self) -> None:
        """Record that the user returned to the terminal CUI."""
        with self._lock:
            self._ui_open = False
            self._hidden_since = None

    def is_ui_open(self) -> bool:
        with self._lock:
            return self._ui_open

    def _record_ok(self) -> None:
        now = time.monotonic()
        with self._lock:
            self._last_ok_at = now

    def _record_shown(self, *, mark_open: bool) -> None:
        now = time.monotonic()
        with self._lock:
            self._shown_at = now
            self._last_ok_at = now
            self._hidden_since = None
            if mark_open:
                self._ui_open = True

    def _record_hidden(self) -> None:
        now = time.monotonic()
        with self._lock:
            self._last_ok_at = now
            if self._hidden_since is None:
                self._hidden_since = now

    def url(self) -> str:
        return "http://127.0.0.1:%d/%s/" % (self.port, self.key)

    def _render_dashboard_html(self) -> bytes:
        try:
            init_json = (
                json.dumps(self.get_state())
                .replace("<", "\\u003c")
                .replace("\u2028", "\\u2028")
                .replace("\u2029", "\\u2029")
                .encode("utf-8")
            )
        except Exception:
            init_json = b"null"
        return _HTML_HEAD_BYTES + init_json + _HTML_TAIL_BYTES

    def _handle_request(
        self, req: HTTPRequest
    ) -> tuple[int, bytes | str, str, list[tuple[str, str]]]:
        def resp(
            code: int,
            body: bytes | str = b"",
            kind: str = "text/plain; charset=utf-8",
            extra: list[tuple[str, str]] | tuple[tuple[str, str], ...] = (),
        ) -> tuple[int, bytes | str, str, list[tuple[str, str]]]:
            hdrs = list(_COMMON_HEADERS)
            if extra:
                hdrs.extend(extra)
            return code, body, kind, hdrs

        host = req.header("host")
        if host not in ("127.0.0.1:%d" % self.port, "localhost:%d" % self.port):
            return resp(403)
        rest = req.path.lstrip("/")
        key, slash, route = rest.partition("/")
        if key != self.key:
            return resp(404)
        if not slash:
            return resp(301, extra=[("Location", "/%s/" % self.key)])
        route, _, query = ("/" + route).partition("?")

        if req.method in ("GET", "HEAD"):
            if route == "/":
                self.mark_ui_opened()
                self._record_ok()
                return resp(200, self._render_dashboard_html(), "text/html; charset=utf-8")
            if route == "/api/ping":
                return resp(
                    200,
                    json.dumps({"ok": True, "version": VERSION, "pid": os.getpid()}),
                    "application/json",
                )
            if route == "/api/state":
                qs = _parse_query(query)
                if "passive" not in qs:
                    if "hidden" in qs:
                        self._record_hidden()
                    else:
                        self._record_shown(mark_open=True)
                else:
                    self._record_ok()
                return resp(200, json.dumps(self.get_state()), "application/json")
            if route == "/api/qr":
                self._record_ok()
                qs = _parse_query(query)
                kind = (qs.get("kind") or ["clash"])[0]
                urls = self.get_state().get("urls") or {}
                target = urls.get("clash_page") if kind == "page" else urls.get("clash_yaml")
                if not target:
                    return resp(404)
                try:
                    svg = _cached_qr_svg(str(target))
                except ValueError as e:
                    return resp(400, str(e))
                return resp(200, svg, "image/svg+xml; charset=utf-8")
            return resp(404)

        if req.method == "POST":
            if route == "/api/hidden":
                if req.content_length > 1024:
                    return resp(413)
                self._record_hidden()
                return resp(204)
            if route != "/api/action":
                return resp(404)
            raw = req.body if req.content_length else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8"))
            except ValueError:
                return resp(400)
            if not isinstance(payload, dict):
                return resp(400)
            self._record_ok()
            try:
                result = self.on_action(payload)
            except Exception as e:
                result = {"ok": False, "message": str(e)}
            return resp(200, json.dumps(result), "application/json")

        return resp(405)

    def _start_server_locked(self) -> None:
        srv = InterruptibleHTTPServer(
            ("127.0.0.1", self.port),
            self._handle_request,
            timeout=HEAD_WAIT,
            max_body=MAX_BODY_BYTES,
            log_name="webui",
        )

        def _serve() -> None:
            try:
                srv.serve_forever(poll_interval=0.25)
            except OSError as e:
                logger.debug("webui serve loop exited: %s", e)

        t = threading.Thread(target=_serve, daemon=True, name="webui")
        self._server = srv
        self._thread = t
        with self._lock:
            self._last_ok_at = 0.0
        t.start()

    def _stop_server_locked(self) -> None:
        srv = self._server
        self._server = None
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass

    def start(self) -> None:
        self._stopped.clear()
        with self._guard:
            self._stop_server_locked()
            self._start_server_locked()
            if self._watch_thread is None or not self._watch_thread.is_alive():
                wt = threading.Thread(target=self._watch_loop, daemon=True, name="webui-watch")
                self._watch_thread = wt
                wt.start()

    def stop(self) -> None:
        self._stopped.set()
        with self._guard:
            self._stop_server_locked()
            wt = self._watch_thread
            self._watch_thread = None
        if wt is not None and wt is not threading.current_thread():
            wt.join(timeout=2.0)

    def restart(self) -> None:
        with self._guard:
            if self._stopped.is_set():
                return
            self._stop_server_locked()
            self._start_server_locked()

    def _restart_with_retry(self, attempts: int = 12, delay: float = 0.25) -> bool:
        for _ in range(attempts):
            if self._stopped.is_set():
                return False
            try:
                self.restart()
                return True
            except OSError as e:
                logger.debug("webui restart retry: %s", e)
                if self._stopped.wait(delay):
                    return False
        return False

    def _check_foreground(self) -> bool:
        if self._foreground_probe is None:
            return True
        try:
            fg = self._foreground_probe()
        except Exception:
            return False
        return True if fg is None else bool(fg)

    def _notify_wake(self) -> None:
        if self._on_wake is None or self._stopped.is_set():
            return
        try:
            self._on_wake()
        except Exception as e:
            logger.debug("webui wake callback failed: %s", e)

    def _watch_loop(self) -> None:
        """Detect iOS suspension & foreground resumes fast, rebuild reclaimed sockets,
        and reopen a-Shell's internalbrowser if WKWebView went blank white."""
        last_wall = time.time()
        last_loop_mono = time.monotonic()
        last_probe = last_loop_mono
        last_fg_poll = 0.0
        misses = 0
        prev_fg: bool | None = None
        cur_fg = True
        fg_since: float | None = None
        pending_check = False
        check_started: float | None = None
        wake_origin: float | None = None
        last_bg_at: float | None = None

        while not self._stopped.wait(self.watch_tick):
            now_wall = time.time()
            now_mono = time.monotonic()
            suspended = (now_wall - last_wall) > self.suspend_gap
            woke_now = False
            verified_this_tick = False

            if suspended:
                logger.info(
                    "WebUI detected suspension (%.1fs); verifying listener",
                    now_wall - last_wall,
                )
                if not self.answers(timeout=0.5):
                    self._restart_with_retry()
                verified_this_tick = True
                misses = 0
                last_probe = time.monotonic()
                fg_since = None
                woke_now = True
                if self.is_ui_open():
                    pending_check = True
                    check_started = None
                    wake_origin = last_loop_mono

            # Poll iOS foreground state immediately on suspension/init, otherwise every fg_poll_interval.
            # (Do NOT spin at watch_tick while pending_check waits in background.)
            if self._foreground_probe is not None and (
                suspended
                or prev_fg is None
                or (now_mono - last_fg_poll) >= self.fg_poll_interval
            ):
                cur_fg = self._check_foreground()
                last_fg_poll = time.monotonic()
                now_mono = last_fg_poll
                if cur_fg:
                    if prev_fg is False:
                        if not verified_this_tick and not self.answers(timeout=0.5):
                            self._restart_with_retry()
                        misses = 0
                        last_probe = time.monotonic()
                        fg_since = now_mono
                        woke_now = True
                        if self.is_ui_open():
                            pending_check = True
                            check_started = None
                            if wake_origin is None:
                                wake_origin = last_bg_at if last_bg_at is not None else now_mono
                    elif fg_since is None:
                        fg_since = now_mono
                else:
                    fg_since = None
                    check_started = None
                    last_bg_at = now_mono
                prev_fg = cur_fg
            elif self._foreground_probe is None:
                cur_fg = True
                if fg_since is None:
                    fg_since = now_mono

            if woke_now:
                self._notify_wake()

            # Periodic loopback health probe (skipped if real authenticated traffic just succeeded).
            now_mono = time.monotonic()
            if not suspended and (now_mono - last_probe) >= self.probe_interval:
                last_probe = now_mono
                with self._lock:
                    recent_ok = (now_mono - self._last_ok_at) < self.probe_interval
                if recent_ok:
                    misses = 0
                elif self.answers(timeout=1.0):
                    misses = 0
                else:
                    misses += 1
                    if misses >= 2:
                        logger.info("WebUI listener stopped answering (%d); restarting", misses)
                        self._restart_with_retry()
                        misses = 0
                        if self.is_ui_open():
                            pending_check = True
                            check_started = None
                            wake_origin = now_mono

            # If user dismissed internalbrowser back to CUI while a-Shell stayed in foreground,
            # stop expecting the dashboard to stay open across future app switches.
            if cur_fg and not pending_check and fg_since is not None:
                with self._lock:
                    ui_open = self._ui_open
                    hidden_since = self._hidden_since
                if (
                    ui_open
                    and hidden_since is not None
                    and hidden_since >= fg_since
                    and (now_mono - hidden_since) >= self.cui_idle
                ):
                    with self._lock:
                        if self._hidden_since is not None and self._hidden_since >= fg_since:
                            self._ui_open = False
                    logger.info("WebUI hidden in foreground; treating dashboard as closed")

            # After waking from suspension or returning to foreground, if the dashboard
            # does not send a visible request within page_wait, reopen it in internalbrowser.
            if pending_check:
                if not self.is_ui_open() or self._on_reopen is None:
                    pending_check = False
                    check_started = None
                    wake_origin = None
                elif cur_fg:
                    now_mono = time.monotonic()
                    if check_started is None:
                        check_started = now_mono
                    origin = wake_origin if wake_origin is not None else check_started
                    with self._lock:
                        shown_at = self._shown_at
                    if shown_at >= origin:
                        pending_check = False
                        check_started = None
                        wake_origin = None
                    elif (now_mono - check_started) >= self.page_wait:
                        pending_check = False
                        check_started = None
                        wake_origin = None
                        if not self._stopped.is_set():
                            if not self.answers(timeout=0.5):
                                self._restart_with_retry()
                            with self._lock:
                                still_open = self._ui_open
                                shown_now = self._shown_at
                            if not self._stopped.is_set() and still_open and shown_now < origin:
                                cur_fg = self._check_foreground()
                                prev_fg = cur_fg
                                if not cur_fg:
                                    fg_since = None
                                    last_bg_at = time.monotonic()
                                    pending_check = True
                                    wake_origin = last_bg_at
                                else:
                                    logger.info("Dashboard silent after foreground resume; reopening Web UI")
                                    try:
                                        reopened = self._on_reopen()
                                    except Exception as e:
                                        logger.debug("WebUI reopen failed: %s", e)
                                        reopened = False
                                    if reopened is not False:
                                        with self._lock:
                                            self._hidden_since = None

            # Update after checks so a slow probe/restart never looks like an iOS suspension.
            last_wall = time.time()
            last_loop_mono = time.monotonic()

    def answers(self, timeout: float = 1.5) -> bool:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect(("127.0.0.1", self.port))
                s.sendall(self._ping_req)
                return s.recv(16).startswith(b"HTTP/1.0 200")
        except OSError:
            return False
