#!/usr/bin/env python3
"""The `socks5` command launcher installed into ~/Documents/bin/socks5 (a-Shell)
or ~/.local/bin/socks5 (macOS/Linux)."""

import os
import sys


def _resolve_base_and_app() -> tuple[str, str]:
    override = os.environ.get("IOS_SOCKS_HOME")
    if override:
        return override, os.path.join(override, "app")
    here = os.path.dirname(os.path.abspath(__file__))
    parent = os.path.dirname(here)
    # In a-Shell: ~/Documents/bin/socks5 -> ~/Documents/.ios-socks/app
    base = os.path.join(parent, ".ios-socks")
    candidate = os.path.join(base, "app")
    if os.path.isdir(candidate):
        return base, candidate
    home = os.path.expanduser("~")
    docs_base = os.path.join(home, "Documents", ".ios-socks")
    docs_app = os.path.join(docs_base, "app")
    if os.path.isdir(docs_app):
        return docs_base, docs_app
    fallback_base = os.path.join(home, ".ios-socks")
    return fallback_base, os.path.join(fallback_base, "app")


def _try_fast_reopen_ashell(base_dir: str) -> bool:
    """Fast path when `socks5` is re-invoked in a-Shell while already running.

    Avoids importing asyncio/proxy modules (~120 stdlib files) when an active
    instance in this a-Shell process answers immediately on loopback.
    """
    if os.environ.get("TERM_PROGRAM") != "a-Shell":
        return False
    try:
        with open(os.path.join(base_dir, "running"), encoding="utf-8") as f:
            parts = f.read().split()
    except OSError:
        return False
    if len(parts) not in (2, 3) or len(parts[1]) != 32:
        return False
    try:
        port = int(parts[0])
        saved_pid = int(parts[2]) if len(parts) == 3 else None
    except ValueError:
        return False
    if not (1 <= port <= 65535):
        return False
    if saved_pid is not None and saved_pid != os.getpid():
        return False

    import socket

    key = parts[1]
    try:
        req = (
            "GET /%s/api/ping HTTP/1.0\r\nHost: 127.0.0.1:%d\r\n\r\n" % (key, port)
        ).encode("ascii")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            s.connect(("127.0.0.1", port))
            s.sendall(req)
            resp = s.recv(512)
    except (OSError, UnicodeEncodeError):
        return False
    if not resp.startswith(b"HTTP/1.0 200") or b'"ok": true' not in resp:
        return False

    # Mirror ashell.leave_group_folder() before opening internalbrowser
    try:
        if "/Shared/AppGroup/" in os.getcwd():
            docs = os.path.join(os.path.expanduser("~"), "Documents")
            if os.path.isdir(docs):
                os.chdir(docs)
    except OSError:
        pass

    import subprocess

    url = "http://127.0.0.1:%d/%s/" % (port, key)
    print("SOCKS5 proxy is already running.")
    try:
        subprocess.run(["internalbrowser", url], capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass
    return True


base_dir, app_dir = _resolve_base_and_app()
if app_dir not in sys.path:
    sys.path.insert(0, app_dir)

argv = sys.argv[1:]
if len(argv) == 1 and argv[0] in ("-V", "--version"):
    from lib import VERSION  # noqa: E402

    print("iOS-SOCKS-Server %s" % VERSION)
    sys.exit(0)

if not argv and _try_fast_reopen_ashell(base_dir):
    sys.exit(0)

import socks5  # noqa: E402

sys.exit(socks5.main(argv))
