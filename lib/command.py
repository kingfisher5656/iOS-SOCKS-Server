#!/usr/bin/env python3
"""The `socks5-gui` command launcher installed into ~/Documents/bin/socks5-gui (a-Shell)
or ~/.local/bin/socks5-gui (macOS/Linux)."""

import os
import sys


def _resolve_app_dir() -> str:
    override = os.environ.get("IOS_SOCKS_HOME")
    if override:
        return os.path.join(override, "app")
    here = os.path.dirname(os.path.abspath(__file__))
    parent = os.path.dirname(here)
    # In a-Shell: ~/Documents/bin/socks5-gui -> ~/Documents/.ios-socks/app
    candidate = os.path.join(parent, ".ios-socks", "app")
    if os.path.isdir(candidate):
        return candidate
    home = os.path.expanduser("~")
    docs = os.path.join(home, "Documents", ".ios-socks", "app")
    if os.path.isdir(docs):
        return docs
    return os.path.join(home, ".ios-socks", "app")


app_dir = _resolve_app_dir()
if app_dir not in sys.path:
    sys.path.insert(0, app_dir)

import socks5  # noqa: E402

sys.exit(socks5.main(sys.argv[1:]))
