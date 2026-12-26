"""Persistent state and settings storage safe for a-Shell / a-Shell mini.

On iOS a-Shell, `$HOME` is the read-only app container; `~/Documents` is writable
and hidden dotfiles (`~/Documents/.ios-socks`) stay out of the Files app.

IMPORTANT: Never call `shutil.rmtree` or `tempfile.TemporaryDirectory` inside a-Shell:
their `dir_fd` syscalls (`openat`, `unlinkat`, `fdopendir`) can hang a-Shell's process.
`remove_tree()` removes files and directories one by one instead.
"""

import json
import os
import threading
from typing import Any

from . import ashell

DEFAULT_SETTINGS: dict[str, Any] = {
    "outgoing_routing": "auto",        # "auto", "system", "pinned"
    "use_phone_vpn": True,             # In pinned mode, prefer non-Tailscale VPN over cellular
    "use_system_dns": "auto",          # "auto", True, False
    "keepalive": True,                 # Silent audio keepalive in a-Shell / iOS
    "auto_stop_without_hotspot": True,   # Pause proxy & keepalive when Personal Hotspot turns off
    "keep_screen_on": False,           # Prevent screen auto-lock (Pythonista / optional)
    "listen_host": "auto",             # "auto", "0.0.0.0", or explicit IP
    "socks_port": 9876,
    "http_port": 9877,
    "wpad_port": 8088,
    "idle_timeout": 1800,
    "tailnet_dns_suffixes": ["ts.net", "beta.tailscale.net"],
    "plain_hostnames_via_phone": True,
    "tailnet_routes": [],
    "custom_resolvers": [],
}

_lock = threading.Lock()


def home() -> str:
    """Data directory: `$IOS_SOCKS_HOME`, else `~/Documents/.ios-socks` (a-Shell),
    else `~/.ios-socks`."""
    override = os.environ.get("IOS_SOCKS_HOME")
    if override:
        return override
    base = os.path.expanduser("~")
    docs = os.path.join(base, "Documents")
    if ashell.is_ashell() or os.path.isdir(docs):
        return os.path.join(docs, ".ios-socks")
    return os.path.join(base, ".ios-socks")


def path(name: str) -> str:
    return os.path.join(home(), name)


def app_dir() -> str:
    return path("app")


def bin_path() -> str:
    """Installed `socks5` command path."""
    h = home()
    parent = os.path.dirname(h)
    if os.path.basename(parent) == "Documents":
        return os.path.join(parent, "bin", "socks5")
    return os.path.join(os.path.expanduser("~"), ".local", "bin", "socks5")


def remove_tree(target: str) -> None:
    """Delete a directory tree one entry at a time (a-Shell safe, no dir_fd)."""
    if not os.path.lexists(target):
        return
    if not os.path.isdir(target) or os.path.islink(target):
        try:
            os.remove(target)
        except OSError:
            pass
        return
    for root, dirs, files in os.walk(target, topdown=False):
        for name in files:
            try:
                os.remove(os.path.join(root, name))
            except OSError:
                pass
        for name in dirs:
            p = os.path.join(root, name)
            try:
                if os.path.islink(p):
                    os.remove(p)
                else:
                    os.rmdir(p)
            except OSError:
                pass
    try:
        os.rmdir(target)
    except OSError:
        pass


def write_private(target: str, data: str | bytes, *, sync: bool = True) -> None:
    """Atomic write (0600) beside `target`, then replace."""
    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
    tmp = "%s.%s.tmp" % (target, os.urandom(6).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data if isinstance(data, (bytes, bytearray)) else data.encode("utf-8"))
            f.flush()
            if sync:
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass
        os.replace(tmp, target)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def read_text(name: str, default: str = "") -> str:
    try:
        with open(path(name), encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return default


def _valid_port(value: Any) -> bool:
    return type(value) is int and 1 <= value <= 65535


def _valid_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def normalize_settings(saved: Any) -> dict[str, Any]:
    """Return a clean settings dict merged with DEFAULT_SETTINGS."""
    out = {k: list(v) if isinstance(v, list) else v for k, v in DEFAULT_SETTINGS.items()}
    if not isinstance(saved, dict):
        return out

    if saved.get("outgoing_routing") in ("auto", "system", "pinned"):
        out["outgoing_routing"] = saved["outgoing_routing"]
    if type(saved.get("use_phone_vpn")) is bool:
        out["use_phone_vpn"] = saved["use_phone_vpn"]
    usd = saved.get("use_system_dns")
    if usd == "auto" or type(usd) is bool:
        out["use_system_dns"] = usd
    if type(saved.get("keepalive")) is bool:
        out["keepalive"] = saved["keepalive"]
    if type(saved.get("auto_stop_without_hotspot")) is bool:
        out["auto_stop_without_hotspot"] = saved["auto_stop_without_hotspot"]
    if type(saved.get("keep_screen_on")) is bool:
        out["keep_screen_on"] = saved["keep_screen_on"]
    if isinstance(saved.get("listen_host"), str) and saved["listen_host"].strip():
        out["listen_host"] = saved["listen_host"].strip()
    for port_key in ("socks_port", "http_port", "wpad_port"):
        if _valid_port(saved.get(port_key)):
            out[port_key] = saved[port_key]
    if type(saved.get("idle_timeout")) is int and 30 <= saved["idle_timeout"] <= 86400:
        out["idle_timeout"] = saved["idle_timeout"]
    if _valid_str_list(saved.get("tailnet_dns_suffixes")):
        out["tailnet_dns_suffixes"] = [s.strip() for s in saved["tailnet_dns_suffixes"] if s.strip()]
    if type(saved.get("plain_hostnames_via_phone")) is bool:
        out["plain_hostnames_via_phone"] = saved["plain_hostnames_via_phone"]
    if _valid_str_list(saved.get("tailnet_routes")):
        out["tailnet_routes"] = [s.strip() for s in saved["tailnet_routes"] if s.strip()]
    if _valid_str_list(saved.get("custom_resolvers")):
        out["custom_resolvers"] = [s.strip() for s in saved["custom_resolvers"] if s.strip()]
    return out


def load_settings() -> dict[str, Any]:
    with _lock:
        try:
            with open(path("settings.json"), "rb") as f:
                saved = json.load(f)
        except (OSError, ValueError):
            saved = None
    return normalize_settings(saved)


def save_settings(patch: dict[str, Any]) -> dict[str, Any]:
    with _lock:
        try:
            with open(path("settings.json"), "rb") as f:
                saved = json.load(f)
        except (OSError, ValueError):
            saved = {}
        if not isinstance(saved, dict):
            saved = {}
        merged = dict(saved)
        merged.update(patch)
        clean = normalize_settings(merged)
        write_private(path("settings.json"), json.dumps(clean, indent=2))
        return clean


def load_running_info() -> tuple[int, str, int | None] | None:
    """Load `(port, key, pid)` from the `running` file (compatible with legacy 2-field files)."""
    parts = read_text("running").split()
    if len(parts) not in (2, 3) or len(parts[1]) != 32:
        return None
    try:
        port = int(parts[0])
        pid = int(parts[2]) if len(parts) == 3 else None
    except ValueError:
        return None
    if not (1 <= port <= 65535):
        return None
    if pid is not None and pid <= 0:
        pid = None
    return port, parts[1], pid


def load_running() -> tuple[int, str] | None:
    info = load_running_info()
    if info is None:
        return None
    return info[0], info[1]


def save_running(port: int, key: str, pid: int | None = None) -> None:
    try:
        owner_pid = os.getpid() if pid is None else int(pid)
        write_private(path("running"), "%d %s %d" % (port, key, owner_pid), sync=False)
    except OSError:
        pass


def clear_running() -> None:
    try:
        os.remove(path("running"))
    except OSError:
        pass
