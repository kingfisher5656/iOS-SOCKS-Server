"""a-Shell / a-Shell mini environment helpers.

Follows the patterns proven in BariStore for running inside a-Shell and
a-Shell mini (holzschu/a-shell):
- `TERM_PROGRAM == "a-Shell"` identifies both a-Shell and a-Shell mini.
- `APPNAME == "a-Shell-mini"` distinguishes a-Shell mini.
- `internalbrowser URL` opens a-Shell's built-in WKWebView over the terminal.
- `openurl URL` hands a URL to iOS (Safari, Shortcuts, etc.).
- `pbcopy` copies text to the iOS clipboard (WKWebView clipboard API does not work).
- Shortcuts' Execute Command starts in `/Shared/AppGroup/...`; leaving it keeps
  the terminal in `~/Documents`.
"""

import os
import resource
import subprocess
import sys


SHORTCUT_URL_ASHELL = "https://www.icloud.com/shortcuts/416f29bed9e04221a324bd4e56fa2f7f"
SHORTCUT_URL_ASHELL_MINI = "https://www.icloud.com/shortcuts/7f6c0d26b85d4e9c90be1032f12da9d5"


def is_ashell() -> bool:
    """True when running inside a-Shell or a-Shell mini."""
    return os.environ.get("TERM_PROGRAM") == "a-Shell"


def is_ashell_mini() -> bool:
    """True when running inside a-Shell mini."""
    return os.environ.get("APPNAME") == "a-Shell-mini"


def is_pythonista() -> bool:
    """True when running inside Pythonista on iOS."""
    return "Pythonista" in (sys.executable or "")


def app_name() -> str:
    """Human-readable app name as iOS shows it."""
    if is_ashell_mini():
        return "a-Shell mini"
    if is_ashell():
        return "a-Shell"
    if is_pythonista():
        return "Pythonista"
    return "Desktop"


def url_scheme() -> str:
    """The a-Shell URL scheme specific to this app build."""
    return "ashellmini" if is_ashell_mini() else "ashellplus"


def shortcut_url() -> str:
    """iCloud Shortcut URL matching this a-Shell build (original or mini)."""
    return SHORTCUT_URL_ASHELL_MINI if is_ashell_mini() else SHORTCUT_URL_ASHELL


def shortcut_app_label() -> str:
    """Display label for the matched iOS Shortcut target app."""
    return "a-Shell mini" if is_ashell_mini() else "a-Shell"


def leave_group_folder() -> bool:
    """If launched by a Shortcut from a-Shell's App Group directory, chdir to
    ~/Documents so the terminal does not stay stranded there.

    Returns True if we were in the App Group directory (Shortcut launch).
    """
    try:
        if "/Shared/AppGroup/" in os.getcwd():
            docs = os.path.join(os.path.expanduser("~"), "Documents")
            if os.path.isdir(docs):
                os.chdir(docs)
            return True
    except OSError:
        pass
    return False


def _run(args: list[str], timeout: float = 10, data: bytes | None = None) -> int | None:
    """Run an a-Shell built-in command via subprocess; returns exit code or None."""
    if not is_ashell():
        return None
    try:
        res = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
        return res.returncode
    except (OSError, subprocess.SubprocessError):
        return None


def copy(text: str) -> bool:
    """Copy `text` to the clipboard (pbcopy in a-Shell or macOS)."""
    payload = text.encode("utf-8")
    if is_ashell():
        return _run(["pbcopy"], data=payload) == 0
    if sys.platform == "darwin":
        try:
            res = subprocess.run(["pbcopy"], input=payload, capture_output=True, timeout=5)
            return res.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False
    return False


def show_page(url: str) -> bool:
    """Open `url` in a-Shell's built-in WKWebView (`internalbrowser`)."""
    return _run(["internalbrowser", url]) == 0


def show_browser() -> bool:
    """Bring the current window's built-in web view to the front without reloading."""
    return _run(["internalbrowser"]) == 0


def open_url(url: str) -> bool:
    """Ask iOS to open `url` in Safari or another app (`openurl`)."""
    return _run(["openurl", url]) == 0


def raise_nofile_limit(target: int = 4096) -> int | None:
    """Raise RLIMIT_NOFILE soft limit so heavy browser traffic doesn't hit EMFILE.

    On Darwin/iOS, default soft limit is often 256 while hard limit is RLIM_INFINITY,
    and passing RLIM_INFINITY back to setrlimit raises ValueError (EINVAL). Try
    bounded steps downward until one succeeds.
    """
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError):
        return None
    if soft >= target:
        return soft
    candidates = [target, 2048, 1024, 512]
    for limit in candidates:
        if limit <= soft:
            break
        desired = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
        if desired <= soft:
            continue
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (desired, hard))
            return desired
        except (OSError, ValueError):
            continue
    return soft
