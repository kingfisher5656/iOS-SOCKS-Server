"""Self-updater for installed a-Shell / CLI copies of iOS-SOCKS-Server.

Follows BariStore's atomic update design:
- Compares paths resolved with `os.path.realpath()` (on iOS `/var` is a symlink
  to `/private/var`).
- Downloads GitHub's branch tarball into memory, extracts only allowed files
  (`socks5.py`, `lib/`, `dns/`, `README.md`, `install.sh`), compiles and
  validates in memory before swapping.
- Uses `state.remove_tree()` instead of `shutil.rmtree` (which can hang a-Shell).
- Atomically renames `app` -> `app.old` -> `app` with automatic rollback on error.
"""

import io
import os
import re
import shutil
import tarfile
import urllib.error
import urllib.request
from typing import Callable

from . import BRANCH, REPOSITORY, VERSION, state, validate

ALLOWED_TOP_FILES = {"socks5.py", "README.md", "install.sh"}
ALLOWED_TOP_DIRS = {"lib", "dns"}


def version_url(repo: str = REPOSITORY, branch: str = BRANCH) -> str:
    return "https://raw.githubusercontent.com/%s/%s/lib/__init__.py" % (repo, branch)


def tarball_url(repo: str = REPOSITORY, branch: str = BRANCH) -> str:
    override = os.environ.get("SOCKS5_TARBALL")
    if override:
        return override
    return "https://codeload.github.com/%s/tar.gz/refs/heads/%s" % (repo, branch)


def version_key(ver: str) -> tuple[int, int, int, tuple[int, int]] | None:
    m = re.match(r"(\d+)\.(\d+)\.(\d+)(?:-[a-z]+\.?(\d+))?$", ver.strip())
    if not m:
        return None
    major, minor, patch, pre = m.groups()
    return int(major), int(minor), int(patch), (0, int(pre)) if pre else (1, 0)


def parse_version(text: str) -> str | None:
    m = re.search(r'^VERSION\s*=\s*"([^"]+)"', text, re.M)
    return m.group(1) if m else None


def _http_get(url: str, timeout: float = 30.0) -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "iOS-SOCKS-Server/%s" % VERSION,
            "Cache-Control": "no-cache",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise RuntimeError("GitHub returned HTTP %d" % resp.status)
            return resp.read()
    except urllib.error.HTTPError as e:
        raise RuntimeError("GitHub returned HTTP %d" % e.code) from e
    except urllib.error.URLError as e:
        raise RuntimeError("Could not reach GitHub: %s" % e.reason) from e


def published_version(repo: str = REPOSITORY, branch: str = BRANCH) -> str:
    data = _http_get(version_url(repo, branch), timeout=15.0)
    ver = parse_version(data.decode("utf-8", "replace"))
    if not ver or version_key(ver) is None:
        raise RuntimeError("Could not determine remote version from GitHub")
    return ver


def newer_available(repo: str = REPOSITORY, branch: str = BRANCH) -> str | None:
    remote = published_version(repo, branch)
    local_k = version_key(VERSION)
    remote_k = version_key(remote)
    if local_k is None or remote_k is None:
        return remote if remote != VERSION else None
    return remote if remote_k > local_k else None


def unpack_tarball(data: bytes, into: str) -> int:
    """Extract only allowed project files from a GitHub tarball into `into`."""
    os.makedirs(into, exist_ok=True)
    count = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for member in tf.getmembers():
            parts = [p for p in member.name.split("/") if p]
            if len(parts) < 2 or ".." in parts:
                continue
            rel_parts = parts[1:]
            top = rel_parts[0]
            if len(rel_parts) == 1:
                if top not in ALLOWED_TOP_FILES or not member.isfile():
                    continue
            else:
                if top not in ALLOWED_TOP_DIRS or not (member.isfile() or member.isdir()):
                    continue
            target = os.path.join(into, *rel_parts)
            if member.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                continue
            with src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            count += 1
    if not count:
        raise RuntimeError("Downloaded archive does not contain iOS-SOCKS-Server")
    return count


def download_and_replace(
    step: Callable[[str], None] = lambda _: None,
    *,
    force: bool = False,
    repo: str = REPOSITORY,
    branch: str = BRANCH,
) -> str | None:
    """Update the installed copy in `state.app_dir()`.

    Returns the installed version string, or None if already up to date (unless `force=True`).
    """
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    installed = state.app_dir()
    if os.path.realpath(here) != os.path.realpath(installed):
        raise RuntimeError(
            "Running from %s instead of installed app (%s); update this checkout with git pull."
            % (here, installed)
        )

    step("Checking for updates...")
    remote = published_version(repo, branch)
    local_k = version_key(VERSION)
    remote_k = version_key(remote)
    if not force and local_k is not None and remote_k is not None and remote_k <= local_k:
        return None

    step("Downloading iOS-SOCKS-Server %s..." % remote)
    data = _http_get(tarball_url(repo, branch), timeout=120.0)

    step("Verifying download...")
    new_dir = installed + ".new"
    old_dir = installed + ".old"
    state.remove_tree(new_dir)
    try:
        unpack_tarball(data, new_dir)
        validate.check(new_dir)
        with open(os.path.join(new_dir, "lib", "__init__.py"), encoding="utf-8") as f:
            got = parse_version(f.read()) or remote
    except Exception as e:
        state.remove_tree(new_dir)
        raise RuntimeError("Downloaded build failed verification: %s" % e) from e

    cmd_path = state.bin_path()
    staged_cmd = cmd_path + ".new"
    replace_cmd = os.path.isfile(cmd_path)
    state.remove_tree(old_dir)
    try:
        if replace_cmd:
            shutil.copyfile(os.path.join(new_dir, "lib", "command.py"), staged_cmd)
            os.chmod(staged_cmd, 0o755)
        os.rename(installed, old_dir)
        try:
            os.rename(new_dir, installed)
            if replace_cmd:
                os.replace(staged_cmd, cmd_path)
        except OSError:
            if os.path.exists(installed):
                os.rename(installed, new_dir)
            os.rename(old_dir, installed)
            raise
    except OSError as e:
        state.remove_tree(new_dir)
        if replace_cmd:
            try:
                os.remove(staged_cmd)
            except OSError:
                pass
        raise RuntimeError("Could not put new build in place: %s" % e) from e

    validate.precompile(installed)
    state.remove_tree(old_dir)
    return got
