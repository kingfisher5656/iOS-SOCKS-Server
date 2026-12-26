"""Verify that a downloaded iOS-SOCKS-Server tree is complete and compiles.

Invoked both by `install.sh` (`python3 "$SRC/lib/validate.py"`) and by
`lib/updater.py` before atomically replacing an installed build. Compiles every
Python file in memory (no `.pyc` written, no `shutil.rmtree` or temp dirs).
"""

import os
import sys

REQUIRED_FILES = (
    "socks5.py",
    os.path.join("lib", "__init__.py"),
    os.path.join("lib", "ashell.py"),
    os.path.join("lib", "awake.py"),
    os.path.join("lib", "clashmi.py"),
    os.path.join("lib", "command.py"),
    os.path.join("lib", "http_proxy_server.py"),
    os.path.join("lib", "ifaddrs.py"),
    os.path.join("lib", "netinfo.py"),
    os.path.join("lib", "proxy_server.py"),
    os.path.join("lib", "qr.py"),
    os.path.join("lib", "socks5_server.py"),
    os.path.join("lib", "state.py"),
    os.path.join("lib", "status.py"),
    os.path.join("lib", "updater.py"),
    os.path.join("lib", "validate.py"),
    os.path.join("lib", "webui.py"),
)


def _python_targets(root: str) -> list[str]:
    targets = [os.path.join(root, "socks5.py")]
    lib_dir = os.path.join(root, "lib")
    for dirpath, _, filenames in os.walk(lib_dir):
        for name in sorted(filenames):
            if name.endswith(".py"):
                targets.append(os.path.join(dirpath, name))
    return targets


def check(root: str) -> None:
    """Raise RuntimeError / SyntaxError if `root` is incomplete or invalid."""
    if not os.path.isdir(root):
        raise RuntimeError("not a directory: %s" % root)
    for rel in REQUIRED_FILES:
        full = os.path.join(root, rel)
        if not os.path.isfile(full):
            raise RuntimeError("missing required file: %s" % rel)
    if not os.path.isfile(os.path.join(root, "dns", "asyncresolver.py")):
        raise RuntimeError("missing bundled dns package")

    # Compile socks5.py and all lib/*.py in memory.
    for file_path in _python_targets(root):
        with open(file_path, "rb") as f:
            source = f.read()
        compile(source, file_path, "exec", dont_inherit=True)


def precompile(root: str) -> None:
    """Best-effort `.pyc` precompilation so first launch after install/update is instant."""
    import py_compile

    for file_path in _python_targets(root):
        try:
            py_compile.compile(file_path, doraise=True)
        except Exception:
            pass


if __name__ == "__main__":
    compile_pyc = False
    args = sys.argv[1:]
    if args and args[0] == "--compile":
        compile_pyc = True
        args = args[1:]
    root_dir = args[0] if args else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        if compile_pyc:
            precompile(root_dir)
        else:
            check(root_dir)
    except Exception as e:
        print("Validation failed: %s" % e, file=sys.stderr)
        sys.exit(1)
