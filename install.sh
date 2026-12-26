#!/bin/sh
# One-line installer for iOS-SOCKS-Server in a-Shell and a-Shell mini:
#   curl -fsSL https://raw.githubusercontent.com/kingfisher5656/iOS-SOCKS-Server/socks5-gui-dev/install.sh | sh
#
# Installs the app into ~/Documents/.ios-socks/app and the `socks5` command into
# ~/Documents/bin/socks5 (a-Shell searches ~/Documents/bin on PATH).
# Run the same line again anytime to reinstall or update.
#
# a-Shell compatibility notes (proven by BariStore):
# - a-Shell's `sh` without `-c` is dash and runs inside the terminal's shell.
# - Never call `exit` in a-Shell (it can close the window).
# - Never call `cd` (the terminal would remain in that directory).
# - Never call `python3 -c` (ios_system re-splits arguments).

REPO="${SOCKS5_REPO:-kingfisher5656/iOS-SOCKS-Server}"
BRANCH="${SOCKS5_BRANCH:-socks5-gui-dev}"
TARBALL="${SOCKS5_TARBALL:-https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH}"

if [ -n "$IOS_SOCKS_HOME" ]; then
  BASE="$IOS_SOCKS_HOME"
  BINDIR="${SOCKS5_BIN_DIR:-$BASE/bin}"
elif [ "$TERM_PROGRAM" = "a-Shell" ] || [ -d "$HOME/Documents" ]; then
  BASE="$HOME/Documents/.ios-socks"
  BINDIR="$HOME/Documents/bin"
else
  BASE="$HOME/.ios-socks"
  BINDIR="$HOME/.local/bin"
fi

APP="$BASE/app"
WORK="$BASE/install"
CMD="$BINDIR/socks5"

ok=1
rm -rf "$WORK"
if ! mkdir -p "$WORK" "$BINDIR" 2>/dev/null; then
  echo "Cannot write to $BASE or $BINDIR."
  ok=0
fi

if [ "$ok" = 1 ]; then
  echo "Downloading iOS-SOCKS-Server..."
  curl -fsSL -o "$WORK/archive.tar.gz" "$TARBALL" || {
    echo "Download failed: check your connection and run the install line again."
    ok=0
  }
fi

if [ "$ok" = 1 ]; then
  tar -xzf "$WORK/archive.tar.gz" -C "$WORK" || {
    echo "Archive is damaged: run the install line again."
    ok=0
  }
fi

SRC=""
if [ "$ok" = 1 ]; then
  for d in "$WORK"/*; do
    if [ -f "$d/socks5.py" ] && [ -f "$d/lib/command.py" ] && [ -f "$d/lib/validate.py" ]; then
      SRC="$d"
    fi
  done
  [ -n "$SRC" ] || {
    echo "Downloaded archive does not contain iOS-SOCKS-Server."
    ok=0
  }
fi

if [ "$ok" = 1 ]; then
  python3 "$SRC/lib/validate.py" "$SRC" || {
    echo "Downloaded files failed validation."
    ok=0
  }
fi

if [ "$ok" = 1 ]; then
  if [ ! -d "$APP" ] && [ -d "$APP.old" ]; then
    mv "$APP.old" "$APP" || ok=0
  fi
fi

if [ "$ok" = 1 ]; then
  cp "$SRC/lib/command.py" "$WORK/socks5" && chmod 755 "$WORK/socks5" && rm -rf "$APP.old" || ok=0
  if [ "$ok" = 1 ] && [ -d "$APP" ]; then
    mv "$APP" "$APP.old" || ok=0
  fi
fi

if [ "$ok" = 1 ]; then
  if mv "$SRC" "$APP" && mv "$WORK/socks5" "$CMD.new" &&
     python3 "$CMD.new" --version && mv "$CMD.new" "$CMD"; then
    python3 "$APP/lib/validate.py" --compile "$APP" 2>/dev/null || true
    rm -rf "$APP.old"
  else
    ok=0
    rm -f "$CMD.new"
    echo "Could not install iOS-SOCKS-Server."
    rm -rf "$APP"
    if [ -d "$APP.old" ]; then
      mv "$APP.old" "$APP"
    fi
  fi
fi

rm -rf "$WORK"

if [ "$ok" = 1 ]; then
  printf '\n\033[1;32m✓ iOS-SOCKS-Server installed.\033[0m\n\n'
  printf '\033[1mType \033[7m socks5 \033[27m and press Return\033[0m\n'
  printf '\033[1mto start the proxy.\033[0m\n\n'
  if [ "$TERM_PROGRAM" != "a-Shell" ]; then
    printf 'Installed command: %s\n\n' "$CMD"
  fi
fi
