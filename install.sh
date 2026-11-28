#!/usr/bin/env sh
# SYNTRIX installer: builds from this checkout and installs for the current user.
#
#   ./install.sh               build (--release --locked) and install to ~/.local/bin
#   ./install.sh --prefix DIR  install to DIR/bin instead
#   ./install.sh --no-build    install an existing target/release/syntrix
#   ./install.sh --uninstall   remove the installed binary (keeps audit log/data)
#
# Never run as root; SYNTRIX is designed to run unprivileged.
set -eu

PREFIX="${HOME}/.local"
BUILD=1
UNINSTALL=0

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) [ $# -ge 2 ] || { echo "--prefix needs a directory" >&2; exit 2; }
                  PREFIX="$2"; shift ;;
        --no-build) BUILD=0 ;;
        --uninstall) UNINSTALL=1 ;;
        -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
    esac
    shift
done

if [ "$(id -u)" -eq 0 ]; then
    echo "Refusing to run as root. Install as a normal user." >&2
    exit 1
fi

BIN_DIR="${PREFIX}/bin"
TARGET="${BIN_DIR}/syntrix"
DATA_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/syntrix"

if [ "$UNINSTALL" -eq 1 ]; then
    if [ -e "$TARGET" ]; then
        rm -f "$TARGET"
        echo "Removed $TARGET"
    else
        echo "No binary at $TARGET"
    fi
    echo "Audit log and data kept in $DATA_DIR (remove manually: rm -rf \"$DATA_DIR\")."
    exit 0
fi

cd "$(dirname "$0")"

if [ "$BUILD" -eq 1 ]; then
    command -v cargo >/dev/null 2>&1 || {
        echo "cargo not found; install Rust from https://rustup.rs/" >&2; exit 1; }
    cargo build --release --locked
fi

SRC="target/release/syntrix"
[ -x "$SRC" ] || { echo "$SRC missing; run without --no-build" >&2; exit 1; }

mkdir -p "$BIN_DIR"
install -m 0755 "$SRC" "$TARGET"
echo "Installed $("$TARGET" version) to $TARGET"

case ":${PATH}:" in
    *":${BIN_DIR}:"*) echo "$BIN_DIR is already on PATH. Run: syntrix --help" ;;
    *)
        echo
        echo "$BIN_DIR is not on your PATH. Add it with:"
        echo "  echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> ~/.profile && . ~/.profile"
        echo "(use ~/.bashrc or ~/.zshrc if your shell does not read ~/.profile)"
        ;;
esac
