#!/bin/sh
# Starts the recovery helper. Finds Python 3 for you; if it isn't installed,
# it tells you the one command to get it (instead of a confusing error).
#
# Run it from this folder with:   sh run.sh

DIR=$(cd "$(dirname "$0")" && pwd)
cd "$DIR" || exit 1

PY=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)' 2>/dev/null
    then
        PY="$candidate"
        break
    fi
done

if [ -z "$PY" ]; then
    echo
    echo "This helper needs Python 3, which isn't installed on this computer yet."
    echo
    if [ "$(uname)" = "Darwin" ]; then
        echo "To install it on a Mac, run ONE of these:"
        echo "    brew install python        (if you have Homebrew)"
        echo "    xcode-select --install      (Apple's own installer)"
    else
        echo "To install it on Linux, run the one for your system:"
        echo "    sudo apt install python3    (Debian / Ubuntu / Mint)"
        echo "    sudo dnf install python3    (Fedora)"
        echo "    sudo pacman -S python       (Arch)"
    fi
    echo
    echo "Then run   sh run.sh   again."
    exit 1
fi

# -E -s -S: start Python without the PYTHON* variables and without any
# installed package. A bad package leaves startup code (a .pth file, a
# sitecustomize) that every Python process runs; this one never loads it.
exec "$PY" -E -s -S recover.py "$@"
