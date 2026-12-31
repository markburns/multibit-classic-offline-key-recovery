#!/bin/sh
# Starts the recovery helper. Finds Python 3 for you; if it isn't installed,
# it tells you the one command to get it (instead of a confusing error).
#
# Run it from this folder with:   sh run.sh

# With CDPATH set, cd looks for a relative folder in the places it lists before
# the current one, and would land in another folder of the same name.
unset CDPATH

case "$0" in
    */*) DIR=${0%/*} ;;
    *) DIR=. ;;
esac
cd "${DIR:-/}" || exit 1
DIR=$(pwd -P)

# This folder may have come from a download or a USB stick, and it is now the
# current one. A PATH entry that leads back into it (".", an empty or relative
# entry, or the folder by name) would let a python3 dropped in here run in
# place of the real one. Such entries are dropped before anything is looked up
# by name: every command down to "export PATH" is one the shell finds without
# searching PATH.
elsewhere=""
old_ifs=$IFS
IFS=:
set -f
for entry in $PATH; do
    case "$entry" in /*) ;; *) continue ;; esac
    real=$(cd "$entry" 2>/dev/null && pwd -P) || continue
    case "$real" in "$DIR") continue ;; esac
    elsewhere="${elsewhere:+$elsewhere:}$entry"
done
set +f
IFS=$old_ifs
PATH=${elsewhere:-/usr/bin:/bin}
export PATH

# -E -s -S on every Python started here, the version check included: no
# PYTHON* variables and no installed package. A bad package leaves startup code
# (a .pth file, a sitecustomize) that every Python process runs, and here it
# would run inside this folder a moment before the tool does.
PY=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -E -s -S -c 'import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)' 2>/dev/null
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

exec "$PY" -E -s -S recover.py "$@"
