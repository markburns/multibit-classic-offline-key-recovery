#!/usr/bin/env python3
"""
MultiBit Classic .key password recovery - a friendly, step-by-step helper.

Run it with:   sh run.sh        (run.bat on Windows)

This file is just the entry point. The code is split in two so it's easy to
read and to trust:

    recover_core.py   the trust-critical core - reads your .key, builds the
                      hashcat command, does the one network fetch and the
                      optional decrypt. Read this to satisfy yourself it's safe.
    recover_ui.py     the prompts, menus, colour and flow. Its long wording
                      lives as plain text in messages/.

For your safety this tool:
  - never sends your wallet, key, or password anywhere;
  - does NOT save the recovered password to disk (hashcat runs with
    --potfile-disable and --logfile-disable; it's shown on screen only). It does
    remember which batch found it and roughly where, in the working folder, so
    it can show it again - wipe that folder to remove even that;
  - touches the network exactly twice, both without sending anything of yours:
    the optional fingerprint-checked wordlist download, and the check for
    whether you're still online before showing a secret. That check asks the
    system for a route off this machine (no packet) and, only if there is
    none, tries a bare TCP connect to a few fixed public IPs (1.1.1.1 /
    8.8.8.8 / 9.9.9.9) on port 443;
  - writes its working files into a dedicated folder (tmp/ in its own folder,
    which is the only place it starts from, or RAM on Linux/Tails), created private to your user. hashcat keeps its
    own cache and session files under its profile folder;
  - uses only the Python standard library.

Recover a wallet YOU OWN. Keep the computer offline and work on a COPY of the
.key file.
"""

import sys

OWN_MODULES = ("recover_core", "recover_ui", "aes_cbc", "keyboard_layouts",
               "keyboard_layouts_more")


class OwnModulesOnly:
    """Stands where Python keeps its finder for the tool's folder, and passes on
    a search for one of the tool's own modules and for nothing else."""

    def __init__(self, folder):
        self.finder = self.pythons_own_finder_for(folder)

    @staticmethod
    def pythons_own_finder_for(folder):
        for hook in sys.path_hooks:
            try:
                return hook(folder)
            except ImportError:
                continue
        return None

    def find_spec(self, name, target=None):
        if self.finder is None or name not in OWN_MODULES:
            return None
        return self.finder.find_spec(name, target)

    def invalidate_caches(self):
        if self.finder is not None:
            self.finder.invalidate_caches()


if __name__ == "__main__":
    # What runs has to be the source a person can read. This folder may have
    # come in a download, or on a USB stick from a computer that is not
    # trusted, and Python would run two things from it that no source shows.
    #
    # Cached bytecode: Python runs a module's cache in place of its source
    # whenever the cache carries the source's size and timestamp, and git
    # ignores __pycache__, so a planted one is invisible. With no cache tag
    # Python reads no cache and writes none.
    #
    # Any other file Python can import. The script's folder is on the search
    # path, so json.py there would stand in for the real json, and a name the
    # standard library asks for and this system lacks (subprocess tries msvcrt
    # everywhere) would be taken from it wherever it sits on the path. So the
    # folder answers for the tool's own modules only. This has to happen before
    # anything else is imported.
    sys.implementation.cache_tag = None
    if not (sys.version_info >= (3, 11) and sys.flags.safe_path):
        sys.path_importer_cache[sys.path[0]] = OwnModulesOnly(sys.path[0])

import os                         # noqa: E402 - only after the lines above


def stand_ins(folder):
    """What Python would load from `folder` in place of one of the tool's own
    source files: it prefers a folder of the same name, and then a compiled
    library, to the .py."""
    found = []
    for entry in sorted(os.listdir(folder)):
        if entry.split(".")[0] not in OWN_MODULES:
            continue
        if entry.endswith((".so", ".pyd")) or os.path.isdir(os.path.join(folder, entry)):
            found.append(entry)
    return found


if __name__ == "__main__":
    planted = stand_ins(os.path.dirname(os.path.abspath(__file__)))
    if planted:
        print("This folder holds something Python would run in place of my own code:")
        for entry in planted:
            print("    " + entry)
        print("It is not part of this tool, so I have stopped before running anything.")
        print("Delete it, or download a fresh copy of the tool, and start me again.")
        sys.exit(1)

from recover_core import *        # noqa: E402,F401,F403 - re-export the core API so
#                                   `import recover` (and the tests) still works
from recover_ui import main       # noqa: E402

if __name__ == "__main__":
    main()
