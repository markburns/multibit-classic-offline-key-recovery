#!/usr/bin/env python3
"""
MultiBit Classic .key password recovery - a friendly, step-by-step helper.

Run it with:   python3 recover.py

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
  - writes its working files into a dedicated folder (tmp/ under where you launch
    it, or RAM on Linux/Tails), created private to your user. hashcat keeps its
    own cache and session files under its profile folder;
  - uses only the Python standard library.

Recover a wallet YOU OWN. Keep the computer offline and work on a COPY of the
.key file.
"""

from recover_core import *        # noqa: F401,F403 - re-export the core API so
#                                   `import recover` (and the tests) still works
from recover_ui import main

if __name__ == "__main__":
    main()
