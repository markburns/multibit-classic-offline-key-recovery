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
    --potfile-disable; it's shown on screen only);
  - works offline, bar the one optional, fingerprint-checked wordlist download;
  - writes files only inside the folder you run it from;
  - uses only the Python standard library.

Recover a wallet YOU OWN. Keep the computer offline and work on a COPY of the
.key file.
"""

from recover_core import *        # noqa: F401,F403 - re-export the core API so
#                                   `import recover` (and the tests) still works
from recover_ui import main

if __name__ == "__main__":
    main()
