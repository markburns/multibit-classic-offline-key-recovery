# Security audit

Part of the [MultiBit `.key` password recovery](../README.md) docs.

This is a source-level security review of the recovery tool, focused on the two
things that matter for a wallet: **can a key or password escape this machine**,
and **how much does running the tool expose you to malware**. It complements
[How to trust this](trust.md), which is the plain-English version of the same
claims. Here the claims are checked against the code, line by line, and the
residual risks are named.

- **Date:** 2026-12-30
- **Scope:** every file in this repository — `recover.py`, `recover_core.py`,
  `recover_ui.py`, `aes_cbc.py`, the `run.sh`/`run.bat` launchers, the message
  and rule assets, `CHECKSUMS.txt`, the test suite, and the CI workflow.
- **Method:** full manual read of the Python, plus targeted greps for dangerous
  patterns (`eval`, `exec`, `pickle`, `os.system`, `shell=True`, network calls,
  temp-file handling), and a review of the automated trust-boundary test that
  guards the network surface.
- **Out of scope for code changes** (but covered in the threat model below):
  hashcat itself, the wordlist's upstream host, the terminal/OS, and Electrum.
  The tool runs these or hands off to them; it cannot change them.

## Verdict

**The tool is strongly hardened for its threat model, and no code path writes,
logs, or transmits a password or private key.** The network surface is two
functions wide, both verified, and an automated test fails the build if that
ever grows. The audit found no key-leak defect. It did find three low-severity,
defense-in-depth improvements, all now applied.

## Findings

| # | Finding | Severity | Location | Status |
|---|---------|----------|----------|--------|
| 1 | `download_file` followed redirects without checking the scheme, so a future URL edit or an upstream redirect could reach `http://`/`file://`/`ftp://`. Content was already SHA-256-pinned, so this could not substitute wallet-affecting data; the risk was a plaintext downgrade or local-file read. | Low (defense-in-depth) | `recover_core.download_file` | **Fixed** — HTTPS now required for the URL and for the post-redirect final URL, before any byte is written. |
| 2 | A recovered password unwrapped from hashcat's `$HEX[...]` form could contain raw control bytes; printing it emitted terminal escape sequences the terminal would act on. | Low (defense-in-depth) | `recover_ui._print_password`, `_print_wif` | **Fixed** — secrets render through `_safe_secret`: printable text is shown as-is, any control byte is shown as a visible `\xNN` with a note. |
| 3 | A `hashcat` path **typed by the user** was accepted even if it resolved inside the working folder, bypassing the PATH-hijack guard that already protects the automatic lookup. | Low (defense-in-depth) | `recover_ui.find_hashcat` | **Fixed** — a typed path inside the working folder is now refused, same as `resolve_tool`. |

Each fix ships with a unit test (`test_recover_core.DownloadCapTests`,
`test_recover_ui.SafeSecretTests`, `test_recover_ui.FindHashcatGuardTests`).

## What the review confirmed is already correct

These are the load-bearing safety properties. Each was read in the code and is
pinned by a test.

- **The network surface is exactly two functions.** `network_reachable()` opens a
  bare TCP socket to a few fixed public IPs (no DNS, no payload) to decide online
  vs. offline; `download_file()` fetches only the rockyou wordlist.
  `test_trust_boundary.py` parses all four modules with the `ast` module and
  fails if a network call (`create_connection`, `urlopen`, …) appears in any
  other function, or if a network module is imported outside the core.
- **Downloaded bytes are pinned.** The rockyou `.tar.gz` is SHA-256-checked
  *before* it is unpacked and the extracted `.txt` is checked again after, both
  against values in `CHECKSUMS.txt`. A mismatch deletes the file and refuses it.
- **The archive cannot escape its folder.** `_safe_extract` pulls one member by
  basename and writes its bytes itself, so a symlink, device node, or
  `../`-traversal member in a tar is never honoured, on any Python version.
- **Secrets never reach disk or the network.** hashcat runs with
  `--potfile-disable` and `--logfile-disable`; the cracked line is filtered out
  of the detail log and kept only in memory. The reveal (`decrypt_to_wif` /
  `decrypt_best`) does pure-Python AES with no external process and writes
  nothing. A result is shown only once `confirmed_wif` validates its Base58Check
  checksum, so a wrong password reports failure rather than printing garbage.
- **The working folder is private and contained.** It is created mode `0700`
  under a `0077` umask; an existing path that is a symlink or owned by another
  user is refused (`_own_private_dir`). `wipe_workdir`/`unsafe_wipe_target`
  refuse to shred the repo, home, or a filesystem root, and `secure_delete` only
  unlinks a symlink rather than overwriting through it.
- **A planted binary will not be run.** `resolve_tool` refuses a `hashcat` that
  resolves inside the working folder — the classic cwd-on-PATH hijack, which
  mainly bites on Windows — and (finding 3) a hand-typed path is now held to the
  same rule.
- **Before any secret shows,** `confirm_offline` re-checks the network (trying
  several IPs so a single blocked route cannot masquerade as "offline", the
  dangerous direction) and `camera_warning` gates on the surroundings; the screen
  is wiped afterward.
- **Code hygiene.** No `eval`, `exec`, `pickle`, `os.system` (bar a constant
  `cls` on Windows), or `shell=True`; every `subprocess` call passes an argument
  list, so there is no shell to inject into. The tool is Python standard library
  only — nothing to `pip install`. The CI workflow pins its actions by commit
  SHA and grants the token `contents: read` only.

## Threat model: the parts this code cannot change

The tool keeps your secrets off the network and off disk. The remaining risk
lives outside it. None of this is a defect in the tool; it is the environment the
tool runs in, and it is why the docs push so hard toward a clean, offline
machine.

| Surface | What it can see / do | What the tool does about it |
|---------|----------------------|------------------------------|
| **Other software on the machine** (malware, keylogger, clipboard manager) | Read the screen, the clipboard (the WIF you paste), or the tool's memory. This is the largest residual risk. | Cannot prevent it. Steers you to a clean, offline, ideally amnesic Tails machine; keeps secrets out of files so there is less to steal at rest. |
| **hashcat** | Runs on your hardware with your privileges; sees the hash and every guess. | Install it yourself from the official source. The tool resolves the real binary and refuses one planted beside the wallet, runs it with no shell, and disables its pot/log files. |
| **The wordlist's host** (SecLists on GitHub) | Could serve different bytes. | Irrelevant to trust: the download is SHA-256-pinned both before and after unpacking, and now HTTPS-only. A changed upstream fails the check rather than running. (The URL tracks SecLists `master`, not a pinned commit — that is an *availability* trade-off, not a content one, since the pin is the trust anchor.) |
| **Terminal scrollback / `tmux` buffer / screen recorder** | Keep a copy of a secret after it is "wiped" from view. | Clears the visible screen; cannot clear scrollback it does not own. Use a terminal set to little or no scrollback, and no recorder. |
| **Swap / hibernation** | On a machine without full-disk/swap encryption, memory holding a secret can reach disk. | Offers a RAM-backed working folder on Linux/Tails. Full-disk encryption or amnesic Tails is the real answer. |
| **Shell history** | If you drive hashcat yourself (`--run`), your arguments — including any chunks — land in history. | Documented; the guided flow keeps chunks in the working folder instead. |
| **The wipe itself** | On an SSD or USB stick, overwriting cannot guarantee the old bytes are gone (wear-levelling). | Best-effort overwrite-then-unlink; the honest fix is full-disk encryption or amnesic Tails, which the docs recommend. |

## How to re-verify this yourself

You do not have to take this report on trust. From the repo root:

```sh
# 1. The network surface is still exactly two functions, nothing is third-party:
python3 -m unittest test_trust_boundary -v

# 2. The whole suite, including the hardening tests:
python3 -m unittest -v

# 3. No dangerous constructs crept in:
grep -rn -E "eval\(|exec\(|pickle|os\.system|shell=True" --include=*.py .
grep -rn -E "urlopen|create_connection|socket\." --include=*.py recover_core.py

# 4. The wordlist pin matches a copy you already trust:
shasum -a 256 rockyou.txt      # Mac
sha256sum rockyou.txt          # Linux
#   compare against CHECKSUMS.txt
```

The functions worth reading first are listed at the top of
[`recover_core.py`](../recover_core.py): `extract_hash`, `build_cmd`,
`download_file`, `network_reachable`, and `decrypt_to_wif`.
