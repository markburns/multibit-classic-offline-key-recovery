# How to trust this

Part of the [MultiBit `.key` password recovery](../README.md) docs.

You don't have to take "it's safe" on faith. The claims are simple and checkable:

- It works offline. The only time it touches the internet is if *you* choose to
  let it download the public `rockyou` password list, and even then it checks
  that file against a known fingerprint before using it (see below).
- Nothing is sent anywhere: no wallet data, no key, no password, no analytics, no
  "phone home".
- It shows every command before running it, and asks you first.
- It only writes files inside the folder you run it from.
- Standard library only. Nothing to `pip install`, nothing hidden in
  dependencies.

One thing to be clear about: the chunks you remember are stored in **plaintext**
in the `tmp/` working folder (hashcat reads its word lists and rules as plain
text, so they can't be encrypted while it runs). The recovered password is never
written to disk, but the chunks and the hash are. Wipe `tmp/` when you're done
(the tool offers to), or on Linux/Tails answer the start question to keep it all
in memory, or use amnesic Tails so nothing is written at all. See
[Wiping it all](everyday-use.md#wiping-it-all).

**Read the core.** The code is split so the part you must trust is small and
separate. [`recover_core.py`](../recover_core.py) holds everything that touches
your wallet or the network; the four functions to read first:

- `extract_hash()` turns your `.key` into the one `hash.txt` line. It only reads
  the file, never writes to it.
- `build_cmd()` is the exact hashcat command a batch runs. Note
  `--potfile-disable`: hashcat never writes the cracked password to disk. The UI
  reads it from hashcat's output and keeps it in memory only.
- `download_file()` is the one and only network call in the whole tool, used
  solely for the (fingerprint-checked) wordlist.
- `decrypt_to_wif()` is the optional on-screen private-key reveal. It passes the
  password to `openssl` through an environment variable and writes nothing.

The rest of `recover_core.py` is the search logic (mask maths, the shape
compiler). [`recover_ui.py`](../recover_ui.py) is only prompts, menus and colour,
and the long on-screen wording is plain text in [`messages/`](../messages/): no
code, just what you see. `recover.py` itself is a 30-line entry point.

**The rockyou download is verified.** The tool fetches it from
[SecLists](https://github.com/danielmiessler/SecLists) (the security industry's
standard wordlist repo) and checks its SHA-256 against the value pinned in
[`CHECKSUMS.txt`](../CHECKSUMS.txt). If the file doesn't match byte-for-byte, it's
deleted and refused. You can verify the same way yourself:

```
shasum -a 256 rockyou.txt      # Mac
sha256sum rockyou.txt          # Linux
```
Expected: `6dfa76aa0e02303994fd1062d0ac983f0b69ece5474d85a5bba36362e19c1076`

## Running the tests

The test suite is pure standard-library Python, so it runs anywhere Python 3 does:
no wallet, no hashcat, no GPU needed.

**Locally:**

```
python3 -m unittest -v
```

**Linux, in a container** (nothing installed on your machine):

```
docker run --rm -v "$PWD":/app -w /app python:3.12-slim python -m unittest -v
```

**Windows, Linux and macOS, automatically.** [`.github/workflows/tests.yml`](../.github/workflows/tests.yml)
runs the suite on all three operating systems (and on Python 3.9 and 3.12) every
time the repo is pushed, which is how Windows gets tested without needing a
Windows machine to hand.
