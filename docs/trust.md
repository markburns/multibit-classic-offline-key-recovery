# How to trust this

Part of the [MultiBit `.key` password recovery](../README.md) docs.

You don't have to take "it's safe" on faith. The claims are simple and checkable.
For a source-level review of these claims - findings, what's already hardened,
and the full threat model - see the [Security audit](security-audit.md).

- **Nothing of yours is sent anywhere.** No wallet data, no key, no password, no
  analytics, no "phone home".
- **It touches the network exactly twice, and neither sends anything of yours.**
  One is the wordlist download you choose to allow, checked against a known
  fingerprint (see below). The other is the check for whether you're still
  online before it shows a secret. That check first asks the operating system
  whether it has any route off this machine, which sends nothing at all. Only
  if there is none does it try a bare TCP connection to a few fixed public IPs
  (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) on port 443: no data, not even a DNS
  lookup, just whether a socket opens. It tries more than one so a single
  blocked route can't look like being offline, which is the direction that
  would matter. You can read both in
  `recover_core.py` (`download_file` and `network_reachable`); grep the code and
  you'll find no other network use. You don't have to take that on trust either:
  [`test_trust_boundary.py`](../test_trust_boundary.py) walks the source and
  fails the suite if a network module or call is named outside those two
  functions (called or only mentioned), if an import is added that isn't on
  its allowlist, if a module is renamed on import or has names pulled out of
  it, if code is loaded or built at run time (`eval`, `exec`, `__import__`,
  `getattr`, `sys.modules`), or if any program other than hashcat is launched.
  The file also feeds its own checks the spellings they are meant to catch.
  That test catches an accidental change. A commit written to deceive could
  edit the test too, so it backs up reading the code and does not replace it.
- **It shows every command before running it, and asks you first.**
- **It only writes into its own working folder.** That's `tmp/` under the folder
  you launch it from, or, if you choose it on Linux/Tails, a folder in RAM. The
  folder is created private to your user (mode `0700`). The one thing outside it
  is hashcat's own cache and session files, which hashcat keeps under its cache
  and profile folders. The tool passes `--logfile-disable` so hashcat doesn't
  log the run, and keeps hashcat's restore files in the working folder. With
  hashcat 8 or later it can keep the cache and session files there as well:
  it does when the working folder is in RAM, and on disk when started with
  `--hashcat-files-here`. What lands in hashcat's folders otherwise, and what
  that option costs, is under [Wiping it all](everyday-use.md#wiping-it-all).
- **It checks where that folder sits before using it.** Mode `0700` is a
  request, and a USB stick or SD card formatted FAT or exFAT ignores it; on
  Windows a folder outside your user folder is open to every account. In both
  cases the tool says so at start. It also stops and asks if the folder is
  inside one a sync service copies to its servers, going by the names those
  services use (Dropbox, OneDrive, Google Drive, iCloud Drive including a
  synced Desktop or Documents, and a few more). It cannot see a backup program
  such as Time Machine, so keep the tool's folder out of your backups, or wipe
  it before the next one runs.
- **Standard library only.** Nothing to `pip install`, nothing hidden in
  dependencies.
- **The launchers start Python on its own.** `run.sh` and `run.bat` pass
  `-E -s -S`, so Python ignores the `PYTHON*` variables and loads no installed
  package. A bad package can leave startup code (a `.pth` file, a
  `sitecustomize`) that every Python process on your account runs; started
  through the launcher, this tool never loads it. Starting it as plain
  `python3 recover.py` skips that protection.

## What ends up on disk, and what doesn't

The recovered password is **never written to disk as a password**. hashcat runs
with `--potfile-disable`, so it isn't saved to the pot file; the UI reads it from
hashcat's output and keeps it in memory only.

Four honest caveats:

- **`hash.txt` becomes part of the key once the password is known.** It holds the
  salt and the first 32 bytes of the encrypted file. With the password, those
  bytes decrypt to the first 32 characters of your first private key, about two
  thirds of it. If that key's address has ever sent coins, its public key is on
  the blockchain and the missing third can be computed. A machine that holds
  `hash.txt` and has found the password should stay offline until the coins
  have moved.
- **The chunks you remember are stored in plaintext** in the working folder.
  hashcat reads its word lists and rules as plain text, so they can't be
  encrypted while it runs. They reach hashcat in files, and so does exact text
  you type into a shape, so neither is on hashcat's command line, which every
  account on the computer can read while a batch runs. What you type after
  `--run` is on the tool's own command line for as long as it runs.
- **The tool remembers which batch found the password, and roughly where in that
  batch.** It stores this (in `recover-prefs.json` and `runlog.txt`, in the
  working folder) so it can show the password again without searching from
  scratch. That is not the password itself, but for a plain-wordlist hit it does
  narrow it to a small window of a public list. Treat those files as sensitive.
  Once the password is found the tool checks your paper copy and then offers to
  wipe the folder, which removes this. After that the paper is the only copy.
- **A crash can leave a memory image on disk.** If hashcat or Python crashes, a
  desktop Linux may save what was in its memory, and that can include your
  chunks, the guesses in flight, the password or the key. The tool asks the
  system to keep no such image (it sets the core-file limit to zero, and hashcat
  inherits that). A plain core file and systemd-coredump honour the limit.
  Ubuntu's crash reporter, apport, does not: it still saves a report under
  `/var/crash` for a crashed program that was installed as a package. On Ubuntu,
  stop it for the session before you search: `sudo systemctl stop apport`.

Wipe the working folder when you're done (the tool offers to), or on Linux/Tails
answer the start question to keep everything in RAM, or use amnesic Tails so
nothing is written at all. See [Wiping it all](everyday-use.md#wiping-it-all).

## hashcat is the part you have to check yourself

hashcat is a separate program. It runs with your user's access, so a tampered
copy could read your files or open its own network connections, and nothing in
this tool's Python could stop it. The tool does four things about that:

- It resolves the real binary and refuses one sitting in the working folder.
- The first time it runs hashcat it shows the full path and the file's SHA-256,
  and remembers both. If either differs on a later run it stops and asks whether
  you changed hashcat yourself. An upgrade triggers this too. The fingerprint
  covers the executable only, and it is stored in the working folder, so it
  detects a swap during a recovery; it cannot tell you the first copy was
  genuine.
- It never has hashcat run a command read from a file. Before version 8,
  resuming a stopped batch meant exactly that: hashcat re-ran the command line
  stored in its restore file. The tool resumes only on a hashcat that takes the
  position alone from that file, and on an older one a stopped batch
  [starts over](everyday-use.md#stopping-and-carrying-on).
- It warns and defaults to stopping if you run it as root (on Windows, don't use
  an Administrator prompt; the tool can't detect that one).

Checking that first copy is yours to do. Install hashcat from your system's
package manager (`brew`, `apt`, `dnf`, `pacman`), which verifies what it
downloads, or from <https://hashcat.net/hashcat/>, which publishes a PGP
signature next to each release and the signing key to check it with:

```
gpg --verify hashcat-X.Y.Z.7z.asc hashcat-X.Y.Z.7z
```

Prefer hashcat 8 or later. hashcat's own notes for version 8.0 list fixes that
close security issues in 7.1.2 and everything before it. One is the restore
file above. Another is in how hashcat reads its input: a line that filled the
read buffer exactly wrote a byte past it (CVE-2026-68767). The lists and rules
the tool builds come from what you type, and `rockyou.txt` is
fingerprint-checked, so on an older hashcat the file to think about is a word
list you fetched from somewhere else. Ubuntu packages hashcat 6.2.6 in 24.04
and 7.1.2 in 26.04, and whether it has patched them is for Ubuntu to say.
Homebrew and hashcat.net carry version 8. The tool tells you, the first time it
shows you hashcat, when the one it found is older.

On Windows the tool will not run a hashcat older than 8 at all. Up to 7.1.2,
hashcat for Windows takes the folder it is started in as the place its own
files live, and one of those files is the library it loads for each kind of
hash. The tool starts hashcat in its working folder. An older hashcat would
find none of its files there and fail, or find a set that someone else put
there and load it. This is from hashcat's source and its notes for 8.0, where
it is listed as fixed. It has not been tried on a Windows machine.

For a wallet that matters, do the search on a machine with the cable out and
Wi-Fi off. A hashcat that cannot reach a network cannot send anything.

## Run the commit you read

`main` can change after you or anyone else reviewed it. Note the commit you
checked and run exactly that:

```
git rev-parse HEAD          # the commit you have
git status --short          # prints nothing if no file was altered
```

The [Security audit](security-audit.md) lists the commit each outside review
looked at.

Those two commands check a copy you cloned yourself, on the machine you cloned
it to. They cannot check a folder carried over from a computer you don't
trust, because that folder brings its own `.git` and git answers from it. One
command run there marks a changed file so that `git status` and `git diff`
leave it out. One line in the folder's git settings names a program, and git
runs it the moment you ask for a status. For a carried folder the check is a
fresh download on the clean machine, which is what the tool asks for when it
hands over to one.

`git status` also says nothing about what `.gitignore` leaves out, and Python's
bytecode cache, `__pycache__`, is on that list. Python runs a module's cached
bytecode in place of its source whenever the cache carries the source's size
and timestamp. A cache planted in the folder would run code that neither
command shows and no file you read contains. That matters most when the folder
arrives in a download, or on a USB stick from a computer you don't trust, which
is the case the offline steps exist for. So the tool does three things at start:

- It reads no bytecode cache and writes none. What runs is compiled from the
  `.py` files each time.
- It takes nothing from its own folder but its three modules. A `json.py`
  dropped beside it is never loaded, and neither is a file named after a
  module that Python asks for and this system lacks: `subprocess` looks for
  `msvcrt` on every start, and only Windows has one. This holds however the
  tool is started.
- It stops if the folder holds a folder or a compiled library named after one
  of its own files, because Python prefers both to the `.py`.

The launchers take the same care with the programs they start. `run.bat` tells
Windows not to look in the current folder for a program, which it otherwise
does before anywhere else, and `run.sh` drops any `PATH` entry that leads back
into the tool's folder and ignores `CDPATH`. A `python.exe` or `python3`
dropped beside them is therefore not what runs. Every Python they start,
the one that only reports its version included, gets `-E -s -S`.

None of that helps if a `.py` file itself was changed. In a copy you cloned
yourself the two commands above show that, and `git status --short --ignored`
also lists what the plain command leaves out.

**Read the core.** The code is split so the part you must trust is separate.
[`recover_core.py`](../recover_core.py) holds everything that reads your wallet,
builds the hashcat command, touches the network, or reveals the key. The
functions to read first:

- `extract_hash()` turns your `.key` into the one `hash.txt` line. It only reads
  the file, never writes to it.
- `build_cmd()` is the exact hashcat command a batch runs. Note
  `--potfile-disable` and `--logfile-disable`.
- `download_file()` and `network_reachable()` are the tool's only two network
  calls, described above.
- `decrypt_to_wif()` / `decrypt_best()` are the optional on-screen private-key
  reveal. The AES decryption is done in pure Python
  ([`aes_cbc.py`](../aes_cbc.py)) - there's no `openssl` or any other external
  program involved, the password bytes stay in memory, and nothing is written. A
  result is shown only once it's confirmed to be a valid WIF key by its
  Base58Check checksum, so a wrong password reports a failure rather than
  printing garbage.

[`aes_cbc.py`](../aes_cbc.py) is the one piece of cryptography the tool
implements itself (AES-CBC decryption and OpenSSL's `EVP_BytesToKey` key
derivation), so the reveal needs no external binary and runs the same on a bare
Windows box or a minimal Tails. It's small, decryption-only, and
[`test_aes_cbc.py`](../test_aes_cbc.py) pins it to the published standard
(FIPS-197 and NIST CBC vectors) and, where `openssl` happens to be installed,
cross-checks a full decrypt against it.

[`recover_ui.py`](../recover_ui.py) is the prompts, menus and flow; it calls the
core to do anything sensitive (and writes `hash.txt` from what `extract_hash`
returns). The long on-screen wording lives as plain text in
[`messages/`](../messages/): no code, just what you see. `recover.py` itself is a
short entry point.

**The rockyou download is verified.** The tool fetches it from
[SecLists](https://github.com/danielmiessler/SecLists) (the security industry's
standard wordlist repo) and checks its SHA-256 against the value pinned in
[`CHECKSUMS.txt`](../CHECKSUMS.txt), before unpacking it and again after. If the
file doesn't match byte-for-byte, it's deleted and refused. A `rockyou.txt` you
supply yourself is used as given; only the download is fingerprint-checked. You
can verify a copy the same way:

```
shasum -a 256 rockyou.txt      # Mac
sha256sum rockyou.txt          # Linux
```
Expected: `6dfa76aa0e02303994fd1062d0ac983f0b69ece5474d85a5bba36362e19c1076`

## What this does and doesn't protect against

The tool keeps your secrets off the network and off disk. It can't protect
against everything on the machine itself. Worth knowing:

- **Other software on the computer.** Malware, a keylogger, or a clipboard
  manager can read what's on screen or what you paste (the WIF key). This is why
  the safe path is a clean, offline machine - ideally amnesic Tails.
- **The offline check is a check.** It looks for a route off the machine, then
  tries three public addresses, and reports what it finds. It does not block
  anything, and you can type a phrase to continue online. A route is all it
  can see. A system that keeps its route after the cable is pulled reads as
  online until that connection is switched off, and a link that carries no
  routed traffic (AirDrop, Bluetooth file transfer, a plugged-in phone) reads
  as offline. Pulling the cable and switching Wi-Fi and Bluetooth off is what
  keeps a secret on the machine.
- **Screen history.** Terminal scrollback, a `tmux` buffer, or a screen recorder
  can keep a copy of a secret after it's "wiped" from view. Clearing the screen
  clears the visible part, not always the scrollback. The tool refuses to show a
  password or key when its output is piped or redirected (`| tee`, `> file`),
  and `--reveal` reads the password without echoing it, or stops if the
  terminal can't hide typing. It asks before showing a secret when it can see
  asciinema, BSD `script` or an SSH session. Other recorders (Linux `script`,
  `ttyrec`, a screen-capture app) are invisible to it, so don't use one.
- **Swap and hibernation.** On a machine without full-disk or swap encryption,
  memory holding a secret can reach disk via swap. RAM mode and Tails avoid this.
- **Shell history.** If you drive hashcat yourself with `--run`, the arguments
  (including any chunks you pass) land in your shell history.
- **The wipe is best-effort.** On an SSD or USB stick, overwriting can't
  guarantee the old bytes are gone (wear-levelling). Full-disk encryption or
  amnesic Tails is the real answer.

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

**Against a real hashcat.** A few tests in
[`test_recover_integration.py`](../test_recover_integration.py) crack a forged
wallet with hashcat itself, and skip themselves where hashcat is not installed.
The same workflow installs hashcat and runs them on Linux three times over:
with Ubuntu 24.04's package (hashcat 6), with the current Ubuntu's (hashcat 7),
and with Homebrew's (hashcat 8). The first two cannot resume a stopped batch
and the third can, and the tool [takes a different path](everyday-use.md#stopping-and-carrying-on)
for each. They run on the CPU there, so they say nothing about a GPU driver.
