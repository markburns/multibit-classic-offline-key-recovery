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

This review was written by the maintainer. Two outside reviews followed on the
same day; neither found a path that sends a key, password or wallet file
anywhere, and both raised hardening points, listed under
[Outside reviews](#outside-reviews) with what was done about each.

A [fourth review](#fourth-review) tested the tool against a real hashcat. It
found three ways `--run` could still put the password in a file, and a stored
batch that reached hashcat unchecked. Those are fixed. It also lists what is
still open, including that the working folder can reproduce the password until
it is wiped.

A [fifth review](#fifth-review) went further into hashcat's own behaviour. It
found that a chunk starting with a dash could make hashcat save the password to
a file, that hashcat 8 options the guard did not know could put it in the log,
and that `hash.txt` gives away most of the first private key once the password
is known. The first two are fixed and the third is now stated. One finding is
left for the author to decide: Electrum's sweep needs a server, so the "sign
offline" step as written cannot be followed.

## Findings

| # | Finding | Severity | Location | Status |
|---|---------|----------|----------|--------|
| 1 | `download_file` followed redirects without checking the scheme, so a future URL edit or an upstream redirect could reach `http://`/`file://`/`ftp://`. Content was already SHA-256-pinned, so this could not substitute wallet-affecting data; the risk was a plaintext downgrade or local-file read. | Low (defense-in-depth) | `recover_core.download_file` | **Fixed**, then tightened after outside review (finding 4) — the download goes through an opener that can only speak HTTPS and checks each redirect target before requesting it. |
| 2 | A recovered password unwrapped from hashcat's `$HEX[...]` form could contain raw control bytes; printing it emitted terminal escape sequences the terminal would act on. | Low (defense-in-depth) | `recover_ui._print_password`, `_print_wif` | **Fixed** — secrets render through `_safe_secret`: printable text is shown as-is, any control byte is shown as a visible `\xNN` with a note. |
| 3 | A `hashcat` path **typed by the user** was accepted even if it resolved inside the working folder, bypassing the PATH-hijack guard that already protects the automatic lookup. | Low (defense-in-depth) | `recover_ui.find_hashcat` | **Fixed** — a typed path inside the working folder is now refused, same as `resolve_tool`. |

Each fix ships with a unit test (`test_recover_core.DownloadCapTests`,
`test_recover_ui.SafeSecretTests`, `test_recover_ui.FindHashcatGuardTests`).

## Outside reviews

Two AI-assisted reviews were run against `main` at commit `f747a2f` on
2026-12-30. The first read the source. The second could not open the repository
and worked from these docs and the demo recordings, so its points are about
claims it could not confirm. Neither is a paid, independent human audit, and
none has been done.

A third automated review (GitHub Copilot) rated the `--run` pass-through as
medium severity. That is finding 8 below.

| #  | Raised                                                                                                                                             | Status                                                                                                                                                                                                                                                             |
|----|----------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 4  | `download_file` checked the scheme only after `urlopen` returned, so a redirect to `http://` was already requested by then.                         | **Fixed.** `_https_only_opener` holds the HTTPS handler alone (no `http`, `ftp` or `file`), and `_HttpsOnlyRedirects` rejects a non-HTTPS target before it is requested.                                                                                             |
| 5  | `urllib` routes through `*_proxy` environment variables by default.                                                                                | **Fixed.** The opener has no proxy handler. Behind a mandatory proxy the download now fails; supply `rockyou.txt` yourself.                                                                                                                                         |
| 6  | `--reveal` read the password with `input()`, which echoes it.                                                                                      | **Fixed.** `ask_secret` reads it through `getpass`.                                                                                                                                                                                                                |
| 7  | The WIF and password go to standard output, so `tee`, a redirect or a logging wrapper would save them.                                             | **Fixed for pipes and redirects.** `camera_warning`, which every reveal passes through, refuses when standard output is not a terminal. A recorder (`script`), scrollback or a remote session cannot be detected; see the threat model.                              |
| 8  | `--run` passes arguments straight to hashcat, and `--outfile` would write the password to disk.                                                    | **Fixed.** `unsafe_hashcat_args` refuses `-o`/`--outfile`, `--loopback`, `--debug-mode`, `--debug-file`, `--potfile-path`, and `-z`/`--brain-*` (which send candidate hashes to a server), including getopt prefixes such as `--outf` and clusters such as `-Oo`. Findings 16 to 18 widened it. |
| 9  | The hashcat binary is not verified: no signature, checksum or provenance check.                                                                    | **Partly addressed.** The tool shows the binary's path and SHA-256 on first use and stops if either changes later. It ships no list of known-good hashes, since package-manager builds differ per platform and version. Verifying the install stays with you; [How to trust this](trust.md#hashcat-is-the-part-you-have-to-check-yourself) says how. |
| 10 | hashcat runs with the launching user's privileges.                                                                                                 | **Mitigated.** Running as root now warns and defaults to stopping. The exposure for an ordinary user is unchanged and is covered in the threat model.                                                                                                              |
| 11 | The offline check is a probe, and the person can continue online.                                                                                  | **By design, documented more plainly.** The typed override stays, because the probe can be wrong in both directions. The docs now say that disconnecting is the boundary.                                                                                           |
| 12 | `test_trust_boundary.py` only looked for a few named calls and could be sidestepped with `importlib`, `getattr`, or a shell-out to `curl`.          | **Widened.** It now enforces an import allowlist per module, module-level imports only, no `eval`/`exec`/`compile`/`__import__`/`getattr`, `subprocess` only in the three functions that launch hashcat, no `shell=`, and no network tool in the launchers. It remains a regression check; a hostile commit could edit it. |
| 13 | The demo recordings and `how-it-works.md` show hashcat commands without `--logfile-disable`.                                                       | **Docs fixed; recordings predate the flag.** `build_cmd` has passed `--logfile-disable` since commit `7696cc8`, and a test now pins both flags. The walkthrough text, the by-hand commands and the generated attack kit now include it. The `.cast` files are real recordings from before that commit and were left as recorded. |
| 14 | This audit is the maintainer's own.                                                                                                                | **True.** Stated in the verdict above.                                                                                                                                                                                                                             |
| 15 | The custom AES needs its padding handling checked.                                                                                                 | **No change needed.** `_pkcs7_unpad` validates the length byte and every padding byte, and a result is shown only after its Base58Check checksum passes.                                                                                                            |

New tests: `test_recover_core.HttpsOnlyOpenerTests`, `UnsafeHashcatArgsTests`,
`BuildCmdSafetyFlagTests`; `test_recover_flow.AskSecretTests`,
`CustomRunGuardTests`, `RootWarningTests`, `HashcatIdentityTests`, and the
terminal case in `CameraGateTests`; `test_trust_boundary.NoDynamicCodeTests` and
`ProcessConfinementTests`.

## Fourth review

A further AI-assisted review read every file on branch `address-external-audit`
at commit `1e33251` on 2026-12-30, and tested its findings against hashcat 8.1.0
with a forged wallet. Like the others it is not a paid human audit. Findings 16
to 22 are fixed in commit `1e00fe6`. Findings 23 to 31 are open.

| #  | Raised                                                                                                                                                                                                                                           | Status                                                                                                                                                                                                                                     |
|----|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 16 | `--run` refused `-Oo found.txt` but not `-io found.txt`: the short-cluster check did not know `-i`, `-B` or `-H` take no argument. Run for real, the password was written to the file and never shown.                                           | **Fixed.** The check covers every argument-less short flag in hashcat 8.1.0.                                                                                                                                                               |
| 17 | `--run` with `-p`/`--separator` or `--outfile-format 2` changed the layout of the cracked line. The tool finds that line by its colon, so it missed the crack and wrote the line, password included, to `hashcat-details.log`.                   | **Fixed.** Both options are refused, with `--stdout`. Any output line that starts with the hash is kept out of the detail log whatever its layout.                                                                                         |
| 18 | `--run` accepted `--remove`, which empties `hash.txt` on a crack, and `-m`/`--hash-type` with `--bridge-parameterN`, which point hashcat at another mode or a bridge plugin.                                                                     | **Fixed.** All refused.                                                                                                                                                                                                                    |
| 19 | The batch behind "show your password again" is read from `recover-prefs.json` and went to hashcat unchecked and without being shown. A working folder that arrived with the wallet (a shared USB stick) could carry `-o` or a bridge mode in it. | **Fixed.** A stored batch gets the same check as `--run` and must be a list of text, or it is not run.                                                                                                                                     |
| 20 | The tool writes to fixed names in the working folder (`hash.txt`, the logs, the download). A symlink planted under one of those names in a folder that came with the wallet sent the write to a file elsewhere.                                  | **Fixed.** A working folder holding any symlink is refused before anything is written. The tool never creates one.                                                                                                                         |
| 21 | Choosing the clean-machine path printed "your .key isn't on this machine" and left staying offline optional. Step 1 had just read the `.key` on this machine, so the file and the password found later were both on it.                          | **Fixed.** The screen now says to move the `.key` copy off this machine, since the search needs only `hash.txt`, or to keep the machine offline. The hand-off screen says the working folder can reproduce the password until it is wiped. |
| 22 | The walkthrough says to paste the private key and never mentions the clipboard. Clipboard history (Win+V, a clipboard app) writes the key to disk, and clipboard sync sends it to other devices once the machine is online.                      | **Fixed in the guidance.** The privacy gate asks that history and sync are off, and the walkthrough has the key replaced on the clipboard after pasting. A clipboard app that is running still sees it.                                    |
| 23 | The working folder holds the winning batch and position, the chunks, the hash and the path of the `.key`. Whoever copies it can find the password again in seconds, so "never written as a password" overstates what the folder protects.        | **Open, documented.** [How to trust this](trust.md#what-ends-up-on-disk-and-what-doesnt) says so. Storing the position could be made opt-in.                                                                                               |
| 24 | The default working folder is `tmp/` beside the tool. Under a synced or backed-up folder (iCloud Desktop & Documents, OneDrive, Dropbox, Time Machine) the chunks, hash and winning position are copied off the machine by that service.         | **Open.** The tool does not detect this. Keep the tool outside any synced folder.                                                                                                                                                          |
| 25 | "Private to your user (mode 0700)" is not checked after it is set. FAT and exFAT ignore the mode, and on Windows the folder inherits its parent's permissions.                                                                                   | **Open.**                                                                                                                                                                                                                                  |
| 26 | The offline probe tries three IPv4 addresses. On an IPv6-only network all three fail and the machine is reported offline.                                                                                                                        | **Fixed** in the fifth review (finding 35).                                                                                                                                                                                                |
| 27 | A crash of hashcat or Python on a Linux desktop with `systemd-coredump` or `apport` saves process memory to disk, which can hold chunks, candidates or the password.                                                                             | **Open.** `resource.setrlimit(RLIMIT_CORE, (0, 0))` at start would stop it for both processes.                                                                                                                                             |
| 28 | `python3 recover.py` loads `.pth` files, `sitecustomize`, user site-packages and `PYTHONPATH`, so code left there by a bad package runs inside the tool.                                                                                         | **Open.** The tool imports cleanly under `python3 -E -s -S`; the launchers could pass those flags.                                                                                                                                         |
| 29 | There are no signed tags or releases, and commits on this branch are unsigned, so a reader cannot tie the code they run to a reviewed commit except by hash.                                                                                     | **Open.**                                                                                                                                                                                                                                  |
| 30 | After the sweep the same private key still controls any coins on chains that forked from Bitcoin (Bitcoin Cash and others). The closing screens treat the key as finished.                                                                       | **Open, guidance.**                                                                                                                                                                                                                        |
| 31 | `docs/demo.cast` and `docs/tails-demo.cast` each publish a `$multibit$` hash. `docs/unattended.cast` matches the forged `demo-wallet.key`; the other two were not traced to a forged wallet.                                                     | **Settled** in the fifth review: both are forged.                                                                                                                                                                                          |

Checked and found correct: with the tool's own command the forged password
appeared on the cracked line only. (This paragraph first said hashcat wrote
nothing outside the working folder except its kernel cache. That was wrong; see
finding 46.) The download opener verifies TLS certificates
and reads no proxy settings. Both CI actions are pinned to commits that carry
the tags named beside them in `actions/checkout` and `actions/setup-python`. No
commit in the history adds a `.key`, a `hash.txt` or a working file, and the
vendored player matches the SHA-256 recorded in `docs/vendor/README.md` (that
record was not compared with an upstream download).

New tests: four more cases in `test_recover_core.UnsafeHashcatArgsTests`, two in
`PrivateWorkdirTests`; in `test_recover_flow`, three in `WinnerReshowTests`,
`GoOfflineOnTheTailsPathTests`, and one each in `CrackedBatchRerunTests`,
`CameraGateTests`, `SignWalkthroughTests`, `WinHandoffToTailsTests` and
`EntryRoutingTests`.

## Fifth review

A second pass by the same kind of AI-assisted review read every file again at
commit `9bd573a` on 2026-12-30, on macOS with hashcat 8.1.0 and forged wallets.
It went looking for what the fourth review had taken on trust: what hashcat 8
does with options the tool does not know, what `hash.txt` holds, what hashcat
writes outside the working folder, and whether the sweep steps can be followed.
It is not a paid human audit either. Findings 32 to 44 are dealt with in commits
`fc41fae` to `c80e0cb`, 33 and 42 only in part. Findings 45 to 51 are open.

| #  | Raised                                                                                                                                                                                                    | Status                                                     |
|----|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------|
| 32 | A chunk that starts with a dash was read by hashcat as options. The chunk `-office` plus two digits ran as `-o ffice?d?d`: the match went to a file of that name and the tool reported no match.          | **Fixed** in `c80e0cb`.                                    |
| 33 | `hash.txt` was called "not your key". With the password it decrypts to the first 32 characters of the first private key, and the rest can be computed once that address has sent coins.                   | **Wording fixed** in `f16773d`. The exposure itself stays. |
| 34 | The `--run` guard did not know hashcat 8's options. `--json` put the password, in hex, in `hashcat-details.log`; `--encrypt-with-pubkey` hid the crack; a bare `--` disarmed the tool's own safety flags. | **Fixed** in `fc41fae`.                                    |
| 35 | The offline check read as offline whenever three public addresses did not answer: on Tails, on a network that blocks them, and on IPv6-only (finding 26).                                                 | **Fixed** in `41f0f45`. Not run on Tails.                  |
| 36 | Ctrl-C at any prompt of the sweep walkthrough ended the program with the key and password still on the screen.                                                                                            | **Fixed** in `6483baa`.                                    |
| 37 | Text read back from the working folder was printed raw, so a folder that came with the wallet could send escape sequences: clear a warning, rewrite a line, load the clipboard (OSC 52).                  | **Fixed** in `6483baa`.                                    |
| 38 | "Show your password again" and the retry after a failed resume left `hashcat.restore` in hashcat's own folder, holding the working folder's path and the whole command line.                              | **Fixed** in `fc41fae`.                                    |
| 39 | Where the terminal cannot hide typing, `--reveal` read the password with echo on.                                                                                                                         | **Fixed** in `6483baa`.                                    |
| 40 | hashcat's path and SHA-256 on first sight, and the "still online" warning, were cleared off the screen before they could be read.                                                                         | **Fixed** in `6483baa`.                                    |
| 41 | Revealing the key on the search machine crashed when the found password's bytes were not UTF-8, the non-Latin MultiBit case.                                                                              | **Fixed** in `6483baa`.                                    |
| 42 | The gate before a secret is shown could not see a terminal recorder or a remote session.                                                                                                                  | **Fixed in part** in `41f0f45`.                            |
| 43 | `test_trust_boundary.py` looked at attribute calls only, so `from socket import create_connection` and `import subprocess as sp` passed it.                                                               | **Fixed** in `1e5f3ff`.                                    |
| 44 | The stored position of the winning batch was used unchecked, and a remembered word list path became a hashcat argument without having to be a full path.                                                  | **Fixed** in `fc41fae`.                                    |
| 45 | Electrum's Sweep needs a server and refuses when offline, so the "sign, still offline" step in the walkthrough and the docs cannot be followed.                                                           | **Open, the author's decision.**                           |
| 46 | hashcat keeps a cache entry per word list and its session files outside the working folder. Neither the wipe nor RAM mode reaches them.                                                                   | **Open, documented.**                                      |
| 47 | hashcat's command line, chunks included, is visible to other users of the machine in the process list while a batch runs.                                                                                 | **Open.**                                                  |
| 48 | The key display prints the first word of every line of the decrypted export; only the export as a whole is checked for a valid key.                                                                       | **Open.**                                                  |
| 49 | A password with unprintable bytes is shown as `\xNN`, and `--reveal` on the clean machine cannot take it in that form.                                                                                    | **Open.**                                                  |
| 50 | "Show your password again" re-runs a batch by its arguments. If the batch used the shared mask file or a baked list, a later batch has overwritten it.                                                    | **Open.**                                                  |
| 51 | The three demo recordings and their GIFs were made before this pass. They still show "not your key" for `hash.txt` and "useless without your .key file" for the password.                                 | **Open.** Re-record them.                                  |

**32, the dash.** A shape's mask was passed to hashcat as a command-line word.
For the chunk `-office` and two digits the tool ran `-a 3 -office?d?d`. hashcat
read that as `-o ffice?d?d`, ran its default mask in place of the intended one,
wrote the match to a file called `ffice?d?d` in the working folder and printed
nothing. Run against a forged wallet with a three-character password, the file
held the password and the tool had seen no match. `-z` at the front switches on
the brain client. The common shape of a word, a dash and digits failed with a
usage error whenever the list was too large to fold into a mask file. A leading
dash is now spelled as a custom charset that holds only the dash.

**33, `hash.txt`.** The file holds the salt and the first 32 bytes of the
encrypted export, and a MultiBit Classic encrypted export starts directly with
the first private key. With the password, those bytes decrypt to the first 32
characters of that key in WIF, which leaves 78 to 80 of its 256 bits unknown
(measured over 2000 random keys). The hash line and the on-screen password in
`docs/demo.cast` decrypt to the first 32 characters of the demo key. With the
address's public key, which is on the blockchain once the address has sent
coins, the rest is an interval search of about 2^40 curve operations by the
square-root rule; that figure is an estimate and was not run. So a machine that
holds `hash.txt` and has found the password holds most of the first key, and
for a wallet that has ever sent a payment from its first address, enough to
compute the rest.
Nothing in the tool can shorten what hashcat's mode 22500 needs. The tool and
the docs now say what the file is, and the clean-machine path tells the person
to keep the search machine offline from the search until the coins have moved.

**34, the guard.** The list of refused options is replaced by a list of
accepted ones, spelled in full, so an option from a later hashcat is refused
until someone adds it. The output reader no longer depends on the guard: any
line that names the hash, as text or hex-encoded, stays out of the log.

**35, the offline check.** `network_reachable()` first asks the routing table
with a UDP `connect()` to a documentation address, which sends no packet. A
route off the machine counts as online. The price is that a VPN or tether left
running, or a system that keeps its route after the cable is pulled, reads as
online. This was not run on Tails, Linux, Windows or a machine with no network.

**45, the sweep.** Electrum's sweep dialog begins by refusing with "You are
offline", because sweeping means looking up the coins on a server. That was
read in Electrum's source (`sweep_key_dialog`) and not run; Sparrow was not
checked. The walkthrough, `README.md`, `offline.md` and `sweep-design.md` all
describe sweeping and signing while offline. A person following them is left to
go online with the key on the screen, in the clipboard and in a wallet. Two
ways out, and the choice changes the guide: use Electrum's offline-signing flow
(a watch-only wallet online builds the transaction, the offline wallet that
holds the key signs it, the signed transaction goes back to be broadcast), or
say plainly that the sweep goes online and do it only on clean Tails.

**46, hashcat's own folders.** hashcat 8 writes one file per word list under
`~/.cache/hashcat/cache/feeds/wordlist/`, recording the list's name, size and a
hash of its contents, and keeps a process-id file and a folder per session in
its profile folder. Sessions run before `--logfile-disable` was added also left
a log each, listing every mask tried and the folder used. [Wiping it
all](everyday-use.md#wiping-it-all) now says where these are and how to clear
them. On hashcat 8, `--profile-dir` and `--cache-path` could move both into the
working folder, at the cost of rebuilding kernels for each folder.

Two earlier findings are settled by this pass. Finding 26 is covered by the
route check of finding 35. Finding 31 is answered: the hash lines in
`docs/demo.cast` and `docs/tails-demo.cast` decrypt with the password shown on
screen to the start of the fake key the demo displays, which fails its
checksum, so both wallets are forged.

One statement in the fourth review was wrong. hashcat wrote more outside the
working folder than its kernel cache; finding 46 lists what.

Checked and found correct: the speed probe, run against a wallet whose password
lies inside the probed mask, printed no cracked line and wrote nothing. With
`--status-json` hashcat prints no candidate passwords. `-R`, `-Y`, `-T` and `-n`
take values in hashcat 8, so a cluster such as `-Ro` is not a way to reach `-o`.
The shipped text assets hold no control characters, and the docs page loads only
the vendored player and the recordings beside it.

Not checked: Tails' firewall rules could not be fetched, so the claim that a
direct connection fails there rests on its design pages. Electrum was read, not
run. The route check ran only on a Mac that was online, and against a socket
bound to the loopback interface to stand in for one that was not.

New tests, 86 in all: `DashLeadingMaskTests`, `RouteCheckTests` and
`SpeedProbeTests` in `test_recover_core`, with eight more cases in
`UnsafeHashcatArgsTests` and two in `NetworkProbeTests`; `ScreenSafeTests` in
`test_recover_ui`, with one more case in `WordlistMemoryTests`;
`SecretLeavesTheScreenTests`, `HashStepTests` and `SessionDetectionTests` in
`test_recover_flow`, with 21 more cases across eleven existing classes;
`TheChecksCatchTests` in `test_trust_boundary`, with four more cases beside it;
and two real-hashcat cases in `test_recover_integration`.

## What the review confirmed is already correct

These are the load-bearing safety properties. Each was read in the code and is
pinned by a test.

- **The network surface is exactly two functions.** `network_reachable()` asks
  the routing table whether anything routes off the machine (no packet), then
  opens a bare TCP socket to a few fixed public IPs (no DNS, no payload) to
  decide online vs. offline; `download_file()` fetches only the rockyou
  wordlist, through `_https_only_opener`. `test_trust_boundary.py` parses all four modules with
  the `ast` module and fails if a network call appears in any other function, or
  if a network module is imported outside the core.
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
| **hashcat** | Runs on your hardware with your privileges; sees the hash and every guess. A tampered copy could read your files or open its own connections. | Install it yourself from the official source and verify it. The tool resolves the real binary and refuses one planted beside the wallet, shows its path and SHA-256 and stops if they change, runs it with no shell, disables its pot/log files, and warns against running as root. With the network physically disconnected, hashcat has nowhere to send anything. |
| **The wordlist's host** (SecLists on GitHub) | Could serve different bytes. | Irrelevant to trust: the download is SHA-256-pinned both before and after unpacking, and now HTTPS-only. A changed upstream fails the check rather than running. (The URL tracks SecLists `master`, not a pinned commit — that is an *availability* trade-off, not a content one, since the pin is the trust anchor.) |
| **Terminal scrollback / `tmux` buffer / screen recorder** | Keep a copy of a secret after it is "wiped" from view. | Clears the screen and asks the terminal to drop its scrollback, which not every terminal honours, and does so however the walkthrough ends. Refuses to show a secret when output is piped or redirected, and asks first when it can see asciinema, BSD `script` or SSH. Use a terminal set to little or no scrollback, and no recorder. |
| **Swap / hibernation** | On a machine without full-disk/swap encryption, memory holding a secret can reach disk. | Offers a RAM-backed working folder on Linux/Tails. Full-disk encryption or amnesic Tails is the real answer. |
| **Shell history** | If you drive hashcat yourself (`--run`), your arguments — including any chunks — land in history, and in `runlog.txt` and `hashcat-details.log`. | Documented; the guided flow keeps chunks in the working folder instead. `--run` passes on only the options that shape the search and refuses the rest. |
| **The wipe itself** | On an SSD or USB stick, overwriting cannot guarantee the old bytes are gone (wear-levelling). | Best-effort overwrite-then-unlink; the honest fix is full-disk encryption or amnesic Tails, which the docs recommend. |

## How to re-verify this yourself

You do not have to take this report on trust. From the repo root:

```sh
# 1. The network surface is still exactly two functions, nothing is third-party:
python3 -m unittest test_trust_boundary -v

# 2. The whole suite, including the hardening tests:
python3 -m unittest -v

# 3. No dangerous constructs crept in:
grep -rn -E "eval\(|exec\(|pickle|os\.system|shell=True|__import__|importlib|getattr\(" --include=*.py .
grep -rn -E "urlopen|create_connection|socket\.|OpenerDirector|http\.client|curl|wget" recover*.py aes_cbc.py run.sh run.bat

# 4. The wordlist pin matches a copy you already trust:
shasum -a 256 rockyou.txt      # Mac
sha256sum rockyou.txt          # Linux
#   compare against CHECKSUMS.txt
```

The functions worth reading first are listed at the top of
[`recover_core.py`](../recover_core.py): `extract_hash`, `build_cmd`,
`download_file`, `network_reachable`, and `decrypt_to_wif`.
