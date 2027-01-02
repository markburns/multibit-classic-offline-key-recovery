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
is known. The first two are fixed and the third is now stated. It also found
that Electrum's sweep needs a server, so the "sign offline" step as written
could not be followed.

A [sixth pass](#sixth-pass) closed most of what those two left open, and ran
the tool against hashcat 6, 7 and 8. It found that a stopped batch never resumed
on hashcat before version 8, that Python would run files planted in the tool's
own folder in place of its source, and that the guides offered Tails without
saying which computers can start it. The sweep steps are now offline signing.
They have not been run in Electrum, and the tool has not been run on Tails;
[a checklist](checking-on-tails.md) covers both.

A [seventh review](#seventh-review) was a fresh read by a reviewer that had
seen none of the earlier passes. It reported thirteen findings. Four were holes
in fixes this document had recorded as done: a file planted beside the tool
still ran inside it, the wipe left the key one screen up in some terminals, the
launcher ran installed packages' start-up code, and a stored batch could have
hashcat 8 load a library. Most of the rest were ways the search could report a
shape as tried when it was not. All thirteen are dealt with, and each claim
here that the review showed to be too strong is marked where it stands.

An [eighth pass](#eighth-pass) built five changes the author asked for once
that review was closed. The tool now has a found password typed back from the
paper and then wipes its working folder, so the folder stops being a second
way to the password (finding 23). hashcat 8 can be told to keep its own files
in that folder (finding 46), and text typed into a shape reaches hashcat in a
file (finding 47). The search on its own starts with the quick chunk shapes,
and the history says what each batch tried. Six faults turned up on the way.
Two were in the new code. One was older and lost the spaces at the end of a
found password on hashcat 6.2.6, and CI caught it.

A [ninth review](#ninth-review) was a second independent read, this time of
the eighth pass's commits. It reported six findings and four doubts. The new
check of the paper copy passed a paper that `--reveal` could not open the
wallet with. On Windows the wipe followed a directory junction out of the
working folder and destroyed what it led to. Checking the doubts showed that a
restore file planted in the working folder sent hashcat to another folder for
the wallet's hash and for its compiled kernels, which finding 75 and the
eighth pass had both said it could not do. One check the reviewer was stopped
from running was made afterwards: the wipe overwrote a file that has a second
name in another folder, and so destroyed it there. Those are fixed, with nine
more. CI had also found that one batch finds nothing on hashcat 6.2.6. The
author's answer was that the tool runs no hashcat older than version 8, on any
system, which retires that fault without explaining it.

A [tenth review](#tenth-review) asked how a person could lose their coins
without meaning to. It found no path that sends, logs or writes a key or a
password. What it found was around the code: nothing said where the tool is
published or warned about people who offer to help, the gate before a secret
did not notice tmux, an editor's terminal or an AI agent's shell, a wipe
deleted wallet files kept under other names, and the tool said to reconnect
before it had offered to wipe. Those are fixed. A release, `v1.0.0`, followed
it, so there is a fixed copy to download, and `v1.0.1` is signed with the
author's key.
Two things stay open: nothing stops two copies of the tool from sharing a
working folder, and the fingerprint the tool keeps of hashcat covers a
launcher and none of the code it loads.

## Findings

| # | Finding                                                                                                                                                                                                                                                                                               | Severity               | Location                                   | Status                                                                                                                                                                           |
|---|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------|--------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 1 | `download_file` followed redirects without checking the scheme, so a future URL edit or an upstream redirect could reach `http://`/`file://`/`ftp://`. Content was already SHA-256-pinned, so this could not substitute wallet-affecting data; the risk was a plaintext downgrade or local-file read. | Low (defense-in-depth) | `recover_core.download_file`               | **Fixed**, then tightened after outside review (finding 4) — the download goes through an opener that can only speak HTTPS and checks each redirect target before requesting it. |
| 2 | A recovered password unwrapped from hashcat's `$HEX[...]` form could contain raw control bytes; printing it emitted terminal escape sequences the terminal would act on.                                                                                                                              | Low (defense-in-depth) | `recover_ui._print_password`, `_print_wif` | **Fixed** — secrets render through `_safe_secret`: printable text is shown as-is, any control byte is shown as a visible `\xNN` with a note.                                     |
| 3 | A `hashcat` path **typed by the user** was accepted even if it resolved inside the working folder, bypassing the PATH-hijack guard that already protects the automatic lookup.                                                                                                                        | Low (defense-in-depth) | `recover_ui.find_hashcat`                  | **Fixed** — a typed path inside the working folder is now refused, same as `resolve_tool`.                                                                                       |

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

| #  | Raised                                                                                                                                     | Status                                                                                                                                                                                                                                                                                                                                               |
|----|--------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 4  | `download_file` checked the scheme only after `urlopen` returned, so a redirect to `http://` was already requested by then.                | **Fixed.** `_https_only_opener` holds the HTTPS handler alone (no `http`, `ftp` or `file`), and `_HttpsOnlyRedirects` rejects a non-HTTPS target before it is requested.                                                                                                                                                                             |
| 5  | `urllib` routes through `*_proxy` environment variables by default.                                                                        | **Fixed.** The opener has no proxy handler. Behind a mandatory proxy the download now fails; supply `rockyou.txt` yourself.                                                                                                                                                                                                                          |
| 6  | `--reveal` read the password with `input()`, which echoes it.                                                                              | **Fixed.** `ask_secret` reads it through `getpass`.                                                                                                                                                                                                                                                                                                  |
| 7  | The WIF and password go to standard output, so `tee`, a redirect or a logging wrapper would save them.                                     | **Fixed for pipes and redirects.** `camera_warning`, which every reveal passes through, refuses when standard output is not a terminal. A recorder (`script`), scrollback or a remote session cannot be detected; see the threat model.                                                                                                              |
| 8  | `--run` passes arguments straight to hashcat, and `--outfile` would write the password to disk.                                            | **Fixed.** `unsafe_hashcat_args` refuses `-o`/`--outfile`, `--loopback`, `--debug-mode`, `--debug-file`, `--potfile-path`, and `-z`/`--brain-*` (which send candidate hashes to a server), including getopt prefixes such as `--outf` and clusters such as `-Oo`. Findings 16 to 18 widened it.                                                      |
| 9  | The hashcat binary is not verified: no signature, checksum or provenance check.                                                            | **Partly addressed.** The tool shows the binary's path and SHA-256 on first use and stops if either changes later. It ships no list of known-good hashes, since package-manager builds differ per platform and version. Verifying the install stays with you; [How to trust this](trust.md#hashcat-is-the-part-you-have-to-check-yourself) says how. |
| 10 | hashcat runs with the launching user's privileges.                                                                                         | **Mitigated.** Running as root now warns and defaults to stopping. The exposure for an ordinary user is unchanged and is covered in the threat model.                                                                                                                                                                                                |
| 11 | The offline check is a probe, and the person can continue online.                                                                          | **By design, documented more plainly.** The typed override stays, because the probe can be wrong in both directions. The docs now say that disconnecting is the boundary.                                                                                                                                                                            |
| 12 | `test_trust_boundary.py` only looked for a few named calls and could be sidestepped with `importlib`, `getattr`, or a shell-out to `curl`. | **Widened.** It now enforces an import allowlist per module, module-level imports only, no `eval`/`exec`/`compile`/`__import__`/`getattr`, `subprocess` only in the three functions that launch hashcat, no `shell=`, and no network tool in the launchers. It remains a regression check; a hostile commit could edit it.                           |
| 13 | The demo recordings and `how-it-works.md` show hashcat commands without `--logfile-disable`.                                               | **Docs fixed; recordings predate the flag.** `build_cmd` has passed `--logfile-disable` since commit `7696cc8`, and a test now pins both flags. The walkthrough text, the by-hand commands and the generated attack kit now include it. The `.cast` files are real recordings from before that commit and were left as recorded.                     |
| 14 | This audit is the maintainer's own.                                                                                                        | **True.** Stated in the verdict above.                                                                                                                                                                                                                                                                                                               |
| 15 | The custom AES needs its padding handling checked.                                                                                         | **No change needed.** `_pkcs7_unpad` validates the length byte and every padding byte, and a result is shown only after its Base58Check checksum passes.                                                                                                                                                                                             |

New tests: `test_recover_core.HttpsOnlyOpenerTests`, `UnsafeHashcatArgsTests`,
`BuildCmdSafetyFlagTests`; `test_recover_flow.AskSecretTests`,
`CustomRunGuardTests`, `RootWarningTests`, `HashcatIdentityTests`, and the
terminal case in `CameraGateTests`; `test_trust_boundary.NoDynamicCodeTests` and
`ProcessConfinementTests`.

## Fourth review

A further AI-assisted review read every file on branch `address-external-audit`
at commit `1e33251` on 2026-12-30, and tested its findings against hashcat 8.1.0
with a forged wallet. Like the others it is not a paid human audit. Findings 16
to 22 are fixed in commit `1e00fe6`. Findings 23 to 31 were open when it ended.
Later passes dealt with all of those but 29, as each row says.

| #  | Raised                                                                                                                                                                                                                                           | Status                                                                                                                                                                                                                                     |
|----|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 16 | `--run` refused `-Oo found.txt` but not `-io found.txt`: the short-cluster check did not know `-i`, `-B` or `-H` take no argument. Run for real, the password was written to the file and never shown.                                           | **Fixed.** The check covers every argument-less short flag in hashcat 8.1.0.                                                                                                                                                               |
| 17 | `--run` with `-p`/`--separator` or `--outfile-format 2` changed the layout of the cracked line. The tool finds that line by its colon, so it missed the crack and wrote the line, password included, to `hashcat-details.log`.                   | **Fixed.** Both options are refused, with `--stdout`. Any output line that starts with the hash is kept out of the detail log whatever its layout.                                                                                         |
| 18 | `--run` accepted `--remove`, which empties `hash.txt` on a crack, and `-m`/`--hash-type` with `--bridge-parameterN`, which point hashcat at another mode or a bridge plugin.                                                                     | **Fixed.** All refused. The value of `-a` went unchecked until finding 64.                                                                                                                                                                 |
| 19 | The batch behind "show your password again" is read from `recover-prefs.json` and went to hashcat unchecked and without being shown. A working folder that arrived with the wallet (a shared USB stick) could carry `-o` or a bridge mode in it. | **Fixed.** A stored batch gets the same check as `--run` and must be a list of text, or it is not run. That check let attack mode 8 through until finding 64.                                                                              |
| 20 | The tool writes to fixed names in the working folder (`hash.txt`, the logs, the download). A symlink planted under one of those names in a folder that came with the wallet sent the write to a file elsewhere.                                  | **Fixed.** A working folder holding any symlink is refused before anything is written. The tool never creates one.                                                                                                                         |
| 21 | Choosing the clean-machine path printed "your .key isn't on this machine" and left staying offline optional. Step 1 had just read the `.key` on this machine, so the file and the password found later were both on it.                          | **Fixed.** The screen now says to move the `.key` copy off this machine, since the search needs only `hash.txt`, or to keep the machine offline. The hand-off screen says the working folder can reproduce the password until it is wiped. |
| 22 | The walkthrough says to paste the private key and never mentions the clipboard. Clipboard history (Win+V, a clipboard app) writes the key to disk, and clipboard sync sends it to other devices once the machine is online.                      | **Fixed in the guidance.** The privacy gate asks that history and sync are off, and the walkthrough has the key replaced on the clipboard after pasting. A clipboard app that is running still sees it.                                    |
| 23 | The working folder holds the winning batch and position, the chunks, the hash and the path of the `.key`. Whoever copies it can find the password again in seconds, so "never written as a password" overstates what the folder protects.        | **Fixed** in `85c50ce`, eighth pass. The tool checks the paper copy and then wipes the folder. A person can still decline the wipe.                                                                                                        |
| 24 | The default working folder is `tmp/` beside the tool. Under a synced or backed-up folder (iCloud Desktop & Documents, OneDrive, Dropbox, Time Machine) the chunks, hash and winning position are copied off the machine by that service.         | **Fixed** in `7cf8bae`, sixth pass. The tool stops and asks when its folder is inside a synced one.                                                                                                                                        |
| 25 | "Private to your user (mode 0700)" is not checked after it is set. FAT and exFAT ignore the mode, and on Windows the folder inherits its parent's permissions.                                                                                   | **Fixed** in `7cf8bae`, sixth pass. Checked at start, and said when it does not hold.                                                                                                                                                      |
| 26 | The offline probe tries three IPv4 addresses. On an IPv6-only network all three fail and the machine is reported offline.                                                                                                                        | **Fixed** in the fifth review (finding 35).                                                                                                                                                                                                |
| 27 | A crash of hashcat or Python on a Linux desktop with `systemd-coredump` or `apport` saves process memory to disk, which can hold chunks, candidates or the password.                                                                             | **Fixed** in `0f5de50`, sixth pass. Ubuntu's apport saves a report regardless.                                                                                                                                                             |
| 28 | `python3 recover.py` loads `.pth` files, `sitecustomize`, user site-packages and `PYTHONPATH`, so code left there by a bad package runs inside the tool.                                                                                         | **Fixed** in `154b57b`, sixth pass. The launchers pass those flags. `run.sh` left them off its version check until finding 63.                                                                                                             |
| 29 | There are no signed tags or releases, and commits on this branch are unsigned, so a reader cannot tie the code they run to a reviewed commit except by hash.                                                                                     | **Open.**                                                                                                                                                                                                                                  |
| 30 | After the sweep the same private key still controls any coins on chains that forked from Bitcoin (Bitcoin Cash and others). The closing screens treat the key as finished.                                                                       | **Fixed in the guidance** in `f90d0ce`, sixth pass.                                                                                                                                                                                        |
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
`fc41fae` to `c80e0cb`, 33 and 42 only in part. Findings 45 to 51 were open
when it ended. The [sixth pass](#sixth-pass) dealt with 45 and 48 to 51, and
the [eighth pass](#eighth-pass) with 46 and 47.

| #  | Raised                                                                                                                                                                                                    | Status                                                                                                |
|----|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------|
| 32 | A chunk that starts with a dash was read by hashcat as options. The chunk `-office` plus two digits ran as `-o ffice?d?d`: the match went to a file of that name and the tool reported no match.          | **Fixed** in `c80e0cb`.                                                                               |
| 33 | `hash.txt` was called "not your key". With the password it decrypts to the first 32 characters of the first private key, and the rest can be computed once that address has sent coins.                   | **Wording fixed** in `f16773d`. The exposure itself stays.                                            |
| 34 | The `--run` guard did not know hashcat 8's options. `--json` put the password, in hex, in `hashcat-details.log`; `--encrypt-with-pubkey` hid the crack; a bare `--` disarmed the tool's own safety flags. | **Fixed** in `fc41fae`.                                                                               |
| 35 | The offline check read as offline whenever three public addresses did not answer: on Tails, on a network that blocks them, and on IPv6-only (finding 26).                                                 | **Fixed** in `41f0f45`. Not run on Tails.                                                             |
| 36 | Ctrl-C at any prompt of the sweep walkthrough ended the program with the key and password still on the screen.                                                                                            | **Fixed** in `6483baa`. The wipe it runs left the key in some terminals' scrollback until finding 62. |
| 37 | Text read back from the working folder was printed raw, so a folder that came with the wallet could send escape sequences: clear a warning, rewrite a line, load the clipboard (OSC 52).                  | **Fixed** in `6483baa`.                                                                               |
| 38 | "Show your password again" and the retry after a failed resume left `hashcat.restore` in hashcat's own folder, holding the working folder's path and the whole command line.                              | **Fixed** in `fc41fae`.                                                                               |
| 39 | Where the terminal cannot hide typing, `--reveal` read the password with echo on.                                                                                                                         | **Fixed** in `6483baa`.                                                                               |
| 40 | hashcat's path and SHA-256 on first sight, and the "still online" warning, were cleared off the screen before they could be read.                                                                         | **Fixed** in `6483baa`.                                                                               |
| 41 | Revealing the key on the search machine crashed when the found password's bytes were not UTF-8, the non-Latin MultiBit case.                                                                              | **Fixed** in `6483baa`.                                                                               |
| 42 | The gate before a secret is shown could not see a terminal recorder or a remote session.                                                                                                                  | **Fixed in part** in `41f0f45`.                                                                       |
| 43 | `test_trust_boundary.py` looked at attribute calls only, so `from socket import create_connection` and `import subprocess as sp` passed it.                                                               | **Fixed** in `1e5f3ff`.                                                                               |
| 44 | The stored position of the winning batch was used unchecked, and a remembered word list path became a hashcat argument without having to be a full path.                                                  | **Fixed** in `fc41fae`.                                                                               |
| 45 | Electrum's Sweep needs a server and refuses when offline, so the "sign, still offline" step in the walkthrough and the docs cannot be followed.                                                           | **Fixed** in `e4e5b9e`, sixth pass. Not run in Electrum.                                              |
| 46 | hashcat keeps a cache entry per word list and its session files outside the working folder. Neither the wipe nor RAM mode reaches them.                                                                   | **Fixed** in `3e19879`, eighth pass, for hashcat 8: in RAM mode, and on disk when asked.              |
| 47 | hashcat's command line, chunks included, is visible to other users of the machine in the process list while a batch runs.                                                                                 | **Fixed** in `b04cc4f`, eighth pass, for shapes built in the tool.                                    |
| 48 | The key display prints the first word of every line of the decrypted export; only the export as a whole is checked for a valid key.                                                                       | **Fixed** in `9a9627a`, sixth pass.                                                                   |
| 49 | A password with unprintable bytes is shown as `\xNN`, and `--reveal` on the clean machine cannot take it in that form.                                                                                    | **Fixed** in `ef89262`, sixth pass.                                                                   |
| 50 | "Show your password again" re-runs a batch by its arguments. If the batch used the shared mask file or a baked list, a later batch has overwritten it.                                                    | **Fixed** in `6a4d9a5`, sixth pass.                                                                   |
| 51 | The three demo recordings and their GIFs were made before this pass. They still show "not your key" for `hash.txt` and "useless without your .key file" for the password.                                 | **Fixed**, sixth pass. Recorded again, by script.                                                     |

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
working folder, at the cost of rebuilding kernels for each folder. The
[eighth pass](#eighth-pass) did that.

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

## Sixth pass

The same kind of AI-assisted review carried on from commit `f062194` on
2026-12-30 and 31. It closed most of what the fourth and fifth reviews had left
open, ran the tool against the versions of hashcat that people install, and
prepared a first session on Tails. Each of the three turned up findings of its
own, 52 to 60 below. It is not a paid human audit either.

### Closed from the earlier reviews

| #  | Raised earlier                                                      | What changed                                                                                                                                                                                                                    | Commit    |
|----|---------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------|
| 24 | The working folder may sit inside a synced folder.                  | The tool stops and asks when it does. A service is known by the name it gives its folder. A backup program such as Time Machine is not seen.                                                                                    | `7cf8bae` |
| 25 | "Private to your user" was never checked.                           | Checked at start. The tool says when other accounts can read the folder. It cannot change that on FAT or exFAT.                                                                                                                 | `7cf8bae` |
| 27 | A crash could save memory to disk.                                  | The core-file limit is zero for the tool and for hashcat. Ubuntu's apport saves a report regardless, and the guide says to stop it.                                                                                             | `0f5de50` |
| 28 | Installed packages could run code inside the tool.                  | `run.sh` and `run.bat` start Python with `-E -s -S`, and every command the tool shows names the launcher. A bare `python3 recover.py` gets none of this. The version check in `run.sh` got the flags in `e236c15` (finding 63). | `154b57b` |
| 30 | The old key still controls coins on forked chains.                  | The closing screen and [Moving your coins](moving-your-coins.md) say so.                                                                                                                                                        | `f90d0ce` |
| 45 | Electrum's Sweep cannot work offline.                               | The steps are offline signing, described below.                                                                                                                                                                                 | `e4e5b9e` |
| 48 | The key display showed lines that were never checked.               | Only a line whose first word passes Base58Check is shown as a key.                                                                                                                                                              | `9a9627a` |
| 49 | `\xNN` could not be typed back into `--reveal`.                     | `--reveal` tries the text as typed, then with each `\xNN` read as its byte.                                                                                                                                                     | `ef89262` |
| 50 | "Show your password again" jumped back into lists that had changed. | The stored record carries a fingerprint of every list the batch read. Where they differ the tool says so and points at the search.                                                                                              | `6a4d9a5` |
| 51 | The demo recordings showed claims since withdrawn.                  | `python3 -m demo.record` records all three from a script, against forged wallets and with the network denied to the tool. The files in `docs/` are the ones it made.                                                            | `efe8926` |

**51, the demos.** Each demo is a list of prompts to wait for and answers to
type. The script runs the real tool from a copy of the checkout, so a demo can
be recorded again whenever the wording changes, and a test fails if a script
waits for a prompt the tool no longer prints. The sample session in
[How it works](how-it-works.md) is the first recording as text, rewritten each
time. Reading the new recordings turned up two bugs that were not about
security. The search table showed every figure in hours two and a half times
too large, fixed in `42f060c`, and a row with a long pattern put its examples
a column out of line, fixed in `256903d`.

**45, the sweep.** The walkthrough no longer uses a wallet's Sweep command. The
key goes into a wallet on the offline machine and is wiped from the screen at
once. An online device that holds only the old address finds the coins and
writes the transaction. The offline machine checks it and signs it, and the
online device broadcasts it. Three details follow from how Electrum behaves, as
read in its source. The unsigned transaction travels as a file: a QR code
leaves out the earlier transactions, and without them the signer cannot check
the fee on the old-style inputs these wallets have. The destination and the fee
are confirmed on the signing machine, because the online device wrote the
transaction. The offline wallet's file holds the key, so it gets a password and
is deleted before that machine goes back online. The price is a second device
and a USB stick. The steps follow Electrum's cold-storage guide with an
imported key in place of a seed, and were not run in Electrum.

### New in this pass

| #  | Raised                                                                                                                                                                                                 | Status                                                                                                                       |
|----|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------|
| 52 | On hashcat before version 8 a stopped batch never resumed. hashcat quit on an option it did not know, and the tool ran the batch from its start under a line saying it was carrying on.                | **Fixed** in `0215a1f`.                                                                                                      |
| 53 | The real-hashcat test of resume passed without a batch ever being stopped partway.                                                                                                                     | **Fixed** in `3e41b1a`.                                                                                                      |
| 54 | With one computer, Tails has forgotten the wallet made from the key by the time the transaction comes back to be signed. The steps did not say so.                                                     | **Fixed in the guidance** in `c1611b4`.                                                                                      |
| 55 | The tool and the guides offered Tails to everyone. A Mac with an Apple chip cannot start it.                                                                                                           | **Fixed in the guidance** in `b996946`.                                                                                      |
| 56 | Python runs files from the tool's own folder that no source file shows: cached bytecode, a file named after a standard module, and a folder or compiled library named after one of the tool's modules. | **Fixed** in `f3490f5` for those three. A file named after a module the system lacks still ran until `9c87956` (finding 61). |
| 57 | The hand-off to a clean machine said to copy the tool across from the machine that found the password.                                                                                                 | **Fixed in the guidance** in `4429ff7`.                                                                                      |
| 58 | hashcat's notes for 8.0 list security fixes for every earlier version, and Ubuntu packages two of those. Nothing told a person whose hashcat was older.                                                | **Stated** in `713150d`. The note was cleared off the screen before it could be read until `afc55ea` (finding 80).           |
| 59 | `run.bat` looked up `where`, `py` and `python` in the tool's own folder before anywhere else, as Windows does by default. On a Windows runner a `py.cmd` dropped beside it was executed.               | **Fixed** in `c16e4c1`.                                                                                                      |
| 60 | `run.sh` looked up `dirname`, `uname` and `python3` by name after changing into the tool's folder, so a PATH that names the current folder ran a file planted there.                                   | **Fixed** in `2f95ba6`. The same commit let `CDPATH` choose the folder until `e236c15` (finding 70).                         |

**52 and 53, resume.** `--restore-position` arrived in hashcat 8. Ubuntu
packages 6.2.6 in 24.04 and 7.1.2 in 26.04, so on the hashcat many Linux users
have, a resumed batch quit at once on an unknown option. The tool then ran the
batch from its start, under a line saying it was picking up where it left off.
No secret was at risk. The search lost the work and said otherwise. The older
`--restore` is no way out: it runs the command line stored in the restore file,
so a file in the working folder would choose hashcat's options. hashcat 8
stopped doing that, as CVE-2026-68766. Where hashcat does not list
`--restore-position`, the tool now passes `--restore-disable`, keeps no restore
file, and says on each screen that mentions stopping that the batch in flight
starts over.

The test that should have caught this interrupted a batch a few guesses in and
checked that the next run began past the halfway mark. On a fast machine the
whole batch was done by the first status line, so the check passed with nothing
resumed. The test now grows the word list until a run is caught partway, and
plants the password in the part already searched. Resumed, the batch must miss
it. Run from the start, it must find it.

**54 and 55, Tails.** Tails keeps nothing when it shuts down. A person with one
computer restarts it between Tails and their everyday system, so the wallet
they made from the key is gone when they come back with the transaction. The
signing steps now say so, and that running `sh run.sh --reveal` a second time
puts them back where they were. Tails also does not start on a Mac with an
Apple chip. The tool and the guides now say which computers it starts on.

**56, files in the tool's own folder.** Python will run three things from the
folder a script lives in that no source file there shows. It prefers cached
bytecode in `__pycache__` to a module's source whenever the cache records the
source's size and timestamp, and `.gitignore` leaves that folder out, so
`git status` stays silent. It loads a file named after a standard module, such
as `json.py`, in place of the real one, because the script's folder is searched
first. The launcher's `-E -s -S` does not change that. And it prefers a folder,
or a compiled library, named after one of the tool's own modules to the `.py`.
Tests planted each of the three, and each ran.

The guides had people carry this folder on a USB stick from their everyday
computer to the clean one. A changed copy on the offline machine could not send
the key anywhere, but it could leave it on the stick that goes back.
`recover.py` now switches the bytecode cache off before it imports anything,
moves its own folder to the end of the search path when the launcher started
it, and stops if the folder holds a stand-in for one of its modules. Started as
a bare `python3 recover.py`, the folder is still searched first, so a planted
`json.py` would load. None of this helps against a `.py` file that was itself
changed. `git status` shows that, and a signed tag (finding 29) would let a
fresh download be checked.

The seventh review showed two gaps in this account. Moving the folder to the
end of the search path left a way in (finding 61), and `git status` cannot be
relied on inside a folder that was carried from another computer (finding 65).

**57, the copy on the clean machine.** For the same reason the hand-off screen
no longer says to copy the tool across. It says to download it again on the
clean machine and then take that machine offline. The `.key` file still travels
on a stick: it opens only with the password, which travels on paper.

**58, older hashcat.** hashcat's release notes for 8.0 list three fixes that
"close security issues in v7.1.2 and earlier versions". CVE-2026-68766 is the
restore file of finding 52, which the tool never has hashcat run.
CVE-2026-68767 is in reading input: a line that filled the read buffer exactly
wrote a byte past it. CVE-2026-68768 overflowed the line written for a found
password when a user name, hash or plaintext was long. Which of hashcat's
readers and writers those two cover was not traced in its source. The lists and
rules the tool builds come from what the person types, and `rockyou.txt` is
fingerprint-checked, so on an older hashcat the file to think about is a word
list fetched from somewhere else. The screen that first shows hashcat says so
when it is older than 8, and [How to trust this](trust.md#hashcat-is-the-part-you-have-to-check-yourself)
has the detail.

**59 and 60, the launchers.** Both launchers change into the tool's folder and
then start programs by name. On Windows that is enough, because cmd looks in the
current folder before PATH. In CI, on a Windows runner, a `py.cmd` placed
beside `run.bat` was executed, and a `where.bat` there stopped the tool from
starting at all. On other systems it takes a PATH that names the current
folder, which no shell has by default. `run.bat` now sets
`NoDefaultCurrentDirectoryInExePath`, which makes cmd leave the current folder
out of that search, and no longer calls `where`. It does not look at PATH
itself, so a PATH that names the tool's folder outright is still followed
there. `run.sh` finds its folder with the shell's own `cd` and `pwd`, and
before it looks anything up it drops every PATH entry that is relative or
leads to that folder. Tests now run both launchers for real, the Windows ones
in CI only. Unlike the files of finding 56, a planted program shows in
`git status`. Like them, it would run before any check of the tool's own.

### What ran

The tests that drive a real hashcat now run in CI on every push, three times on
Linux: with Ubuntu 24.04's hashcat 6.2.6, with Ubuntu 26.04's 7.1.2, and with
Homebrew's 8.1.0. The first two take the path with no resume and the third the
path with it. All three use the CPU through PoCL, so they say nothing about a
GPU driver.

A macOS job was tried and removed. The only device on GitHub's macOS runners is
a paravirtual GPU, and its Metal compiler failed to build hashcat's kernel for
this mode in two runs of three. hashcat stopped with exit code 250. The tool's
log recorded each of those batches as stopped and none as searched, which is
what it should do with a hashcat that fails. The screen of the search on its
own did not do the same until finding 66.

The unit suite ran in CI on Linux, macOS and Windows with Python 3.12, and on
Windows with 3.9. Windows skips the tests that need POSIX permissions,
symlinks, a real hashcat, the shell launcher or the recorder's terminal, and is
the only place the tests of `run.bat` run. Locally the suite ran on Python 3.9
and 3.15: 685 tests at commit `256903d`. At the same commit it ran once more
with hashcat 8.1.0 in reach, which adds the real-hashcat tests on an Apple-chip
Mac's GPU.

On hashcat 8.1.0 and an Apple-chip Mac, `--cache-path` and `--profile-dir` were
pointed at folders inside a scratch working folder for one mask batch and one
word-list batch. hashcat wrote its kernels, its per-list cache entry and its
session folder there and nothing new in its usual folders. The first batch of
each kind took about half a second longer while its kernel was rebuilt. This is
the measurement behind finding 46, which is still open.

### Not checked

- The offline-signing steps were read against Electrum's documentation and
  source. Nobody has clicked through them.
- The tool has not run on Tails. [Checking the tool on real Tails](checking-on-tails.md)
  lists what one sitting there would settle, with the offline check first.
- The tool has not been driven by hand on Windows or Linux. Its tests pass
  there.
- The real-hashcat tests in CI ran on the CPU only. The one GPU they have run
  on is an Apple chip's.
- The recorder in `demo/` is not part of the tool. It was written in this pass
  and not reviewed as closely.

### Still open

| #  | What                                                                                                                                          | Why                                                                                             |
|----|-----------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------|
| 23 | The working folder can find the password again in seconds until it is wiped.                                                                  | The stored position is what makes "show your password again" quick. A trade-off for the author. |
| 29 | There is no signed tag.                                                                                                                       | It needs the author's signing key.                                                              |
| 42 | A recorder or a remote session the tool cannot see.                                                                                           | Not detectable in general.                                                                      |
| 46 | hashcat keeps a cache entry per word list, and its session files, outside the working folder.                                                 | On hashcat 8 two options move them, measured above. A trade-off for the author.                 |
| 47 | Text typed into a shape as an exact part is on hashcat's command line while that batch runs, where other accounts on the machine can read it. | It could go into a mask file. A trade-off for the author.                                       |

The author chose, and the [eighth pass](#eighth-pass) took up 23, 46 and 47.

## Seventh review

An independent reviewer read the branch at commit `389a386` on 2026-12-31. It
was a separate AI session, given the repository and none of the notes of the
passes that wrote the code. It worked in scratch copies with forged wallets and
stand-ins for hashcat, and ran no hashcat itself. It reported thirteen
findings, 61 to 73 below, and the first four were holes in things this document
recorded as fixed. Each was reproduced here before its fix went in. Where
hashcat's behaviour was the question a real hashcat was used, with the
exceptions listed under
[Not checked in this review](#not-checked-in-this-review). Findings 74 to 77
came up while doing that. It is not a paid human audit either.

| #  | Raised                                                                                                                                                                                                                                                                                    | Status                                                                                                             |
|----|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------|
| 61 | A file planted in the tool's folder still ran inside the tool when it was named after a module that Python asks for and the system lacks. `subprocess` asks for `msvcrt` at every start and only Windows has one. A `msvcrt.pyc` with no source worked too.                               | **Fixed** in `9c87956`.                                                                                            |
| 62 | The wipe emptied the scrollback and then cleared the screen. tmux and GNOME's terminals clear a screen by moving its lines into the scrollback, so the key was left one screen above the prompt.                                                                                          | **Fixed** in `1e0041f`. Checked in tmux, not on a GNOME terminal.                                                  |
| 63 | `run.sh` checked the Python version with a plain `python3 -c` inside the tool's folder, so start-up code left by an installed package ran there before every start.                                                                                                                       | **Fixed** in `e236c15`.                                                                                            |
| 64 | The check on hashcat arguments looked at option names and not at the value of `-a`. hashcat 8's attack mode 8 loads the word after the hash file as a library, so a `recover-prefs.json` that came with the folder could have "show your password again" start hashcat on a planted file. | **Fixed** in `e345002`.                                                                                            |
| 65 | [How to trust this](trust.md) offered `git status` as the check on a folder carried from another computer. That folder's own `.git` can hide a changed file and can run a program when git is used.                                                                                       | **Fixed in the guidance** in `775844d`.                                                                            |
| 66 | The search on its own drew a batch that hashcat had stopped on as searched and queued its neighbours. Nothing on screen mentioned the failure.                                                                                                                                            | **Fixed** in `4386b66` and `04ff59e`.                                                                              |
| 67 | With chunks and no word list, the search on its own crashed at its second shape, and at once on every later start.                                                                                                                                                                        | **Fixed** in `4386b66`.                                                                                            |
| 68 | "Then up to 4 digits" ran exactly four digits and "then one or two symbols" exactly two, so each batch showed an example it never tried.                                                                                                                                                  | **Fixed** in `a8a4a9d`.                                                                                            |
| 69 | A comma or backslash in a shape went into hashcat's mask file unescaped. There a comma ends a character-set column, so `tiger,?d?d` was read as the set `tiger` and the mask `?d?d`, and the batch was logged as no match.                                                                | **Fixed** in `c3e344b`.                                                                                            |
| 70 | With `CDPATH` exported, `run.sh` could change into another folder of the same name and start the `recover.py` there. The fix for finding 60 opened this.                                                                                                                                  | **Fixed** in `e236c15`.                                                                                            |
| 71 | "Show your password again" jumps into the winning batch with `--skip`, which hashcat before version 8 refuses beside a mask file or `--increment`.                                                                                                                                        | **Fixed** in `5797e11`.                                                                                            |
| 72 | A chunk of 32 characters or more dropped out of the batches that join a chunk to a list word or to another chunk, and was still counted. hashcat takes at most 31 functions in a rule.                                                                                                    | **Fixed** in `23334d0`.                                                                                            |
| 73 | A found password that starts with a space, or ends in three or more, could not be carried to `--reveal`. The screen did not show the spaces and `--reveal` trims what is typed.                                                                                                           | **Fixed** in `0b28aef`.                                                                                            |
| 74 | The pool of typo variants around a chunk was built in full before its size was checked. Three typos around a short chunk is tens of millions of strings, and the search sat silent for minutes.                                                                                           | **Fixed** in `3d4ba1a`.                                                                                            |
| 75 | The guides and two comments said `--restore-position` takes only the position from hashcat's restore file. It also changes into the folder that file records.                                                                                                                             | **Stated** in `fb6b900`.                                                                                           |
| 76 | On Windows, hashcat before version 8 looks for its own files in the folder it is started from, the library for each hash type among them. The tool starts hashcat in its working folder.                                                                                                  | **Fixed** in `7ce5d8d`. Not run on Windows.                                                                        |
| 77 | "What I've tried" read an option's value as the batch's word list, so the stray-space batch showed as "every word in 20090d0a, then the character 'f'" and on through the letters of `frags.txt`. It ignored `--increment` too.                                                           | **Fixed** in `e4f3f37`. A chunk batch run from a mask file was still worded loosely until `23fe7af` (eighth pass). |

**61 and 63, code that is not the tool's.** Finding 56 moved the tool's folder
to the end of Python's search path. That stops a planted `json.py`, because the
real one is found first. It did nothing for a name that is found nowhere.
`subprocess` tries `import msvcrt` at every start and carries on when there is
none, and outside Windows nothing provides one, so the search ran on to the
tool's folder. The reviewer put `msvcrt.py` there, then a `msvcrt.pyc` with no
source beside it. Each ran inside the process that takes the password, under
the normal banner, on Python 3.9 and 3.15. `.gitignore` leaves `*.pyc` out, so
`git status` showed nothing. Finding 63 was a way in. `run.sh` checked the
Python version with a plain `python3 -c` after changing into the tool's folder,
so start-up code left by a bad package ran there and could write that file a
moment before the tool started.

The tool's folder now answers Python's search for `recover_core`, `recover_ui`
and `aes_cbc` and for nothing else, wherever it sits on the path and however
the tool is started. The version check carries `-E -s -S`. Tests plant source
under four names a system may lack, bytecode with no source under the same
names, and a `json.py` beside a tool started without `-S`. None runs. By hand,
the real tool was started through `sh run.sh` and as a bare `python3
recover.py` on both Pythons with the same files planted, and none ran. A folder
or compiled library named after one of the three modules still stops the tool,
because Python's own finder would take it in place of the `.py`.

**62, the wipe.** The wipe wrote `ESC[3J`, which empties the scrollback, and
then `ESC[2J`, which clears the screen. tmux and the terminals built on VTE
(GNOME Terminal and Console, so Tails) clear a screen by pushing its lines into
the scrollback. In those the key ended up one screen above the prompt after the
tool had said it was gone, where scrolling up reads it, and so does
`tmux capture-pane` from any process of that user. The Tails checklist put a
leftover key down to a terminal ignoring the sequence, and these terminals obey
it. The order is now home, clear, then empty the scrollback, which is what
ncurses' `clear` sends. In a private tmux 3.5a server the old order left the
text in the pane's history and the new order left none of it, through the
tool's own `clear_screen`. VTE's side is the reviewer's reading of its source.
No GNOME terminal was to hand, so step 2.6 of
[the Tails checklist](checking-on-tails.md) is the first real test of it.

**64, attack mode 8.** `unsafe_hashcat_args` checked option names and let any
value of `-a` through. hashcat 8 added attack mode 8, where the first word
after the hash file names a plugin, and a name that matches no shipped plugin
is used as a path and loaded as a library. Its own guide gives
`-a 8 /tmp/myfeed.so example.dict` as the example. The same check guards the
batch stored for "show your password again", so a working folder that came with
a wallet could hold a `recover-prefs.json` whose batch was `-a 8 ./x.so`, with
`x.so` beside it. The reviewer had the tool start a stand-in program with those
arguments at the press of `p`, with no question asked. Only modes 0, 1, 3, 6
and 7 pass now, however `-a` is spelled. Those are the modes the tool builds.
hashcat was not run against a planted library.

The reviewer also proposed refusing a stored batch that carries no fingerprint
of its lists. That was left as it is. The fingerprint is computed from files in
the same folder, so whoever plants the record can plant a matching one, and the
refusal would take "show your password again" away from anyone who found their
password with an earlier version.

**65, checking a carried folder.** [How to trust this](trust.md#run-the-commit-you-read)
gave `git rev-parse HEAD` and `git status --short` as the check on the copy
about to run, in a section that also covers a folder carried from another
computer. That folder brings its own `.git`. On git 2.54.0 a file was changed
and then marked with `git update-index --assume-unchanged`. It showed in none
of `git status --short`, `git status --short --ignored` and
`git diff HEAD --stat`, and a program named in the folder's `core.fsmonitor`
setting ran as soon as a status was asked for. The guide now says the two
commands check a copy cloned on the machine it runs on, and that the check on a
carried folder is a fresh download on the clean machine.
[Fully offline](offline.md) has people copy the folder across, and now says
that this step trusts the computer the folder comes from.

**66 and 67, the search on its own.** Any exit of hashcat other than "found"
came back from the batch runner as "nothing found". The search that runs on its
own hides a batch's own messages, so a batch hashcat had failed to start was
ticked as searched and its neighbours were queued. The log was right, and a
later run would have tried the shape again, but the person had been shown a
table of ticks. The reviewer ran it against a stand-in that exits 255 and got
six ticked shapes and no mention of a failure. The batch runner now has a third
answer for a batch that did not finish. The search stops on it, leaves the
shape unticked, and says that hashcat stopped and where to read why. The same
answer was being read as a miss in four more places, found while fixing this. A
parked long-shot started from the pause menu was marked as run. The shape
builder, the non-Latin pass and the first run each closed on a line about no
match. All four now say what happened.

Finding 67 was a crash. With chunks and no word list, the search queued shapes
that read a word list, and the second shape ended it with a `TypeError`, as did
every later start. Such shapes are no longer queued. The test for that showed
finding 74: the pool of typo variants was built in full before its size was
checked.

**68, 69 and 72, batches that did not try what they named.** "Then up to 4
digits", with the example `hunter07`, ran the mask `?d?d?d?d`, which is four
digits exactly. "Then one or two symbols" ran exactly two. Both now run every
length the title names, and their counts say so: 11,110 guesses a chunk where
there were 10,000, and 1,122 where there were 1,089. With hashcat 8.1.0 the
rewritten batch found a forged wallet's `hunter07`.

A comma or a backslash typed into a shape went into hashcat's mask file as
written. On the command line both are plain characters. In a mask file a comma
ends a character-set column and a backslash escapes what follows. The line
`tiger,?d?d` was read as the character set `tiger` and the mask `?d?d`. hashcat
tried `00` to `99`, the count matched what the tool expected, and the batch was
logged as no match. With hashcat 8.1.0 a forged `tiger,07` was missed before
the change and found after it, as were `tiger\07` and two passwords that end in
a comma and a backslash taken from a character set.

A chunk of 32 characters or more has no place in the batches that carry each
chunk as a hashcat rule, one function a character. With hashcat 8.1.0 a
31-character chunk in front of a list word was found and a 32-character one was
refused. The tool had counted it all the same. It now says so when such a chunk
is given, names what still tries it and how to have it tried everywhere, and
leaves it out of the rule file and the counts of those batches.

**70, `CDPATH`.** The fix for finding 60 replaced `dirname` with the shell's
own `cd`. With `CDPATH` exported, `cd` looks for a relative folder in the
places it lists before the current one, so `sh toolfolder/run.sh` could land in
another folder of that name and start the `recover.py` there, with the PATH
cleaning guarding the wrong folder. `run.sh` now unsets `CDPATH` first. It was
run under dash, bash, zsh and ksh.

**71, showing the password again on an older hashcat.** The replay of a winning
batch jumps in with `--skip`. hashcat before version 8 refuses `--skip` beside
a mask file, and most chunk batches become a mask file, so someone on Ubuntu's
hashcat who lost the paper could not have the password shown again. The
reviewer had read this in hashcat's source and not run it. A test that finds a
forged password in the second mask of a mask file, and asks for it again, was
pushed without the fix. It failed on 6.2.6 and 7.1.2 in CI and passed on 8.1.0.
With the fix all three pass. On a hashcat that cannot resume, a batch that
reads a mask file or grows its mask is now replayed from its start, and says
so. The same refusal for `--increment` is from hashcat 8's release notes and
was not seen in a run.

**73, spaces at the ends.** A found password is printed after an indent, so a
space at its start cannot be seen and spaces at its end show nothing.
`--reveal` trims what is typed and puts back at most two trailing spaces. A
wallet whose password was ` hunter2` could be found and never opened. A space
or tab at either end is now written as `\x20` or `\x09`, the form `--reveal`
already reads back. Forged wallets with a leading space and with three trailing
spaces open when the password is typed as shown.

**75, what a resume takes from the restore file.** With hashcat 8.1.0 a batch
was stopped partway in one folder. It was resumed from a second folder that
held a copy of the restore file and a different forged wallet. hashcat carried
on from the stored position, opened the first folder's wallet and lists, and
found that wallet's password. The command it ran was the one on its command
line, which is the property the tool relies on. A restore file planted under
the right name could point a batch at another folder's `hash.txt`, and the
batch would be logged as no match. Whoever can write that file can replace
`hash.txt` itself. Nothing changed in the tool, whose restore files are written
in the working folder. The guide now says a batch resumes only in the folder it
was stopped in. This read the fault too lightly. Finding 91 shows what such a
file could do, and the tool now reads the folder out of the file before it
resumes from it.

**76, an older hashcat on Windows.** hashcat's notes for 8.0 list two fixes
under Windows: "Fixed hashcat locating shared files from the working directory
rather than its executable path, which kept it from starting in other working
directories", and "Fixed libraries loaded by name being searched in the working
directory". The source of 6.2.6 and 7.1.2 (`src/folder.c`) agrees. On Windows
the function that finds the executable's path returns an empty string, so the
folders hashcat takes its shared files, its kernels and its sessions from are
all `.`. One of the shared files is the library for each hash type. The tool
starts hashcat in its working folder. An older hashcat for Windows would find
none of its files there, and every batch would end "hashcat stopped". Given a
`modules` folder that came with the working folder, it would load a library
that is not hashcat's. On Windows the tool now refuses a hashcat that does not
list `--restore-position`, once its fingerprint has been shown, and says where
to get the current one. The README says Windows needs version 8.

**77, the history did not say what a batch tried.** The history view words each
logged run from its hashcat arguments. It took any word that did not start with
a dash for a file or a mask, so the value of `-1` in the stray-space batch was
read as the word list and `frags.txt` as the mask. Everyone with chunks had that
line in their history. It also ignored `--increment`, so the fixed digits batch
of finding 68 would have read "then 4 digits" for a chunk list of more than
100,000 lines. The view now reads the arguments the way the rest of the tool
does and says "up to 4 digits" and "up to 2 spaces, tabs or line breaks".

### What the reviewer found sound

It checked these and reported nothing against them. The list of options the
tool passes on, against hashcat 6.2.6, 7.1.2, 8.0.0 and the development branch.
The handling of hashcat's exit in the interactive path, and the pairing of log
lines that decides whether a batch was searched. The statements about hashcat 8
in this document and in [How to trust this](trust.md). The working folder's
checks, the download path, the offline check, hidden input and the privacy
questions. The Electrum and Tails guidance, against the public pages. The CI
workflow and the recorder. `run.bat`, by reading.

### What ran in this review

Locally the unit suite ran on Python 3.9 and 3.15 at every commit of this
review: 735 tests at commit `7ce5d8d`, and 742 with finding 77. At that code the whole suite also ran
once with hashcat 8.1.0 in reach, which adds the real-hashcat tests on an
Apple-chip Mac's GPU. The other runs with hashcat 8.1.0 named above were on the
same Mac, with forged wallets in scratch folders.

The three demos were recorded again in `8bc367a`. The first batch now finds the
demo wallet's `hunter2`, where it took the fourth before: finding 68 as a
person would have met it.

CI ran on each push. The commit that carried the replay test without its fix,
`5bd139d`, failed on hashcat 6.2.6 and 7.1.2 as intended. `5797e11` and
`7ce5d8d` passed all seven jobs. The tests of finding 61 run on Windows there,
where the missing modules are other ones.

### Not checked in this review

- The wipe on a GNOME terminal or on Tails (finding 62).
- Anything on Windows by hand. The reason for finding 76 was read in hashcat's
  source and notes.
- hashcat loading a planted library through attack mode 8 (finding 64).
- hashcat's refusal of `--skip` beside `--increment` (finding 71).
- The reviewer's reading of VTE's source.

### Left as it is

- A stored batch with no fingerprint of its lists is still accepted (finding
  64).
- A batch that hashcat stops on with an error loses its resume point, so the
  next run starts it over. The reviewer noted this beside finding 66.
- The search on its own still rebuilds the capped pool each time it prices a
  shape with three or more typos. On this Mac that is 1.7 seconds a shape, with
  nothing on screen to show for it.
- A working folder that ran the first batches before finding 68 was fixed is
  not caught up. Those batches run once, when the wallet is first read, and the
  search on its own starts from shapes that hold a word, so a chunk followed
  only by digits is never among them. The chunk and list-word batch covered an
  ending only where the list holds it as a word of its own: `rockyou.txt` holds
  331 of the 1,110 endings of one to three digits and 6 of the 33 single
  symbols. Until the tool does this itself, build two shapes by hand from the
  home screen (2, "build an attempt myself"): one of your chunks then `1-3`
  digits, and one of your chunks then `1` symbol. With hashcat 8.1.0 the first
  of those found two forged passwords, `hunter62` and `Hunter534`, that the old
  batch missed and whose endings the list does not hold. The tool does this
  itself since the [eighth pass](#eighth-pass).
- The history view words every chunk batch that ran from a mask file the same
  way: "each of your chunks, then every possible short ending". That is how any
  list of up to 100,000 lines followed by a mask runs, so the line covers the
  digits batch, the symbols batch and every such shape built by hand, and it
  claims more than any of them tried. The log keeps the mask file's name and
  fingerprint and not what its masks were. Saying more means recording that
  with each run. The eighth pass records it.
- None of the first batches tries a chunk on its own, and the search on its
  own does not either. With `rockyou.txt` it is tried all the same, because
  line 4751 of that list is blank and the chunk and list-word batch puts each
  chunk in front of it: a forged wallet whose password was a capitalised chunk
  fell to that batch. With another list, or none, a chunk with nothing after
  it is tried only if built by hand. Since the eighth pass a first batch tries
  it.
- The run log counts the last mask only of a batch that ran from a mask file.
  The digits batch for 36 chunk variations tried 399,960 guesses and logged
  `tried=10000`, so "guesses tried" on the home screen reads low. Fixed in the
  eighth pass.
- The open list of the sixth pass stands: 23, 29, 42, 46 and 47. The eighth
  pass took up 23, 46 and 47.

## Eighth pass

The session that fixed the seventh review's findings carried on from commit
`533cbf3` on 2026-12-31, once that work had been merged. The author asked for
five changes. Three were findings this document listed as open, 23, 46 and 47,
and two came from the notes under [Left as it is](#left-as-it-is). The pass
built them test first and then read its own changes back. Findings 78 to 83
came up on the way. Findings 81 and 82 are faults in code this pass had just
written, and CI found 83 when the pull request was opened. Nobody outside the
session had reviewed any of it when this section was written. The
[ninth review](#ninth-review) has since, and the two claims of this section
that it showed to be too strong are marked where they stand. It is not a paid
human audit either.

### Closed in the eighth pass

| #  | Raised earlier                                                                                | What changed                                                                                                 | Commit    |
|----|-----------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------|-----------|
| 23 | The working folder can find the password again in seconds until it is wiped.                  | Once the password is found the tool has it typed back from the paper and then wipes the folder.              | `85c50ce` |
| 46 | hashcat keeps a cache entry per word list, and its session files, outside the working folder. | hashcat 8 keeps both in the working folder whenever the working files are in memory, and on disk when asked. | `3e19879` |
| 47 | Text typed into a shape is on hashcat's command line while the batch runs.                    | It reaches hashcat in a file in the working folder.                                                          | `b04cc4f` |

Four notes that the seventh review left as they were are done too:

- A chunk on its own is tried, by a first batch and by the search on its own
  (`4c49692`).
- A working folder whose first batches ran before finding 68 was fixed is
  caught up. The search on its own starts with a chunk and up to four digits
  and with a chunk and one or two symbols, and runs each wherever the log does
  not show that same batch as searched (`4c49692`).
- "What I've tried" says what each chunk batch tried (`23fe7af`). Entries
  logged before that keep the loose wording.
- The run log counts a batch of several masks at its full size (`23fe7af`).

**23, the way back to the password.** The working folder holds the chunks, the
hash and a record of which batch found the password and where in it. "Show
your password again" reads that record and takes seconds. It took the same few
seconds for anyone who copied the folder, and the folder stayed until its
owner thought to wipe it by hand.

A find now ends with the folder gone. Once the password has been shown and the
screen cleared, the tool asks for it to be typed back from the paper, hidden
as it is typed. The copy counts as right when the found password's bytes are
among those `--reveal` would try for what was typed, so a paper that passes
here opens the wallet there. That was too strong for a password the non-Latin
pass found, and finding 84 changed the rule: every byte string the found
password may open the wallet with has to be among them. A copy that is off can
be compared with the
password, which is shown again and cleared again. With the paper checked, the
offer to wipe the folder defaults to yes: straight away when the password
travels to a clean machine, and after the broadcast when the key is unlocked
on the machine that searched.

A wipe leaves the paper as the only copy. A paper that is lost, or wrong by
one character, means running the search again from nothing. The screens say
so while it can still be acted on: in the list of things to have ready before
the search, in red when the password is found, and in red at the wipe. Where
the check was skipped or failed, and when the tool is quit with a found
password still in the folder, Enter leaves the folder alone. That screen says
the folder is the only other way back, and the wipe has to be asked for.

What stays: a person can decline the wipe, and the folder then finds the
password again as before. The wipe overwrites files in place, which an SSD or
a USB stick does not guarantee, as the threat model below says.

**46, hashcat's own folders.** hashcat 8 takes `--cache-path` and
`--profile-dir`. The tool makes two folders in its working folder,
`hashcat-cache` and `hashcat-profile`, and names them on each start of hashcat
that reads or writes such files: every batch, the speed probe and the question
about the graphics card. It does so whenever the working files are in memory.
On disk it does so when started with `--hashcat-files-here`, and a working
folder started that way once goes on doing it. On disk it is a choice because
of what it costs, described below.

This was measured with hashcat 8.1.0 and hashcat's per-user folders pointed at
empty scratch folders, so that everything in them afterwards was new. With
both options set, the kernels, the entry for the word list and the session
folder were inside the working folder. Without them the word-list entry and
two compiled kernels were in hashcat's own cache. A stopped batch resumed with
the two folders named by relative path. hashcat's source at that version
(`src/folder.c`) agrees: the profile and the sessions move with
`--profile-dir`, everything hashcat can rebuild moves with `--cache-path`, and
the hash-mode libraries and the kernel sources stay with the installed
program.

One file is left in hashcat's own cache either way:
`module_options.so.cache`, beside an empty `kernels` folder. The tool asks
`hashcat --help` whether this hashcat takes the two options, which it cannot
know beforehand, and that start writes the file. It is hashcat's table of the
options its own modules take, and it came out byte for byte the same after
`--help` alone and after a batch against a forged wallet. It shows that
hashcat was run, as the installed program does, and nothing about what it was
run on.

Of what the two folders hold, the compiled kernels in the cache are loaded and
run. A working folder can arrive holding files the tool never wrote,
which is the case findings 19, 20 and 64 deal with, and a cache that came with
the folder could hand hashcat a kernel that hashcat did not build. So the tool
empties both folders every time it starts, before hashcat is given them, and
stops over a working folder where either cannot be emptied. That was not
enough by itself: until finding 91 was fixed, a planted restore file had
hashcat use two other folders. hashcat then
compiles its kernels again on each start of the tool. On an Apple-chip Mac
that was about half a second for the first batch of each kind. Nothing else
has been measured.

A hashcat older than 8 has neither option. Where the tool would have used
them it says where that hashcat keeps its files and waits for Enter, once for
a working folder. After a wipe that did not reach hashcat's folders it says
so and names the guide that tells how to clear them. `--run` goes on refusing
both options when they are typed, since the tool sets them.

**47, typed text on hashcat's command line.** Text typed into a shape as an
exact part was a word of hashcat's command line, and a command line is in the
process list for every account on the machine to read while the batch runs.
The chunks were never there: they reach hashcat in files in the working
folder, which only its owner can read. A mask that holds typed text now goes
the same way, in `typed-mask.hcmask`, with its custom sets as columns of that
file because hashcat refuses them beside a mask file. Watched in the process
list during real runs on hashcat 8.1.0, the typed text showed on 0 of 126
sightings, and on 129 of 129 with the change switched off.

The run log, the stored record of a winning batch and the restore file keep
naming the shape as it was built. Nothing already searched is searched again,
and "show your password again" still finds its batch. The command printed
under a batch names the file where it used to show the text.

Arguments typed after `--run` are on the tool's own command line before the
tool starts, so they go to hashcat as they came. The guides say so.

**The search.** The first batches gained one for a chunk alone. It is every
line of the chunk list, so it tries each chunk with each common ending too.
The search on its own now starts with three quick shapes: a chunk alone, a
chunk and up to four digits, and a chunk and one or two symbols. Each compiles
to the batch the first run logs, so a folder whose first run finished skips
all three. With hashcat 8.1.0 and a forged wallet whose password was
`Hunter534`, the shape for a chunk alone ran over the chunk list and found
nothing, and the shape for a chunk and up to four digits then found it.

**The history.** Chunks followed by a mask run as a file of masks, and the run
log named the batch by that file. The log now keeps a second line under such
a run, holding the batch as it was asked for, and "what I've tried" reads
that: "each of your chunks, then up to 4 digits". The line that decides what
counts as searched is unchanged. A batch of several masks that ran to its end
is logged at its full size. hashcat's last progress line gives the size of the
final mask only, which is how 399,960 guesses came to be logged as
`tried=10000`.

### Found in the eighth pass

| #  | Raised                                                                                                                                                                                                                          | Status                                                 |
|----|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------|
| 78 | A found password that is raw bytes, the non-Latin MultiBit case, crashed the reveal as soon as one attempt to decrypt failed. A wrong `.key` file was enough.                                                                   | **Fixed** in `71aa238`.                                |
| 79 | The search on its own queued "up to N typos" after every shape with a chunk in it. Only a chunk wrapped around a list word is widened to its typos, so any other shape was ticked as searched with typos that were never tried. | **Fixed** in `4c49692`.                                |
| 80 | The notes for a hashcat older than 8, finding 58 among them, were printed just before a screen that clears the terminal. They are said once, so nobody could read them.                                                         | **Fixed** in `afc55ea`. Not run with an older hashcat. |
| 81 | In this pass's change for finding 47, a custom-set flag given last with no value after it ended the tool with a traceback: `sh run.sh --run -- -1`.                                                                             | **Fixed** in `9aefa29`.                                |
| 82 | In this pass's change to the search, a shape lying within a starting shape was left out even when the starting shape was parked as too long and searched nothing.                                                               | **Fixed** in `9aefa29`.                                |
| 83 | The tool trimmed each line of hashcat's output before reading the password off it. hashcat 6.2.6 prints a password that ends in spaces as it is, so the password shown was those spaces short.                                  | **Fixed** in `d9b970b`. Found by CI on hashcat 6.2.6.  |

**78, raw bytes in the reveal.** A password MultiBit stored in a way that is
not valid text is carried through the tool as raw bytes. The reveal tries
several readings of a password in turn, and one of them rebuilds what MultiBit
would have kept of each character by way of UTF-16, which cannot hold such
bytes. The first reading normally opens the wallet, so that step was reached
only after a failure, and picking the wrong `.key` file was one way to get
there. It showed when the readings were written out as one list for the paper
check, which needs the same list. Raw bytes hold no characters for MultiBit to
have cut down, so they are left out of that step.

**79, typos that were never searched.** The step that widens a shape to "up to
N typos" was queued after every shape with a chunk in it. The typos are only
ever built for a chunk wrapped around a list word. For any other shape the
step compiled to the batch that had just run, and the shape was ticked. It is
the fault of findings 66 to 69 again: a tick for guesses nobody made. Those
steps are no longer queued.

**80, notes nobody could read.** Finding 58 was recorded as stated: a person
whose hashcat is older than 8 is told that it lacks fixes to how it reads
files. The note came after the last pause before the welcome screen, which
clears the terminal, and it is said only the first time a hashcat is seen. The
line saying a stopped batch starts over went the same way. The tool now waits
for Enter after them. This showed while a third note was being added at that
point for finding 46. No older hashcat was run.

**81 and 82, faults in this pass's own changes.** Both were found by reading
the finished changes back, after their tests had passed. The first read the
value of a custom-set flag without checking that one followed. The flag is now
passed on for hashcat to refuse. The second came from leaving out shapes that
lie wholly within a starting shape, since the starting shape searches them. A
starting shape the search parks as too long searches nothing. With a great
many chunks, or a slow machine, a chunk and up to four digits could be parked,
and a chunk and one or two digits was then never tried. Only the starting
shapes the search is set to run count now.

**83, spaces at the end, on hashcat 6.2.6.** The tool trimmed every line of
hashcat's output before it looked for the one that reports a find. hashcat
7.1.2 and 8.1.0 print a password that ends in a space as `$HEX[...]`, so the
trim cost nothing there. hashcat 6.2.6, which Ubuntu 24.04 packages, prints
such a password as it is, and the trim cut its spaces off. The password shown
was then one or more spaces short. Both reveals try one and two spaces on the
end of what they are given, so a wallet whose password ended in one or two
still opened, from a paper copy that was not the password. With three or more
it did not open. The stray-space batch exists to find these passwords. The
fault is older than this pass: finding 73 fixed how such a password is shown,
and was checked against hashcat 8.1.0 only. CI caught it on the first run of
this pass's commits, in a new real-hashcat test whose password ends in a
space. The line is now read with its end as it came, and a real-hashcat test
runs the stray-space batch itself against a forged wallet.

Two smaller things in the same reading. The new first batch showed the same
chunk three times as its examples, and now shows lines of the list it
searches. The screen that says the paper will be the only copy said the
password is shown once, which is untrue when the check fails and the person
asks to compare.

### What ran in the eighth pass

At the code of `bab090e`, the last commit of this pass to change what the tool
does, the unit suite ran on Python 3.9 and 3.15: 885 tests, 143 more than when
the seventh review ended. The whole suite then ran once with hashcat 8.1.0 in
reach, on an Apple-chip Mac's GPU. That adds 15 real-hashcat tests, five of
them new: typed text read from a mask file in attack modes 3, 6 and 7, text
that a mask file reads specially (a comma, a backslash, a leading `#`, a
trailing space), a win in such a shape shown again, a batch that adds no file
to hashcat's own folders when hashcat is told to keep them in the working
folder, and a stopped batch resumed with its files kept there.

Other runs with hashcat 8.1.0 were by hand, in scratch folders with forged
wallets. The process list was sampled while a batch with typed text ran, with
the change and without (finding 47). The same batch was run with and without
the two folder options, with hashcat's own folders pointed at empty scratch
folders, and what each left was listed (finding 46). The tool was started
from a scratch copy with `--hashcat-files-here`: it said where hashcat's
files were kept, printed commands that name the two folders, left kernels and
a session folder inside the working folder, and did the same on a second
start without the flag. The search on its own was run against the `Hunter534`
wallet described above.

The three demos were recorded again in `efaa1ef`, by the script. The first
batch, a chunk on its own, finds the demo wallet's `hunter2`, because the
chunk list holds each chunk with each common ending.

CI first ran on this pass at `b68af64`, when the pull request was opened. The
unit suite passed on Linux and on Windows. The real-hashcat tests passed on
hashcat 7.1.2 and 8.1.0. On 6.2.6 every password with typed text was found
from its mask file, and the one that ends in a space came back without it,
which is finding 83. The macOS job was still waiting for a runner when this
was written. With the fix for finding 83 the suite is 891 tests on both
Pythons, and the new real-hashcat test of the stray-space batch passed on
hashcat 8.1.0.

### Not checked in the eighth pass

- Finding 83 on a real hashcat 6.2.6, other than in CI. No such hashcat is
  installed where this pass was written.
- Anything on Windows by hand: typed text with non-ASCII characters going
  through a file, and the two folder options.
- The working files in memory with hashcat 8, on Linux or on Tails. A Mac has
  no `/dev/shm`, so the case where the tool moves hashcat's files unasked ran
  only in unit tests. The options themselves ran on the Mac.
- What recompiling the kernels costs on anything but an Apple-chip Mac.
- The notes for an older hashcat, with a real one (finding 80).
- No reviewer outside the session had read this pass. The
  [ninth review](#ninth-review) has since.

### Open after the eighth pass

| #  | What                                                                                                                                                       | Why                                                                                                                    |
|----|------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------|
| 23 | A person can decline the wipe, and the folder then finds the password again as before.                                                                     | Their choice. The screen says what the folder holds.                                                                   |
| 29 | There is no signed tag.                                                                                                                                    | It needs the author's signing key.                                                                                     |
| 42 | A recorder or a remote session the tool cannot see.                                                                                                        | Not detectable in general.                                                                                             |
| 46 | On disk, hashcat's files stay in hashcat's own folders unless the tool is started with `--hashcat-files-here`. With a hashcat older than 8 they always do. | The option costs a recompile of the kernels at every start. An older hashcat has no such option, and the tool says so. |
| 47 | Arguments typed after `--run` are on the tool's own command line.                                                                                          | They are there before the tool starts.                                                                                 |

Three notes under [Left as it is](#left-as-it-is) stand as they were: a stored
batch with no fingerprint of its lists is accepted, a batch that hashcat stops
on with an error loses its resume point, and the search on its own rebuilds
the capped pool each time it prices a shape with three or more typos.

## Ninth review

An independent reviewer read the eighth pass's commits, `533cbf3` to
`b68af64`, on 2026-12-31. Like the seventh it was a separate AI session, given
the repository and none of the notes of the session that wrote the code. It
worked in scratch copies with forged wallets, ran no hashcat and had no
Windows machine. It reported six findings, 84 to 89 below, a list of crashes
it met in older code (90), and four doubts it could not settle without a real
hashcat or a Windows console. Each finding was reproduced here before its fix
went in. Each doubt was then checked, with hashcat 8.1.0 where hashcat's
behaviour was the question. Two of the four were faults, 91 and 92, and 93
turned up beside them. It is not a paid human audit either.

One of its checks did not run. Its script planted links, a file with a second
name and folders closed to their owner in a scratch working folder, and the
safety check of its own session refused the script. It reported that and ran
nothing in its place. The check was made here afterwards, and findings 98 and
99 came out of it.

### Found in the ninth review

| #   | Raised                                                                                                                                                                                                                                                                                         | Status                                                                                    |
|-----|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------|
| 84  | The check of the paper copy passed a paper that `--reveal` could not open the wallet with. It asked whether the bytes hashcat matched were among those `--reveal` tries for what was typed. A password the non-Latin pass found opens the wallet with other bytes, the ones MultiBit kept.     | **Fixed** in `750ee2e`.                                                                   |
| 85  | On Windows the wipe, and the emptying of hashcat's two folders at each start, followed a directory junction out of the working folder and destroyed the files it led to. Python reports a junction as an ordinary folder.                                                                      | **Fixed** in `fb7690e`. Reproduced on Windows in CI.                                      |
| 86  | The search on its own drew a shape as searched when the shape could not be built, as when a chunk is wrapped in more ways than a rule file is allowed to hold.                                                                                                                                 | **Fixed** in `beb0b69`.                                                                   |
| 87  | A `tried=` or `pos=` number cut short in `runlog.txt` ended the tool with a traceback before the menu, on every start.                                                                                                                                                                         | **Fixed** in `3f518f5`.                                                                   |
| 88  | Text typed into a shape was read back from the run log as the start of another batch when it held ` RUN `, a line break, or another character Python splits lines at. The batch it belonged to stopped counting as searched.                                                                   | **Fixed** in `3f518f5`.                                                                   |
| 89  | After a wipe the tool went by the present start alone when it said whether hashcat's own folders still held anything. A folder that had run batches with those files outside, and later with them inside, was wiped without a word about the earlier ones.                                     | **Fixed** in `6e2be1b`.                                                                   |
| 90  | Four inputs ended the tool with a traceback, all in code older than the eighth pass: a superscript digit at a numbered prompt, a `--run` mask holding a byte that is not UTF-8, a word of a batch longer than 255 bytes on Python 3.9, and a prefs file holding something other than settings. | **Fixed** in `7e6f0d4`.                                                                   |
| 91  | A restore file that records another folder sent hashcat 8 to that folder for everything its command line names: the wallet's hash, the lists and the two folders for its own files. The reviewer's first doubt. Finding 75 and the eighth pass had both made less of it.                       | **Fixed** in `b72bed6`. Reproduced with hashcat 8.1.0.                                    |
| 92  | On Windows a character outside the first 65,536, an emoji for one, reached both hidden prompts in two halves, and the tool could not turn such text into bytes. The reviewer's second doubt.                                                                                                   | **Fixed** in `64449e5`. Not run at a Windows console.                                     |
| 93  | Between hashcat finding the password and the screen that shows it, the tool wrote four notes. An error from any of them, a full disk for one, ended the tool with the password not yet shown.                                                                                                  | **Fixed** in `2261c43`.                                                                   |
| 94  | Two guides said things the code does not do: that a typed mask always reaches hashcat in a file, and that the reveal cannot use MultiBit's bytes on Windows.                                                                                                                                   | **Fixed** in `9ca7511` and `4126587`.                                                     |
| 95  | On Windows, text with non-ASCII characters typed into a shape now reaches hashcat as UTF-8. Before the eighth pass it went in the system's code page. The run log names the batch the same way before and after. The reviewer's third doubt.                                                   | **Stated** here. Not run on Windows.                                                      |
| 96  | Nothing stops a second copy of the tool from starting in a working folder that a first copy is using. The reviewer's fourth doubt.                                                                                                                                                             | **Stated** in the guide in `4126587`. Open.                                               |
| 97  | The stray-space batch finds nothing on hashcat 6.2.6. Found by CI.                                                                                                                                                                                                                             | **Retired** in `2f2065a`: the tool runs no hashcat older than 8. The cause was not found. |
| 98  | The wipe, and the emptying of hashcat's two folders at each start, overwrote a file that has a second name in another folder (a hard link). The two names are one file, so it was destroyed under the other name as well.                                                                      | **Fixed** in `554e463` and `25fecdf`. Reproduced on macOS.                                |
| 99  | The wipe said how many files went and nothing of those it could not remove: a file another program holds open on Windows, or a folder the tool may not list. The working folder stayed, and the screen read as if it were gone.                                                                | **Fixed** in `1d47f4e`.                                                                   |
| 100 | The fingerprint the tool keeps of hashcat covers one file. With Homebrew that file is a script of 133 bytes that starts the real program. In the hashcat.net download it is a launcher of 41 KB beside a library of 4 MB and 786 modules. A change to the code hashcat loads goes unseen.      | **Stated** in the trust guide in `097b5eb`. Open.                                         |

**84, a paper that passed and did not open the wallet.** The non-Latin pass
hands on the password as the text the person remembers, and the wallet opens
with what MultiBit kept of that text. The check compared the typed copy with
the bytes of the text. Where the screen had written part of the password as
`\x` and two characters, for a character that shows as nothing or a space at
the end, a paper copied from the screen passed the check. `--reveal` then read
those four characters as the byte they stand for and had no way from there to
what MultiBit kept. With three forged wallets the check accepted the paper and
`--reveal` refused it, which is the one outcome the check exists to prevent,
since the wipe follows it. The check now wants every byte string the found
password may open the wallet with, as found and as MultiBit kept it, to be
among those `--reveal` tries for what was typed. `--reveal` gained the reading
it lacked: the text that written-out bytes spell, as MultiBit kept it. Across
six forged wallets and three ways of typing each, no paper passes that
`--reveal` cannot use. One spelling fails the check although `--reveal` opens
the wallet with it, the password typed as raw bytes. That errs towards keeping
the folder.

**85, a junction on Windows.** A directory junction points one folder at
another and takes no administrator rights to make. `os.path.islink` and
`Path.is_symlink` both answer no for one, and `os.walk` goes into it, on
Python 3.9 and 3.15 alike, as the standard library's source shows. The tool
refuses a working folder with a link in it, and its shredder removes a link
without following it. Both relied on those calls, so a junction passed as a
folder. The wipe overwrote and deleted what it led to, and so did the emptying
of `hashcat-cache` and `hashcat-profile` at each start, which the eighth pass
added. Four tests that build a real junction were pushed without the fix, in
`8f0a47f`, and all four failed on both Windows jobs in CI: in two the files
outside were gone, and in two the working folder was accepted. The tool now
reads the reparse tag itself and treats any entry that stands for another path
as a link, and the shredder no longer uses `os.walk`. A folder kept by
OneDrive carries a reparse tag without that meaning and is still a folder.
Both Windows jobs pass with the fix.

**86, ticks for shapes that never ran.** A chunk wrapped around a list word is
baked into a rule file of at most 100,000 rules. The search priced such a
shape without building it, and a shape over the cap failed only when its turn
came. It was then drawn as searched and its neighbours were queued. With the
chunks `hunter` and `Tiger`, 93 shapes were drawn as searched and 85 had been
built. It is the fault of findings 66 to 69 and 79 once more. A shape that
cannot be built is now found out when it is priced and never queued, and a
shape that fails later is set aside without a tick. The search was replayed without hashcat for
four chunk lists, before and after. The shapes that reach hashcat are the same
ones, and what is drawn as searched now equals what was built. In three of the
four lists no shape with typos in a chunk could be built at all, which is
noted under [Left as it is in the ninth review](#left-as-it-is-in-the-ninth-review).

**87 and 88, reading the run log back.** The run log is written a line at a
time and read back to decide what has been searched. A number cut short by a
full disk or a killed process raised an error that every later start hit
before the menu. A batch's entry was found by looking for ` RUN ` anywhere in
a line, and lines were split wherever Python splits them, which includes
characters that can sit inside typed text, the line separator among them. Text
typed into a shape could therefore read back as the start of another batch,
and the batch it belonged to lost its result and was searched again. The log
is now read by the rules it is written by. An entry starts at the start of a
line, a line ends at a line feed only, and a carriage return or a line feed
inside a word is written out. A number that cannot be read counts as missing.
The author's own run log was checked by count alone, with none of it shown:
every line in it that holds ` RUN ` starts a batch.

**89, what earlier runs left outside.** With hashcat's files kept in the
working folder a wipe reaches them, and the tool said nothing more. A folder
can have run its first batches with those files in hashcat's own folders and
been switched over later. The prefs now record that hashcat has kept files
outside, from the first batch that does. The wipe and the switch both say that
the earlier files are still there, and name the guide that tells how to clear
them.

**90, four crashes.** `"²".isdigit()` is true and `int("²")` raises, which
four prompts ran into. A byte that is not UTF-8 in a `--run` mask is how the
byte MultiBit kept of an accented letter is typed by hand. The run log, the
detail log and the name of the restore file encoded it strictly, and now carry
it as it was typed. A real-hashcat test finds a forged wallet's password
through such a mask. On Python 3.9 `Path.is_file()` raises for a name too long
to be a file, where later versions answer no. The prefs file is read back from
the working folder, so a list where the record of hashcat belongs, or text
where a rate does, is now read as no setting. A record of hashcat that is no
record gets the warning a changed hashcat gets.

**91, a restore file that points elsewhere.** On a resume hashcat 8 changes
into the folder its restore file records and sets its own folders up again
from there (`check_restore_cwd` in `src/restore.c` at 8.1.0). The tool passed
`--restore-position` for any file under the batch's name. Finding 75 recorded
this as a way to have a batch logged as no match and changed nothing. The
eighth pass then gave hashcat two folders by bare name and wrote that nothing
found in them is handed to hashcat. Both made too little of it.

With hashcat 8.1.0 and forged wallets, a restore file was edited to name a
folder inside the working folder, by that folder's bare name. Run with the
options the tool passes, hashcat used that folder's `hashcat-cache`: it wrote
its compiled kernels there and left the working folder's own alone. Kernels
planted there would have been loaded. In a second run, through the tool, the
batch came back with the password of the wallet in the other folder and the
tool showed it as found. A working folder that arrives with such a file needs
to know nothing about the machine it lands on.

The tool now reads the folder out of the restore file, the 256 bytes after its
version number, and passes `--restore-position` only when that names the
folder it is in, under any of that folder's names. Any other file is removed,
the batch runs from its start, and a line says so. A working folder that was
moved or copied gets the same treatment, where it used to search the old
folder if that still existed. The real-hashcat test that covered a moved
folder now leaves the old one whole, with a wallet whose password lies in the
part still to search, and fails without the fix. The two folders are still
named without their path. A whole path would have to survive the code page on
Windows, and hashcat no longer leaves the folder.

**92, an emoji typed blind on Windows.** `getpass` on Windows reads the
keyboard through `msvcrt.getwch()`, one UTF-16 unit at a time, and adds each
unit to the text as a character. A character outside the first 65,536 is two
units, so it arrived as two halves that Python will not encode. Both prompts
that hide typing use `getpass`: the check of the paper copy and `--reveal`.
The halves are now joined where the text is read. This was read in the
standard library at 3.9 and 3.15 and reproduced by handing the prompts such
text. No Windows console was at hand.

**93, a find lost to its own notes.** hashcat prints the password once and the
tool keeps it in memory. Before the screen that shows it, the tool closed the
detail log, saved the measured rate, saved which batch had won, and wrote the
find to the run log. An error from any of the four ended the tool. Nothing had
recorded the batch as finished, so the way back was to search it again from
its start, which for a parked shape can be days. The find is now noted in one
place, which reports a note it could not write and lets the password through,
and the detail log drops a line it cannot write. This came out of the
reviewer's remark that a folder, or a file that cannot be written, under a
name the tool writes to raises an error nobody catches. For a write that
happens before hashcat starts that is still so, and is listed below.

**94, two guides.** [Running hashcat by hand](hashcat-by-hand.md) said the
helper hands a typed mask to hashcat in a file. It does for a batch laid out
as its own are: the mode, the mask and the list, with custom sets in front at
most. With any other option the mask is on hashcat's command line as well, and
the guide now says which. [Non-Latin and accented passwords](non-latin-passwords.md)
sent Windows users to another machine for the reveal, which has not been
needed since the tool got its own AES.

**95, typed text on Windows.** hashcat takes its arguments as bytes, and a
Windows program built that way is handed them in the system's code page. Until
the eighth pass a typed part of a shape was one of those arguments. It is now
a line of a UTF-8 file, the bytes macOS and Linux always gave it. The run log
names the batch by the shape as it was built, so a batch logged before the
change reads as searched although the bytes tried then were other ones.
Neither form is what MultiBit kept of such text, except where the code page
happens to agree with it, as 1252 does for an accented Latin letter. The
non-Latin pass is the part of the tool that searches what MultiBit kept.
Nothing here was run on Windows.

**96, two copies in one folder.** A second copy started in the same working
folder shares the first one's run log and restore files. A result is matched
to its batch by where it stands in the log, so two copies writing at once can
put a result under the wrong batch. Since the eighth pass a start also empties
`hashcat-cache` and `hashcat-profile` when hashcat's files are kept there,
under a hashcat the first copy is running. That hashcat has loaded its kernels
by then. What it loses is the file hashcat uses to refuse a second run of the
same session. The guide now says to run one copy at a time. A lock would
enforce it, and needs one more module on the list of what the tool may import,
a different one on Windows.

**97, the stray-space batch on hashcat 6.2.6.** The batch appends one or two
characters from a set given in hex: a space, a tab, a carriage return and a
line feed. In CI on hashcat 6.2.6 it runs both lengths to the end and finds
nothing against a forged wallet whose password is `sesame` and a space. On
7.1.2 and 8.1.0 it finds it. hashcat reports no error, and the cause is not
known. A password that ends in a stray space is therefore not found by that
batch on the hashcat Ubuntu 24.04 packages, and the tool does not say so.

The author decided, the same day, that the tool refuses a hashcat older than
version 8 on Linux as it already did on Windows. It was built as one rule for
every system, macOS included: left out, a Mac would have kept the fault and
the paths for an older hashcat, which no CI job runs against a real one. The
tool tells the versions apart by whether hashcat lists `--restore-position`
among its options, as it did before. A hashcat that will not start lists
nothing and would have been called old, so it now gets a screen of its own
with what the system or the program said. The fault itself is not explained.
It is retired because the version that has it is no longer run.

Ubuntu packages 6.2.6 and 7.1.2, so the install step for Linux became the
hashcat.net download, and three things turned up on the way. Given the
unpacked folder at its prompt, the tool took `hashcat.exe` on Linux, because
the download holds the Linux and the Windows program side by side and the
Windows name was tried first. The name is now chosen by system. A hashcat that
is refused is no longer remembered as the one the tool ran, so the hashcat 8
installed in its place is met as new and not as a swapped program. The third
is finding 100.

**98, a file with a second name.** A hard link gives one file a second name,
and each of the two is an ordinary file to every link test the tool makes. The
shredder tested for a link and then overwrote in place. A word list linked
into the working folder to save the space of a copy, or a wallet file kept
there the same way, was filled with random bytes under the name its owner
kept, by the wipe. Where hashcat's files are kept in the working folder, the
emptying of `hashcat-cache` and `hashcat-profile` at each start did the same
to one under those names, without a question. The tests that show it read
random bytes back under the other name. The shredder now removes only the name
of a file that has more than one, as it does for a link, and the wipe says how
many files it removed without overwriting them.

The first fix also refused a working folder that held such a file. That was
withdrawn in `25fecdf`, because a count of two names does not prove a hard
link. ntfs-3g, the driver Linux usually opens a Windows disk with, counts a
file's short DOS name as a second name unless it is mounted with
`posix_nlink`, by its manual. A folder first used on Windows would have been
refused on Linux over the first file Windows wrote there under a long name. On
such a disk the wipe now deletes those files without overwriting them and says
how many. Making a hard link takes no privilege on Windows, so the tests run
there as well. hashcat 8.1.0 left no file with two names in its own folders on
the machine this was written on.

**99, a wipe that left files and said nothing.** The wipe printed the number
of files that went. One it could not delete was left out of the number without
a word. The working folder stays in that case with the file in it, and what
the screen said before the wipe is that wiping removes the way back to the
password. After a wipe the tool now looks at what is still under the folder
and says how many things were left, where they are, and to delete the folder
by hand, which overwrites nothing. A folder it may not list counts once for
whatever it holds. A folder closed that way inside `hashcat-cache` already
stopped the tool at the start, with the folder named.

**100, what the fingerprint of hashcat covers.** The tool remembers the
SHA-256 of the file it starts and stops if that changes, which finding 9
records as a tripwire for a swapped program. The file it starts holds little
of hashcat. Homebrew's `hashcat` is a script of 133 bytes that sets a folder
and starts `hashcat_bin` beside it. In the hashcat.net download, `hashcat.bin`
is 41 KB and `hashcat.exe` 79 KB, beside a library of 4 MB, 786 modules and
the OpenCL kernels. Someone who can write to hashcat's folder can change any
of those and the fingerprint stays the same. The trust guide said the
fingerprint covers the executable only, which read as if the executable were
the program. It now says what the file is in each case. Covering the code
means deciding which files count for each way hashcat can be installed, and
leaving out the ones hashcat writes into the same folders. That has not been
built.

### Left as it is in the ninth review

- The search on its own queues typos in a chunk only for a chunk wrapped
  around a list word, and such a shape is over the rule cap for all but the
  smallest chunk lists. Of the four lists replayed for finding 86, only the one
  holding the single chunk `a` had a typo shape that could be built. For an
  ordinary chunk list the search on its own tries no typos inside a chunk, and
  since finding 86 it no longer shows that it did. Searching the pool of typos
  as a word list of its own would lift this. It has not been built.
- A folder, or a file that cannot be written, under a name the tool writes to
  stops the tool with Python's own error. Where that happens before hashcat
  starts, nothing is lost. `typed-mask.hcmask` is one more such name since the
  eighth pass.
- A restore file that names this folder and holds a position near the end of
  its batch still makes the batch resume there, and a planted run log can
  still say a batch was searched. A working folder that arrives from somewhere
  else can say what it likes about what has been searched. "Start over", under
  "what I've tried" on the home screen, clears both.
- A lone half of a character at a hidden prompt, which no keyboard sends,
  still raises an error.
- On a Windows disk opened from Linux through ntfs-3g, a wipe deletes the
  files Windows wrote under long names without overwriting them, as finding
  98 says. Reading a file's DOS name there would tell a short name from a
  hard link. It has not been built.
- When the password is to travel to a clean machine, the tool checks the
  paper against what hashcat matched and wipes without opening the wallet
  itself. hashcat's test for this kind of wallet wants a first byte that
  starts a private key and 32 bytes that are all base58, which a wrong
  password passes about 1.6 times in 10^22. A match is taken as the password.
- A `--run` batch of several masks has no size the tool knows beforehand, so
  the run log still counts it at hashcat's figure for the last mask, and
  "what I've tried" reads low for it. What counts as searched does not depend
  on that number.

### What ran in the ninth review

The unit suite ran on Python 3.9 and 3.15 at each commit: 967 tests at
`2261c43`, 76 more than when the eighth pass ended. Each new test was seen to
fail before its fix. At `2261c43` the whole suite also ran once with hashcat
8.1.0 in reach, on an Apple-chip Mac's GPU. That is 18 real-hashcat tests, of
which the one for a hashcat that cannot resume is skipped there. One is new, a
typed mask with a byte that is not UTF-8, and the test of a moved working
folder was rewritten for finding 91.

One run with hashcat 8.1.0 was by hand, in a scratch folder with a forged
wallet and hashcat's per-user folders pointed at empty scratch folders: a
batch stopped partway, its restore file edited to record another folder, and
the batch resumed. What each folder held afterwards is under finding 91.

CI ran on each push. `8f0a47f`, the junction tests without their fix, failed
on both Windows jobs, on those four tests and on nothing else. At `4126587`,
the last commit before this section was written, the unit suite passed on
Linux and on both Windows jobs, and the real-hashcat tests passed on hashcat
7.1.2 and 8.1.0. On 6.2.6 the stray-space test failed and nothing else did,
which is finding 97. The macOS job passed at `fb7690e` and was still waiting
for a runner at `4126587`.

Findings 98 and 99 came after the paragraphs above were written. At `25fecdf`
the unit suite ran on Python 3.9 and 3.15: 985 tests, 18 more. The tests of
each fault failed before its fix. The wipe was run by hand in a scratch folder
over a list that had a second name outside it, once with a folder it could not
list in the way. Each time the list read the same afterwards under its other
name. The wipe said one file had only been removed, and with the closed folder
it said one thing was left. In CI at `25fecdf` the unit suite passed on Linux,
macOS and both Windows jobs. The hard-link tests ran on all four, and so did a
test that a file with one long name is still overwritten. The two tests of a
folder that cannot be listed are skipped on Windows. The real-hashcat tests
stood as before: passing on 7.1.2 and 8.1.0, and failing on 6.2.6 on the
stray-space test alone.

The change to hashcat 8 only came last. At `319fc27` the unit suite ran on
Python 3.9 and 3.15: 1000 tests, 15 more. The tests of the refusal, of the
screen for a hashcat that will not start, of the Linux install steps and of
which program is taken from the unpacked folder failed before the code was
written. The archive `hashcat-8.1.0.7z` was downloaded from hashcat.net and
its PGP signature verified with gpg against the key whose fingerprint
hashcat.net gives, `A708 3322 9D04 0B41 99CC 0052 3C17 DA8B 8A16 544F`. CI
pins the SHA-256 of that file.

The tool was started by hand twice in a scratch copy, on a Mac, with a script
standing in for hashcat on the PATH. One printed the options of hashcat 6.2.6
and the other failed the way a program with a missing library does. Each time
the tool showed the script's fingerprint, waited, ran it, and stopped with
exit code 1: the first on the screen for a hashcat older than 8, the second
on the screen for one that would not start, with the library's name in it.
Neither script was remembered in the working folder.

In CI at `4d463ac` the real-hashcat jobs changed with the rule. Two install
that archive, on Ubuntu 24.04 with PoCL 5.0 and on Ubuntu 26.04 with PoCL 6.0,
by the commands the README now gives. A third keeps Homebrew's 8.1.0. Each ran
20 real-hashcat tests: 18 passed and two were skipped, the one for a hashcat
that cannot resume and the one for a hashcat that is refused. The stray-space
test passed on all three. The test that hashcat, told to keep its files in
the working folder, adds none to its own folders now watches the whole
unpacked folder, and passed there. After the tests that folder held a `cache`
folder with the kernels, an entry for each word list and the table of module
options, and nothing else new. A fourth job installs Ubuntu 24.04's own
hashcat 6.2.6 and calls the refusal with it: the real 6.2.6 was refused as
older than version 8, and not as a program that would not start. The unit
suite passed on Linux and on both Windows jobs. The macOS job was still
waiting for a runner.

### Not checked in the ninth review

- Anything on Windows by hand. Findings 85, 92 and 95 rest on CI, on Python's
  source and on hashcat's source. How hashcat for Windows spells the folder in
  its restore file is taken from its source to be the system's code page. If
  that is wrong, a batch on Windows starts over where it could have resumed,
  and says its progress belongs to another folder.
- Finding 97 on a real hashcat 6.2.6, other than in CI.
- Finding 99 on Windows with a file that another program holds open.
- Finding 98 on a filesystem that reports one name for a file that has two,
  as some network shares do. The count of names is the filesystem's, and the
  old behaviour stays where it is wrong.
- ntfs-3g itself. What it reports for a file with a short name is taken from
  its manual.
- hashcat's behaviour as the reviewer read it, beyond the points a finding or
  a doubt turned on. The reviewer ran no hashcat.
- The demos have not been recorded again. What they show is unchanged. The new
  lines appear only for a folder whose progress was saved elsewhere, or whose
  earlier batches left hashcat's files outside.
- The refusal from the tool's own start with a real older hashcat. CI calls
  the function that refuses with the real 6.2.6. The whole start, from finding
  hashcat to the screen that stops, ran with a script standing in for it, and
  on a Mac only.
- The hashcat.net download on Windows, and on a Linux machine with a graphics
  card. CI ran it on Ubuntu, on the processor.
- hashcat 8.0. Every run was 8.1.0, and no 8.0 was run to see that it lists
  `--restore-position`.
- The README's Linux commands on anything but Ubuntu 24.04 and 26.04.
- Paths the tool still has for a hashcat that cannot resume. Nothing reaches
  them now, and they have not been removed.

### Open after the ninth review

| #   | What                                                                                                   | Why                                                                                                                             |
|-----|--------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------|
| 96  | Two copies of the tool can share a working folder.                                                     | A lock needs a module the tool does not import today. The guide says to run one copy.                                           |
| 100 | The fingerprint of hashcat covers a launcher or a two-line script, and none of the code hashcat loads. | Covering the code means choosing the files for each way hashcat is installed. The trust guide says what the fingerprint covers. |

Finding 97 left this list when the author decided that the tool runs no
hashcat older than 8. The open list of the eighth pass stands as well: 23, 29,
42, 46 and 47.

## Tenth review

A review on 2027-01-01 asked one question of the whole repository at
`d182a50`: how could a person using this lose their coins without meaning to,
through malware or otherwise. It was an AI session working for the author, as
the eighth pass was, and it is not a paid human audit. It read before it ran
anything, reported seven findings, 101 to 107, and then fixed the ones that
were its to fix, each with a test seen to fail first.

It found no path that sends, logs or writes a password or a key, and no new
way for the tool to delete a `.key` file without asking. Five of the seven
findings are outside the code that the earlier reviews read: which copy of the
tool a person ends up running, who they are told to trust, and what else on
the machine sees the screen. The commits since the ninth review, `4abd3f2` to
`d182a50`, had not been reviewed by anyone but the session that wrote them.
This review read those that touch the wipe, the signing steps and the start of
the tool, and did not read the keyboard-layout tables.

### Found in the tenth review

| #   | Raised                                                                                                                                                                                                                                                                                                                                     | Status                                                                                                                                          |
|-----|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------|
| 101 | A person cannot tell this tool from a copy of it. The README said to download the ZIP and named no address, there is no signed release (finding 29), and the hand-off to a clean machine said to download the tool again without saying from where. A fake needs only to look the same until it is given the `.key` file and the password. | **Partly fixed** in `9a47be9`: the address is printed at the hand-off and given in the README and the trust guide. A signed release stays open. |
| 102 | Nothing warned about recovery fraud. No page and no screen said that nobody needs the `.key` file, the password or the working folder to help. Issues were open with no template, so a person asking for help could attach `hash.txt` in public.                                                                                           | **Fixed** in `9a47be9`.                                                                                                                         |
| 103 | The gate before a secret noticed asciinema, BSD `script` and SSH. It said nothing inside tmux, GNU screen, an editor's terminal, Warp or a shell started by an AI coding agent, and asked nothing about capture running in the background.                                                                                                 | **Fixed** in `0a475ba` for what sets a variable. The rest is asked about and taken on trust (finding 42).                                       |
| 104 | A wipe overwrote every file in the working folder and asked only about those that looked like a `.key`. A `multibit.wallet`, a `wallet.dat` or an export with no password saved under another name went with the working files.                                                                                                            | **Fixed** in `0a3e727`. Reproduced first.                                                                                                       |
| 105 | The broadcast step ended with "Safe to turn wifi back on here now" while the process still held the key and the password, and before the working folder was offered for wiping.                                                                                                                                                            | **Fixed** in `8116982`.                                                                                                                         |
| 106 | The README's Linux and Windows steps unpacked hashcat with no check of the download. The check was one link away.                                                                                                                                                                                                                          | **Fixed** in `9a47be9`.                                                                                                                         |
| 107 | An AI coding agent run in a checkout that holds a real working folder can read `tmp/` and send what it reads to its provider. No setting in the repository denies that.                                                                                                                                                                    | **Open.** The author's to decide.                                                                                                               |

**101, which copy of the tool.** The clean machine is where the `.key` file
and the password meet, and the tool a person runs there is the one they
downloaded there. The hand-off said "Downloading it again there is safest" and
gave no address. A person on a fresh Tails, with no bookmark, searches for the
name. Whatever that search returns, a fork or a look-alike site, then asks for
the `.key` file and the password, and nothing in this repository can stop a
copy of itself from sending them. The hand-off now prints the address and says
that a copy from anywhere else is not this tool. The README gives the address
in the download step and the trust guide has a section on it.

An address does not prove the contents. The README still has a person take
whatever `main` held at that moment, and there is no signed tag or release to
check a download against. That is finding 29 and it stays open.

**102, recovery fraud.** People who have lost a wallet are approached by others
who offer to recover it, and the files this tool works with are exactly what
such a person asks for. `hash.txt` looks harmless and is the whole search: with
it anyone can find the password, and the password then decrypts most of the
first private key from the same file. The repository's issues were open to a
blank report, and nothing told a person not to attach their working files to
one. The README now has a section near the top, the first screen of the tool
says it in three lines, `SECURITY.md` says it again and says how to report a
weakness in private, and an issue template opens with the warning. Blank
issues are turned off so that the template is what a person sees.

`SECURITY.md` points at GitHub's private vulnerability reports. Whether that is
switched on for the repository was not checked.

**103, a terminal that keeps what it shows.** Clearing the screen and its
scrollback does nothing for text that has already left the terminal. A tmux or
screen server holds each pane's text, and any program running as the same user
can ask for it. An editor's terminal is readable by the editor's extensions.
A shell started by an AI coding agent sends what is printed to the agent's
provider. Each of these sets a variable in the shells it starts: `TMUX`, `STY`,
`TERM_PROGRAM` as `vscode` or `WarpTerminal`, and `CLAUDECODE`. The gate now
names the first it finds, says what that program does with a secret, and asks
with no as the default, as it does for a recorder. `CLAUDECODE` was read in
the agent's shell on the machine this was written on, and `TMUX` by starting
a tmux there. `STY`, `vscode` and `WarpTerminal` are as those programs are
known to set them and were not seen here.

A variable can be unset, and much capture sets none: Windows Recall, a
screen-capture app, a terminal that logs its sessions. The general checks have
one more question for those. The answer is taken on trust, which is finding 42.

The demo recorder starts the tool without these variables, so a recording
reads the same whether or not it was made from inside one of them.

**104, a wipe and the files it did not write.** The wipe asked about a file
named like a `.key` and about one that opens the way a MultiBit export does.
Everything else in the folder was overwritten with the working files, and the
guide said so. A MultiBit export saved with no password, a `multibit.wallet`,
a `wallet.dat` and an archive of a backup are all things a person might copy
into the folder they are working in, and none of them passed either test.
Reproduced in a scratch copy at `d182a50`: with a forged export named
`keys.txt` and a file named `multibit.wallet` beside `hash.txt`, a yes to
"Wipe the working files now?" removed the folder and everything in it.

No test of a file's contents knows every form a wallet is kept in. The tool
does know its own files, by name, and hashcat's by the three folders they are
kept in. A wipe now lists every other file, says it cannot tell what is in
them, and leaves them unless a yes is typed, in a step after the one for
`.key` files. A link is left out, since a wipe removes the link and not what
it leads to. So are the three files a file manager leaves behind.

**105, when to go back online.** The last line of the broadcast step was "Safe
to turn wifi back on here now". The process that printed it still held the key
and the password in memory. On the one-machine path the closing note and the
offer to wipe the working folder came after it, so a person who did as each
line said was online with a folder that finds the password again in seconds.
The bitcoin has moved by then. The closing note itself says what has not: the
same key controls any coins that split off before August 2017. The advice now
comes last, after the wipe offer. It says to close the window first, and it
names the working folder when that was kept.

**106, checking hashcat where it is installed.** hashcat runs with the user's
access, and the trust guide says checking the download is the user's to do.
The README's own steps went from the download to `7z x` with the check behind
a link. The step now shows the SHA-256 of `hashcat-8.1.0.7z`, which is the
value the CI has pinned since the file's signature verified against hashcat's
signing key, and the `gpg --verify` line for any other version. A page in this
repository vouching for a file is only as good as the copy of the page, which
the step says.

**107, an AI agent in the checkout.** The author's checkout holds a real
working folder, and the sessions that wrote much of this code ran there. An
agent that lists or reads `tmp/` sends what it reads to its provider. What
keeps that from happening today is a note in the agent's own memory on one
machine. A rule in the repository that denies reads of `tmp/` and of `*.key`
would hold for anyone who clones it, and running real recoveries from a
separate clone would remove the question. Neither has been done.

### What ran in the tenth review

The unit suite ran on Python 3.9 and 3.15 at the last commit: 1,323 tests,
27 more than before the review. Each new test was seen to fail before its fix.

The wipe was run through the launcher in scratch copies, with a forged wallet
and the two planted files of finding 104, and with the network denied to the
process. At `d182a50` both files went without a question. With the fix, Enter
at the new question left both and removed the working files, and `y` removed
the folder.

The gate was run in a scratch copy inside a tmux server started for the
purpose, where it named tmux and stopped on Enter, and in a plain terminal,
where it went straight to the general checks.

The three demos were recorded again with `python3 -m demo.record`, each from
a staged copy with a forged wallet and hashcat 8.1.0 on an Apple-chip Mac.
Two things stopped the first attempt, and both are fixed in `2dfc54e`. The
demo script had no answer for the keyboard question that the first run has
asked since the keyboard-layout pass, so the demos could not have been
recorded since then. And the recorder refused the hand-off demo because the
address the tool now prints holds the account's name, which is also the name
of the user on the machine that records. The recordings show the new first
screen, the extra question at the gate, the address at the hand-off, and the
advice to reconnect after the wipe. The recordings left two `.pid` files in
hashcat's own sessions folder, which were removed.

No hashcat batch ran outside the recordings, and the real-hashcat tests were
not run: nothing in this review changes what reaches hashcat.

### Not checked in the tenth review

- `recover_ui.py` between the shape builder and the coverage screens, about
  700 lines, and the keyboard-layout modules beyond their imports. The
  trust-boundary test covers their imports and calls.
- The tests and `demo/`, other than the parts changed here.
- Anything on Windows. Whether `cls` empties the scrollback of Windows
  Terminal is still not known, and the new gate question names Recall without
  this review having seen Recall.
- The variables of finding 103 for GNU screen, VS Code and Warp on a machine
  that runs them.
- Whether a password the non-Latin pass found can be typed at the hidden
  prompt on Tails by a person whose keyboard there has no such letters.
- The repository's settings: whether `main` requires a pull request, whether
  the account has two-factor sign-in, and whether private vulnerability
  reports are on. The session's token could not read them. They matter more
  than most settings would, because the README has people run `main`.
- The offline check on a network whose only way out is a proxy. The trust
  guide now says such a machine reads as offline. That is from reading
  `network_reachable`, and no such network was at hand.
- Electrum and Tails, as before.

### Open after the tenth review

| #   | What                                                                                                                                                                       | Why                                                                                             |
|-----|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------|
| 42  | Capture the tool cannot see: Windows Recall, a screen-capture app, a terminal that logs its sessions, and the terminals of finding 103 when their variable has been unset. | Not detectable in general. The gate asks, and the trust guide names them.                       |
| 107 | An AI coding agent in the author's checkout can read the real working folder.                                                                                              | A deny rule in the repository, or a separate clone for real recoveries, is the author's choice. |

The open lists of the eighth pass and the ninth review stand as well: 23, 46,
47, 96 and 100.

The author published release `v1.0.0` the same day, at `b6b4d98`, the merge of
this review's commits. Its source zip was downloaded and unpacked to exactly
the files of that commit. The README now sends a person to the releases page
and gives the zip's SHA-256, and the trust guide says what that check shows.
The tag is a plain one, not signed, and the merge commit carries GitHub's own
signature, which says it was made on github.com and nothing about by whom. So
finding 101 is closed as far as a fixed, named copy closes it, and finding 29
stays open for the signature. The hand-off screen still prints the
repository's address and not the releases page.

Later that day the author made a signing key and published `v1.0.1`, a signed
tag at `8d8d79e`. The key's fingerprint is
`C27A 0878 4E5D 585C B59B  251A 0E9F CD78 648B 9D10`. The key was generated in
the author's own terminal and its passphrase was never typed into an AI
session. `git tag -v v1.0.1` reported a good signature from that key on the
machine this was written on, which is also the machine that holds the key, so
nobody else has yet made that check. The trust guide gives the fingerprint and
the commands, and the public key is in `docs/`. That closes finding 29, which
leaves the list above. `v1.0.0` stays unsigned.

GitHub shows `v1.0.1` as unverified. Its tagger address is the account's
numbered no-reply address, and for an account as old as this one GitHub
confirms only the older form without the number. That is GitHub's view of the
address and not of the signature. The key has since been given the older
address as well, which GitHub lists as verified.

`v1.0.2` followed, a signed tag at `abe01e0` made with that address, and
GitHub reports its signature as valid. It is the first release that holds the
key and the steps to check it. `v1.0.3` came next, a signed tag at `610b674`,
and GitHub reports that one as valid too. All three signed tags were then
checked from a fresh clone with an empty keyring that held only the public key
from `docs/`: a good signature on each, from the fingerprint above, which is
also the one <https://github.com/markburns.gpg> served. That check ran on the
author's machine, so a check by someone else is still to come.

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
- **A found password ends up on paper, checked, and the folder that could find
  it again is wiped.** `_check_the_paper` has the password typed back and
  accepts what `--reveal` would accept. `_offer_wipe_now_it_is_found` then
  wipes the working folder unless the person says no, and where the paper was
  not checked the wipe has to be asked for (`test_recover_flow.PaperCopyTests`).
- **What runs is the source you can read.** `recover.py` switches Python's
  bytecode cache off before it imports anything, takes nothing from its own
  folder but its three modules, and stops if a folder or compiled library would
  stand in for one of them (`test_recover.PlantedCodeTests`). The launchers
  give every Python they start `-E -s -S`, the one that only reports its
  version included, so no installed package, `.pth` file or `PYTHONPATH` entry
  is loaded, and they do not pick a program up from the tool's own folder
  (`test_launchers`). This holds for a copy you downloaded yourself. A folder
  carried from another computer is only as clean as that computer (finding 65).
- **Before any secret shows,** `confirm_offline` re-checks the network (trying
  several IPs so a single blocked route cannot masquerade as "offline", the
  dangerous direction) and `camera_warning` gates on the surroundings; the screen
  is cleared afterward and then the scrollback emptied, in that order (finding
  62).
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

| Surface                                                                   | What it can see / do                                                                                                                                                                                                                                                           | What the tool does about it                                                                                                                                                                                                                                                                                                                                                                                 |
|---------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **Other software on the machine** (malware, keylogger, clipboard manager) | Read the screen, the clipboard (the WIF you paste), or the tool's memory. This is the largest residual risk.                                                                                                                                                                   | Cannot prevent it. Steers you to a clean, offline, ideally amnesic Tails machine; keeps secrets out of files so there is less to steal at rest.                                                                                                                                                                                                                                                             |
| **hashcat**                                                               | Runs on your hardware with your privileges; sees the hash and every guess. A tampered copy could read your files or open its own connections.                                                                                                                                  | Install it yourself from the official source and verify it. The tool resolves the real binary and refuses one planted beside the wallet, shows its path and SHA-256 and stops if they change, runs it with no shell, disables its pot/log files, and warns against running as root. With the network physically disconnected, hashcat has nowhere to send anything.                                         |
| **The wordlist's host** (SecLists on GitHub)                              | Could serve different bytes.                                                                                                                                                                                                                                                   | Irrelevant to trust: the download is SHA-256-pinned both before and after unpacking, and now HTTPS-only. A changed upstream fails the check rather than running. (The URL tracks SecLists `master`, not a pinned commit — that is an *availability* trade-off, not a content one, since the pin is the trust anchor.)                                                                                       |
| **Terminal scrollback / `tmux` buffer / screen recorder**                 | Keep a copy of a secret after it is "wiped" from view.                                                                                                                                                                                                                         | Clears the screen and then asks the terminal to empty its scrollback, however the walkthrough ends. The order matters in tmux and GNOME's terminals (finding 62), and a terminal is free to ignore the request. Refuses to show a secret when output is piped or redirected, and asks first when it can see asciinema, BSD `script` or SSH. Use a terminal set to little or no scrollback, and no recorder. |
| **The shell you start it from**                                           | A `PATH` or `LD_LIBRARY_PATH` that names the current folder makes programs started inside the tool's folder take what is planted there, the shell included. An empty entry counts: `LD_LIBRARY_PATH=/some/lib:$LD_LIBRARY_PATH` leaves one behind when the variable was unset. | The launcher drops such `PATH` entries for the programs it starts. It cannot help with the shell that runs it, or with a library path. `echo "$PATH" "$LD_LIBRARY_PATH"` should show no leading, trailing or doubled colon and no entry that does not start with `/`.                                                                                                                                       |
| **Swap / hibernation**                                                    | On a machine without full-disk/swap encryption, memory holding a secret can reach disk.                                                                                                                                                                                        | Offers a RAM-backed working folder on Linux/Tails. Full-disk encryption or amnesic Tails is the real answer.                                                                                                                                                                                                                                                                                                |
| **Shell history**                                                         | If you drive hashcat yourself (`--run`), your arguments — including any chunks — land in history, and in `runlog.txt` and `hashcat-details.log`.                                                                                                                               | Documented; the guided flow keeps chunks in the working folder instead. `--run` passes on only the options that shape the search and refuses the rest.                                                                                                                                                                                                                                                      |
| **Other accounts on the machine**                                         | Read the command line of every running program in the process list.                                                                                                                                                                                                            | Your chunks, and text typed into a shape, reach hashcat in files in the working folder, which only your account can read (finding 47). Arguments typed after `--run` are on the tool's own command line, so on a shared machine keep chunks out of them.                                                                                                                                                    |
| **hashcat's own folders**                                                 | hashcat keeps session files, an entry for each word list it read and its compiled kernels outside the working folder, where the wipe does not reach.                                                                                                                           | hashcat 8 is told to keep them in the working folder whenever the working files are in memory, and on disk when started with `--hashcat-files-here` (finding 46). Otherwise the tool says so after a wipe, and [Wiping it all](everyday-use.md#wiping-it-all) says how to clear them.                                                                                                                       |
| **The wipe itself**                                                       | On an SSD or USB stick, overwriting cannot guarantee the old bytes are gone (wear-levelling).                                                                                                                                                                                  | Best-effort overwrite-then-unlink; the honest fix is full-disk encryption or amnesic Tails, which the docs recommend.                                                                                                                                                                                                                                                                                       |

## How to re-verify this yourself

You do not have to take this report on trust. From the repo root:

```sh
# 1. The network surface is still exactly two functions, nothing is third-party:
python3 -m unittest test_trust_boundary -v

# 2. The whole suite, including the hardening tests:
python3 -m unittest -v

# 3. No dangerous constructs crept in:
grep -rn -E "eval\(|exec\(|pickle|os\.system|shell=True|__import__|importlib|getattr\(" --include='*.py' .
grep -rn -E "urlopen|create_connection|socket\.|OpenerDirector|http\.client|curl|wget" recover*.py aes_cbc.py run.sh run.bat

# 4. The wordlist pin matches a copy you already trust:
shasum -a 256 rockyou.txt      # Mac
sha256sum rockyou.txt          # Linux
#   compare against CHECKSUMS.txt
```

The functions worth reading first are listed at the top of
[`recover_core.py`](../recover_core.py): `extract_hash`, `build_cmd`,
`download_file`, `network_reachable`, and `decrypt_to_wif`.
