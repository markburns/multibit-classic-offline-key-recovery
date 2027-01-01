# Running hashcat by hand

Part of the [MultiBit `.key` password recovery](../README.md) docs.

Once you've run `recover.py` once, the folder has `hash.txt`, `frags.txt`,
`rockyou.txt`, and (from step 3) `frags-prepend.rule`. The mode is always
`-m 22500` (MultiBit Classic `.key`), and every command needs `--potfile-disable`
so a match prints to screen instead of being quietly cached to a file, plus
`--logfile-disable` so hashcat keeps no log of the run.

Two ways to run these:

- **Through the helper, keeping the log**: `sh run.sh --run -- <args>`
  (on Windows, `run.bat --run -- <args>`).
  It adds `-m 22500 hash.txt --potfile-disable --logfile-disable` and the right
  backend flags, records the attempt in `runlog.txt`, and skips ones you've
  already run. Your arguments are still recorded in `runlog.txt` and
  `hashcat-details.log`, so a chunk typed into a mask ends up in both. They
  are also on the helper's own command line for as long as it runs, where
  other accounts on the same computer can read them. Where the batch is only
  `-a 3` and a mask, `-a 6` with a list and a mask, or `-a 7` with a mask and a
  list (custom sets `-1` to `-4` may come first), the helper hands the mask to
  hashcat in a file, so it is not on hashcat's command line as well. With any
  other option in the batch (`-O`, `-w 3`, `--increment`) the mask is on
  hashcat's command line too.
- **Straight hashcat, full control**: type the whole command yourself. hashcat
  then keeps a `hashcat.restore` file with its own session files, holding the
  whole command line, chunks included. Add `--restore-disable` to stop that, or
  delete the file afterwards (see [Wiping it all](everyday-use.md#wiping-it-all)).
  If the tool keeps hashcat's own files in the working folder (it says so when
  it starts), add `--cache-path hashcat-cache --profile-dir hashcat-profile`
  to keep a run by hand there too. Run from the working folder, since both
  names are relative to it.

The helper passes on only the options that choose what to guess and how hard to
drive the hardware, and refuses the rest, including any it doesn't know:

| Passed on                               | Examples                                                    |
|-----------------------------------------|-------------------------------------------------------------|
| attack mode, rules, custom charsets     | `-a`, `-r`, `-j`, `-k`, `-g`, `-1` to `-8`, `--hex-charset` |
| increment, skip, limit, runtime, Markov | `-i`, `--increment-min`, `-s`, `-l`, `--runtime`, `-t`      |
| devices and tuning                      | `-O`, `-w`, `-d`, `-D`, `-n`, `-u`, `-T`, `--force`         |
| the flags it adds itself                | `--status`, `--potfile-disable`, `--logfile-disable`        |

| Refused                                                             | Why                                                             |
|---------------------------------------------------------------------|-----------------------------------------------------------------|
| `-o`, `--loopback`, `--debug-file`, `--potfile-path`, `--remove`    | hashcat would write the password, or rewrite `hash.txt`         |
| `--json`, `-p`, `--outfile-format`, `--encrypt-with-pubkey`         | the cracked line changes shape and would land in the detail log |
| `-z` and the `--brain-*` family                                     | every guess's hash goes to a server                             |
| `-m`, `--bridge-parameter1` to `4`                                  | another hash mode, or a plugin hashcat would load and run       |
| `-a` with a mode other than 0, 1, 3, 6 or 7                         | not needed here; hashcat 8's mode 8 loads a library by path     |
| `--session`, `--restore-file-path`, `--profile-dir`, `--cache-path` | the tool sets these itself; hashcat's own files would move      |
| a bare `--`                                                         | hashcat would read the safety flags after it as file names      |
| anything not in the first table                                     | a newer hashcat may give it one of the meanings above           |

Spell long options out in full (`--increment`, not `--incr`). A value that
starts with a dash has to stay attached to its option, as in
`--custom-charset1=-_`. For anything refused here, run hashcat directly.

```
# every word in the list, with common tweaks (capitalise, add a digit, l33t)
hashcat -m 22500 hash.txt -a 0 rockyou.txt -r rules/mutations.rule --potfile-disable --logfile-disable

# a chunk you remember, then a word from the list
#   (the prepend rule is fast on Apple Silicon; the -a 1 combinator is not - see below)
#   (a chunk longer than 31 characters has no line in that file: hashcat takes
#    at most 31 steps in a rule, and the tool says so when you give it one)
hashcat -m 22500 hash.txt -a 0 rockyou.txt -r frags-prepend.rule --potfile-disable --logfile-disable

# your chunks, then up to 4 digits (a year or a PIN)
hashcat -m 22500 hash.txt -a 6 frags.txt '?d?d?d?d' --increment --potfile-disable --logfile-disable

# a couple of digits, then your chunk
hashcat -m 22500 hash.txt -a 7 '?d?d' frags.txt --potfile-disable --logfile-disable

# pure brute force: narrow the shape as much as you can, it gets slow fast
hashcat -m 22500 hash.txt -a 3 '?l?l?l?l?l?l' --potfile-disable --logfile-disable
```

Attack modes (`-a`):

| mode   | does                                       |
|--------|--------------------------------------------|
| `-a 0` | wordlist, optionally mangled by `-r rules` |
| `-a 3` | mask - brute-force a fixed shape           |
| `-a 6` | wordlist **then** mask (word, then digits) |
| `-a 7` | mask **then** wordlist (digits, then word) |

Mask tokens: `?d` a digit, `?l` lowercase, `?u` uppercase, `?s` a symbol, `?a`
anything. On Mac/Linux, keep masks in single quotes so the shell doesn't expand
them.

hashcat leaves out what it cannot run and carries on. A rule of more than 31
steps, a rule that uses a function the graphics card has no code for, and a
mask too long to run are each dropped with a line of notice, and the batch
still ends as finished. Through the helper such a batch is not recorded as
`no match`. The screen says hashcat left part of it out, `runlog.txt` marks it
`stopped short`, and `hashcat-details.log` has the notices. Run by hand, look
for `Skipping invalid or unsupported rule`, `Cannot convert rule` and
`Invalid mask` in hashcat's output before you cross a batch off.

A note on `-a 1` (combinator, word + word): it works, but hashcat's Apple-Silicon
Metal backend runs it very slowly. We measured well under 1 M/s against ~300 M/s
for masks. For "chunk + list word", use `-r frags-prepend.rule` as above instead.

`my-attacks.sh` / `my-attacks.bat` (written by the “write hashcat scripts” option)
hold editable copies of these commands, already pointed at your files. See
[`examples/patterns.txt`](../examples/patterns.txt) for more mask shapes.
