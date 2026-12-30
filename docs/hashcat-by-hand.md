# Running hashcat by hand

Part of the [MultiBit `.key` password recovery](../README.md) docs.

Once you've run `recover.py` once, the folder has `hash.txt`, `frags.txt`,
`rockyou.txt`, and (from step 3) `frags-prepend.rule`. The mode is always
`-m 22500` (MultiBit Classic `.key`), and every command needs `--potfile-disable`
so a match prints to screen instead of being quietly cached to a file, plus
`--logfile-disable` so hashcat keeps no log of the run.

Two ways to run these:

- **Through the helper, keeping the log**: `python3 recover.py --run -- <args>`.
  It adds `-m 22500 hash.txt --potfile-disable --logfile-disable` and the right
  backend flags, records the attempt in `runlog.txt`, and skips ones you've
  already run. It refuses options that would put the password in a file
  (`-o`/`--outfile`, `--loopback`, `--debug-mode`, `--debug-file`,
  `--potfile-path`) or send guesses to a server (`-z` and the `--brain-*`
  family). Your arguments are still recorded in `runlog.txt` and
  `hashcat-details.log`, so a chunk typed into a mask ends up in both.
- **Straight hashcat, full control**: type the whole command yourself.

```
# every word in the list, with common tweaks (capitalise, add a digit, l33t)
hashcat -m 22500 hash.txt -a 0 rockyou.txt -r rules/mutations.rule --potfile-disable --logfile-disable

# a chunk you remember, then a word from the list
#   (the prepend rule is fast on Apple Silicon; the -a 1 combinator is not - see below)
hashcat -m 22500 hash.txt -a 0 rockyou.txt -r frags-prepend.rule --potfile-disable --logfile-disable

# your chunks, then up to 4 digits (a year or a PIN)
hashcat -m 22500 hash.txt -a 6 frags.txt '?d?d?d?d' --potfile-disable --logfile-disable

# a couple of digits, then your chunk
hashcat -m 22500 hash.txt -a 7 '?d?d' frags.txt --potfile-disable --logfile-disable

# pure brute force: narrow the shape as much as you can, it gets slow fast
hashcat -m 22500 hash.txt -a 3 '?l?l?l?l?l?l' --potfile-disable --logfile-disable
```

Attack modes (`-a`):

| mode   | does                                      |
|--------|-------------------------------------------|
| `-a 0` | wordlist, optionally mangled by `-r rules`|
| `-a 3` | mask - brute-force a fixed shape          |
| `-a 6` | wordlist **then** mask (word, then digits)|
| `-a 7` | mask **then** wordlist (digits, then word)|

Mask tokens: `?d` a digit, `?l` lowercase, `?u` uppercase, `?s` a symbol, `?a`
anything. On Mac/Linux, keep masks in single quotes so the shell doesn't expand
them.

A note on `-a 1` (combinator, word + word): it works, but hashcat's Apple-Silicon
Metal backend runs it very slowly. We measured well under 1 M/s against ~300 M/s
for masks. For "chunk + list word", use `-r frags-prepend.rule` as above instead.

`my-attacks.sh` / `my-attacks.bat` (written by the “write hashcat scripts” option)
hold editable copies of these commands, already pointed at your files. See
[`examples/patterns.txt`](../examples/patterns.txt) for more mask shapes.
