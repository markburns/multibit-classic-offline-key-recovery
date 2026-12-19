# MultiBit `.key` password recovery

A friendly, step-by-step helper for recovering the password to **your own**
MultiBit Classic bitcoin wallet. You run one command, it asks you a few
questions, and it does the rest with the free tool [hashcat](https://hashcat.net/hashcat/).

It is built to be **easy to trust**: it works offline, it shows you every
command before it runs, and it never sends your wallet, key, or password
anywhere.

---

## Is this safe to run?

Short answer: yes, and you don't have to take that on faith.

- **It works offline.** The only time it touches the internet is if *you* choose
  to let it download the public `rockyou` password list — and even then it
  checks that file against a known fingerprint before using it (see
  [Trust](#how-to-trust-this)).
- **Nothing is sent anywhere.** No wallet data, no key, no password. No
  analytics, no "phone home".
- **It shows every command before running it** and asks you first. No surprises.
- **It only writes files inside the folder you run it from.**
- **It's one short Python file** using only Python's standard library — nothing
  to `pip install`, nothing hidden in dependencies. You can read the whole thing.

> Only ever do this for a wallet **you own**. Keep your computer offline and work
> on a **copy** of your `.key` file.

---

## What you need

1. A Mac, Linux, or Windows computer.
2. Your MultiBit Classic `.key` file. It's inside your backup at
   `…-data/key-backup/yourwallet-*.key`. **Make a copy to work on.**
3. About 20 minutes, and any parts of the password you can remember (even a
   little helps a lot).

---

## Quick start

You need two free tools: **hashcat** (does the cracking) and **Python 3** (runs
this helper). Install hashcat first; the launcher in step 3 sorts out Python.

**1. Install hashcat** (the tool that does the work):

| System | Command |
|--------|---------|
| Mac | `brew install hashcat` (first get [Homebrew](https://brew.sh)) |
| Linux | `sudo apt install hashcat` |
| Windows | download the zip from [hashcat.net](https://hashcat.net/hashcat/) and unzip it |

**2. Download this folder** (green "Code" button → Download ZIP, then unzip).

**3. Run the helper:**

| System | How to start it |
|--------|-----------------|
| Mac / Linux | open Terminal in this folder, then run `sh run.sh` |
| Windows | double-click `run.bat` |

The launcher finds Python 3 for you. If Python isn't installed yet, it prints the
one command to get it — install it, then start the launcher again. (Prefer to do
it by hand? `python3 recover.py` does exactly the same thing.)

That's it. It takes over from there.

---

## Running on an offline computer

Your `.key` and the password it protects are the whole prize, so the safest way
to do this is on a computer that never touches the internet. The password search
needs no network at all. Here's the air-gapped version:

1. **On your normal computer,** install hashcat, download this folder, and let
   the helper fetch `rockyou.txt` once (run it up to Step 2, then quit) — or grab
   [rockyou.txt](https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt)
   by hand and drop it in the folder.
2. **Copy the whole folder** (helper, `rockyou.txt`, and your copied `.key`) to a
   USB stick. Also copy the hashcat installer for the offline machine.
3. **On an offline computer** — one with Wi-Fi off and the cable unplugged —
   install hashcat and run the helper from the stick. It generates the hash and
   does the whole search there. Nothing leaves that machine.
4. **Write the recovered password on paper.** Don't type it back into the online
   computer. Carry only the paper.
5. **Sweep on the offline machine, broadcast from a phone.** This keeps the
   computer offline for good — see below.

No second computer? At least switch Wi-Fi off while the search runs and while the
key or password is on screen. Turn it back on only to fetch the word list up
front and to send the coins at the end.

### Broadcasting without putting the computer online

A signed transaction is **not secret** — it can only move the coins to the
destination you already picked, and it carries no private key. So you sign it on
the offline machine and carry just the signed transaction out. The computer never
connects.

1. **Sign offline.** Sweep in Electrum on the offline machine
   (`Wallet → Private keys → Sweep`). It builds and signs the transaction but
   can't broadcast — that's expected. In the transaction window, show it as a
   **QR code** (the QR button), or save it to the USB stick.
2. **Broadcast from a phone.** Install the **[Electrum Android app](https://electrum.org/#download)**
   on your phone (get it only from electrum.org or the official F-Droid/Play
   listing, and check the signature — fake Electrum apps exist). In the app,
   `Tools → Load transaction → Scan QR code`, point it at the screen, then
   Broadcast. The phone is the only thing that goes online.
3. **Check before you send.** The destination shown in the app must match your
   wallet's receive address, character for character.

No Android phone? Two fallbacks, both keeping the key offline:

- **USB file.** Save the signed transaction to the stick, open it on any online
  computer (Electrum: `Tools → Load Transaction → From file`, then Broadcast).
- **Block explorer.** Paste the signed transaction's raw hex into the broadcast
  box at [mempool.space](https://mempool.space) or [blockstream.info](https://blockstream.info).
  No wallet needed.

(iOS has no official Electrum app. Use the USB or block-explorer fallback.)

A QR holds one small transaction fine. A sweep from an address with many tiny
payments makes a larger transaction that may not fit one QR — use the USB file
then, which has no size limit and is still not secret.

---

## What it does, in plain words

It walks through four steps and explains each one as it goes:

1. **Reads your `.key` file** and turns it into a short "hash" that hashcat can
   test guesses against. (This is just a salt and a scrambled chunk — not your
   password, not your private key.)
2. **Gets the `rockyou` list** — 14 million real passwords that leaked in 2009,
   the standard starting point. It can download and verify it, or use a copy you
   already have.
3. **Asks what you remember** — type any chunks of the password (a word, a pet's
   name, a number). It automatically makes variations: capital letters, `o→0`
   swaps, and common endings like `!`, `123`, a year.
4. **Tries to recover it** as batches of password guesses, from most to least
   likely:
   - every password in the list, as-is
   - the list plus common tweaks (capitals, a number or `!` on the end, letter→number swaps)
   - **each chunk you remember + a word from the list** ← this is the one that
     usually cracks "a bit I remember + some common word" passwords
   - one chunk you remember + another chunk (passwords made of two bits)
   - each chunk + a few digits (like a year on the end)
   - each chunk + one or two symbols

Before each batch it **shows how big it is** (e.g. "about 1.2B password
guesses") and asks **"Run it?"**. The real speed and time-left show up on a live
line a few seconds after a batch starts — watch it and press Ctrl-C if it's
longer than you want. Once a batch has run, the next estimate uses *that
machine's real measured speed*, not a lab benchmark — so the times you see match
what actually happens on your computer. If one works, it stops and shows you the
password.

**If you know the rough shape.** When the quick attempts miss, it asks whether
you know the *shape* of your password and, if you do, lets you describe it left
to right — part by part:

> 4 digits, then a word I remember, then 1 symbol

For each part you say what **kind** it is (digits, lowercase, letters either
case, symbols, any character, or exact text you're sure of), with a count or a
range like `2-4`. It then builds the smallest batch of guesses that covers
exactly that and runs it. This handles shapes the old flow couldn't: a number
*before* your word, a word *in the middle*, two chunks joined, and so on.

Naming the kind of each part is also what keeps it fast. "3 digits" tests 1,000
guesses; "3 of anything" tests 857,375. The more exactly you pin a part down,
the smaller the batch — and the less it repeats work you've already done. Every
batch it runs is recorded, and if you ask for one you've run before it skips it
rather than guess the same things twice.

**If you don't know the shape.** It offers a blind "chunk + unknown ending"
ladder instead: you pick *one* kind of ending (digits, lowercase, or
anything) and it climbs the length — 1 character, then 2, then 3 — showing the
size of each so *you* decide how far to push. Picking one kind and climbing
length means no batch re-tests a shorter one's guesses. As a feel for it, on a
recent laptop GPU "a chunk + any 5 characters" is minutes to an hour, while
"+ any 7" can run for many months. A rented cloud GPU is roughly 50× faster,
which turns some of those months into days.

---

## If it finds your password

The helper shows it on screen and **does not save it to any file**. Write it
down on paper, then move your coins.

### Moving your coins (the sweep)

A sweep is one transaction that empties the old key into a wallet **you**
control. The old key signs once, in memory, then it's done — what matters is
where the coins land.

1. **Send them to a hardware wallet — safest by far.** A hardware wallet keeps
   its keys on the device, so this computer never sees them; if the machine is
   ever compromised, the coins stay safe (a fresh software wallet on this machine
   would not). You only need its **receive address** to sweep into it — set it up
   and **write its recovery seed on paper, kept offline**. No hardware wallet yet?
   A brand-new [Electrum](https://electrum.org) wallet works, but it's only as
   safe as this computer — treat it as temporary and move to a hardware wallet
   when you can.
2. **Get your private key.** The helper offers to show it on screen — WIF format,
   starting `L`, `K`, or `5` — decrypted from your `.key` with the password you
   just found. It's shown only, never saved.
3. **Sweep it in Electrum.** Open Electrum on your hardware wallet (or the new
   one); its own receive address becomes the destination. `Wallet → Private keys →
   Sweep`, paste the key, pick a fee, then `Finalize → Sign → Broadcast`. Check the
   destination is your wallet before you broadcast.
4. **Wait for a confirmation**, then retire the old wallet and this password.

Treat the password as compromised from here on — it's been typed into tools.

## If it doesn't (yet)

That's normal — it often takes a few rounds.

- Run it again and add more fragments in step 3.
- Open `frags.txt` in a text editor and add exact spellings you recall.
- Every batch of guesses is recorded in `runlog.txt`, so you can see what you've
  already tried and never repeat it.
- See [Running hashcat by hand](#running-hashcat-by-hand) for more shapes.

---

## The files it makes

Everything stays in the folder you run it from:

| File | What it is |
|------|------------|
| `hash.txt` | the one-line target pulled from your `.key` |
| `frags.txt` | the fragment variations it built from what you typed |
| `runlog.txt` | a log of every batch of guesses you've run and its result (never the password) |
| `hashcat-details.log` | hashcat's full technical output, if you want to dig in (never the password) |
| `shape-baked.txt` | a temporary word list, only when a shape has a word in the middle |
| `rockyou.txt` | the password list (if you downloaded it) |

The recovered password is **never** written to a file — it's shown on screen
only. These working files are listed in `.gitignore` so you never accidentally
share them.

---

## Running hashcat by hand

Once you've run `recover.py` once, you have `hash.txt`, `frags.txt`, and
`rockyou.txt`. You can run hashcat directly for shapes the wizard doesn't cover.
The mode is always `-m 22500` (MultiBit Classic `.key`).

```
# a chunk you remember, then a word from the list
hashcat -m 22500 hash.txt -a 1 frags.txt rockyou.txt

# a chunk you remember, then up to 4 digits
hashcat -m 22500 hash.txt -a 6 frags.txt "?d?d?d?d"

# digits in FRONT of a chunk
hashcat -m 22500 hash.txt -a 7 "?d?d" frags.txt
```

Mask symbols: `?d` a digit, `?l` lowercase, `?u` uppercase, `?s` a symbol,
`?a` anything. On Mac/Linux, keep masks in single quotes. See
`examples/patterns.txt` for more shapes.

---

## How to trust this

- **Read the code.** `recover.py` is one file, under 400 lines, plain Python.
- **No dependencies.** Standard library only. Nothing is installed or downloaded
  except the one wordlist you approve.
- **The rockyou download is verified.** The tool fetches it from
  [SecLists](https://github.com/danielmiessler/SecLists) (the security industry's
  standard wordlist repo) and checks its SHA-256 against the value pinned in
  [`CHECKSUMS.txt`](CHECKSUMS.txt). If the file doesn't match byte-for-byte, it's
  deleted and refused. You can verify the same way yourself:

  ```
  shasum -a 256 rockyou.txt      # Mac
  sha256sum rockyou.txt          # Linux
  ```
  Expected: `6dfa76aa0e02303994fd1062d0ac983f0b69ece5474d85a5bba36362e19c1076`

- **Run the tests:** `python3 -m unittest -v`

---

## Credits

- [hashcat](https://hashcat.net/hashcat/) does the actual cracking (mode 22500,
  "MultiBit Classic .key (MD5)").
- [SecLists](https://github.com/danielmiessler/SecLists) hosts the `rockyou` list.

MIT licensed. Provided as-is, for recovering wallets you own.
