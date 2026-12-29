# MultiBit `.key` password recovery

A friendly, step-by-step helper for recovering the password to **your own**
MultiBit Classic bitcoin wallet. You run one command, it asks you a few
questions, and it does the rest with the free tool [hashcat](https://hashcat.net/hashcat/).

It is built to be **easy to trust**: it works offline, it shows you every
command before it runs, and it never sends your wallet, key, or password
anywhere.

**On this machine** — crack the password, reveal the key, and sweep, all offline here:

![A full run on one machine: reading the .key file, trying batches of guesses,
finding the password, then revealing the key and walking through the sweep.](docs/demo.gif)

**On a clean Tails machine** — crack here, carry the password on paper, reveal the key offline on Tails:

![A run that stops once the password is found, shows it to write down, and hands
off to a clean Tails machine for the reveal.](docs/tails-demo.gif)

> The wallet, password (`hunter2`) and key in these recordings were forged just
> for the demo — no real wallet is involved.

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
- **Standard library only** — nothing to `pip install`, nothing hidden in
  dependencies. The trust-critical part — reading your `.key`, building the
  hashcat command, the one download — is isolated in its own small file,
  `recover_core.py`; the wording and prompts are kept separate. You only have to
  read the core to satisfy yourself it's safe (see [Trust](#how-to-trust-this)).

> Only ever do this for a wallet **you own**. Keep your computer offline and work
> on a **copy** of your `.key` file.

---

## What you need

1. A Mac, Linux, or Windows computer.
2. Your MultiBit Classic `.key` file. It's inside your backup at
   `…-data/key-backup/yourwallet-*.key`. **Make a copy to work on.**
3. About 20 minutes, maybe more dependent on if you know enough of your password, and any parts of the password you can remember (even a little helps a lot).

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

That's it. It takes over from there. The first time, it sets up once — reads your
`.key`, gets the word list, asks for the bits you remember — then tries the cheap
common shapes. After that, every run picks up from a [home
screen](#the-home-screen) that continues from where you left off; just run
`python3 recover.py` again any time.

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
- **Block explorer.** Paste the signed transaction's raw hex into the
  **Broadcast Transaction** page — [mempool.space/tx/push](https://mempool.space/tx/push)
  (or Blockstream's equivalent) — and click Broadcast. It isn't on the main
  dashboard; you need that page. No wallet needed.

For real privacy, broadcasting through a public explorer shows that server your
IP address alongside the transaction. If that matters to you, broadcast from your
own Bitcoin node instead (Bitcoin Core's `sendrawtransaction <hex>`, or Electrum
pointed at your own node), ideally over Tor. It's overkill for most people, but
worth knowing the option exists.

(iOS has no official Electrum app. Use the USB or block-explorer fallback.)

A QR holds one small transaction fine. A sweep from an address with many tiny
payments makes a larger transaction that may not fit one QR — use the USB file
then, which has no size limit and is still not secret.

---

## Finding the password on a separate machine

The heavy part — the guessing — can run on a different computer from the one
that holds your wallet. That keeps your `.key` and your private key on a machine
you trust, while a faster or spare machine does the grinding.

This works because `hash.txt` carries **no key and no password**. It's only the
salt and a scrambled chunk of the wallet — exactly what hashcat needs to test
guesses, and nothing more.

1. **On your own machine,** run the helper up to Step 1 to create `hash.txt`
   (and Step 3, if you like, for `frags.txt`). Your `.key` never leaves here.
2. **Copy `hash.txt`** across to the search machine — plus `frags.txt` and
   `rockyou.txt` if you made them. Do **not** copy your `.key`.
3. **Search there.** Run the helper on that machine; it sees the existing
   `hash.txt` and reuses it, so it never asks for a `.key`. Or run hashcat
   directly (see [Running hashcat by hand](#running-hashcat-by-hand)).
4. **Bring the password back on paper** to your own machine, where the `.key`
   lives, and do the sweep there.

One caveat worth being clear about: `hash.txt` is **not** safe to make public.
Anyone who cracks it learns your password, and your password plus a copy of your
`.key` is your coins. So treat the hash as sensitive, keep it off shared or
untrusted machines, and don't post it anywhere. The gain from splitting the work
is that no single machine ever holds **both** your wallet file and the recovered
password.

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
   swaps, and the endings real passwords use most (measured from your word
   list, not a fixed guess). You can add your own.
4. **Tries to recover it** as batches of password guesses, from most to least
   likely. When you've given it chunks to work with, it starts with the batches
   that use them — the whole point of step 3 — and keeps the plain whole-list
   sweeps as the fallback after:
   - each chunk you remember + a few digits (like a year on the end)
   - each chunk + one or two symbols
   - **each chunk + a word from the list** ← this is the one that usually cracks
     "a bit I remember + some common word" passwords
   - one chunk you remember + another chunk (passwords made of two bits)
   - every password in the list, as-is
   - the list plus common tweaks (capitals, a number or `!` on the end, letter→number swaps)

   If you don't give any chunks in step 3, only the last two batches run.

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

## What a run looks like

A full session, start to sweep. Every value below is **made up** — the wallet
path, the hash, the fragment, the password, and the private key are all
invented for this example. Yours will differ.

```
$ python3 recover.py

================================================================
MultiBit .key password recovery
================================================================
This helps you recover the password to YOUR OWN MultiBit Classic
wallet. It shows every command before running it and asks first.
Nothing is sent anywhere.

  ============================================================
  First: work on a COPY of your .key file, never the original.
  Working on a copy? Press Enter.

  The guessing needs no internet. If you need the password list I'll fetch
  it first, then tell you to disconnect before any guessing starts.

  ============================================================
  Where will the coins go?  Plan it now; set it up while the search runs.
  Safest is off this machine - a wallet here can be emptied by malware.

    1) A hardware wallet                             - safest
    2) A wallet on a separate, offline computer
    3) My own exchange deposit address
    4) A new wallet on THIS computer
    5) Something else (type it)
    6) Decide later - set it up while this runs
    7) Don't ask, and stop showing this at the start

  choose 1-7: 1
  Write its recovery seed on paper, kept offline.
  Destination: a hardware wallet.
  Set it up while the search runs. We'll confirm it before sweeping.

  ============================================================
  Ready to start? [Y/n] Y

================================================================
Step 1 of 4:  read your wallet .key file
================================================================
Point me at your MultiBit Classic .key file. It's usually inside your
backup at:  ...-data/key-backup/yourwallet-*.key
Work on a COPY. I only read it - I never change or send it.

  Path to your .key file: ~/wallets/mywallet-20200115.key

  Done. I saved this one line to 'hash.txt':
    $multibit$1*a1b2c3d4e5f60718*00112233445566778899aabbccddeefffedcba98765432100123456789abcdef
  That's just a salt and a scrambled chunk - not your password,
  not your key. It's what hashcat needs to test guesses against.

================================================================
Step 2 of 4:  get the password list (rockyou)
================================================================
  Found rockyou.txt already in this folder. Using it.

  ============================================================
  The password list is ready. Nothing from here needs the internet
  until you send the coins at the very end.
  Switch Wi-Fi off now, and unplug any network cable.
  Offline? Press Enter.

================================================================
Step 3 of 4:  the bits you remember (optional but powerful)
================================================================
If you remember any PART of the password - a word, a name, a pet,
a number - type them one per line. I'll try them in combination with
the password list and with common endings.

Press Enter on an empty line when you're done. Or just press Enter now
to skip this and rely on the password list alone.

  fragment #1 (or Enter to finish): monkey
  fragment #2 (or Enter to finish):

  Reading the endings real passwords use most, from your word list...
  I'll try each fragment with these common endings (and the % of words
  in your list that end that way - evidence, not a hunch):
    1 (5.0%)   123 (1.3%)   2 (1.3%)   12 (0.9%)   3 (0.9%)
  Add your own endings too - a year like 2013, or something like !@
  (comma separated, or Enter to keep just those):
  Built frags.txt with 42 variations (case, o-to-0, endings).

================================================================
Step 4 of 4:  try to recover the password
================================================================
I'll go through batches of password guesses from most to least likely,
showing how big each batch is before it runs. If one works we stop. You
can quit any time.

How to read each batch:
  $ ...  the exact command (full output lands in hashcat-details.log)
  one live progress line while it runs - press Ctrl-C to stop it, nothing is lost
  a few seconds of graphics-card setup per batch is normal; the guessing is fast

  ============================================================
▸ Batch 1: a chunk you remember, then up to 4 digits (a year or PIN).
    e.g. monkey2013, monkey07, monkey1984
  ≈ 360.0K guesses  ·  est. under a second
    $ hashcat -m 22500 hash.txt -a 6 frags.txt ?d?d?d?d --potfile-disable --status --status-json --status-timer 1
  Run it? [Y/n] y
  working 100.0%   |   360.0K / 360.0K guesses   |   speed shows a few seconds in   |   ~0s left
  no match - next

  ============================================================
▸ Batch 2: a chunk you remember, then one or two symbols.
    e.g. monkey!, monkey!@, monkey#
  ≈ 39.2K guesses  ·  est. under a second
    $ hashcat -m 22500 hash.txt -a 6 frags.txt ?s?s --potfile-disable --status --status-json --status-timer 1
  Run it? [Y/n] y
  working 100.0%   |   39.2K / 39.2K guesses   |   speed shows a few seconds in   |   ~0s left
  no match - next

  ============================================================
▸ Batch 3: a chunk you remember, then a word from the list.
    e.g. monkeysunshine, monkeydragon, monkeylondon
  ≈ 515.3M guesses  ·  est. 5 seconds
    $ hashcat -m 22500 hash.txt -a 0 rockyou.txt -r frags-prepend.rule --potfile-disable --status --status-json --status-timer 1
  Run it? [Y/n] y
  working  70.8%   |   364.8M / 515.3M guesses   |   54.1M passwords/sec   |   ~3s left
  🙌 🎉 🎉 FOUND IT! 🎉 🥳 🙌

================================================================
FOUND IT
================================================================
  Your password is:   monkeyfootball

  ============================================================
  Shown here only. It was NOT written to any file.
  Write it on paper now, then press Enter.

  ============================================================
  Before you move the coins, get this computer off the network.
  Switch Wi-Fi off, and unplug any network cable.
  Offline? Press Enter.

  ============================================================
  At the start you planned to send to: a hardware wallet.
  Still the plan? [Y/n] y

  ============================================================
  Moving the coins. You 'sweep' the old private key: one
  transaction that empties it into the wallet you chose. The key signs
  once, in memory, then it's done.
  Ready? Press Enter.

  ============================================================
  Show your private key here now (on screen only) for the sweep? [y/N] y
  Path to your .key file: ~/wallets/mywallet-20200115.key

  Your private key(s) - WIF format, starting L/K/5.
  ON SCREEN ONLY, not saved. Paste into Electrum's Sweep box:

    L4mXp2qR7sT9vWcZ3bN6dF8gH1jK5nQ4rS7tU2wX9yZ3aB6cD8eF

  ============================================================
  Keep it on screen for the sweep below. Clear the screen (type:  clear )
  once the coins have moved.
  Got the key? Press Enter for the sweep.

  ============================================================
  Now sweep it in Electrum (https://electrum.org), one step at a time.

  1. Open your destination wallet in Electrum. (Exchange or offline
     address? Open a new wallet here, then forward the balance to it.)
     Open? Press Enter.

  ============================================================
  2. Wallet menu -> Private keys -> Sweep.
     Found the Sweep box? Press Enter.

  ============================================================
  3. Paste the private key, choose a fee, and create the transaction -
     but do NOT broadcast it yet.
     Transaction created? Press Enter.

  ============================================================
  4. Check the destination matches your wallet's address, character for
     character - address-swapping malware changes it.
     Checked it, character for character? Press Enter.

  ============================================================
  Broadcast it without putting this computer online.
  The signed transaction is NOT secret: it only moves the coins to your
  address and holds no private key. So carry it out by QR or USB and
  send it from somewhere else.

  How will you broadcast it?
    1) Android phone
    2) iPhone
    3) USB stick to another computer
  choose 1-3 (or Enter to sort it out later): 2

  Save the signed transaction, AirDrop yourself its hex, and open
  https://mempool.space/tx/push in Safari. Paste the hex into the box
  there and tap Broadcast transaction. (iOS has no Electrum, and PSBT
  apps can't read Electrum's sweep, so the hex is the way.)

  ============================================================
  Broadcast sent? Press Enter.

  Once the transaction confirms, retire the old wallet and this password.
```

On a terminal the separator lines and key warnings show in colour; piped to a
file, as here, they come through plain.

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
   Sweep`, paste the key, set a fee (see below), then `Finalize → Sign → Broadcast`.
   Check the destination is your wallet before you broadcast.
4. **Wait for a confirmation**, then retire the old wallet and this password.

**Setting a fee (read this for an old wallet).** Don't just accept a prefilled
number. The fee pays for the transaction's *size*, not the amount you're moving —
old coins often sit in several pieces, so the sweep is larger and the fee higher
than you'd expect. Electrum's estimate follows the live network; use it as your
anchor, and check the going sat/vByte rate at
[mempool.space](https://mempool.space). If you're not in a hurry, a low-priority
rate is cheaper and the coins still arrive. Turn on **Replace-By-Fee (RBF)** if
offered, so a too-low fee can be bumped rather than stuck. Before you finalise,
read the **total fee in BTC and in your own currency** — it should be a few units
of currency, not a big slice of the balance. The asymmetry is the whole point: a
fee set too low only waits (or you bump it), but a fee set too high is **gone for
good**. When unsure, lean low and be ready to bump.

Treat the password as compromised from here on — it's been typed into tools.

## The home screen

Once a wallet is set up, every run lands here. It continues from whatever's on
disk — nothing re-asked — and leads with the search:

```
  Where to from here?
  wallet loaded  ·  3 chunks  ·  word list ready  ·  2.1 billion guesses tried

   1  search on its own   recommended - point it at the hash and walk away
   2  build an attempt myself
   3  edit my setup (chunks, word list, wallet)
   4  what I've tried, or start over
   5  write hashcat scripts to run myself (advanced)
   0  quit

  number, or Enter to search:
```

- **Search on its own** (press Enter) works outward from the shapes near your
  chunks, cheapest first, and keeps going until it finds the password, you stop
  it, or everything left would take too long. Walk away and leave it. Stop with
  Ctrl-C — it resumes from where it stopped next time, nothing lost.
- **Build an attempt** walks you through a password part by part, any length. For
  each part you pick what KIND it is — one of your chunks, a word from the list, a
  common word, some digits or symbols, letters, *anything*, or exact text you type
  — and it builds and runs *exactly* that, sized in plain English first. No
  pattern is baked in; you compose whatever shape you suspect. (A chunk followed by
  a few unknown characters? That's a chunk, then "anything" with a length.)
- **Edit my setup** is where you add or remove chunks (type a new one to add it, or
  its number with a minus like `-2`), re-point the word list or the wallet, or see
  the common endings measured from *your* word list.
- It **skips anything you've already run**, so the running total only climbs and
  you never repeat work. **What I've tried** lists your runs, and lets you *start
  over* (clear the history) when you want a clean slate.

Other things that help, any time:

- Add more fragments (**edit my setup → chunks**). More things you actually
  remember is the biggest lever you have — bigger than any wordlist.
- Open `frags.txt` in a text editor and add exact spellings you recall.
- Try other password lists: see [Choosing a wordlist](#choosing-a-wordlist).
- For full control, run any hashcat attack while still keeping the log:
  `python3 recover.py --run -- <args>`, explained in
  [Running hashcat by hand](#running-hashcat-by-hand).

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
| `my-attacks.sh` / `my-attacks.bat` | editable example hashcat commands, written by the “write hashcat scripts” option |
| `workshop.rule` | a temporary hashcat rule file written for a chunk+word attempt |

The recovered password is **never** written to a file — it's shown on screen
only. These working files are listed in `.gitignore` so you never accidentally
share them.

---

## Choosing a wordlist

The default is **rockyou** — 14 million real passwords leaked in 2009. For a
wallet from the early 2010s it's the best single starting list, which is why the
wizard uses it.

If rockyou plus your fragments don't land it, the biggest lever is almost always
**more fragments** — things you actually remember — not a bigger list. A chunk
you recall turns billions of guesses into thousands. Reach for other lists only
once you've added everything you can.

Other public lists worth trying, roughly largest-impact first:

| List | Why | Where |
|-------------|------------------------------------------------|----------------------------------|
| SecLists    | a big curated collection of real-world lists   | github.com/danielmiessler/SecLists |
| Weakpass    | very large aggregated cracking lists           | weakpass.com                     |
| CrackStation| a broad general-purpose dictionary             | crackstation.net                 |

A list in your own language, or from your own era and habits, often beats a
bigger generic one. Only download wordlists from sources you trust. Point hashcat
at any list you have:

```
python3 recover.py --run -- -a 0 /path/to/list.txt -r rules/mutations.rule
```

Bigger lists take proportionally longer. On this M4 Pro (~300 M guesses/sec),
rockyou with a rules file is minutes; a billion-line list is hours.

---

## Running hashcat by hand

Once you've run `recover.py` once, the folder has `hash.txt`, `frags.txt`,
`rockyou.txt`, and (from step 3) `frags-prepend.rule`. The mode is always
`-m 22500` (MultiBit Classic `.key`), and every command needs `--potfile-disable`
so a match prints to screen instead of being quietly cached to a file.

Two ways to run these:

- **Through the helper, keeping the log** —
  `python3 recover.py --run -- <args>`. It adds `-m 22500 hash.txt
  --potfile-disable` and the right backend flags, records the attempt in
  `runlog.txt`, and skips ones you've already run.
- **Straight hashcat, full control** — type the whole command yourself.

```
# every word in the list, with common tweaks (capitalise, add a digit, l33t)
hashcat -m 22500 hash.txt -a 0 rockyou.txt -r rules/mutations.rule --potfile-disable

# a chunk you remember, then a word from the list
#   (the prepend rule is fast on Apple Silicon; the -a 1 combinator is not — see below)
hashcat -m 22500 hash.txt -a 0 rockyou.txt -r frags-prepend.rule --potfile-disable

# your chunks, then up to 4 digits (a year or a PIN)
hashcat -m 22500 hash.txt -a 6 frags.txt '?d?d?d?d' --potfile-disable

# a couple of digits, then your chunk
hashcat -m 22500 hash.txt -a 7 '?d?d' frags.txt --potfile-disable

# pure brute force: narrow the shape as much as you can, it gets slow fast
hashcat -m 22500 hash.txt -a 3 '?l?l?l?l?l?l' --potfile-disable
```

Attack modes (`-a`):

| mode   | does                                      |
|--------|-------------------------------------------|
| `-a 0` | wordlist, optionally mangled by `-r rules`|
| `-a 3` | mask — brute-force a fixed shape          |
| `-a 6` | wordlist **then** mask (word, then digits)|
| `-a 7` | mask **then** wordlist (digits, then word)|

Mask tokens: `?d` a digit, `?l` lowercase, `?u` uppercase, `?s` a symbol,
`?a` anything. On Mac/Linux, keep masks in single quotes so the shell doesn't
expand them.

A note on `-a 1` (combinator, word + word): it works, but hashcat's Apple-Silicon
Metal backend runs it painfully slowly — we measured well under 1 M/s against
~300 M/s for masks. For "chunk + list word", use `-r frags-prepend.rule` as
above instead.

`my-attacks.sh` / `my-attacks.bat` (written by the “write hashcat scripts” option)
hold editable copies of these commands, already pointed at your files.
See `examples/patterns.txt` for more mask shapes.

---

## How to trust this

- **Read the core.** The code is split so the part you must trust is small and
  separate. [`recover_core.py`](recover_core.py) holds everything that touches
  your wallet or the network; the four functions worth reading first:
  - `extract_hash()` — turns your `.key` into the one `hash.txt` line. It only
    reads the file, never writes to it.
  - `build_cmd()` — the exact hashcat command a batch runs. Note
    `--potfile-disable`: hashcat never writes the cracked password to disk. The
    UI reads it from hashcat's output and keeps it in memory only.
  - `download_file()` — the one and only network call in the whole tool, used
    solely for the (fingerprint-checked) wordlist.
  - `decrypt_to_wif()` — the optional on-screen private-key reveal. It passes
    the password to `openssl` through an environment variable and writes nothing.

  The rest of `recover_core.py` is the search logic (mask maths, the shape
  compiler). [`recover_ui.py`](recover_ui.py) is only prompts, menus and colour,
  and the long on-screen wording is plain text in [`messages/`](messages/) — no
  code, just what you see. `recover.py` itself is a 30-line entry point.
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

- **Run the tests:** `python3 -m unittest -v` (see [Testing](#testing)).

---

## How it compares to btcrecover

[btcrecover](https://github.com/3rdIteration/btcrecover) is the other well-known
open-source wallet-password recovery tool. It's broader than this: it supports
many wallet formats and has richer guess-generation (token lists, typo rules).
If you need those, use it.

For **this one job** — a MultiBit Classic `.key` — a dedicated hashcat run is
much faster, because hashcat has a purpose-built, **GPU-accelerated** kernel for
this exact format (mode 22500), while btcrecover's
[documented GPU support](https://btcrecover.readthedocs.io/en/latest/GPU_Acceleration/)
is for Bitcoin Core, Electrum, BIP39 and Blockchain.com, not MultiBit Classic —
so it runs this format on the **CPU**. (Some forks may add an OpenCL kernel, so
check your version.)

### Measured on an Apple M4 Pro

Both tools do the same MultiBit Classic work per guess: OpenSSL's
`EVP_BytesToKey` derivation — MD5 chained three times over password+salt to fill
the 48 bytes of AES-256 key and IV, with no extra stretching rounds — then one
AES-CBC block to check. (btcrecover prints this as "3 MD5 iterations"; that's
the count of MD5 blocks, not KDF rounds. It's a weak, fast KDF, which is exactly
why these rates are so high.) So the two numbers compare directly:

| Tool | How it ran this format | Guesses / sec |
|------------|-----------------------------------------|--------------:|
| hashcat    | GPU / Metal — `hashcat -b -m 22500`     |    ~437 M |
| hashcat    | GPU / Metal — sustained on a real mask  |    ~326 M |
| btcrecover | CPU, 12 threads — `--performance`       |     ~1.7 M |

That's roughly **200× faster** on this machine. The gap is really GPU vs CPU:
hashcat puts the whole guess on the graphics card, btcrecover (for this format)
does not. On a dedicated CUDA card hashcat is faster again, into the billions
per second. Your own numbers will differ with your hardware; reproduce them with
the two commands above against any MultiBit Classic `.key`.

So this tool isn't "better" than btcrecover in general — it's a focused wrapper
that points hashcat's fast path at one wallet type and walks you through it. For
other wallet formats, or for its richer token/typo guess rules, btcrecover is
the more capable tool.

---

## Testing

The test suite is pure standard-library Python, so it runs anywhere Python 3
does — no wallet, no hashcat, no GPU needed.

**Locally:**

```
python3 -m unittest -v
```

**Linux, in a container** (nothing installed on your machine):

```
docker run --rm -v "$PWD":/app -w /app python:3.12-slim python -m unittest -v
```

**Windows, Linux and macOS, automatically.** [`.github/workflows/tests.yml`](.github/workflows/tests.yml)
runs the suite on all three operating systems (and on Python 3.9 and 3.12) every
time the repo is pushed, which is how Windows gets tested without needing a
Windows machine to hand.

---

## Credits

- [hashcat](https://hashcat.net/hashcat/) does the actual cracking (mode 22500,
  "MultiBit Classic .key (MD5)").
- [SecLists](https://github.com/danielmiessler/SecLists) hosts the `rockyou` list.

## License

[PolyForm Noncommercial License 1.0.0](LICENSE).

In plain words: use it, change it, and share it freely for any **non-commercial**
purpose — recovering your own wallet, learning from it, or improving it. It is
deliberately **not** licensed for commercial use. This is a free tool for people
getting their own coins back, not a base for someone to build a paid product or
service on. If you want to use it commercially, that isn't granted here.

It is provided **as is**, with no warranty and no liability, as far as the law
allows (see the "No Liability" section of the license). Recover a wallet **you
own**.
