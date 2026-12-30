# How it works, in plain words

Part of the [MultiBit `.key` password recovery](../README.md) docs.

It walks through four steps and explains each one as it goes:

1. **Reads your `.key` file** and turns it into a short "hash" that hashcat can
   test guesses against. (A salt and the first 32 bytes of the encrypted file.
   There is no password in it, but keep it private: once the password is known,
   those bytes give away most of your first private key.)
2. **Gets the `rockyou` list**: 14 million real passwords that leaked in 2009,
   the standard starting point. It can download and verify it, or use a copy you
   already have.
3. **Asks what you remember.** Type any chunks of the password (a word, a pet's
   name, a number). It makes variations automatically: capital letters, `o→0`
   swaps, and the endings real passwords use most, measured from your word list.
   You can add your own.
4. **Tries to recover it** as batches of password guesses, from most to least
   likely. When you've given it chunks to work with, it starts with the batches
   that use them, and keeps the plain whole-list sweeps as the fallback after:
   - each chunk you remember + a few digits (like a year on the end)
   - each chunk + one or two symbols
   - each chunk + a stray trailing space, tab or line break (MultiBit kept those
     bytes, so a password pasted from a spreadsheet can carry an invisible one)
   - each chunk + a word from the list (this one usually cracks "a bit I
     remember + some common word" passwords)
   - one chunk you remember + another chunk (passwords made of two bits)
   - every password in the list, as-is
   - the list plus common tweaks (capitals, a number or `!` on the end, letter→number swaps)

   If you don't give any chunks in step 3, only the last two batches run.

Before each batch it **shows how big it is** (e.g. "about 1.2B password
guesses") and asks "Run it?". The real speed and time-left show up on a live line
a few seconds after a batch starts; watch it and press Ctrl-C if it's longer than
you want. Once a batch has run, the next estimate uses that machine's real
measured speed rather than a lab benchmark, so the times you see match what
happens on your computer. If one works, it stops and shows you the password.

**If you know the rough shape.** When the quick attempts miss, it asks whether
you know the *shape* of your password and, if you do, lets you describe it left
to right, part by part:

> 4 digits, then a word I remember, then 1 symbol

For each part you say what **kind** it is (digits, lowercase, letters either
case, symbols, any character, or exact text you're sure of), with a count or a
range like `2-4`. It then builds the smallest batch of guesses that covers
exactly that and runs it. This handles shapes the old flow couldn't: a number
*before* your word, a word *in the middle*, two chunks joined, and so on.

Naming the kind of each part is also what keeps it fast. "3 digits" tests 1,000
guesses; "3 of anything" tests 857,375. The more exactly you pin a part down, the
smaller the batch, and the less it repeats work you've already done. Every batch
it runs is recorded, and if you ask for one you've run before it skips it rather
than guess the same things twice.

**If you don't know the shape.** It offers a blind "chunk + unknown ending"
ladder instead: you pick *one* kind of ending (digits, lowercase, or anything)
and it climbs the length, 1 character, then 2, then 3, showing the size of each
so you decide how far to push. Picking one kind and climbing length means no
batch re-tests a shorter one's guesses. As a feel for it, on a recent laptop GPU
"a chunk + any 5 characters" is minutes to an hour, while "+ any 7" can run for
many months. A rented cloud GPU is roughly 50× faster, which turns some of those
months into days.

<details>
<summary>See a full run, start to finish</summary>

A full session, start to sweep. Every value below is **made up**: the wallet
path, the hash, the fragment, the password, and the private key are all invented
for this example. Yours will differ.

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
  It's a salt and the first 32 bytes of the encrypted file: what
  hashcat needs to test guesses against. There's no password in it.
  Keep it as private as the .key file all the same. Once the password
  is known, those 32 bytes give away most of your first private key.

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
    $ hashcat -m 22500 hash.txt -a 6 frags.txt ?d?d?d?d --potfile-disable --logfile-disable --status --status-json --status-timer 1
  Run it? [Y/n] y
  working 100.0%   |   360.0K / 360.0K guesses   |   speed shows a few seconds in   |   ~0s left
  no match - next

  ============================================================
▸ Batch 2: a chunk you remember, then one or two symbols.
    e.g. monkey!, monkey!@, monkey#
  ≈ 39.2K guesses  ·  est. under a second
    $ hashcat -m 22500 hash.txt -a 6 frags.txt ?s?s --potfile-disable --logfile-disable --status --status-json --status-timer 1
  Run it? [Y/n] y
  working 100.0%   |   39.2K / 39.2K guesses   |   speed shows a few seconds in   |   ~0s left
  no match - next

  ============================================================
▸ Batch 3: a chunk you remember, then a word from the list.
    e.g. monkeysunshine, monkeydragon, monkeylondon
  ≈ 515.3M guesses  ·  est. 5 seconds
    $ hashcat -m 22500 hash.txt -a 0 rockyou.txt -r frags-prepend.rule --potfile-disable --logfile-disable --status --status-json --status-timer 1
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

</details>

When it finds your password, see [Moving your coins](moving-your-coins.md).
