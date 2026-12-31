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

This is the first demo in the [README](../README.md), as text. A script ran the
tool against a wallet forged for the demo, and the same script rewrites this
block whenever the demos are recorded again (`python3 -m demo.record`). The
wallet holds a public test key that controls nothing, and its password was
chosen so that the fourth batch finds it. Every value in your own run differs.

The session was being recorded, so the tool stops to say so before it shows the
password. On your own run that screen does not appear. The colours of the
separator lines and warnings are left out here.

<!-- demo.cast as text: python3 -m demo.record rewrites this -->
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
  One thing worth lining up now: where the coins will land.
  The safest destination is a hardware wallet, and those ship in days —
  if you'll want one, order it now (phone's fine) so it's here in time.
  You'll also need a sweep wallet (Electrum), and optionally a Tails USB.
  When the password turns up, we lay out the full plan before you touch
  anything. Nothing secret happens until then.


  ============================================================
  Ready to start? [Y/n] Y

================================================================
Step 1 of 4:  read your wallet .key file
================================================================
Point me at your MultiBit Classic .key file. It's usually inside your
backup at:  ...-data/key-backup/yourwallet-*.key
Work on a COPY. I only read it - I never change or send it.

  Tip: drag the file from Finder into this window to drop its
  path in, then press Enter. Or paste it (Cmd-V).

Path to your .key file: demo-wallet.key

  Done. I saved this one line to 'hash.txt':
    $multibit$1*bf9633902baaaf64*063e7141e1b6f1e7b72354ccd7747f8d14380150ebffa30dba57642120cc9ac0
  That's just a salt and a scrambled chunk - not your password,
  not your key. It's what hashcat needs to test guesses against.
  Press Enter for the next step, or 'b' to go back:

================================================================
Step 2 of 4:  get the password list (rockyou)
================================================================
  Found rockyou.txt already in this folder. Using it.
  Press Enter for the next step, or 'b' to go back:

================================================================
Step 3 of 4:  the bits you remember (optional but powerful)
================================================================
If you remember any PART of the password - a word, a name, a pet,
a number - type them one per line. I'll try them in combination with
the password list and with common endings.

Press Enter on an empty line when you're done. Or just press Enter now
to skip this and rely on the password list alone.

  fragment #1 (or Enter to finish): hunter
  fragment #2 (or Enter to finish):

  Reading the endings real passwords use most, from your word list...
  I'll try each fragment with these common endings (and the % of words
  in your list that end that way - evidence, not a hunch):
    2 (10.0%)
  Add your own endings too - a year like 2013, or something like !@
  (comma separated, or Enter to keep just those):
  Built frags.txt with 6 variations (case, o-to-0, endings).

================================================================
Before you go offline
================================================================
  Once you disconnect, web pages won't open. So do everything that needs
  the internet NOW, while you still have it:

  ============================================================
   • Open the guide pages below and leave them open, or save them.
     Offline, these links are dead - you'll want them during the sweep:
       - Sweep a private key in Electrum  (Wallet > Private keys > Sweep)
         https://electrum.readthedocs.io/en/latest/faq.html
       - Electrum on Tails  (the built-in one is old; this covers the current one)
         https://electrum.readthedocs.io/en/latest/tails.html
       - Tails: the Electrum guide  (opening it, backing up your seed outside Tails)
         https://tails.net/doc/anonymous_internet/electrum/
       - Tails: download, verify, and install to a USB stick
         https://tails.net/
   • Install your sweep wallet (Electrum), and make a Tails USB if
     you'll use one.
   • Write down a receive ADDRESS you control. A hardware wallet is
     the safest place for the coins to land.

  ============================================================
  The password list is already here, and the guessing itself needs no
  internet. Nothing secret happens until the password is found.

  ============================================================
  When the password turns up, you unlock the private key and sign -
  the one sensitive part. Where do you want to do that?

   1  Here on this machine. Simplest. You go offline now and do it
      all here. Fine if you accept that if this machine ever had malware,
      your key and password were on it.
   2  On a clean Tails machine. Safest. You still crack here (Tails
      can't - no GPU), then carry the password on paper and your .key on a
      USB to Tails, and run python3 recover.py --reveal there.

  1 (here) or 2 (clean machine)?  [1] 1

  ============================================================
  You'll do everything on this machine, so it stays offline from here.
  Switch Wi-Fi off now, and unplug any network cable.
  I'll re-check you're still offline before anything secret shows.
  Offline? Press Enter.

================================================================
Try the common shapes first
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
    e.g. hunter2013, hunter07, hunter1984
  ≈ 60.0K guesses  ·  speed shows a few seconds in
    $ hashcat -m 22500 hash.txt -a 3 chunk-masks.hcmask --potfile-disable --backend-ignore-opencl --status --status-json --status-timer 1 --session mbr072799494c72cb1f --restore-file-path .recover-runs/mbr072799494c72cb1f.restore
  Run it? [Y/n] Y
  working 100.0%   |   60.0K / 60.0K guesses
  no match - next

  ============================================================
▸ Batch 2: a chunk you remember, then one or two symbols.
    e.g. hunter!, hunter!@, hunter#
  ≈ 6.5K guesses  ·  speed shows a few seconds in
    $ hashcat -m 22500 hash.txt -a 3 chunk-masks.hcmask --potfile-disable --backend-ignore-opencl --status --status-json --status-timer 1 --session mbr9459988c12d164d6 --restore-file-path .recover-runs/mbr9459988c12d164d6.restore
  Run it? [Y/n] Y
  working 100.0%   |   6.5K / 6.5K guesses
  no match - next

  ============================================================
▸ Batch 3: a chunk you remember, then a word from the list.
    e.g. huntersunshine, hunterdragon, hunterlondon
  ≈ 60 guesses  ·  speed shows a few seconds in
    $ hashcat -m 22500 hash.txt -a 0 rockyou.txt -r frags-prepend.rule --potfile-disable --backend-ignore-opencl --status --status-json --status-timer 1 --session mbr25abe0463724c99f --restore-file-path .recover-runs/mbr25abe0463724c99f.restore
  Run it? [Y/n]
  working 100.0%   |   60 / 60 guesses
  no match - next

  ============================================================
▸ Batch 4: one chunk you remember, then another chunk.
    e.g. hunterhunter, hunterhunter, hunterhunter
  ≈ 36 guesses  ·  speed shows a few seconds in
    $ hashcat -m 22500 hash.txt -a 0 frags.txt -r frags-prepend.rule --potfile-disable --backend-ignore-opencl --status --status-json --status-timer 1 --session mbrc71a7704185b3105 --restore-file-path .recover-runs/mbrc71a7704185b3105.restore
  Run it? [Y/n]
  working 100.0%   |   36 / 36 guesses
  no match - next

  ============================================================
▸ Batch 5: every password in the list, as-is.
    e.g. sunshine, liverpool, butterfly
  ≈ 10 guesses  ·  speed shows a few seconds in
    $ hashcat -m 22500 hash.txt -a 0 rockyou.txt --potfile-disable --backend-ignore-opencl --status --status-json --status-timer 1 --session mbrdb154d0866b617a0 --restore-file-path .recover-runs/mbrdb154d0866b617a0.restore
  Run it? [Y/n]
  working 100.0%   |   10 / 10 guesses
  🙌 🎉 🎉 FOUND IT! 🎉 🥳 🙌

================================================================
FOUND IT
================================================================
  The password is found. 🎉
  It stays on this computer - in memory, not saved, not sent anywhere.

  ============================================================

  ============================================================
  About to put your PASSWORD and PRIVATE KEY (they control the coins) on screen.
  Answer yes only if each is true. The first 'no' stops it - nothing shows.

  Camera and phones away from the screen? [y/N] y
  Screen-share, calls, and recording all off? [y/N] y
  TV and second-display mirroring off? [y/N] y
  Alone, with no one able to read over your shoulder? [y/N] y

  Your password - the one the search found.
  ON SCREEN ONLY, not saved.

    hunter2

  Your private key(s) - WIF format, starting L/K/5.
  ON SCREEN ONLY, not saved. Paste into your wallet's Sweep box:

    L4rK9tWxYpQmZnBvCdEfGhJaKmSoTuVwXyZ23456789abcdefghij

  ============================================================
  SIGN - you do this in your wallet, still offline. One step at a time.

  1. Open your wallet's sweep tool:
       Electrum:  Wallet ▸ Private keys ▸ Sweep
         https://electrum.readthedocs.io/en/latest/faq.html
       Sparrow:   Tools ▸ Sweep Private Key
         https://sparrowwallet.com/docs/
     Sweep tool open? Press Enter.
  2. Paste the private key shown above into the sweep box.
     Pasted? Press Enter.
  3. Set the destination to your OWN receive address, then check it.
  Destination matches your address, character for character? [y/N]
     Don't sign yet. Address-swapping malware rewrites it. Fix the
     address - a hardware wallet confirms it on its own screen - then yes.
  Destination matches your address, character for character? [y/N] y
  4. Read the TOTAL fee, in BTC and in your own currency.
  Fee read and it looks right? [y/N] y
  5. Create the transaction - but DON'T send it yet.
     Transaction created, and NOT sent? Press Enter.
  Done with the key on screen? Press Enter to wipe it.

  ============================================================
  BROADCAST - the signed transaction holds no key, so this part is safe.
  Broadcast from THIS machine, rather than your phone or another computer? [y/N] y

  ============================================================
  Careful: this machine had your key and password on it.
  To broadcast here you turn its wifi back on - the one risky moment.
  Understand that, and still broadcast from here? [y/N] y

  ============================================================
  Broadcast it now. Sent? Press Enter.
  Find it by your receive address on a block explorer. Showing up? Press Enter.
  Wait for about six confirmations. There yet? Press Enter.

  ============================================================
  Retire the old wallet. Genuinely glad this worked out. 🎉
```
<!-- end of demo.cast -->

</details>

When it finds your password, see [Moving your coins](moving-your-coins.md).
