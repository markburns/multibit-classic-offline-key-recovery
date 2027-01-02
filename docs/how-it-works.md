# How it works, in plain words

Part of the [MultiBit `.key` password recovery](../README.md) docs.

It walks through four steps and explains each one as it goes:

1. **Reads your `.key` file** and turns it into a short "hash" that hashcat can
   test guesses against. (A salt and the first 32 bytes of the encrypted file.
   There is no password in it, but keep it private: once the password is known,
   those bytes give away most of your first private key.) It also says whether
   the file looks whole: the right length, and no characters a `.key` export
   never holds. That is as far as a check can go without the password. A file
   that fails it is still searched, and once the password is found the tool
   shows every key that still decrypts and passes its checksum. Gary Rowe of
   the MultiBit project described reading a damaged file that way
   [in 2017](https://github.com/Multibit-Legacy/multibit/issues/620#issuecomment-310387482).
   Nobody has reported such a file, and this mends no fault in MultiBit: it
   keeps the tool from throwing away good keys over a bad ending.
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
   - each chunk you remember on its own, and with each of the common endings
   - each chunk + up to four digits (like a year on the end)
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
chosen so that the first batch finds it. Every value in your own run differs.

The session was being recorded, so the tool stops to say so before it shows the
password. On your own run that screen does not appear. The colours of the
separator lines and warnings are left out here.

<!-- demo.cast as text: python3 -m demo.record rewrites this -->
```
$ sh run.sh

  The guessing is done by hashcat, a separate program. This is the one I'll run:
    /opt/homebrew/Cellar/hashcat/8.1.0/bin/hashcat
    SHA-256 4e3d7767fea6ecb4370a38551d22251e2c314e48c428cef2ed19fd980181a54a
  It runs with your user's access, so it must be one you installed from a
  source you trust. docs/trust.md shows how to check it.
  Noted which hashcat this is? Press Enter.

================================================================
MultiBit .key password recovery
================================================================
This helps you recover the password to YOUR OWN MultiBit Classic
wallet. It shows every command before running it and asks first.
Nothing is sent anywhere.

Nobody needs your .key file, your password, or any file from this
tool's working folder in order to help you. Anyone who asks for one,
here or by message, is after the coins.

  ============================================================
  First: work on a COPY of your .key file, never the original.
  That file is the only thing that holds your coins. If the only copy is
  lost, so are the coins, whatever password is found. I only read it, but
  a wipe of my folder can delete a .key left inside it, and a disk can
  fail. Keep the original on another drive or a USB stick you unplug.
  Is the original .key safe somewhere else? [y/N] y

  The guessing needs no internet. If you need the password list I'll fetch
  it first, then tell you to disconnect before any guessing starts.

  ============================================================
  Did your password have any non-Latin or accented characters?
  For example Japanese, Arabic, Cyrillic or Greek letters, emoji, or Latin
  letters with accents like é, ñ, ü. Plain a-z, A-Z, 0-9 and symbols: no.
  Any such characters (or not sure)? [y/N]

  ============================================================
  Could the computer have been set to another keyboard than the one you
  typed on?
  A computer reads key presses by its keyboard setting, whatever is printed
  on the keys. A laptop bought abroad, a setting that went back to US
  English, a Mac keyboard on a PC: each stores a different password from
  the one you remember. Some settings also join a quote and a letter into
  one accented letter. That is the usual setting in the Netherlands and
  Brazil.
  Could that have happened (or not sure)? [y/N]

  ============================================================
  One thing worth lining up now: where the coins will land.
  The safest destination is a hardware wallet, and those ship in days —
  if you'll want one, order it now (phone's fine) so it's here in time.
  You'll also need Electrum, a second device that stays online, a USB
  stick, and optionally a Tails USB.
  When the password turns up, we lay out the full plan before you touch
  anything. Nothing secret happens until then.


  ============================================================
  Ready to start? [Y/n]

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
    $multibit$1*64656d6f73616c74*a9e8a054796687b3702a75be0b3877c7c38b1a6e7b6d881a6ccba495131010ed
  It's a salt and the first 32 bytes of the encrypted file: what
  hashcat needs to test guesses against. There's no password in it.
  Keep it as private as the .key file all the same. Once the password
  is known, those 32 bytes give away most of your first private key.

  The file is a whole number of blocks and holds no stray characters,
  which is all I can check without the password. A changed character
  inside the encrypted part would look the same as a right one.
  Press Enter for the next step.

================================================================
Step 2 of 4:  get the password list (rockyou)
================================================================
  Found rockyou.txt already in this folder; checking its fingerprint.
  Fingerprint matches the known rockyou.txt.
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
    1 (5.0%)   123 (1.3%)   2 (1.3%)   12 (0.9%)   3 (0.9%)
  Add your own endings too - a year like 2013, or something like !@
  (comma separated, or Enter to keep just those):
  Built frags.txt with 18 variations (case, o-to-0, endings).

================================================================
Before you go offline
================================================================
  Once you disconnect, web pages won't open. So do everything that needs
  the internet NOW, while you still have it:

  ============================================================
   • Open the guide pages below and leave them open, or save them.
     Offline, these links are dead - you'll want them when you move the coins:
       - Electrum: signing offline  ('cold storage', the way I walk you through)
         https://electrum.readthedocs.io/en/latest/coldstorage.html
       - Electrum FAQ: a wallet from private keys, or from addresses to watch
         https://electrum.readthedocs.io/en/latest/faq.html
       - Electrum: checking the signature on the copy you download
         https://electrum.readthedocs.io/en/latest/gpg-check.html
       - Electrum on Tails  (running the current version there)
         https://electrum.readthedocs.io/en/latest/tails.html
       - Tails: the Electrum guide  (opening it; signing in an offline session)
         https://tails.net/doc/anonymous_internet/electrum/
       - Tails: download, verify, and install to a USB stick
         https://tails.net/
   • Get Electrum onto two machines. The one that will hold the key
     signs, and is offline for as long as it does: this machine, or Tails,
     which has Electrum built in. A second one stays online. It finds your
     coins and sends the finished transaction, and never sees the key.
     Download it from electrum.org and nowhere else: fake copies have
     stolen coins. Check its signature before you open it, as the guide
     above describes. The key that signs it, ThomasV's, ends the check with
       6694 D8DE 7BE8 EE56 31BE D950 2BD5 824B 7F94 70E6
     The Electrum inside Tails came with Tails and needs no check.
     Only one computer? Its everyday system can be the online one and Tails
     the offline one, if it can start Tails: most PCs can, a Mac with an
     Apple chip cannot. You restart between them.
   • Have a USB stick ready to carry the transaction between the two,
     and make a Tails USB if you'll use one.
   • Write down a receive ADDRESS you control. A hardware wallet is
     the safest place for the coins to land.
   • Keep a pen and paper by you. The password is never saved. When
     it is found you write it down and I check your copy. Then I wipe
     everything here that could find it again, and the paper is the only
     copy.

  ============================================================
  The password list is already here, and the guessing itself needs no
  internet. Nothing secret happens until the password is found.

  ============================================================
  When the password turns up, you unlock the private key and sign -
  the one sensitive part. Where do you want to do that?

   1  Here on this machine. Simplest. You go offline now, and unlock
      and sign here. Fine if you accept that if this machine ever had
      malware, your key and password were on it.
   2  On a clean Tails machine. Safest. You still crack here (Tails
      can't - no GPU), then carry the password on paper and your .key on a
      USB to Tails, and run sh run.sh --reveal there.
      Tails starts on most PCs and some older Intel Macs, not on a Mac
      with an Apple chip (M1 or later).

  Either way a second device, online, looks your coins up and sends the
  finished transaction. It never sees the key.

  1 (here) or 2 (clean machine)?  [1] 1

  ============================================================
  You'll unlock and sign on this machine, so it stays offline from here.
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
  one live progress line while it runs - Ctrl-C stops it, nothing is lost
  a few seconds of graphics-card setup per batch is normal; the guessing is fast

  ============================================================
▸ Batch 1: a chunk you remember, on its own or with a common ending.
    e.g. hunter, HUNTER, hunter1
  ≈ 18 guesses  ·  speed shows a few seconds in
    $ hashcat -m 22500 hash.txt -a 0 frags.txt --potfile-disable --logfile-disable --backend-ignore-opencl --status --status-json --status-timer 1 --session mbr898f052e56f291bb --restore-file-path .recover-runs/mbr898f052e56f291bb.restore
  Run it? [Y/n]
  working 100.0%   |   18 / 18 guesses
  🙌 🎉 🎉 FOUND IT! 🎉 🥳 🙌

================================================================
FOUND IT
================================================================
  The password is found. 🎉
  It stays on this computer - in memory, not saved, not sent anywhere.

  ⚠  Get a pen and paper now. The paper will be the ONLY copy.
  I show the password and you write it down. Then you type it back, so I
  can check the copy. Before we finish I wipe my working folder, and with
  it everything on this computer that could find the password again.
  Lose the paper, or get one character of it wrong, and
  the search starts over from nothing.

  ============================================================
  This terminal is being recorded by asciinema.
  Anything I show goes into that recording, and wiping the screen
  afterwards won't take it back out. Stop the recorder and run me again,
  unless this is a demo with a wallet that holds nothing.
  Show it in the recording anyway? [y/N] y
  About to put your PASSWORD and PRIVATE KEY (they control the coins) on screen.
  Answer yes only if each is true. The first 'no' stops it - nothing shows.

  Camera and phones away from the screen? [y/N] y
  Screen-share, calls, and recording all off? [y/N] y
  TV and second-display mirroring off? [y/N] y
  Clipboard history and sync off (Win+V, Universal Clipboard, apps)? [y/N] y
  No background screen capture (Windows Recall) or terminal logging? [y/N] y
  Alone, with no one able to read over your shoulder? [y/N] y

  Your password - write it on paper, exactly, character for character.
  ON SCREEN ONLY, not saved. Keep the paper apart from your .key file:

    hunter2

  Your private key(s) - WIF format, starting L/K/5.
  ON SCREEN ONLY, not saved. It goes into a wallet on this offline machine:

    KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn

  ============================================================
  IMPORT - put the key into a wallet on this offline machine.

  1. Open Electrum here and start a new wallet. Pick the kind that imports
     Bitcoin addresses or private keys.
       https://electrum.readthedocs.io/en/latest/faq.html
     At the box that takes the keys? Press Enter.
  2. Paste every private key shown above into it, one per line, and finish
     the wallet. Set a password when it asks: that encrypts the wallet file,
     which now holds the key.
     Wallet made? Press Enter.
     Now copy any ordinary word, so the key is off the clipboard.
     Copied something else? Press Enter.
  Key in the wallet? Press Enter to wipe it off this screen.

  ============================================================
  Now check your paper. Type the password back from it, exactly
  as you wrote it. It stays hidden as you type. Enter alone skips the check.
  The password from your paper:
  ✓ That is the password. Your paper is right.

  ============================================================
  SIGN - the key stays on this machine. One step at a time.

  A wallet's Sweep command looks your coins up on the network, so it only
  works online. Here the work is split instead: an online device finds the
  coins and writes the transaction, and this machine signs it. Electrum's
  own guide to it:
    https://electrum.readthedocs.io/en/latest/coldstorage.html

  1. The wallet you just made shows your old address, one for each key.
     Write it down. It is public, so paper or a USB stick is fine.
     Address written down? Press Enter.
  2. On the ONLINE device, start another new wallet of the same kind and
     give it that address instead of a key. It can see the coins and cannot
     spend them. Write the balance down: step 6 checks against it.
     One computer, restarting between Tails and its everyday system?
     Tails forgets the wallet you just made when it shuts down. Nothing
     is lost: back in Tails with the transaction, run sh run.sh --reveal
     again, put the key into a new wallet, and carry on from step 4.
     Does it show your balance? Press Enter.
  3. There, send the whole balance to your OWN receive address and set the
     fee. Preview it instead of sending, and save it as a file on a USB
     stick. A QR code leaves out what this machine needs to check the fee.
     Unsigned transaction saved to the stick? Press Enter.
  4. Bring the stick here and load the file into the offline wallet
     (Electrum: Tools ▸ Load transaction ▸ From file).
     Transaction open on this machine? Press Enter.
  5. Check it here. What this machine shows is what you sign.
     Destination matches your address, character for character? [y/N] y
     It pays that one address and no other? [y/N] y
  6. Read the amount and the TOTAL fee, in BTC and in your own currency.
     Amount plus fee comes to the whole balance you wrote down? [y/N] y
     Fee read on this machine, and it looks right? [y/N] y
  7. Sign it, and save the signed transaction back to the stick.
     Signed and saved? Press Enter.

  ============================================================
  BROADCAST - the signed transaction holds no key, so this part is safe.
  Take the stick back to the online device, load the signed file into the
  wallet there and press Broadcast.

  ============================================================
  Broadcast it now. Sent? Press Enter.
  Find it by your receive address on a block explorer. Showing up? Press Enter.
  Wait for about six confirmations. There yet? Press Enter.
  Now delete the wallet you made from the key on this machine (Electrum:
  File ▸ Delete). Its file still holds the key.
  Wallet deleted? Press Enter.

  ============================================================
  Genuinely glad this worked out. 🎉

  Keep the old key secret even now.
  If these coins were at the old address before 1 August 2017, the same
  key also controls the same amount of Bitcoin Cash, and of a few smaller
  coins that split off later. Anyone who gets your .key file and its
  password can still take those. Guard both as before, and don't put the
  key into any site or app that offers to claim them for you.

  ============================================================
  The coins are on their way, so nothing here is needed now.
  ⚠  Now I wipe my working folder. Your paper becomes the ONLY copy.
  The folder can still find the password again in seconds, for you and for
  anyone who gets it. Wiping removes that: your chunks, the hash, the logs,
  and any word list downloaded into this folder. Your .key file, and a
  word list you keep elsewhere, are not touched.
  Wipe the working files now? [Y/n]
  Wiped 9 working file(s).
  On an SSD or USB stick, overwriting can't fully guarantee the old
  bytes are gone (wear-levelling). For that, use amnesic Tails or
  full-disk encryption.
  Anything hashcat kept is in its own folders, outside that one: its
  sessions, and a record of each word list it read. docs/everyday-use.md,
  under "Wiping it all", says where they are and how to clear them.

  ============================================================
  Until this window closes, the key and the password stay in this program's
  memory.
  Close this window before you turn wifi back on.
```
<!-- end of demo.cast -->

</details>

When it finds your password, see [Moving your coins](moving-your-coins.md).
