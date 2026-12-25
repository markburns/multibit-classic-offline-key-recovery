#!/usr/bin/env python3
"""
The talking-to-you half of the recovery helper: prompts, menus, colour, and the
step-by-step flow. None of the wallet-critical work lives here - that's all in
recover_core.py, which this module calls. If you only want to check the tool is
safe, read recover_core.py; this file just decides what to say and when to ask.

The long explanatory paragraphs are kept as plain text in messages/*.txt and
loaded by text(). Short prompts, the red safety warnings, and anything with a
value filled in at runtime stay here in the code, on purpose.
"""

import datetime
import json
import os
import random
import string
import subprocess
import sys
import tarfile
from pathlib import Path

from recover_core import *


# ----------------------------------------------------------------------------
# talking to the person: colour, printing, questions
# ----------------------------------------------------------------------------

def _color_default():
    """Colour on when writing to a terminal. NO_COLOR forces it off,
    FORCE_COLOR (or --color) forces it on - handy when piping to `tee` or less,
    where stdout isn't a terminal and colour would otherwise switch off."""
    if "NO_COLOR" in os.environ or "--no-color" in sys.argv:
        return False
    if os.environ.get("FORCE_COLOR") or "--color" in sys.argv:
        return True
    return sys.stdout.isatty()


_USE_COLOR = _color_default()
BOLD, DIM, RED, GREEN, YELLOW, BLUE, CYAN, MAGENTA = \
    "1", "2", "31", "32", "33", "34", "36", "35"


def paint(text, *codes):
    if not _USE_COLOR or not codes:
        return text
    return "\033[" + ";".join(codes) + "m" + text + "\033[0m"


def say(msg=""):
    print(msg)


def text(name):
    """Load a block of on-screen prose from messages/<name>.txt. Keeping the
    long wording in plain files makes it easy to read and audit without reading
    Python; the files hold no code, only what you see on screen."""
    return (HERE / "messages" / f"{name}.txt").read_text().rstrip("\n")


def banner(title):
    line = paint("=" * 64, DIM)
    print()
    print(line)
    print(paint(title, BOLD, CYAN))
    print(line)


def ask(question):
    try:
        return input(question).strip()
    except (EOFError, KeyboardInterrupt):
        say("\nStopped. Nothing was changed. Run me again any time.")
        sys.exit(0)


def yesno(question, default_yes=True):
    hint = "Y/n" if default_yes else "y/N"
    answer = ask(f"{question} [{hint}] ").lower()
    if not answer:
        return default_yes
    return answer.startswith("y")


def pause(prompt="  Press Enter to continue. "):
    """Stop and wait for the person, so each piece of guidance is read and
    acknowledged before the next one appears."""
    ask(prompt)


def rule():
    """A blue separator marking the start of something to read and answer, so
    the next thing asked of you is easy to spot."""
    say()
    say(paint("  " + "=" * 60, BLUE))


def _show_progress(line):
    """Print the progress line, overwriting it in place on a real terminal."""
    if sys.stdout.isatty():
        sys.stdout.write("\r\033[K" + line)
        sys.stdout.flush()
    else:
        print(line)


def path_hint():
    """A short, platform-specific tip on the easiest way to enter a file path."""
    if sys.platform == "darwin":
        say(paint("  Tip:", BOLD) + " drag the file from Finder into this window to drop its")
        say("  path in, then press Enter. Or paste it (Cmd-V).")
    elif sys.platform.startswith("win"):
        say(paint("  Tip:", BOLD) + " in File Explorer, Shift+right-click the file and choose")
        say("  'Copy as path', then paste it here (right-click, or Ctrl-V). Dragging")
        say("  the file into the window works in Windows Terminal too.")
    else:
        say(paint("  Tip:", BOLD) + " in most terminals you can drag the file in to paste its")
        say("  path, or paste it with Ctrl+Shift+V.")


def _say_estimate(count):
    size = f"≈ {_human(count)} guesses"
    if last_speed():
        dur = human_duration(count / last_speed()).replace("about ", "")
        tail = paint(dur, RED) if "not worth it" in dur else f"est. {dur}"
    else:
        tail = paint("speed shows a few seconds in", DIM)
    say("  " + paint(size, DIM) + paint("  ·  ", DIM) + tail)


# ----------------------------------------------------------------------------
# step 1: find hashcat
# ----------------------------------------------------------------------------

def find_hashcat():
    import shutil
    exe = shutil.which("hashcat")
    if exe:
        return exe

    banner("hashcat is not installed yet")
    say("hashcat is the free tool that does the actual work.")
    say(f"You're on {platform_label()}. Here's how to install it:")
    say()
    if sys.platform == "darwin":
        say("  1. If you don't have Homebrew yet, install it from https://brew.sh")
        say("  2. Then run:   brew install hashcat")
    elif sys.platform.startswith("linux"):
        say("  Run the one that matches your system:")
        say("     sudo apt install hashcat      (Debian / Ubuntu / Mint)")
        say("     sudo dnf install hashcat      (Fedora)")
        say("     sudo pacman -S hashcat        (Arch)")
    else:
        say("  1. Download the zip from https://hashcat.net/hashcat/")
        say("  2. Unzip it somewhere you'll remember (your Desktop is fine).")
        say("  3. Run me again - I'll ask you for that folder.")
    say()
    say("If you already have it, tell me where it is. Otherwise press Enter to")
    say("stop, install it with the steps above, and run me again.")
    path = ask("Path to the hashcat program (or Enter to stop): ")
    if not path:
        sys.exit(0)
    p = Path(path)
    if p.is_dir():
        for name in ("hashcat", "hashcat.exe", "hashcat.bin"):
            if (p / name).exists():
                return str(p / name)
    if p.exists():
        return str(p)
    say("I couldn't find hashcat there. Install it and run me again.")
    sys.exit(1)


# ----------------------------------------------------------------------------
# step 1 (cont.): turn the .key file into a hash
# ----------------------------------------------------------------------------

def do_hash_step():
    banner("Step 1 of 4:  read your wallet .key file")
    say(text("step1-key"))
    say()
    path_hint()
    say()
    while True:
        key_path = clean_path(ask("Path to your .key file: "))
        if not key_path:
            continue
        if not Path(key_path).exists():
            say(f"  I can't find a file there: {key_path}")
            continue
        h = extract_hash(key_path)
        if h is None:
            say("  That doesn't look like a MultiBit Classic .key file.")
            say("  (It should start with the letters 'Salted__' once decoded.)")
            if not yesno("  Try a different file?"):
                sys.exit(1)
            continue
        Path("hash.txt").write_text(h + "\n")
        say()
        say("  Done. I saved this one line to 'hash.txt':")
        say(f"    {h}")
        say("  That's just a salt and a scrambled chunk - not your password,")
        say("  not your key. It's what hashcat needs to test guesses against.")
        _remember_key_path(key_path)
        return key_path


# ----------------------------------------------------------------------------
# step 2: get the rockyou wordlist (download + verify, or use your own)
# ----------------------------------------------------------------------------

def do_rockyou_step():
    banner("Step 2 of 4:  get the password list (rockyou)")
    if Path("rockyou.txt").exists():
        say("  Found rockyou.txt already in this folder. Using it.")
        return "rockyou.txt"

    say(text("step2-rockyou"))
    say()
    existing = clean_path(ask("Path to your rockyou.txt (or press Enter to download): "))
    if existing:
        if Path(existing).exists():
            return existing
        say("  I couldn't find that file; I'll offer to download instead.")

    say()
    say("  I'd download from:")
    say(f"    {ROCKYOU_URL}")
    expected = read_pinned_checksum()
    say("  and then confirm it matches this fingerprint (SHA-256):")
    say(f"    {expected}")
    if not yesno("  Download it now?"):
        say("  No problem. Download rockyou.txt yourself, put it in this folder,")
        say("  and run me again.")
        sys.exit(0)

    say("  Downloading (about 53 MB)...")
    tgz = "rockyou.txt.tar.gz"
    try:
        download_file(ROCKYOU_URL, tgz)
    except Exception as e:
        say(f"  Download failed: {e}")
        say("  Check your internet, or download rockyou.txt by hand.")
        sys.exit(1)

    say("  Checking the download's fingerprint before unpacking it...")
    want_tgz = read_pinned_checksum("rockyou.txt.tar.gz", ROCKYOU_TGZ_SHA256)
    got_tgz = sha256_of(tgz)
    if got_tgz != want_tgz:
        say("  WARNING: the download does NOT match the expected fingerprint.")
        say(f"    expected: {want_tgz}")
        say(f"    got:      {got_tgz}")
        say("  I deleted it without unpacking it. Don't use a file that fails this check.")
        os.remove(tgz)
        sys.exit(1)

    say("  Unpacking...")
    with tarfile.open(tgz) as t:
        _safe_extract(t, "rockyou.txt")
    os.remove(tgz)

    say("  Checking the unpacked file's fingerprint...")
    got = sha256_of("rockyou.txt")
    if got != expected:
        say("  WARNING: the file does NOT match the expected fingerprint.")
        say(f"    expected: {expected}")
        say(f"    got:      {got}")
        say("  I deleted it to be safe. Don't use a file that fails this check.")
        os.remove("rockyou.txt")
        sys.exit(1)
    say("  Fingerprint matches. rockyou.txt is ready.")
    return "rockyou.txt"


# ----------------------------------------------------------------------------
# step 3: collect the chunks you remember
# ----------------------------------------------------------------------------

def do_fragments_step(wordlist):
    banner("Step 3 of 4:  the bits you remember (optional but powerful)")
    say(text("step3-fragments"))
    say()
    bases = []
    while True:
        line = ask(f"  fragment #{len(bases) + 1} (or Enter to finish): ")
        if not line:
            break
        bases.append(line)
    if not bases:
        say("  Skipping fragments.")
        return None

    say()
    say("  Reading the endings real passwords use most, from your word list...")
    endings, pct = _suggested_endings(wordlist)
    shown = [e for e in endings if e]
    if shown:
        say("  I'll try each fragment with these common endings (and the % of words")
        say("  in your list that end that way - evidence, not a hunch):")
        say("    " + "   ".join(f"{paint(e, BOLD)} ({pct.get(e, 0):.1f}%)" for e in shown))
    extra = ask("  Add your own endings too - a year like 2013, or something like !@\n"
                "  (comma separated, or Enter to keep just those): ")
    for e in extra.split(","):
        e = e.strip()
        if e and e not in endings:
            endings.append(e)

    frags = _rebuild_frags(bases, endings)
    say(f"  Built frags.txt with {len(frags)} variations (case, o-to-0, endings).")
    return "frags.txt"


def _rebuild_frags(bases, endings):
    """Write frags.txt (the expanded variations) plus the raw chunks and the
    endings, so the chunks can be seen and rebuilt later. No chunks -> remove
    the files, so the workshop treats chunks as unavailable."""
    if not bases:
        for f in ("frags.txt", FRAG_BASES_FILE, FRAG_ENDINGS_FILE):
            Path(f).unlink(missing_ok=True)
        return []
    frags = expand_fragments(bases, endings)
    Path("frags.txt").write_text("\n".join(frags) + "\n")
    Path(FRAG_BASES_FILE).write_text("\n".join(bases) + "\n")
    Path(FRAG_ENDINGS_FILE).write_text(json.dumps(endings))
    return frags


def _load_bases():
    p = Path(FRAG_BASES_FILE)
    return [b for b in p.read_text().splitlines() if b.strip()] if p.is_file() else []


def _load_endings(wordlist):
    p = Path(FRAG_ENDINGS_FILE)
    if p.is_file():
        try:
            return json.loads(p.read_text())
        except (ValueError, OSError):
            pass
    return _suggested_endings(wordlist)[0]


def _edit_chunks(wordlist):
    while True:
        bases = _load_bases()
        rule()
        say(paint("  Your chunks", BOLD) + " - the bits of the password you remember.")
        say("  I try each one in your attempts, in several forms (case, o-to-0, and")
        say("  common endings).")
        say()
        if bases:
            for i, b in enumerate(bases, 1):
                say("    " + paint(str(i), BOLD, CYAN) + "  " + b)
        else:
            say("    (none yet)")
        say()
        say("  Type a new chunk to ADD it. To remove one, type its number with a")
        say("  minus sign, like " + paint("-2", CYAN) + ". Press Enter when you're done.")
        raw = ask("  > ").strip()
        if not raw:
            return
        if raw[0] == "-" and raw[1:].strip().isdigit():
            n = int(raw[1:].strip())
            if 1 <= n <= len(bases):
                removed = bases.pop(n - 1)
                _rebuild_frags(bases, _load_endings(wordlist))
                say(f"  removed '{removed}'.")
            else:
                say("  There's no chunk with that number.")
        else:
            bases.append(raw)
            _rebuild_frags(bases, _load_endings(wordlist))
            say(f"  added '{raw}'.")


def _suggested_endings(wordlist):
    """Endings to try on each fragment, drawn from the word list itself: the
    most common short trailing tokens, with "" (the bare chunk) always first.
    Returns (endings, {token: percent}). No hand-picked affixes, so nothing is
    fitted to one known password."""
    top = affix_stats(wordlist, "suffix", top_n=12) if wordlist else []
    pct = {tok: p for tok, _n, p in top}
    picks = [tok for tok, _n, _p in top if len(tok) <= 4][:5]
    if not picks:                       # no list (or a tiny one): a plain fallback
        picks = ["1", "123", "!"]
    return [""] + picks, pct


# ----------------------------------------------------------------------------
# running a batch: show it, confirm it, run it, log it
# ----------------------------------------------------------------------------

def run_attack(hashcat, args, explain, count=None, confirm=True, example=None,
               interruptible=False):
    """Run one batch of password guesses. Return the cracked password or None.

    hashcat is chatty, which can look alarming. So we don't show its raw
    output. We ask it for a machine-readable status (--status-json), turn that
    into one calm progress line, and tuck the full technical output into
    hashcat-details.log in case you ever want to look.

    The command itself (including --potfile-disable, which stops hashcat writing
    the password anywhere) is built by recover_core.build_cmd. The password is
    read from hashcat's output and kept in memory only - never logged.
    """
    args = _fast_wordmask(args)      # turn a slow small-base -a 6 into a fast -a 3
    Path(RUNS_DIR).mkdir(exist_ok=True)
    resuming = restore_path(args).exists()
    cmd = build_cmd(hashcat, args) + resume_flags(args)
    if confirm:
        rule()
    else:
        say()
    if explain:
        say(paint("▸ ", CYAN) + paint(explain, BOLD))
    if example:
        say(paint("    e.g. " + example, BLUE))
    seen = _args_seen(args)
    if not confirm:
        if _batch_completed(args):
            say(paint("  ↻ already searched this batch - skipping", DIM))
            return None
    elif seen:
        say(paint("  ↻ already tried this exact batch (see runlog.txt)", YELLOW))
    elif count:
        _say_estimate(count)
    if resuming:
        say(paint("  ⤸ picking up where this batch left off last time", CYAN))
    shown = " ".join([os.path.basename(cmd[0]), *cmd[1:]])
    say(paint("    $ " + shown, DIM))
    if confirm and not yesno("  Run it?", default_yes=not seen):
        say(paint("  skipped", DIM))
        return None
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    log(f"[{stamp}] RUN {_batch_signature(args)}")

    _show_progress("  setting up on your graphics card (a few seconds)...")
    password = None
    searched = 0
    measured = 0.0
    detail = open(DETAIL_LOG, "a")
    detail.write(f"\n===== {stamp}  hashcat {' '.join(args)} =====\n")
    proc = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, errors="replace", bufsize=1,
    )
    try:
        for raw in proc.stdout:
            for piece in raw.replace("\r", "\n").split("\n"):
                piece = piece.strip()
                if not piece:
                    continue
                if piece.startswith("$multibit$") and ":" in piece:
                    password = piece.split(":", 1)[1]   # memory only, never logged
                    continue
                if piece.startswith("{") and '"progress"' in piece:
                    try:
                        obj = json.loads(piece)
                    except ValueError:
                        detail.write(piece + "\n")
                        continue
                    done = (obj.get("progress") or [0])[0]
                    searched = done
                    if done >= 5_000_000:      # ignore tiny batches: their rate is
                        hs = sum(d.get("speed", 0)             # fixed overhead, not
                                 for d in obj.get("devices", []))  # throughput
                        record_speed(hs)
                        measured = max(measured, hs)
                    _show_progress(_progress_line(obj, count))
                    continue
                detail.write(piece + "\n")
        proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        if sys.stdout.isatty():
            print()
        say("  Stopped. Run this batch again and it picks up from here, not the start.")
        log("    stopped by you")
        if interruptible:
            raise                       # let an unattended loop halt, not just this batch
        return None
    finally:
        detail.close()

    if sys.stdout.isatty():
        print()          # finish the in-place progress line

    if measured:         # learn this machine's real rate for the batch's class
        save_prefs(remember_rate(load_prefs(), args, measured))

    tried = searched or (count or 0)
    if password:
        say(paint("  🙌 🎉 🎉 FOUND IT! 🎉 🥳 🙌", BOLD, GREEN))
        log(f"    CRACKED (password shown on screen, not saved to disk) tried={tried}")
        return password
    if proc.returncode == 1:
        say(paint("  no match - next", DIM))
        log(f"    no match tried={tried}")
    else:
        say(paint(f"  hashcat stopped (code {proc.returncode}). See {DETAIL_LOG}.", YELLOW))
        log(f"    stopped, code {proc.returncode}")
        # A clean finish (code 1 / crack) removes the restore file; an error exit
        # can leave a half-written one that would resume into nonsense. Drop it so
        # the next run starts this batch fresh.
        restore_path(args).unlink(missing_ok=True)
    return None


# ----------------------------------------------------------------------------
# where the coins go, and moving them
# ----------------------------------------------------------------------------

def sweep_intro():
    rule()
    say(paint("  Moving the coins.", BOLD) + " You 'sweep' the old private key: one")
    say("  transaction that empties it into the wallet you chose. The key signs")
    say("  once, in memory, then it's done.")
    pause("  Ready? Press Enter. ")


def choose_destination(at_start=False):
    """Pick where the coins will go. At the start this is planning (you can set
    it up while the search runs); at sweep time it's the final decision before
    the key is shown. Return a short label, "later"/"off" (start only), or None
    (stop)."""
    rule()
    say(paint("  Where will the coins go?", BOLD)
        + ("  Plan it now; set it up while the search runs." if at_start
           else "  Decide before the key is shown."))
    say(paint("  Safest is off this machine - a wallet here can be emptied by malware.", DIM))
    say()
    say("    1) A hardware wallet                             - safest")
    say("    2) A wallet on a separate, offline computer")
    say("    3) My own exchange deposit address")
    say("    4) A new wallet on THIS computer")
    say("    5) Something else (type it)")
    if at_start:
        say("    6) Decide later - set it up while this runs")
        say("    7) Don't ask, and stop showing this at the start")
    else:
        say("    6) I'm not ready yet - stop here")
    say()
    choice = ask(f"  choose 1-{7 if at_start else 6}: ").strip()
    if choice == "1":
        label = "a hardware wallet"
        say(paint("  Write its recovery seed on paper, kept offline.", BOLD, RED))
    elif choice == "2":
        label = "a wallet on an offline computer"
    elif choice == "3":
        say("  Make sure it's a BTC deposit address for an account you control.")
        label = "your exchange deposit address"
    elif choice == "4":
        say(paint("  This is the least safe choice. If anything on this computer is", RED))
        say(paint("  compromised, the coins can be stolen the moment they arrive.", RED))
        say("  To continue, type this line exactly:")
        say("    " + paint(MALWARE_PHRASE, BOLD))
        if ask("  > ").strip().lower() != MALWARE_PHRASE.lower():
            say(paint("  That didn't match - pick a safer destination.", YELLOW))
            return "later" if at_start else None
        label = "a new wallet on THIS computer"
    elif choice == "5":
        label = ask("  Describe where (one line): ").strip()
        if not label:
            return "later" if at_start else None
    elif at_start and choice == "7":
        return "off"
    elif at_start:
        return "later"
    else:
        return None
    say(paint(f"  Destination: {label}.", GREEN))
    return label


def sweep_steps(choice):
    rule()
    say("  Now sweep it in Electrum (https://electrum.org), one step at a time.")
    say()
    say("  1. Open your destination wallet in Electrum. (Exchange or offline")
    say("     address? Open a new wallet here, then forward the balance to it.)")
    pause("     Open? Press Enter. ")
    rule()
    say("  2. Wallet menu -> Private keys -> Sweep.")
    pause("     Found the Sweep box? Press Enter. ")
    rule()
    say("  3. Paste the private key. Electrum reads the balance and builds the")
    say("     sweep for you, and shows a fee.")
    pause("     Pasted, and you can see the fee? Press Enter. ")
    set_a_sensible_fee()
    rule()
    say("  5. Create the transaction -")
    say(paint("     but do NOT broadcast it yet.", BOLD, RED))
    pause("     Transaction created? Press Enter. ")
    rule()
    say("  6. Check the destination matches your wallet's address, character for")
    say(paint("     character - address-swapping malware changes it.", BOLD, RED))
    pause("     Checked it, character for character? Press Enter. ")


def set_a_sensible_fee():
    rule()
    say("  4. Set a sensible fee. This matters more for an old wallet, so don't")
    say("     just accept whatever's prefilled.")
    say()
    say("   - The fee pays for the transaction's SIZE, not how much you're moving.")
    say("     Old coins often sit in several pieces, which makes the sweep larger")
    say("     and the fee higher than you'd expect. That part is normal.")
    say("   - Electrum's estimate tracks the live network - use it as your anchor.")
    say("     For the going rate, check https://mempool.space (it shows sat/vByte")
    say("     for fast / medium / slow).")
    say("   - Not in a hurry? Pick a low-priority rate. It's cheaper and the coins")
    say("     arrive just the same, only slower.")
    say("   - Turn ON Replace-By-Fee (RBF) if Electrum offers it, so a fee that")
    say("     turns out too low can be bumped later instead of being stuck.")
    say()
    say(paint("   - Before you finalise, read the TOTAL fee - in BTC and in your own", BOLD))
    say(paint("     currency. It should be a few units of currency, not a big slice", BOLD))
    say(paint("     of the balance.", BOLD) + paint(" A mistyped fee is spent for good.", BOLD, RED))
    say()
    say("     A fee set too LOW only waits (or you bump it with RBF). A fee set too")
    say("     HIGH is gone. So when unsure, lean low and be ready to bump.")
    pause("     Fee set and sanity-checked? Press Enter. ")


def stay_offline():
    rule()
    say(paint("  Broadcast it without putting this computer online.", BOLD))
    say("  The signed transaction is NOT secret: it only moves the coins to your")
    say("  address and holds no private key. So carry it out by QR or USB and")
    say("  send it from somewhere else.")
    say()
    say("  How will you broadcast it?")
    say("    1) Android phone")
    say("    2) iPhone")
    say("    3) USB stick to another computer")
    choice = ask("  choose 1-3 (or Enter to sort it out later): ").strip()
    say()
    if choice == "1":
        say("  In Electrum, save the signed transaction as a QR code. The Electrum")
        say("  phone app scans it and broadcasts. Cleanest route.")
    elif choice == "2":
        say("  Save the signed transaction, AirDrop yourself its hex, and open")
        say("  https://mempool.space/tx/push in Safari. Paste the hex into the box")
        say("  there and tap Broadcast transaction. (iOS has no Electrum, and PSBT")
        say("  apps can't read Electrum's sweep, so the hex is the way.)")
    elif choice == "3":
        say("  Save the transaction to the stick, open it on an online machine, and")
        say("  broadcast - in Electrum, or paste its hex at https://mempool.space/tx/push")
        say("  (the Broadcast Transaction page) and click Broadcast transaction.")
    else:
        say("  However you do it: only the signed transaction leaves this machine,")
        say("  never the key, the password, or the .key file.")
        return
    say()
    say(paint("  Want real privacy?", BOLD) + " Broadcasting through a public site like")
    say("  mempool.space shows that server your IP address next to this transaction.")
    say("  If that matters, broadcast from your own Bitcoin node instead (Bitcoin")
    say("  Core: `sendrawtransaction <hex>`, or point Electrum at your own node),")
    say("  ideally over Tor. Overkill for most people, but worth knowing it's there.")
    rule()
    pause("  Broadcast sent? Press Enter. ")


def _print_wif(text_out):
    say()
    say("  Your private key(s) - WIF format, starting L/K/5.")
    say(paint("  ON SCREEN ONLY, not saved. Paste into your wallet's Sweep box:", RED))
    say()
    for line in text_out.splitlines():
        line = line.strip()
        if line:
            say("    " + paint(line.split()[0], BOLD, GREEN))


def reveal_standalone():
    """`--reveal`: turn a .key file plus the password into the WIF private key,
    with no hashcat, no network, nothing saved. Meant to be run in the clean,
    offline environment (e.g. Tails) where the actual sweep happens, so the key
    is only ever decrypted away from the everyday machine."""
    _enable_utf8()
    banner("Reveal your private key")
    say("  Run this on your offline, clean machine - for example booted into")
    say("  Tails. It turns your .key file plus the password into the private key")
    say("  (WIF) you paste into your wallet's Sweep box. Nothing is saved.")
    rule()
    path_hint()
    key_path = clean_path(ask("  Path to your .key file: "))
    if not key_path or not Path(key_path).exists():
        say(f"  I can't find a file there: {key_path}")
        return
    pw = ask("  The password (exactly as it was found): ").strip()
    if not pw:
        say("  No password given - nothing to do.")
        return
    wif = decrypt_to_wif(key_path, pw)
    if not wif:
        say("  Couldn't decrypt. Check the password character for character, and")
        say("  that this is the right .key file. (openssl must be installed too.)")
        return
    _print_wif(wif)
    rule()
    say("  Clear the screen (type:  clear ) once the coins have moved.")


def maybe_reveal_wif(key_path, pw):
    rule()
    if not yesno("  Show your private key here now (on screen only) for the sweep?",
                 default_yes=False):
        say("  Okay. When you're in your offline wallet, get it with the password")
        say("  and your .key file - here, that's " + paint("python3 recover.py --reveal", CYAN) + ".")
        return
    if not key_path:
        path_hint()
        key_path = clean_path(ask("  Path to your .key file: "))
    text_out = decrypt_to_wif(key_path, pw)
    if not text_out:
        say("  Couldn't decrypt it here (openssl not available, or wrong file).")
        say("  Alternative: open the .key in MultiBit Classic with your password")
        say("  and use 'Export Private Keys', then sweep that key.")
        return
    _print_wif(text_out)
    rule()
    say("  Keep it on screen for the sweep. Clear the screen (type:  clear )")
    say("  once the coins have moved.")
    pause("  Got the key? Press Enter. ")


def confirm_destination(dest):
    if dest:
        rule()
        say(f"  At the start you planned to send to: {paint(dest, GREEN)}.")
        if yesno("  Still the plan?", default_yes=True):
            return dest
    return choose_destination()


def win(pw, key_path, dest=None):
    banner("FOUND IT")
    say("  Your password is:   " + paint(pw, BOLD, GREEN))
    rule()
    say(paint("  Shown here only. It was NOT written to any file.", RED))
    pause(paint("  Write it on paper now, then press Enter.", BOLD, RED) + " ")

    rule()
    say(paint("  Before you move the coins, get this computer off the network.", BOLD))
    say(paint("  Switch Wi-Fi off, and unplug any network cable.", BOLD, RED))
    pause("  Offline? Press Enter. ")

    dest = confirm_destination(dest)
    if not dest:
        say()
        say("  No safe destination yet, so I'll stop before the sweep. Your password")
        say("  is above - keep it on paper. Run me again to sweep once you have a")
        say("  hardware wallet, or a wallet on a clean offline computer, ready.")
        return

    sweep_intro()
    maybe_reveal_wif(key_path, pw)
    sweep_steps(dest)
    stay_offline()
    closing_note()


def closing_note():
    rule()
    say(paint("  That's the sweep done - the coins are on their way. 🎉", BOLD, GREEN))
    say("  Once the transaction confirms, retire the old wallet and this password.")
    say()
    say("  We're genuinely glad this worked out. If it's a life-changing amount,")
    say("  we couldn't be happier that it's back with you.")
    if THANKS_CONTACT:
        say()
        say("  This tool is free, and that won't change. If it helped and you'd like")
        say("  to say thank you, the author would genuinely love to hear from you:")
        say("    " + paint(THANKS_CONTACT, CYAN))


# ----------------------------------------------------------------------------
# step 4: the shape-builder and the blind ladder
# ----------------------------------------------------------------------------

def _run_plan(hashcat, plan, frags_for_bake, interruptible=False):
    """Run one compiled plan (plain args, or a bake-into-wordlist job)."""
    if "args" in plan:
        return run_attack(hashcat, plan["args"], f"Shape: {plan['desc']}.",
                          plan["count"], confirm=False, interruptible=interruptible)

    if "combo" in plan:        # two remembered words: prepend one to the other
        wf = plan["combo"]
        if count_lines(wf) > 100_000:
            say("  That's two words drawn from a very large list - too many pairs")
            say("  to run quickly. Narrow it to specific chunks you remember.")
            return None
        write_prepend_rules(wf)
        args = ["-a", "0", wf, "-r", FRAG_RULE_FILE]
        return run_attack(hashcat, args, f"Shape: {plan['desc']}.",
                          plan["count"], confirm=False, interruptible=interruptible)

    bake = plan["bake"]
    base_words = Path(frags_for_bake).read_text().splitlines()
    lines = [(a + w if bake["where"] == "prefix" else w + a)
             for w in base_words for a in bake["affixes"]]
    out = Path("shape-baked.txt")
    out.write_text("\n".join(lines) + "\n")
    if plan["mode"] == "6":
        args = plan["charset"] + ["-a", "6", str(out), plan["othermask"]]
    else:
        args = plan["charset"] + ["-a", "7", plan["othermask"], str(out)]
    return run_attack(hashcat, args, f"Shape: {plan['desc']}.",
                      plan["count"], confirm=False, interruptible=interruptible)


# ----------------------------------------------------------------------------
# main flow
# ----------------------------------------------------------------------------

def plan_destination(prefs):
    """At the start, get the person thinking about where the coins will go.
    Return the destination label they picked, or None if they'll decide later."""
    if prefs.get("hide_dest_reminder"):
        say()
        say(paint("  Reminder: have a safe destination (a hardware wallet, or a wallet", YELLOW))
        say(paint("  on a clean offline computer) ready before you sweep.", YELLOW))
        say()
        return None
    dest = choose_destination(at_start=True)
    if dest == "off":
        prefs["hide_dest_reminder"] = True
        save_prefs(prefs)
        say(paint("  Okay - I won't ask at the start again. You'll still choose when", YELLOW))
        say(paint("  the password is found.", YELLOW))
        return None
    if dest == "later":
        say("  No problem - I'll ask again once the password is found.")
        return None
    say("  Set it up while the search runs. We'll confirm it before sweeping.")
    return dest


def go_offline_now():
    rule()
    say(paint("  The password list is ready. Nothing from here needs the internet", BOLD))
    say(paint("  until you send the coins at the very end.", BOLD))
    say(paint("  Switch Wi-Fi off now, and unplug any network cable.", BOLD, RED))
    pause("  Offline? Press Enter. ")


# ----------------------------------------------------------------------------
# going further: run any hashcat attack (still logged), and a starter kit
# ----------------------------------------------------------------------------

# One shared set of annotated example attacks, used for the kit files and the
# README cheatsheet. Each is the hashcat args AFTER the common prefix
# (-m 22500 hash.txt --potfile-disable ...).
ATTACK_EXAMPLES = [
    ("every list word, plus common tweaks",
     ["-a", "0", "rockyou.txt", "-r", "rules/mutations.rule"]),
    ("a chunk you remember, then a word from the list",
     ["-a", "0", "rockyou.txt", "-r", "frags-prepend.rule"]),
    ("your chunks, then up to 4 digits (a year or PIN)",
     ["-a", "6", "frags.txt", "?d?d?d?d"]),
    ("a couple of digits, then your chunk",
     ["-a", "7", "?d?d", "frags.txt"]),
    ("your chunks, then one or two symbols",
     ["-a", "6", "frags.txt", "?s?s"]),
    ("a different wordlist you downloaded (edit the name)",
     ["-a", "0", "other-list.txt", "-r", "rules/mutations.rule"]),
    ("pure brute force: 8 lowercase letters - SLOW, narrow it first",
     ["-a", "3", "?l?l?l?l?l?l?l?l"]),
]

COMMON_FLAGS = "-m 22500 hash.txt --potfile-disable --status --status-timer 5"


def _fmt_args(args, quote):
    """Join hashcat args for a script, quoting masks on POSIX (where ? globs)."""
    out = []
    for a in args:
        out.append("'" + a + "'" if quote and ("?" in a or " " in a) else a)
    return " ".join(out)


def write_attack_kit():
    """Write editable my-attacks.sh/.bat with annotated example commands built
    from this wallet's own files. Returns the names written."""
    sh = [
        "#!/bin/sh",
        "# Your personal hashcat attack kit for this wallet. Edit it freely.",
        "# Each block is one attack; uncomment its command line to run it.",
        "#",
        "# Prefer it logged to runlog.txt (and skipped if already tried)? Run the",
        "# same attack through the helper instead, e.g.:",
        "#     python3 recover.py --run -- -a 6 frags.txt '?d?d?d?d'",
        "#",
        "# Files here: hash.txt (your wallet), frags.txt (your chunks, expanded),",
        "# rockyou.txt (the list, if you downloaded it).",
        "",
        "HC=hashcat",
        "",
    ]
    for comment, args in ATTACK_EXAMPLES:
        sh.append(f"# {comment}")
        sh.append(f"# $HC {COMMON_FLAGS} {_fmt_args(args, quote=True)}")
        sh.append("")
    Path("my-attacks.sh").write_text("\n".join(sh) + "\n")

    bat = [
        "@echo off",
        "rem Your personal hashcat attack kit for this wallet. Edit it freely.",
        "rem Each block is one attack; delete the 'rem' to run its command.",
        "rem Prefer it logged? Run it through:  py -3 recover.py --run -- <args>",
        "rem Files here: hash.txt, frags.txt, rockyou.txt",
        "",
    ]
    for comment, args in ATTACK_EXAMPLES:
        bat.append(f"rem {comment}")
        bat.append(f"rem hashcat {COMMON_FLAGS} {_fmt_args(args, quote=False)}")
        bat.append("")
    Path("my-attacks.bat").write_text("\n".join(bat) + "\n")
    return ["my-attacks.sh", "my-attacks.bat"]


def graduate(hashcat, frags):
    """Show the person how to drive hashcat themselves, and write a starter kit.
    The point is to hand over the controls, not to add another fixed flow."""
    rule()
    say(paint("  Driving hashcat yourself", BOLD))
    say("  The guided batches are just the common cases. hashcat can do far more,")
    say("  and you know things about your password it doesn't. Three ways to go on,")
    say("  from easiest to most free:")
    say()
    say(paint("  1. Run any attack, keep the log.", BOLD))
    say("     " + paint("python3 recover.py --run -- -a 6 frags.txt '?d?d?d?d'", CYAN))
    say("     Whatever you put after -- goes straight to hashcat. The helper adds")
    say("     the safe flags, records it in runlog.txt, and skips ones you've run.")
    say()
    say(paint("  2. Edit your own attack kit.", BOLD))
    names = write_attack_kit()
    say(f"     Just wrote {names[0]} and {names[1]} - example commands built from")
    say("     your own hash.txt and frags.txt. Open one, edit a mask, run it.")
    say()
    say(paint("  3. Read the cheatsheet.", BOLD))
    say("     The README's \"Running hashcat by hand\" explains masks, rules and")
    say("     modes; \"Choosing a wordlist\" lists other lists worth trying.")
    say()
    say(paint("  runlog.txt remembers every batch, so you never repeat one by accident.", DIM))


def _hashcat_args_from_argv(argv):
    """The raw hashcat args from a `--run` invocation: everything after `--`,
    or after `--run` (minus our own UI flags) if there's no `--`."""
    if "--" in argv:
        return argv[argv.index("--") + 1:]
    i = argv.index("--run")
    return [a for a in argv[i + 1:] if a not in ("--color", "--no-color")]


def run_custom(argv):
    """`python3 recover.py --run -- <hashcat args>`: run any attack with the
    safe defaults and the attempt log, no wizard."""
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    args = _hashcat_args_from_argv(argv)
    banner("Custom hashcat attack")
    if not args:
        say("  Pass the hashcat args after --, for example:")
        say("    " + paint("python3 recover.py --run -- -a 6 frags.txt '?d?d?d?d'", CYAN))
        say("  See \"Running hashcat by hand\" in the README for more shapes.")
        return
    if not Path("hash.txt").is_file():
        say("  There's no hash.txt here yet. Run " + paint("python3 recover.py", CYAN))
        say("  first to make one from your .key file, then come back to --run.")
        return
    hashcat = find_hashcat()
    say("  I'll add the safe defaults (" + paint(COMMON_FLAGS, DIM) + ")")
    say("  and log this to runlog.txt. Everything else is exactly what you passed.")
    pw = run_attack(hashcat, args, "Custom attack", count=None, confirm=True)
    if pw:
        win(pw, None, None)
    else:
        say()
        say("  No match this time - it's recorded in runlog.txt. Try another shape.")


# ----------------------------------------------------------------------------
# the workshop: compose attempts interactively, see sizes, never repeat one
# ----------------------------------------------------------------------------

def _common_words_path():
    p = HERE / "common-words.txt"
    return str(p) if p.is_file() else None


def _describe_built(segments, colour=False):
    names = []
    for s in segments:
        if s[0] == "chunks":
            label = "your chunk"
        elif s[0] == "list":
            label = "a word from the list"
        elif s[0] == "common":
            label = "a common word"
        elif s[0] == "lit":
            label = f"'{s[1]}'"
        else:                                   # ("set", cls, lo, hi)
            cls, lo, hi = s[1], s[2], s[3]
            amount = f"{lo}" if lo == hi else f"{lo}-{hi}"
            label = f"{amount} {SET_NAME[cls]}"
        names.append(paint(label, BOLD, BLUE) if colour else label)
    return ", then ".join(names)


_WORD_KINDS = ("chunks", "list", "common")

_WORDS_NOT_ADJACENT = (
    "This shape has two separate word slots with other parts between them. I can "
    "wrap your CHUNKS around a single word, but I can't weave two dictionary words "
    "apart like that. Put the two words right next to each other, or turn one of "
    "them into chunks or exact text (option 7).")


def _slot_source(seg, frags, wordlist, common):
    return {"chunks": frags, "list": wordlist, "common": common}[seg[0]]


def _slot_label(seg):
    return {"chunks": "your chunk", "list": "a word from the list",
            "common": "a common word"}[seg[0]]


def _affix_chunk_words(frags, bases=None):
    """The chunk strings to bake around a word: each base chunk in its case and
    o-to-0 forms, but WITHOUT the auto-endings - the person is spelling out what
    goes around the word themselves. The unattended driver passes an explicit
    `bases` (a chunk + its typo variants) to search a wider pool."""
    if bases is None:
        bases = _load_bases()
    if bases:
        return expand_fragments(bases, [""])
    if frags and Path(frags).is_file():
        return [ln for ln in Path(frags).read_text().splitlines() if ln]
    return []


def _affix_compile(segments, word_index, frags, wordlist, common, chunk_bases=None):
    prefix, suffix = segments[:word_index], segments[word_index + 1:]
    src = _slot_source(segments[word_index], frags, wordlist, common)
    count = write_affix_rules(prefix, suffix, _affix_chunk_words(frags, chunk_bases),
                              AFFIX_RULE_FILE, WORKSHOP_RULE_CAP)
    return {"kind": "two",
            "args": ["-a", "0", src, "-r", AFFIX_RULE_FILE],
            "size": count * count_lines(src),
            "label": _describe_built(segments)}


def _compile_built(segments, frags, wordlist, chunk_bases=None):
    """Compile a built-up pattern into a runnable plan. Returns either
    {"kind":"two", args, size, label} for an attempt built from two lists or
    baked rules, or {"kind":"shape", plans, source, size} for one word with
    masks/text around it. Raises ValueError(reason) for shapes hashcat can't run.

    chunk_bases, when given, overrides the chunks baked around a word - the
    unattended driver passes a chunk plus its typo variants for a wider search."""
    common = _common_words_path()
    wordslots = [i for i, s in enumerate(segments) if s[0] in _WORD_KINDS]
    wrapped = [i for i, s in enumerate(segments) if s[0] in ("list", "common")]
    chunk = [i for i, s in enumerate(segments) if s[0] == "chunks"]

    # two whole words, nothing else: combine them directly (bake the smaller as
    # rules onto the larger, or the combinator when both are big)
    if len(wordslots) == 2 and len(segments) == 2:
        def part(seg):
            return list_part(_slot_source(seg, frags, wordlist, common), _slot_label(seg))
        args, size, label = compile_attempt(part(segments[0]), part(segments[1]))
        return {"kind": "two", "args": args, "size": size, "label": label}

    # one dictionary word wrapped by chunks (+ symbols / text): keep that word's
    # list as the source and bake the wrap into rules
    if len(wrapped) == 1 and chunk and len(wordslots) == 1 + len(chunk):
        return _affix_compile(segments, wrapped[0], frags, wordlist, common, chunk_bases)

    if len(wordslots) >= 2:
        raise ValueError(_WORDS_NOT_ADJACENT)

    # 0 or 1 word slot, plus masks/literals: the shape compiler (hybrid / bake)
    source = None
    converted = []
    for s in segments:
        if s[0] in _WORD_KINDS:
            source = _slot_source(s, frags, wordlist, common)
            converted.append(("word",))
        else:
            converted.append(s)
    plans, reason = compile_shape(converted, source, count_lines(source) if source else 0)
    if plans is None:
        raise ValueError(reason)
    return {"kind": "shape", "plans": plans, "source": source,
            "size": sum(p["count"] for p in plans)}


def _node_plan(node, frags, wordlist):
    """Compile a frontier node (segments + typo radius) to a runnable plan,
    widening the chunk to its typo pool for a non-zero radius."""
    segments, radius = node
    bases = _load_bases()
    pool = chunk_pool(bases, radius) if radius and bases else None
    return _compile_built(list(segments), frags, wordlist, chunk_bases=pool)


def _built_class(built):
    """The speed class of a compiled plan, for estimating its rate."""
    if built["kind"] == "two":
        args = built["args"]
        if "-a" in args:
            mode = args[args.index("-a") + 1]
            if mode == "1":
                return "combinator"
        return "rules" if "-r" in args else "wordlist"
    for plan in built.get("plans", []):
        args = plan.get("args")
        if args and "-a" in args:
            return {"3": "mask", "6": "hybrid", "7": "hybrid",
                    "0": "wordlist"}.get(args[args.index("-a") + 1], "wordlist")
        if "bake" in plan:
            return "hybrid"
    return "wordlist"


def _node_cost(node, frags, wordlist):
    """A node's keyspace and speed class, computed WITHOUT writing any files, so
    the frontier can size every neighbour cheaply. Returns (size, class), or
    (inf, None) for a shape hashcat can't run. Mirrors the routing in
    _compile_built, but counts instead of building."""
    segments, radius = node
    bases = _load_bases()
    pool = chunk_pool(bases, radius) if radius and bases else None
    common = _common_words_path()
    wordslots = [i for i, s in enumerate(segments) if s[0] in _WORD_KINDS]
    wrapped = [i for i, s in enumerate(segments) if s[0] in ("list", "common")]
    chunk = [i for i, s in enumerate(segments) if s[0] == "chunks"]

    def nlines(seg):
        return count_lines(_slot_source(seg, frags, wordlist, common))

    if len(wordslots) == 2 and len(segments) == 2:
        a, b = nlines(segments[0]), nlines(segments[1])
        return a * b, ("combinator" if min(a, b) > WORKSHOP_RULE_CAP else "rules")
    if len(wrapped) == 1 and chunk and len(wordslots) == 1 + len(chunk):
        wi = wrapped[0]
        prefix, suffix = segments[:wi], segments[wi + 1:]
        chunk_words = _affix_chunk_words(frags, pool)
        pre, suf = _side_count(prefix, chunk_words), _side_count(suffix, chunk_words)
        if pre is None or suf is None:
            return float("inf"), None
        return pre * suf * nlines(segments[wi]), "rules"
    if len(wordslots) >= 2:
        return float("inf"), None
    source, converted = None, []
    for s in segments:
        if s[0] in _WORD_KINDS:
            source = _slot_source(s, frags, wordlist, common)
            converted.append(("word",))
        else:
            converted.append(s)
    plans, _reason = compile_shape(converted, source, count_lines(source) if source else 0)
    if plans is None:
        return float("inf"), None
    first = plans[0]
    if "args" in first and "-a" in first["args"]:
        cls = {"3": "mask", "6": "hybrid", "7": "hybrid",
               "0": "wordlist"}.get(first["args"][first["args"].index("-a") + 1], "wordlist")
    else:
        cls = "hybrid"
    return sum(p["count"] for p in plans), cls


def _node_seconds(node, frags, wordlist, rates=None):
    """Estimated run time of a node on this machine, or infinity for a shape
    hashcat can't run (so the frontier leaves it be)."""
    size, cls = _node_cost(node, frags, wordlist)
    if cls is None:
        return float("inf")
    rate = (rates or {}).get(cls) or DEFAULT_RATES[cls]
    return estimate_seconds(size, rate)


def _ask_part(frags, wordlist, segments=()):
    rule()
    say("  Add the next part of the password (left to right). What is it?")
    opts = []
    if frags:
        opts.append(("one of your chunks  (I try each - you don't type it)", ("chunks",)))
    if wordlist:
        opts.append(("a word from the list  (I try each)", ("list",)))
    if _common_words_path():
        opts.append(("a common word  (from a short built-in list of ~10k)", ("common",)))
    opts.append(("digits", ("set", "d")))
    opts.append(("symbols", ("set", "s")))
    opts.append(("letters", ("set", "L")))
    opts.append(("anything - letters, digits or symbols", ("set", "a")))
    opts.append(("exact text I type now (a word, a year - anything I'm sure of)", ("lit",)))
    for i, (label, _t) in enumerate(opts, 1):
        say("    " + paint(str(i), BOLD, CYAN) + "  " + label)
    say("    " + paint("Enter", BOLD) + "  that's the whole password - done")
    if segments:
        say()
        say("    so far: " + _describe_built(list(segments), colour=True))
    raw = ask("  number (or Enter to finish): ").strip()
    if not raw:
        return None
    if not (raw.isdigit() and 1 <= int(raw) <= len(opts)):
        say("  Type one of the numbers above.")
        return _ask_part(frags, wordlist, segments)
    tag = opts[int(raw) - 1][1]
    if tag[0] in _WORD_KINDS:
        trial = list(segments) + [(tag[0],)]
        if _node_cost((tuple(trial), 0), frags, wordlist)[1] is None:
            rule()
            say(paint("  " + _WORDS_NOT_ADJACENT, YELLOW))
            return _ask_part(frags, wordlist, segments)
        return (tag[0],)
    if tag == ("lit",):
        text_in = ask("    type the exact text: ").strip()
        return ("lit", text_in) if text_in else _ask_part(frags, wordlist, segments)
    cls = tag[1]
    count = ask(f"    how many {SET_NAME[cls]}?  (a number, or a range like 2-4): ")
    try:
        if "-" in count:
            lo, hi = (int(x) for x in count.split("-", 1))
        else:
            lo = hi = int(count)
        if lo < 1 or hi < lo:
            raise ValueError
    except ValueError:
        say("    Give a whole number like 3, or a range like 2-4.")
        return _ask_part(frags, wordlist, segments)
    return ("set", cls, lo, hi)


def build_attempt(hashcat, frags, wordlist):
    banner("Build an attempt")
    say(text("shape-intro"))
    while True:
        segments = []
        while True:
            seg = _ask_part(frags, wordlist, segments)
            if seg is None:
                break
            segments.append(seg)
        if not segments:
            say("  Nothing to build. Back to the menu.")
            return None
        try:
            built = _compile_built(segments, frags, wordlist)
        except ValueError as e:
            rule()
            say(paint("  " + str(e), YELLOW))
            if yesno("  Build a different shape?", default_yes=True):
                continue
            return None
        rule()
        say("  Your attempt: " + _describe_built(segments, colour=True))
        _say_estimate(built["size"])
        if not yesno("  Run it?", default_yes=True):
            if yesno("  Build a different shape?", default_yes=True):
                continue
            return None
        pw = _run_built(hashcat, built, _describe_built(segments))
        if pw:
            return pw
        if yesno("  No match. Build another shape?", default_yes=True):
            continue
        return None


def _run_built(hashcat, built, label, interruptible=False):
    """Run a compiled plan of any kind and return the cracked password or None."""
    if built["kind"] == "two":
        return run_attack(hashcat, built["args"], label, built["size"],
                          confirm=False, interruptible=interruptible)
    for plan in built["plans"]:
        pw = _run_plan(hashcat, plan, built["source"], interruptible=interruptible)
        if pw:
            return pw
    return None


# ----------------------------------------------------------------------------
# drawing the search as a tree: what's done, running, queued and parked
# ----------------------------------------------------------------------------

_GLYPH = {"done": ("✓", GREEN), "running": ("▶", YELLOW),
          "pending": ("·", DIM), "parked": ("⏸", RED)}


def _size_words(n):
    """A keyspace in words: 41000 -> '41 thousand', 2.1e14 -> '210 trillion'."""
    if n == float("inf"):
        return "enormous"
    for size, name in ((10**12, "trillion"), (10**9, "billion"),
                       (10**6, "million"), (10**3, "thousand")):
        if n >= size:
            val = n / size
            return f"{val:.0f} {name}" if val >= 10 else f"{val:.1f} {name}"
    return str(int(n))


def _short_eta(seconds):
    s = int(seconds)
    if s < 1:
        return "<1s"
    for cut, unit in ((60, "s"), (3600, "m"), (86400, "h"), (60 * 86400, "d")):
        if s < cut:
            return f"{s // (cut // 60) if unit != 's' else s}{unit}"
    return f"{s // 2_592_000}mo"


def _eta_band(seconds):
    if seconds < 60:
        return GREEN
    if seconds < 3600:
        return YELLOW
    return RED


def _log_bar(size, filled, band, width=14):
    """A bar whose length is the order of magnitude of `size` (one cell per
    decade), filled if the shape has run. Hue is the time band."""
    cells = width if size == float("inf") else max(1, min(width, len(str(int(size)))))
    done = cells if filled else 0
    return paint("█" * done, band) + paint("░" * (cells - done), DIM) + " " * (width - cells)


def _paint_shape(segments, radius):
    """A shape coloured by part type: chunk cyan, word gold, symbols magenta,
    digits blue, literals quoted. Structure (+, brackets) stays grey."""
    parts = []
    for s in segments:
        if s[0] == "chunks":
            parts.append(paint("chunk", CYAN))
        elif s[0] == "list":
            parts.append(paint("word", YELLOW) + paint(" (rockyou)", DIM))
        elif s[0] == "common":
            parts.append(paint("word", YELLOW) + paint(" (common)", DIM))
        elif s[0] == "lit":
            is_sym = bool(s[1]) and all(c in _SYMBOLS for c in s[1])
            parts.append(paint(f'"{s[1]}"', MAGENTA if is_sym else BLUE))
        else:
            cls, lo, hi = s[1], s[2], s[3]
            amount = f"{lo}" if lo == hi else f"{lo}-{hi}"
            parts.append(paint(f"{amount} {SET_NAME[cls]}", MAGENTA if cls == "s" else BLUE))
    line = paint(" + ", DIM).join(parts)
    if radius:
        line += paint(f"  (+ up to {radius} typo{'s' if radius > 1 else ''})", DIM)
    return line


_GUTTER_W = 4 + 2 + 12 + 2 + 14 + 2 + 5 + 1    # eta, size, bar, status columns


def _sample_pool(path, cap=256):
    if not path or not Path(path).is_file():
        return []
    out = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh):
            if i >= cap:
                break
            word = line.rstrip("\n")
            if word:
                out.append(word)
    return out


def _example_parts(node, frags, wordlist, rng):
    """One believable candidate for a shape, as coloured (text, colour) parts:
    a real sample from your chunks and word list, random digits/symbols for the
    pattern slots. So you can see what a shape actually throws at the hash."""
    segments, _radius = node
    common = _common_words_path()
    parts = []
    for s in segments:
        if s[0] == "chunks":
            pool = _sample_pool(frags)
            parts.append((rng.choice(pool) if pool else "chunk", CYAN))
        elif s[0] in ("list", "common"):
            pool = _sample_pool(wordlist if s[0] == "list" else common)
            parts.append((rng.choice(pool) if pool else "word", YELLOW))
        elif s[0] == "lit":
            parts.append((s[1], MAGENTA if all(c in _SYMBOLS for c in s[1]) else BLUE))
        else:
            cls, lo, hi = s[1], s[2], s[3]
            chars = SET_CHARS.get(cls, string.digits)
            parts.append(("".join(rng.choice(chars) for _ in range(rng.randint(lo, hi))),
                          MAGENTA if cls == "s" else BLUE))
    return parts


def _example_rows(node, frags, wordlist, n):
    """Up to n distinct example candidates for a shape, each a coloured string.
    Seeded from the shape so a shape always shows the same examples."""
    rng = random.Random(repr(node))
    seen, rows = set(), []
    for _ in range(n * 6):
        parts = _example_parts(node, frags, wordlist, rng)
        text = "".join(t for t, _c in parts)
        if text in seen:
            continue
        seen.add(text)
        rows.append(paint('"', DIM) + "".join(paint(t, c) for t, c in parts) + paint('"', DIM))
        if len(rows) >= n:
            break
    return rows


def _render_tree(snapshot, frags, wordlist, current=None, next_peek=2, examples=2):
    """The search as a coloured tree: a left gutter of ETA / size / bar / status,
    then the lineage and the shape, with a dim row of `examples` believable
    candidates under each. Shows every shape that has run and, under each, the
    cheapest `next_peek` queued shapes - the rest collapse into a '...N more
    queued' line, so a long run stays readable. current is the node running
    now."""
    by_node = {e["node"]: e for e in snapshot}
    children = {}
    roots = []
    for e in snapshot:
        (roots if e["parent"] is None else children.setdefault(e["parent"], [])).append(e["node"])
    order = lambda node: by_node[node]["seconds"]
    status_of = lambda node: "running" if node == current else by_node[node]["status"]
    lines = [paint(" ETA         SIZE  REGION          STATUS  SHAPE", BOLD)]

    def emit(node, prefix, is_last, is_root):
        e = by_node[node]
        status = status_of(node)
        size, _cls = _node_cost(node, frags, wordlist)
        glyph, gcolour = _GLYPH[status]
        bar = _log_bar(size, status in ("done", "running"), _eta_band(e["seconds"]))
        statword = {"parked": "PARK", "running": "now"}.get(status, "")
        connector = "" if is_root else ("└─ " if is_last else "├─ ")
        gutter = (f"{_short_eta(e['seconds']):>4}  {_size_words(size):>12}  {bar}  "
                  + paint(f"{statword:<5}", RED if status == 'parked' else DIM) + " ")
        lines.append(gutter + paint(prefix + connector, DIM)
                     + paint(glyph, gcolour) + " " + _paint_shape(node[0], node[1]))
        kids = sorted(children.get(node, []), key=order)
        covered = [k for k in kids if status_of(k) != "pending"]
        queued = [k for k in kids if status_of(k) == "pending"]
        shown = sorted(covered + queued[:next_peek], key=order)
        hidden = len(queued) - min(len(queued), next_peek)
        spine = prefix + ("" if is_root else ("   " if is_last else "│  "))
        if examples:
            ex_lead = spine + ("│  " if shown or hidden else "   ")
            for row in _example_rows(node, frags, wordlist, examples):
                lines.append(" " * _GUTTER_W + paint(ex_lead, DIM) + row)
        for i, ch in enumerate(shown):
            emit(ch, spine, i == len(shown) - 1 and not hidden, False)
        if hidden:
            lines.append(" " * _GUTTER_W + paint(spine + "└─ "
                         + f"...{hidden} more queued", DIM))

    roots = sorted(roots, key=order)
    for i, r in enumerate(roots):
        emit(r, "", i == len(roots) - 1, True)
    return "\n".join(lines)


def _seed_shapes(frags, wordlist):
    """The shapes the unattended search starts from, built from what's available:
    the chunk next to a word, and the chunk wrapped around a word with a symbol
    or two. The frontier widens and deepens these from there."""
    have_chunks = bool(frags and Path(frags).is_file() and _load_bases())
    common = _common_words_path()
    seeds = []
    if have_chunks and common:
        seeds.append(((("chunks",), ("common",)), 0))
    if have_chunks and wordlist:
        seeds.append(((("chunks",), ("list",)), 0))
        seeds.append(((("chunks",), ("set", "s", 1, 2), ("list",)), 0))
    if not seeds and wordlist:
        seeds.append(((("list",),), 0))
    return seeds


def _offer_unpark(frontier):
    """When the search runs out of quick shapes, show the parked long-shots and
    let someone promote one to run despite its time (the 'I'll leave it running
    for a month' case). Returns True if one was unparked, so the loop goes on."""
    parked = frontier.parked()
    if not parked:
        return False
    rule()
    say(paint("  Everything quick has been tried. These long-shots are parked:", BOLD))
    say()
    for i, (_key, node, seconds) in enumerate(parked, 1):
        say(f"  {paint(f'{i:>2}', BOLD, CYAN)}  ~{human_duration(seconds):<16} "
            + _paint_shape(node[0], node[1]))
    say()
    say(paint("  Unparking one runs it despite the time - it could take days or "
              "weeks.", DIM))
    raw = ask("  number to run anyway, or Enter to stop: ").strip()
    if not raw.isdigit() or not (1 <= int(raw) <= len(parked)):
        return False
    key, node, seconds = parked[int(raw) - 1]
    say(paint(f"  Unparked. This runs for about {human_duration(seconds)} unless "
              "it hits or you stop it (Ctrl-C).", YELLOW))
    frontier.unpark(key)
    return True


def _seed_probe_args(frags, wordlist):
    """One representative batch per attack class to measure this machine's real
    rate before any long run: the rules/combinator batches the seeds actually
    compile to, plus a mask and a bare wordlist (the other axes the search
    expands into). Combinator and hybrid, which the tool mostly avoids on Apple
    Silicon, are left to be learned from the first live run of each."""
    out = {}
    for node in _seed_shapes(frags, wordlist):
        try:
            built = _node_plan(node, frags, wordlist)
        except ValueError:
            continue
        if built["kind"] == "two":
            args = built["args"]
        else:
            args = next((p["args"] for p in built["plans"] if "args" in p), None)
        if args:
            out.setdefault(attack_class(args), args)
    out.setdefault("mask", ["-a", "3", "?a?a?a?a?a?a?a"])
    if wordlist or frags:
        out.setdefault("wordlist", ["-a", "0", wordlist or frags])
    return out


# A real mode-22500 GPU does millions of guesses a second. A probe far below
# this measured overhead, not throughput (its keyspace was too small to saturate
# the card), so we don't trust it - that class is left to a real live run.
_PROBE_FLOOR = 1_000_000


def _calibrate(hashcat, frags, wordlist, rates):
    """Measure this machine's guesses/sec per class with a short hashcat
    --speed-only probe, and remember the trustworthy ones. Classes we can't
    measure reliably here are learned from the first live run of each. Mutates
    and returns `rates`."""
    todo = {c: a for c, a in _seed_probe_args(frags, wordlist).items() if c not in rates}
    if not todo:
        return rates
    say(paint("  Measuring your graphics card (a few seconds each)...", DIM))
    prefs = load_prefs()
    for cls, args in todo.items():
        hs = probe_speed(hashcat, args)
        if hs and hs >= _PROBE_FLOOR:
            rates[cls] = hs
            prefs = remember_rate(prefs, args, hs)
            say(paint(f"    {cls:<10} ~{_human(int(hs))} guesses/sec", DIM))
    save_prefs(prefs)
    return rates


def unattended(hashcat, frags, wordlist, *, ceiling=PARK_CEILING_DEFAULT,
               max_shapes=200, budget_seconds=None):
    """Search outward from the known shapes on its own: run the closest, cheapest
    shape, and when it misses try its neighbours - wider and deeper - until it
    finds the password, you stop it, or everything left is parked. Returns the
    password or None. Already-run shapes are skipped (runlog), so stopping and
    restarting picks up where it left off."""
    seeds = _seed_shapes(frags, wordlist)
    if not seeds:
        rule()
        say(paint("  I need your chunks (step 3) or a word list before I can "
                  "search on my own.", YELLOW))
        return None
    banner("Searching on its own")
    say("  I'll try shapes close to what you know, cheapest first, and work")
    say("  outward. Anything that would take longer than " +
        paint(human_duration(ceiling), BOLD) + " is parked, not run.")
    say(paint("  Ctrl-C skips a slow shape and moves on; it then asks if you want "
              "to quit.", DIM))
    say()
    rates = dict(load_prefs().get("rates", {}))
    rates = _calibrate(hashcat, frags, wordlist, rates)
    frontier = Frontier(seeds, shape_neighbours,
                        lambda node: _node_seconds(node, frags, wordlist, rates),
                        ceiling=ceiling)
    started = datetime.datetime.now()
    ran = 0
    stopped_at = None
    while ran < max_shapes:
        if budget_seconds and (datetime.datetime.now() - started).total_seconds() > budget_seconds:
            rule()
            say("  Reached the time budget. Run me again to carry on.")
            break
        node = frontier.next()
        if node is None:
            if _offer_unpark(frontier):
                continue
            rule()
            say(paint("  That's every shape within the time limit, and nothing "
                      "left is quick.", BOLD))
            break
        try:
            built = _node_plan(node, frags, wordlist)
        except ValueError:
            frontier.ran(node)                  # unrunnable shape: step past it
            continue
        snap = frontier.snapshot()
        tally = {"done": 0, "pending": 0, "parked": 0}
        for e in snap:
            tally[e["status"]] += 1
        say(paint(f"  [{tally['done']} done · {tally['pending']} queued · "
                  f"{tally['parked']} parked]", DIM))
        try:
            pw = _run_built(hashcat, built, _describe_built(list(node[0])),
                            interruptible=True)
        except KeyboardInterrupt:
            say()
            if ask(paint("  Stopped this shape. Enter to keep searching the next "
                         "one, or 'q' to quit: ", BOLD)).strip().lower() == "q":
                stopped_at = node
                break
            frontier.ran(node)         # skip this shape for now; a later run retries it
            continue
        ran += 1
        if pw:
            return pw
        rates.update(load_prefs().get("rates", {}))   # fold in what the run just measured
        frontier.ran(node)
    say()
    say(paint("  Coverage so far:", BOLD))
    say(_render_tree(frontier.snapshot(), frags, wordlist, current=stopped_at))
    return None


def _runlog_text():
    p = Path("runlog.txt")
    return p.read_text() if p.is_file() else ""


def _show_suggestions(wordlist):
    rule()
    if not wordlist:
        say("  No word list loaded, so there's nothing to measure.")
        return
    say(paint("  The most common endings in your word list", BOLD))
    say("  (what real passwords trail off with - evidence, not a rule):")
    for tok, _n, pct in affix_stats(wordlist, "suffix", top_n=10):
        say("    " + paint(f"{tok:<8}", BOLD) + f" {pct:5.2f}% of words")
    say()
    say("  Digits dominate. If yours ends in one of these, try chunks + digits, or")
    say("  add the exact ending to your chunks when the wizard asks in step 3.")


def _parse_runlog(body):
    """Pair each RUN line with the outcome line that follows it. Returns a list
    of (time_text, signature, outcome_text), oldest first."""
    entries, current = [], None
    for ln in body.splitlines():
        marker = ln.find("] RUN ")
        if marker != -1:
            stamp = ln[ln.find("[") + 1:ln.find("]")]
            when = stamp.split(" ", 1)[1] if " " in stamp else stamp
            current = [when, ln[marker + len("] RUN "):].strip(), "ran"]
            entries.append(current)
        elif current is not None and ln.strip():
            current[2] = ln.strip()
    return entries


def _outcome_phrase(line):
    low = line.lower()
    if low.startswith("cracked"):
        return "FOUND IT", GREEN
    if "no match" in low:
        return "no match", DIM
    if "stopped by you" in low:
        return "you stopped this one", YELLOW
    if low.startswith("stopped"):
        return "hashcat stopped early", YELLOW
    return line, DIM


def _show_history():
    rule()
    body = _runlog_text()
    if not body.strip():
        say("  Nothing run yet.")
        return
    say(paint("  What you've tried so far (newest last):", BOLD))
    say()
    for when, sig, outcome in _parse_runlog(body)[-12:]:
        english, example = explain_run(sig)
        phrase, colour = _outcome_phrase(outcome)
        say("  " + paint("•", CYAN) + " " + english)
        if example:
            say(paint(f"      like:  {example}", DIM))
        say(paint(f"      {when}   {phrase}", colour))


def _clear_history():
    rule()
    runs = sum(1 for ln in _runlog_text().splitlines() if "] RUN " in ln)
    paused = list(Path(RUNS_DIR).glob("*.restore")) if Path(RUNS_DIR).is_dir() else []
    if not runs and not paused:
        say("  Nothing to clear yet.")
        return
    say(paint("  Start over: forget everything that's been tried.", BOLD))
    say(f"  {runs} batch(es) logged" +
        (f", {len(paused)} paused part-way (their progress is lost too)" if paused else "") + ".")
    say(paint("  Your chunks, word list and wallet stay put.", DIM))
    if not yesno("  Clear the history and start fresh?", default_yes=False):
        say(paint("  Left as it is.", DIM))
        return
    Path("runlog.txt").unlink(missing_ok=True)
    for f in paused:
        f.unlink(missing_ok=True)
    say(paint("  Done - clean slate.", GREEN))


def _remember_key_path(path):
    prefs = load_prefs()
    prefs["key_path"] = str(path)
    save_prefs(prefs)


def _saved_key_path():
    kp = load_prefs().get("key_path")
    return kp if kp and Path(kp).exists() else None


def _setup_status(frags, wordlist):
    """One line describing what's on disk, so the hub shows where you left off."""
    bases = _load_bases()
    parts = [paint("wallet loaded", GREEN) if Path("hash.txt").is_file()
             else paint("no wallet yet", RED),
             f"{len(bases)} chunk{'' if len(bases) == 1 else 's'}" if bases
             else "no chunks yet",
             "word list ready" if wordlist else "no word list"]
    tried = cumulative_tried(_runlog_text())
    if tried:
        parts.append(f"{_human(tried)} guesses tried")
    return "  " + paint("  ·  ", DIM).join(parts)


def _history_menu():
    _show_history()
    say()
    say("  " + paint("c", BOLD, CYAN) + "  start over (clear it all)      "
        + paint("Enter", BOLD) + "  back")
    if ask("  > ").strip().lower() == "c":
        _clear_history()


def _edit_setup(wordlist):
    while True:
        rule()
        say(paint("  My setup", BOLD, CYAN) + " - change any piece, then go back.")
        say()
        bases = _load_bases()
        say("  " + paint("1", BOLD, CYAN) + f"  chunks ({len(bases)})")
        say("  " + paint("2", BOLD, CYAN)
            + f"  word list ({'rockyou.txt' if wordlist else 'none yet'})")
        say("  " + paint("3", BOLD, CYAN)
            + f"  wallet ({'loaded' if Path('hash.txt').is_file() else 'none yet'})")
        say("  " + paint("4", BOLD, CYAN) + "  common endings in my word list")
        say("  " + paint("0", BOLD) + "  back")
        say()
        raw = ask("  number: ").strip()
        if raw in ("", "0"):
            return
        if raw == "1":
            _edit_chunks(wordlist)
        elif raw == "2":
            wordlist = do_rockyou_step() or wordlist
        elif raw == "3":
            do_hash_step()
        elif raw == "4":
            _show_suggestions(wordlist)
        else:
            say("  Type a number from the list.")


def home(hashcat):
    """The hub you land on once a wallet is set up. It continues from whatever's
    on disk - no setup questions re-asked - and leads with the search."""
    while True:
        frags = "frags.txt" if Path("frags.txt").is_file() else None
        wordlist = "rockyou.txt" if Path("rockyou.txt").is_file() else None
        rule()
        say(paint("  Where to from here?", BOLD, CYAN))
        say(_setup_status(frags, wordlist))
        say()
        say("  " + paint(" 1", BOLD, CYAN) + "  " + paint("search on its own", BOLD)
            + paint("   recommended - point it at the hash and walk away", DIM))
        say("  " + paint(" 2", BOLD, CYAN) + "  build an attempt myself")
        say("  " + paint(" 3", BOLD, CYAN) + "  edit my setup (chunks, word list, wallet)")
        say("  " + paint(" 4", BOLD, CYAN) + "  what I've tried, or start over")
        say("  " + paint(" 5", BOLD, CYAN) + "  write hashcat scripts to run myself (advanced)")
        say("  " + paint(" 0", BOLD) + "  quit")
        say()
        raw = ask("  number, or Enter to search: ").strip() or "1"
        if not (raw.isdigit() and 0 <= int(raw) <= 5):
            say("  Type a number from 0 to 5, or just Enter to search.")
            continue
        choice = int(raw)
        if choice == 0:
            say("  Stopped for now. Run " + paint("python3 recover.py", CYAN)
                + " to pick up where you left off.")
            return
        pw = None
        if choice == 1:
            pw = unattended(hashcat, frags, wordlist)
        elif choice == 2:
            pw = build_attempt(hashcat, frags, wordlist)
        elif choice == 3:
            _edit_setup(wordlist)
        elif choice == 4:
            _history_menu()
        elif choice == 5:
            graduate(hashcat, frags)
        if pw:
            win(pw, _saved_key_path(), None)
            return


def _enable_utf8():
    try:        # legacy Windows consoles default to a codec that can't print
        sys.stdout.reconfigure(encoding="utf-8")     # the ▸ ≈ · ↻ ✓ glyphs
    except Exception:
        pass


def first_run_setup(hashcat):
    """Set up a wallet the first time: read the .key, get the word list, gather
    the chunks, then run the cheap common shapes once. Returns a cracked
    password or None. Only reached when there's no wallet on disk yet."""
    banner("MultiBit .key password recovery")
    say(text("welcome"))
    rule()
    say(paint("  First: work on a COPY of your .key file, never the original.", BOLD))
    pause("  Working on a copy? Press Enter. ")
    say()
    say("  The guessing needs no internet. If you need the password list I'll fetch")
    say("  it first, then tell you to disconnect before any guessing starts.")
    plan_destination(load_prefs())
    rule()
    if not yesno("  Ready to start?"):
        sys.exit(0)

    do_hash_step()
    wordlist = do_rockyou_step()
    go_offline_now()
    frags = do_fragments_step(wordlist)

    banner("Try the common shapes first")
    say(text("step4-batches"))
    say()
    say(paint("How to read each batch:", BOLD))
    say(f"  {paint('$ ...', DIM)}  the exact command (full output lands in {DETAIL_LOG})")
    say("  one live progress line while it runs - press Ctrl-C to stop it, nothing is lost")
    say("  a few seconds of graphics-card setup per batch is normal; the guessing is fast")

    n_words = count_lines(wordlist)
    n_frags = count_lines(frags) if frags else 0
    n_rules = rule_count(RULES)
    if frags:
        write_prepend_rules(frags)          # chunk-prepend rules for the chunk+word batches

    c1, c2, c3 = _sample_chunks(frags)

    # Ordered by what to try first. When you've given fragments we lead with the
    # batches that USE them - the cheap, high-signal shapes you told us you
    # remember - then fall back to the plain whole-list sweeps. With no fragments
    # only those two plain-list batches run; needs_frags filters the rest out.
    # Each row: args, needs_frags, title, keyspace, a few example passwords.
    batches = [
        (["-a", "6", frags, "?d?d?d?d"], True,
         "a chunk you remember, then up to 4 digits (a year or PIN).",
         n_frags * mask_keyspace("?d?d?d?d"),
         f"{c1}2013, {c2}07, {c3}1984"),
        (["-a", "6", frags, "?s?s"], True,
         "a chunk you remember, then one or two symbols.",
         n_frags * mask_keyspace("?s?s"),
         f"{c1}!, {c2}!@, {c3}#"),
        (["-a", "0", wordlist, "-r", FRAG_RULE_FILE], True,
         "a chunk you remember, then a word from the list.",
         n_frags * n_words,
         f"{c1}sunshine, {c2}dragon, {c3}london"),
        (["-a", "0", frags, "-r", FRAG_RULE_FILE], True,
         "one chunk you remember, then another chunk.",
         n_frags * n_frags,
         f"{c1}{c2}, {c2}{c3}, {c3}{c1}"),
        (["-a", "0", wordlist], False,
         "every password in the list, as-is.",
         n_words,
         "sunshine, liverpool, butterfly"),
        (["-a", "0", wordlist, "-r", str(RULES)], False,
         "every list word, plus common tweaks\n"
         "  (capitals, a number or symbol on the end, letter-to-number swaps).",
         n_words * n_rules,
         "Sunshine, sunshine1, sunshine!, sunsh1ne"),
    ]

    runnable = [b for b in batches if frags or not b[1]]
    for i, (batch_args, _needs, title, count, example) in enumerate(runnable, 1):
        pw = run_attack(hashcat, batch_args, f"Batch {i}: {title}", count, example=example)
        if pw:
            return pw
    say()
    say(text("no-luck"))
    pause("  Press Enter for the home screen, where you can keep searching. ")
    return None


def main():
    if "--run" in sys.argv[1:]:
        return run_custom(sys.argv[1:])
    if "--reveal" in sys.argv[1:]:
        return reveal_standalone()
    _enable_utf8()
    hashcat = find_hashcat()
    if not Path("hash.txt").is_file():
        if "--workshop" in sys.argv[1:]:
            rule()
            say("  No wallet set up yet. Run " + paint("python3 recover.py", CYAN)
                + " to read your .key file first.")
            return
        pw = first_run_setup(hashcat)
        if pw:
            win(pw, _saved_key_path(), None)
            return
    try:
        home(hashcat)
    except KeyboardInterrupt:
        say()
        say("  Stopped for now. Run " + paint("python3 recover.py", CYAN)
            + " to pick up where you left off.")


if __name__ == "__main__":
    main()
