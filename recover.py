#!/usr/bin/env python3
"""
MultiBit Classic .key password recovery - a friendly, step-by-step helper.

WHAT THIS IS
    A guide that helps you recover the password to YOUR OWN MultiBit Classic
    bitcoin wallet, using the free, open-source tool "hashcat". It walks you
    through each step, shows you the exact command before it runs, and asks
    before doing anything.

WHAT IT WON'T DO (no surprises)
    - It never sends your wallet, key, or password anywhere.
    - It does NOT save your recovered password to disk. It shows it on screen
      only (hashcat runs with --potfile-disable).
    - It works offline. The ONLY time it uses the internet is if you choose to
      let it download the public "rockyou" password list, and even then it
      checks that file against a known fingerprint before using it.
    - It writes files only inside the folder you run it from.
    - It uses only the Python standard library. Nothing to install, nothing
      hidden in dependencies.

HOW TO RUN
    python3 recover.py

This is for recovering a wallet YOU OWN. Keep your computer offline and work
on a COPY of your .key file.
"""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODE = "22500"  # hashcat's number for "MultiBit Classic .key"
RULES = HERE / "rules" / "mutations.rule"

# The public rockyou list, from SecLists (the security industry's standard
# collection). The fingerprint below is checked after download - if the file
# doesn't match exactly, byte for byte, the tool refuses to use it.
ROCKYOU_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Leaked-Databases/rockyou.txt.tar.gz"
ROCKYOU_SHA256 = "6dfa76aa0e02303994fd1062d0ac983f0b69ece5474d85a5bba36362e19c1076"


# ----------------------------------------------------------------------------
# tiny helpers for talking to the person
# ----------------------------------------------------------------------------

def say(msg=""):
    print(msg)


def banner(title):
    print()
    print("=" * 64)
    print(title)
    print("=" * 64)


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


def read_pinned_checksum():
    """Read the rockyou fingerprint from CHECKSUMS.txt so there's one source of truth."""
    f = HERE / "CHECKSUMS.txt"
    if not f.exists():
        return ROCKYOU_SHA256
    for line in f.read_text().splitlines():
        line = line.strip()
        if line.startswith("#") or not line:
            continue
        parts = line.split()
        if len(parts) == 2 and parts[1].endswith("rockyou.txt"):
            return parts[0]
    return ROCKYOU_SHA256


# ----------------------------------------------------------------------------
# step 1: find hashcat
# ----------------------------------------------------------------------------

def platform_label():
    if sys.platform == "darwin":
        return "macOS"
    if sys.platform.startswith("linux"):
        return "Linux"
    if sys.platform.startswith("win"):
        return "Windows"
    return "your system"


def find_hashcat():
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
# step 2: turn the .key file into a "hash" hashcat can read
# ----------------------------------------------------------------------------

def extract_hash(key_path):
    """Read a MultiBit Classic .key file and return the $multibit$ hash line."""
    raw = Path(key_path).read_bytes()
    b64 = b"".join(raw.split())          # drop any line breaks or spaces
    try:
        data = base64.b64decode(b64[:64])
    except Exception:
        data = b""
    if data[:8] != b"Salted__":
        return None
    salt = data[8:16].hex()               # 8-byte salt
    ciphertext = data[16:48].hex()        # first 32 bytes of ciphertext
    return f"$multibit$1*{salt}*{ciphertext}"


def do_hash_step():
    banner("Step 1 of 4:  read your wallet .key file")
    say("Point me at your MultiBit Classic .key file. It's usually inside your")
    say("backup at:  ...-data/key-backup/yourwallet-*.key")
    say("Work on a COPY. I only read it - I never change or send it.")
    say()
    while True:
        key_path = ask("Path to your .key file: ")
        if not key_path:
            continue
        key_path = os.path.expanduser(key_path.strip().strip('"').strip("'"))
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
        return key_path


# ----------------------------------------------------------------------------
# step 3: get the rockyou wordlist (download + verify, or use your own)
# ----------------------------------------------------------------------------

def sha256_of(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def do_rockyou_step():
    banner("Step 2 of 4:  get the password list (rockyou)")
    if Path("rockyou.txt").exists():
        say("  Found rockyou.txt already in this folder. Using it.")
        return "rockyou.txt"

    say("rockyou is a list of 14 million real passwords that leaked in 2009.")
    say("It's the standard starting point. If your password resembled anything")
    say("common, it may be in here.")
    say()
    say("Do you already have rockyou.txt? If so, give me the path.")
    say("Otherwise I can download it for you from SecLists (a well-known,")
    say("public security project) and CHECK it against a known fingerprint")
    say("before using it, so you know you got the real thing.")
    say()
    existing = ask("Path to your rockyou.txt (or press Enter to download): ")
    if existing:
        existing = os.path.expanduser(existing.strip().strip('"').strip("'"))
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
        urllib.request.urlretrieve(ROCKYOU_URL, tgz)
    except Exception as e:
        say(f"  Download failed: {e}")
        say("  Check your internet, or download rockyou.txt by hand.")
        sys.exit(1)

    say("  Unpacking...")
    with tarfile.open(tgz) as t:
        t.extract("rockyou.txt")
    os.remove(tgz)

    say("  Checking the fingerprint...")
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
# step 4: collect the chunks you remember, and expand them
# ----------------------------------------------------------------------------

def zero_swaps(word):
    positions = [i for i, c in enumerate(word) if c in "oO"]
    out = set()
    for bits in range(2 ** len(positions)):
        chars = list(word)
        for j, p in enumerate(positions):
            if bits >> j & 1:
                chars[p] = "0"
        out.add("".join(chars))
    return out


def expand_fragments(bases, suffixes):
    out = set()
    for base in bases:
        for form in {base, base.capitalize(), base.upper(), base.lower()}:
            for swapped in zero_swaps(form):
                for suffix in suffixes:
                    out.add(swapped + suffix)
    return sorted(out)


def do_fragments_step():
    banner("Step 3 of 4:  the bits you remember (optional but powerful)")
    say("If you remember any PART of the password - a word, a name, a pet,")
    say("a number - type them one per line. I'll try them in combination with")
    say("the password list and with common endings.")
    say()
    say("Press Enter on an empty line when you're done. Or just press Enter now")
    say("to skip this and rely on the password list alone.")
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

    suffixes = ["", "!", "!@", "1", "123", "_"]
    say()
    say("  I'll also try each fragment with common endings: " + ", ".join(repr(s) for s in suffixes if s))
    extra = ask("  Any specific ending to add (like a year '2013')? (Enter to skip): ")
    if extra:
        suffixes.append(extra)

    frags = expand_fragments(bases, suffixes)
    Path("frags.txt").write_text("\n".join(frags) + "\n")
    say(f"  Built frags.txt with {len(frags)} variations (case, o-to-0, endings).")
    return "frags.txt"


# ----------------------------------------------------------------------------
# running an attack: show it, confirm it, run it, log it
# ----------------------------------------------------------------------------

def log(line):
    with open("runlog.txt", "a") as f:
        f.write(line + "\n")


DETAIL_LOG = "hashcat-details.log"


def _human(n):
    """Compact number for humans: 66453504 -> '66.5M'."""
    n = float(n)
    for unit in ("", "K", "M", "B", "T"):
        if n < 1000:
            return f"{int(n)}{unit}" if unit == "" else f"{n:.1f}{unit}"
        n /= 1000
    return f"{n:.1f}P"


def _eta(seconds):
    s = int(seconds)
    if s < 60:
        return f"~{s}s left"
    if s < 3600:
        return f"~{s // 60}m left"
    if s < 2 * 86400:
        return f"~{s // 3600}h left"
    return f"~{s // 86400}d left"


def _progress_line(obj):
    """Turn one hashcat JSON status block into a short, calm line."""
    done, total = (obj.get("progress") or [0, 0])[:2]
    pct = min(100.0, 100.0 * done / total) if total else 0.0
    speed = sum(d.get("speed", 0) for d in obj.get("devices", []))
    parts = [f"  working {pct:5.1f}%",
             f"{_human(done)} / {_human(total)} guesses",
             f"{_human(speed)}H/s"]
    if speed > 0 and total and done <= total:
        parts.append(_eta((total - done) / speed))
    return "   |   ".join(parts)


def _show_progress(text):
    """Print the progress line, overwriting it in place on a real terminal."""
    if sys.stdout.isatty():
        sys.stdout.write("\r\033[K" + text)
        sys.stdout.flush()
    else:
        print(text)


CHARSET_SIZES = {"l": 26, "u": 26, "d": 10, "s": 33, "a": 95, "b": 256}


def mask_keyspace(mask):
    """How many strings a hashcat mask matches. '?d?d' -> 100, 'ab?d' -> 10."""
    total = 1
    i = 0
    while i < len(mask):
        if mask[i] == "?" and i + 1 < len(mask):
            total *= CHARSET_SIZES.get(mask[i + 1], 1)
            i += 2
        else:
            i += 1          # a literal character is fixed, multiplies by 1
    return total


def count_lines(path):
    if not path or not Path(path).exists():
        return 0
    with open(path, "rb") as f:
        return sum(1 for _ in f)


def rule_count(path):
    if not Path(path).exists():
        return 1
    n = sum(1 for line in Path(path).read_text().splitlines()
            if line.strip() and not line.strip().startswith("#"))
    return max(n, 1)


def _parse_hs(line):
    """'Speed.#01....: 396.5 MH/s (...)' -> 396500000.0 guesses per second."""
    m = re.search(r"([\d.]+)\s*([kMGT]?)H/s", line)
    if not m:
        return 0.0
    return float(m.group(1)) * {"": 1, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}[m.group(2)]


def measure_speed(hashcat):
    """Guesses-per-second for this machine, measured once with hashcat -b."""
    say("  First, checking how fast your computer can guess (about 10 seconds)...")
    try:
        out = subprocess.run(
            [hashcat, "-b", "-m", MODE],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, errors="replace", timeout=180,
        ).stdout
    except Exception:
        return None
    total = sum(_parse_hs(line) for line in out.splitlines()
                if "Speed.#" in line and "#*" not in line and "H/s" in line)
    if total:
        say(f"  Your computer tries about {_human(total)} guesses a second.")
    return total or None


def human_duration(seconds):
    if seconds < 1:
        return "under a second"
    if seconds < 90:
        return f"about {round(seconds)} seconds"
    if seconds < 90 * 60:
        return f"about {round(seconds / 60)} minutes"
    if seconds < 36 * 3600:
        return f"about {round(seconds / 3600)} hours"
    if seconds < 60 * 86400:
        return f"about {round(seconds / 86400)} days"
    if seconds < 24 * 2_592_000:
        return f"about {round(seconds / 2_592_000)} months"
    return "many years (probably not worth it on this computer)"


def _say_estimate(count, speed):
    line = f"  Size: about {_human(count)} guesses"
    if speed:
        line += f", roughly {human_duration(count / speed)} on your computer"
    else:
        line += " (couldn't estimate the time)"
    say(line + ".")


def run_attack(hashcat, args, explain, count=None, speed=None, confirm=True):
    """Run one hashcat attack. Return the cracked password (str) or None.

    hashcat is chatty, which can look alarming. So we don't show its raw
    output. We ask it for a machine-readable status (--status-json), turn that
    into one calm progress line, and tuck the full technical output into
    hashcat-details.log in case you ever want to look.

    We also pass --potfile-disable so hashcat never writes the password to a
    file. We read it from hashcat's output and keep it in memory only.
    """
    import datetime
    cmd = [hashcat, "-m", MODE, "hash.txt", *args, "--potfile-disable",
           "--status", "--status-json", "--status-timer", "5"]
    say()
    say(explain)
    if confirm and count:
        _say_estimate(count, speed)
    say("  I'm about to run this exact command:")
    say("    " + " ".join(cmd))
    if confirm and not yesno("  Run it?"):
        say("  Skipped.")
        return None
    say()
    say("  Working on it. You'll see one progress line below; the full technical")
    say(f"  output goes to {DETAIL_LOG} if you ever want to look.")
    say("  Press Ctrl-C to stop this attack - nothing is lost.")
    say()
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    log(f"[{stamp}] {' '.join(args)}")

    _show_progress("  starting up...")
    password = None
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
                    _show_progress(_progress_line(obj))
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
        say("  Stopped. Nothing was saved.")
        log("    stopped by you")
        return None
    finally:
        detail.close()

    if sys.stdout.isatty():
        print()          # finish the in-place progress line

    if password:
        say("  *** CRACKED ***")
        log("    CRACKED (password shown on screen, not saved to disk)")
        return password
    if proc.returncode == 1:
        say("  No match from that one. On to the next.")
        log("    no match")
    else:
        say(f"  hashcat stopped (code {proc.returncode}). See {DETAIL_LOG}.")
        log(f"    stopped, code {proc.returncode}")
    return None


def sweep_guide():
    say("  ----------------------------------------------------------------")
    say("  MOVING YOUR COINS (how to actually get them out)")
    say()
    say("  The password unlocks the wallet. To spend the coins you turn the")
    say("  wallet's private key into a transaction. Safest route:")
    say()
    say("  1. PREPARE A NEW WALLET to receive the coins - do this FIRST:")
    say("       - Install Electrum from https://electrum.org")
    say("       - Make a new Standard wallet. WRITE THE SEED WORDS ON PAPER")
    say("         and keep them offline. This is your new safe wallet.")
    say("       (Both Electrum and Sparrow - https://sparrowwallet.com - can")
    say("        sweep a single key, so either works. These steps use Electrum")
    say("        because its sweep is one simple menu.)")
    say()
    say("  2. GET YOUR PRIVATE KEY from the .key file (I can show it next).")
    say("       It's a 'WIF' key starting with L, K, or 5.")
    say()
    say("  3. SWEEP it in Electrum:")
    say("       - Wallet menu -> Private keys -> Sweep")
    say("       - Paste the WIF key; Electrum builds a transaction to your wallet")
    say("       - Choose a fee, then Finalize -> Sign -> Broadcast")
    say("       - CHECK the destination is YOUR new wallet before broadcasting.")
    say()
    say("  4. Wait for it to confirm, then stop using the old wallet and this")
    say("     password for good.")


def decrypt_to_wif(key_path, pw):
    """Decrypt the .key to its private-key text, on screen only. Return text or None.

    openssl (if present) does the AES step. The password is passed through an
    environment variable, not the command line, and nothing is written to disk.
    """
    if not shutil.which("openssl"):
        return None
    try:
        raw = Path(key_path).read_bytes()
        blob = base64.b64decode(b"".join(raw.split()))
    except Exception:
        return None
    env = dict(os.environ, MB_PASS=pw)
    try:
        out = subprocess.run(
            ["openssl", "enc", "-d", "-aes-256-cbc", "-md", "md5", "-pass", "env:MB_PASS"],
            input=blob, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
    except Exception:
        return None
    text = out.stdout.decode("utf-8", "replace")
    return text if text.strip() else None


def maybe_reveal_wif(key_path, pw):
    say()
    say("  ----------------------------------------------------------------")
    if not yesno("  Show your private key here now (on screen only) for the sweep?",
                 default_yes=False):
        say("  Okay. You can get it later from your .key file plus this password.")
        return
    if not key_path:
        key_path = os.path.expanduser(
            ask("  Path to your .key file: ").strip().strip('"').strip("'"))
    text = decrypt_to_wif(key_path, pw)
    if not text:
        say("  Couldn't decrypt it here (openssl not available, or wrong file).")
        say("  Alternative: open the .key in MultiBit Classic with your password")
        say("  and use 'Export Private Keys', then sweep that key in Electrum.")
        return
    say()
    say("  Your private key(s) - WIF format, starting L/K/5.")
    say("  ON SCREEN ONLY, not saved. Paste into Electrum's Sweep box:")
    say()
    for line in text.splitlines():
        line = line.strip()
        if line:
            say("    " + line.split()[0])
    say()
    say("  When you're done sweeping, clear your screen (type:  clear ).")


def win(pw, key_path):
    banner("FOUND IT")
    say(f"  Your password is:   {pw}")
    say()
    say("  Shown here ONLY. It was NOT written to any file.")
    say("  Write it down on paper now.")
    say()
    sweep_guide()
    maybe_reveal_wif(key_path, pw)


# ----------------------------------------------------------------------------
# main flow
# ----------------------------------------------------------------------------

def escalate(hashcat, frags, n_frags, speed):
    """Offer progressively harder 'chunk + free characters' attacks, each gated
    by its own time estimate, so the person decides how deep to go."""
    banner("Keep going?  (harder, slower attacks)")
    say("The quick attacks didn't hit it. We can keep trying bigger shapes, but")
    say("each one tests far more guesses than the last. I'll show the size and")
    say("rough time, and you say whether each is worth it.")

    rungs = [
        ("?d?d?d?d?d?d", "a chunk + up to 6 digits"),
        ("?l?l?l", "a chunk + 3 lowercase letters"),
        ("?a?a?a", "a chunk + any 3 characters (letters, digits or symbols)"),
        ("?a?a?a?a", "a chunk + any 4 characters"),
        ("?a?a?a?a?a", "a chunk + any 5 characters"),
        ("?a?a?a?a?a?a", "a chunk + any 6 characters"),
        ("?a?a?a?a?a?a?a", "a chunk + any 7 characters"),
    ]
    for mask, desc in rungs:
        count = n_frags * mask_keyspace(mask)
        say()
        say(f"  Next option: {desc}.")
        _say_estimate(count, speed)
        if not yesno("  Try this one?", default_yes=False):
            say("  Stopping here. Run me again any time to pick up with more.")
            return None
        pw = run_attack(hashcat, ["-a", "6", frags, mask],
                        f"Deeper attack: {desc}.", count, speed, confirm=False)
        if pw:
            return pw
    say()
    say("  That's as far as the built-in steps go. The README shows how to run")
    say("  hashcat by hand for other shapes.")
    return None


def main():
    banner("MultiBit .key password recovery")
    say("This helps you recover the password to YOUR OWN MultiBit Classic")
    say("wallet. It works offline. It shows every command before running it")
    say("and asks first. Nothing is sent anywhere.")
    say()
    say("Best done on a copy of your files, with the computer offline.")
    if not yesno("Ready to start?"):
        sys.exit(0)

    hashcat = find_hashcat()

    key_path = None
    if Path("hash.txt").exists():
        say()
        say(f"  There's already a hash.txt here: {Path('hash.txt').read_text().strip()}")
        if not yesno("  Reuse it?"):
            key_path = do_hash_step()
    else:
        key_path = do_hash_step()

    wordlist = do_rockyou_step()
    frags = do_fragments_step()

    banner("Step 4 of 4:  try to recover the password")
    say("I'll go through attacks from most to least likely, showing the size and")
    say("rough time before each. If one works we stop. You can quit any time.")
    say()
    speed = measure_speed(hashcat)

    n_words = count_lines(wordlist)
    n_frags = count_lines(frags) if frags else 0
    n_rules = rule_count(RULES)

    # ordered attacks, simplest / most-likely first. needs_frags = skip if the
    # person gave no fragments. Last item of each row is the candidate count.
    attacks = [
        (["-a", "0", wordlist], False,
         "Attack 1: every password in the list, as-is.",
         n_words),
        (["-a", "0", wordlist, "-r", str(RULES)], False,
         "Attack 2: every password in the list, plus common tweaks\n"
         "  (capitals, a number or '!' on the end, letter-to-number swaps).",
         n_words * n_rules),
        (["-a", "1", frags, wordlist], True,
         "Attack 3: each chunk you remember, followed by a word from the list\n"
         "  (recovers 'a-bit-I-remember' + 'some-word' passwords).",
         n_frags * n_words),
        (["-a", "1", frags, frags], True,
         "Attack 4: one chunk you remember, followed by another chunk\n"
         "  (for a password made of two bits you remember).",
         n_frags * n_frags),
        (["-a", "6", frags, "?d?d?d?d"], True,
         "Attack 5: each chunk you remember, followed by up to 4 digits\n"
         "  (like a year or PIN on the end).",
         n_frags * mask_keyspace("?d?d?d?d")),
        (["-a", "6", frags, "?s?s"], True,
         "Attack 6: each chunk you remember, followed by one or two symbols.",
         n_frags * mask_keyspace("?s?s")),
    ]

    cracked_pw = None
    for attack_args, needs_frags, explain, count in attacks:
        if needs_frags and not frags:
            continue
        cracked_pw = run_attack(hashcat, attack_args, explain, count, speed)
        if cracked_pw:
            break

    if not cracked_pw and frags:
        cracked_pw = escalate(hashcat, frags, n_frags, speed)

    if cracked_pw:
        win(cracked_pw, key_path)
    else:
        banner("No luck this round")
        say("Nothing matched yet. That's normal - it often takes a few tries.")
        say("Ideas for next time:")
        say("  - Add more fragments (run me again and type them in step 3).")
        say("  - Edit frags.txt by hand and add exact spellings you recall.")
        say("  - Your attempts are recorded in runlog.txt so you don't repeat them.")
        say()
        say("See the README for more attack shapes you can run by hand.")


if __name__ == "__main__":
    main()
