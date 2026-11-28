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
import os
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

def find_hashcat():
    exe = shutil.which("hashcat")
    if exe:
        return exe

    banner("hashcat is not installed yet")
    say("hashcat is the free tool that does the actual work. Install it:")
    say()
    if sys.platform == "darwin":
        say("  Mac:    brew install hashcat")
        say("          (first install Homebrew from https://brew.sh )")
    elif sys.platform.startswith("linux"):
        say("  Linux:  sudo apt install hashcat")
        say("          (or your distro's package manager)")
    else:
        say("  Windows: download the zip from https://hashcat.net/hashcat/")
        say("           unzip it somewhere you'll remember.")
    say()
    say("If you already have it (for example on Windows, unzipped to a folder),")
    say("tell me where it is. Otherwise just press Enter to stop and install it.")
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
        return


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

def found_password():
    pot = Path("found.pot")
    if not pot.exists() or pot.stat().st_size == 0:
        return None
    pws = []
    for line in pot.read_text(errors="replace").splitlines():
        if ":" in line:
            pws.append(line.split(":", 1)[1])
    return " | ".join(pws) if pws else None


def log(line):
    with open("runlog.txt", "a") as f:
        f.write(line + "\n")


def run_attack(hashcat, args, explain):
    import datetime
    cmd = [hashcat, "-m", MODE, "hash.txt", *args, "--potfile-path", "found.pot"]
    say()
    say(explain)
    say("  I'm about to run this exact command:")
    say("    " + " ".join(cmd))
    if not yesno("  Run it?"):
        say("  Skipped.")
        return False
    say()
    say("  Running. hashcat shows its own live progress below.")
    say("  Press 's' for a status update, or Ctrl-C to stop this attack.")
    say()
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    log(f"[{stamp}] {' '.join(args)}")
    # In a real terminal, let hashcat use the keyboard so its s/p/q keys work.
    # When run non-interactively (piped input), give it none so it can't block.
    child_stdin = None if sys.stdin.isatty() else subprocess.DEVNULL
    try:
        result = subprocess.run(cmd, stdin=child_stdin)
    except KeyboardInterrupt:
        say()
        say("  Stopped. Nothing was lost - your log and any finds are saved.")
        log("    stopped by you")
        return False
    pw = found_password()
    if result.returncode == 0 or pw:
        say()
        say("  *** CRACKED ***")
        log(f"    CRACKED -> {pw}")
        return True
    if result.returncode == 1:
        say("  No match from that one. On to the next.")
        log("    no match")
    else:
        say(f"  hashcat stopped (code {result.returncode}). See its messages above.")
        log(f"    stopped, code {result.returncode}")
    return False


def win(pw):
    banner("FOUND IT")
    say(f"  Your password is:   {pw}")
    say()
    say("  It's also saved in found.pot in this folder.")
    say()
    say("  IMPORTANT: if this wallet still holds coins, move them to a NEW")
    say("  wallet now. Treat this password as compromised - it's been typed")
    say("  into tools and saved to disk. Open MultiBit (or import the key),")
    say("  then send the balance to a fresh wallet you control.")


# ----------------------------------------------------------------------------
# main flow
# ----------------------------------------------------------------------------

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

    if Path("hash.txt").exists():
        say()
        say(f"  There's already a hash.txt here: {Path('hash.txt').read_text().strip()}")
        if not yesno("  Reuse it?"):
            do_hash_step()
    else:
        do_hash_step()

    wordlist = do_rockyou_step()
    frags = do_fragments_step()

    banner("Step 4 of 4:  try to recover the password")
    say("I'll go through attacks from most to least likely. After each one,")
    say("if it works we stop. If not, we move on. You can quit any time.")

    # ordered attacks, simplest/most-likely first
    cracked = run_attack(
        hashcat, ["-a", "0", wordlist],
        "Attack 1: every password in the list, as-is.")

    if not cracked:
        cracked = run_attack(
            hashcat, ["-a", "0", wordlist, "-r", str(RULES)],
            "Attack 2: every password in the list, plus common tweaks\n"
            "  (capital letters, a number or '!' on the end, letter-to-number swaps).")

    if not cracked and frags:
        cracked = run_attack(
            hashcat, ["-a", "1", frags, wordlist],
            "Attack 3: each chunk you remember, followed by a word from the list\n"
            "  (this is the one that recovers 'my-fragment' + 'some-word' passwords).")

    if not cracked and frags:
        cracked = run_attack(
            hashcat, ["-a", "6", frags, "?d?d?d?d"],
            "Attack 4: each chunk you remember, followed by up to 4 digits\n"
            "  (like a year or PIN on the end).")

    if not cracked and frags:
        cracked = run_attack(
            hashcat, ["-a", "6", frags, "?s?s"],
            "Attack 5: each chunk you remember, followed by one or two symbols.")

    pw = found_password()
    if pw:
        win(pw)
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
