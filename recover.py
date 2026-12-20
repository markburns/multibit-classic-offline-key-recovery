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
import itertools
import json
import os
import re
import shutil
import string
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
ROCKYOU_TGZ_SHA256 = "47c070a029bcdb4cbd0e02c69fed136ef46dce4048ddbadf177daa5e885b8172"


# ----------------------------------------------------------------------------
# tiny helpers for talking to the person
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
BOLD, DIM, RED, GREEN, YELLOW, BLUE, CYAN = "1", "2", "31", "32", "33", "34", "36"


def paint(text, *codes):
    if not _USE_COLOR or not codes:
        return text
    return "\033[" + ";".join(codes) + "m" + text + "\033[0m"


def say(msg=""):
    print(msg)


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


def read_pinned_checksum(filename="rockyou.txt", fallback=ROCKYOU_SHA256):
    """Read a pinned fingerprint from CHECKSUMS.txt so there's one source of truth."""
    f = HERE / "CHECKSUMS.txt"
    if not f.exists():
        return fallback
    for line in f.read_text().splitlines():
        line = line.strip()
        if line.startswith("#") or not line:
            continue
        parts = line.split()
        if len(parts) == 2 and parts[1] == filename:
            return parts[0]
    return fallback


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


def _wants_ignore_opencl(info_text):
    """Given 'hashcat -I' output, True if there's a native backend (Metal/CUDA/
    HIP) AND a duplicate OpenCL one. On Apple Silicon the OpenCL device is just a
    slow duplicate of the Metal device, and autotuning it adds ~37s to EVERY
    batch's startup. Skip it - but only when a native backend exists, or on an
    OpenCL-only machine we'd be left with no device at all."""
    native = re.search(r"^(Metal|CUDA|HIP) Info:", info_text, re.MULTILINE)
    return bool(native) and "OpenCL Info:" in info_text


_BACKEND_FLAGS = None


def backend_flags(hashcat):
    """Extra hashcat flags to speed up startup on this machine (computed once)."""
    global _BACKEND_FLAGS
    if _BACKEND_FLAGS is not None:
        return _BACKEND_FLAGS
    _BACKEND_FLAGS = []
    try:
        info = subprocess.run([hashcat, "-I"], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, errors="replace", timeout=60).stdout
    except Exception:
        return _BACKEND_FLAGS
    if _wants_ignore_opencl(info):
        _BACKEND_FLAGS = ["--backend-ignore-opencl"]
    return _BACKEND_FLAGS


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


def _safe_extract(tar, member):
    """Extract one named member to the current directory, using the hardened
    'data' filter on Pythons that support it (3.12+), which rejects absolute
    paths, path traversal and symlinks. Belt-and-suspenders: we already verify
    the archive's own fingerprint before opening it."""
    try:
        tar.extract(member, filter="data")
    except TypeError:
        tar.extract(member)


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
    Path(FRAG_BASES_FILE).write_text("\n".join(bases) + "\n")
    say(f"  Built frags.txt with {len(frags)} variations (case, o-to-0, endings).")
    return "frags.txt"


# ----------------------------------------------------------------------------
# running an attack: show it, confirm it, run it, log it
# ----------------------------------------------------------------------------

def log(line):
    with open("runlog.txt", "a") as f:
        f.write(line + "\n")


DETAIL_LOG = "hashcat-details.log"
PREFS_FILE = "recover-prefs.json"


def load_prefs():
    try:
        return json.loads(Path(PREFS_FILE).read_text())
    except Exception:
        return {}


def save_prefs(prefs):
    try:
        Path(PREFS_FILE).write_text(json.dumps(prefs, indent=2) + "\n")
    except Exception:
        pass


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
             f"{_human(done)} / {_human(total)} guesses"]
    # For tiny batches the "speed" is startup overhead, not real throughput -
    # showing it just misleads. Only report a rate once the batch is big enough.
    if total >= 5_000_000:
        parts.append(f"{_human(speed)} passwords/sec")
        if speed > 0 and done <= total:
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


# hashcat's combinator mode (-a 1) is pathologically slow on Apple-Silicon
# Metal - about 0.5 MH/s here, versus ~180 MH/s for a straight wordlist. So we
# never use -a 1. "chunk + word" is instead run as the word list with a rule
# that PREPENDS each chunk, which runs as a straight -a 0 pass and keeps the GPU
# busy. Same guesses, ~300x faster.
FRAG_RULE_FILE = "frags-prepend.rule"
# the chunks exactly as the person typed them, kept for building examples;
# frags.txt itself holds the sorted case/leet/suffix expansion, whose first
# lines are ALL-CAPS variants - not what you want to show as an example
FRAG_BASES_FILE = "frags-bases.txt"


def _prepend_rule(word):
    """A hashcat rule that prepends `word` to each candidate (insert each
    character at the front, last first, so the order comes out right)."""
    return "".join("^" + c for c in reversed(word))


def _sample_chunks(frags, n=3):
    """The person's own chunks (up to n) to build example passwords from, so
    the examples look like their password. Prefer the chunks exactly as they
    typed them (frags-bases.txt); fall back to the expanded frags.txt. Read
    live - never hardcoded - and padded with placeholders if there aren't
    enough."""
    placeholders = ["yourword", "mychunk", "abc", "xyz"]
    src = FRAG_BASES_FILE if Path(FRAG_BASES_FILE).is_file() else frags
    chunks = []
    if src and Path(src).is_file():
        chunks = [w for w in Path(src).read_text().splitlines() if w][:n]
    if not chunks:
        return placeholders[:n]
    return [chunks[i % len(chunks)] for i in range(n)]


def write_prepend_rules(words_path, out_path=FRAG_RULE_FILE):
    """Turn a list of chunks into a rule file that prepends each one."""
    rules = [_prepend_rule(w) for w in Path(words_path).read_text().splitlines() if w]
    Path(out_path).write_text("\n".join(rules) + "\n")
    return len(rules)


# hashcat's hybrid mode (-a 6, "chunk + mask") has the same problem as the
# combinator: it only parallelizes over the chunk list, so a handful of chunks
# starves the GPU - about 0.1 MH/s here, versus ~370 MH/s for a pure mask. So
# when the chunk list is small we fold each chunk into its OWN pure mask,
# '<chunk><mask>', and run them all as one -a 3 mask file. Same guesses, keeps
# the GPU full. A big base (e.g. rockyou) already saturates, so it's left alone.
MASK_FILE = "chunk-masks.hcmask"
SMALL_BASE = 100_000


def _mask_escape(text):
    """Make literal text safe inside a hashcat mask: '?' -> '??', and escape
    backslash and comma (comma separates custom charsets in a mask file)."""
    return text.replace("\\", "\\\\").replace("?", "??").replace(",", "\\,")


def _fast_wordmask(args):
    """Rewrite a slow '-a 6 <small list> <mask>' to a fast '-a 3' mask file.
    Any leading custom-charset flags (e.g. -1 ?l?u) are preserved. Anything
    else is returned unchanged."""
    if "-a" not in args:
        return args
    i = args.index("-a")
    rest = args[i + 2:]
    if args[i + 1] != "6" or len(rest) != 2:
        return args
    wordlist, mask = rest
    if not Path(wordlist).is_file() or count_lines(wordlist) > SMALL_BASE:
        return args
    words = [w for w in Path(wordlist).read_text().splitlines() if w]
    Path(MASK_FILE).write_text("\n".join(_mask_escape(w) + mask for w in words) + "\n")
    return args[:i] + ["-a", "3", MASK_FILE]


# The real guesses-per-second this machine reached on the LAST batch we ran,
# read from hashcat's live status. We estimate the next batch from this, not
# from hashcat's synthetic benchmark: the benchmark runs flat out on an ideal
# workload and can be a hundred times faster than a real list- or chunk-based
# batch, so estimating from it promised seconds for batches that took minutes.
_LAST_SPEED = None


def _record_speed(hs):
    """Remember the fastest real speed we've seen, for the next estimate."""
    global _LAST_SPEED
    if hs and (_LAST_SPEED is None or hs > _LAST_SPEED):
        _LAST_SPEED = hs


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


def _say_estimate(count):
    size = f"≈ {_human(count)} guesses"
    if _LAST_SPEED:
        dur = human_duration(count / _LAST_SPEED).replace("about ", "")
        tail = paint(dur, RED) if "not worth it" in dur else f"est. {dur}"
    else:
        tail = paint("speed shows a few seconds in", DIM)
    say("  " + paint(size, DIM) + paint("  ·  ", DIM) + tail)


def _file_fingerprint(path):
    """A short hash of a file's CONTENTS, so a batch counts as 'already run'
    only when the actual guesses match - not just the file name. Change the
    fragments in frags.txt and this changes, even though the path is the same."""
    import hashlib
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()[:12]


def _signature(args):
    """Identify a batch by its flags AND the contents of any list it reads."""
    out = []
    for a in args:
        fp = _file_fingerprint(a) if Path(a).is_file() else None
        out.append(f"{a}#{fp}" if fp else a)
    return " ".join(out)


def _args_seen(args):
    """True if a batch with these flags and these exact list contents was run
    before (recorded in runlog.txt). Different fragments -> not seen."""
    p = Path("runlog.txt")
    if not p.exists():
        return False
    sig = _signature(args)
    marker = " RUN "
    for line in p.read_text().splitlines():
        i = line.find(marker)
        if i != -1 and line[i + len(marker):].strip() == sig:
            return True
    return False


# ----------------------------------------------------------------------------
# describing a password's shape, and compiling it to a hashcat attack
#
# A "shape" is the password read left to right as a list of segments. Each
# segment is one of:
#     ("word",)                 a word/chunk you remember (comes from a list)
#     ("lit", "2013")           exact text you're sure of
#     ("set", cls, nmin, nmax)  nmin..nmax characters of one kind
# where cls is one of d (digits) l (lowercase) u (uppercase) L (letters, either
# case) s (symbols) a (any character).
#
# Naming the kind of each part is what keeps the search small: "3 digits" tests
# 1,000 guesses where "3 of anything" tests 857,375. compile_shape turns a shape
# into the cheapest hashcat attack(s) that cover exactly it and nothing extra.
# ----------------------------------------------------------------------------

SET_TOKEN = {"d": "?d", "l": "?l", "u": "?u", "s": "?s", "a": "?a", "L": "?1"}
SET_SIZE = {"d": 10, "l": 26, "u": 26, "s": 33, "a": 95, "L": 52}
SET_NAME = {"d": "digits", "l": "lowercase letters", "u": "uppercase letters",
            "L": "letters", "s": "symbols", "a": "any characters"}
# representative characters, one per class, for building example passwords
SAMPLE_TAIL = {"d": "1984072", "l": "abcdefg", "u": "ABCDEFG",
               "L": "aBcDeFg", "s": "!@#$%&?", "a": "x7#aQ2!"}
_SYMBOLS = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
SET_CHARS = {
    "d": string.digits,
    "l": string.ascii_lowercase,
    "u": string.ascii_uppercase,
    "L": string.ascii_lowercase + string.ascii_uppercase,
    "s": _SYMBOLS,
    "a": string.ascii_lowercase + string.ascii_uppercase + string.digits + _SYMBOLS,
}

AFFIX_CAP = 20_000        # most baked-in prefixes/suffixes we'll enumerate
LINE_CAP = 2_000_000      # most lines we'll write into a generated wordlist


def _escape_literal(text):
    return text.replace("?", "??")       # '?' is special in a hashcat mask


def describe_shape(segments):
    parts = []
    for seg in segments:
        if seg[0] == "word":
            parts.append("a word you remember")
        elif seg[0] == "lit":
            parts.append(f"'{seg[1]}'")
        else:
            _, cls, nmin, nmax = seg
            rng = f"{nmin}" if nmin == nmax else f"{nmin}-{nmax}"
            parts.append(f"{rng} {SET_NAME[cls]}")
    return " then ".join(parts)


def _length_choices(segments):
    """Every combination of lengths for the variable-length segments."""
    idxs, ranges = [], []
    for i, seg in enumerate(segments):
        if seg[0] == "set":
            idxs.append(i)
            ranges.append(range(seg[2], seg[3] + 1))
    for combo in itertools.product(*ranges):
        yield dict(zip(idxs, combo))


def _mask_of(indexed_segments, lengths):
    """Build one mask string and its keyspace from literal/set segments."""
    out, size = [], 1
    for i, seg in indexed_segments:
        if seg[0] == "lit":
            out.append(_escape_literal(seg[1]))
        else:
            n = lengths[i]
            out.append(SET_TOKEN[seg[1]] * n)
            size *= SET_SIZE[seg[1]] ** n
    return "".join(out), size


def _enumerate_side(indexed_segments, lengths):
    """Every concrete string a run of literal/set segments can be."""
    pools = []
    for i, seg in indexed_segments:
        if seg[0] == "lit":
            pools.append([seg[1]])
        else:
            pools.append(["".join(c) for c in
                          itertools.product(SET_CHARS[seg[1]], repeat=lengths[i])])
    return ["".join(combo) for combo in itertools.product(*pools)]


def compile_shape(segments, wordfile, n_words):
    """Turn a shape into hashcat attack plans, or explain why it can't.

    Returns (plans, None) on success, or (None, reason) when the shape can't be
    searched efficiently. Each plan is a dict with a 'count' (how many guesses),
    a 'desc', and either ready 'args' or a 'bake' instruction for a word that
    has variable parts on both sides.
    """
    word_at = [i for i, s in enumerate(segments) if s[0] == "word"]
    if len(word_at) > 2:
        return None, ("That's more than two remembered words. Keep it to at most "
                      "two, side by side, and I can search it in one go.")
    if len(word_at) == 2 and (word_at != [0, 1] or len(segments) != 2):
        return None, ("Two remembered words only works when the whole password is "
                      "just those two words joined together.")

    charset = ["-1", "?l?u"] if any(s[0] == "set" and s[1] == "L"
                                    for s in segments) else []
    plans = []
    for lengths in _length_choices(segments):
        desc = describe_shape(segments)
        indexed = list(enumerate(segments))

        if not word_at:
            mask, size = _mask_of(indexed, lengths)
            plans.append({"args": charset + ["-a", "3", mask],
                          "count": size, "desc": desc})
            continue

        if len(word_at) == 2:
            plans.append({"combo": wordfile,
                          "count": n_words * n_words, "desc": desc})
            break

        wi = word_at[0]
        before = [(i, s) for i, s in indexed if i < wi]
        after = [(i, s) for i, s in indexed if i > wi]
        bmask, bsize = _mask_of(before, lengths)
        amask, asize = _mask_of(after, lengths)

        if not before and not after:
            plans.append({"args": ["-a", "0", wordfile],
                          "count": n_words, "desc": desc})
        elif not before:
            plans.append({"args": charset + ["-a", "6", wordfile, amask],
                          "count": n_words * asize, "desc": desc})
        elif not after:
            plans.append({"args": charset + ["-a", "7", bmask, wordfile],
                          "count": n_words * bsize, "desc": desc})
        else:
            small, small_mask = ("suffix", after) if asize <= bsize else ("prefix", before)
            affix_size = min(asize, bsize)
            if affix_size > AFFIX_CAP or n_words * affix_size > LINE_CAP:
                full = n_words * asize * bsize
                return None, (
                    "Your word has variable parts on BOTH sides, and both are "
                    f"large - about {_human(full)} guesses in total. That's the "
                    "expensive shape. Pin one side down (an exact value, or fewer "
                    "characters / a narrower kind) and I can run it. Or search one "
                    "side at a time.")
            affixes = _enumerate_side(small_mask, lengths)
            plans.append({
                "bake": {"where": small, "affixes": affixes},
                "othermask": (bmask if small == "suffix" else amask),
                "mode": ("7" if small == "suffix" else "6"),
                "charset": charset,
                "count": n_words * asize * bsize, "desc": desc})
    return plans, None


def run_attack(hashcat, args, explain, count=None, confirm=True, example=None):
    """Run one batch of password guesses. Return the cracked password or None.

    hashcat is chatty, which can look alarming. So we don't show its raw
    output. We ask it for a machine-readable status (--status-json), turn that
    into one calm progress line, and tuck the full technical output into
    hashcat-details.log in case you ever want to look.

    We also pass --potfile-disable so hashcat never writes the password to a
    file. We read it from hashcat's output and keep it in memory only.
    """
    import datetime
    args = _fast_wordmask(args)      # turn a slow small-base -a 6 into a fast -a 3
    cmd = [hashcat, "-m", MODE, "hash.txt", *args, "--potfile-disable",
           *backend_flags(hashcat),
           "--status", "--status-json", "--status-timer", "1"]
    if confirm:
        rule()
    else:
        say()
    if explain:
        say(paint("▸ ", CYAN) + paint(explain, BOLD))
    if example:
        say(paint("    e.g. " + example, BLUE))
    seen = _args_seen(args)
    if seen:
        say(paint("  ↻ already tried this exact batch (see runlog.txt)", YELLOW))
        if not confirm:
            return None
    elif confirm and count:
        _say_estimate(count)
    shown = " ".join([os.path.basename(cmd[0]), *cmd[1:]])
    say(paint("    $ " + shown, DIM))
    if confirm and not yesno("  Run it?", default_yes=not seen):
        say(paint("  skipped", DIM))
        return None
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    log(f"[{stamp}] RUN {_signature(args)}")

    _show_progress("  setting up on your graphics card (a few seconds)...")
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
                    done = (obj.get("progress") or [0])[0]
                    if done >= 5_000_000:      # ignore tiny batches: their rate is
                        _record_speed(sum(d.get("speed", 0)   # fixed overhead, not
                                          for d in obj.get("devices", [])))  # throughput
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
        say(paint("  ✓ CRACKED", BOLD, GREEN))
        log("    CRACKED (password shown on screen, not saved to disk)")
        return password
    if proc.returncode == 1:
        say(paint("  no match - next", DIM))
        log("    no match")
    else:
        say(paint(f"  hashcat stopped (code {proc.returncode}). See {DETAIL_LOG}.", YELLOW))
        log(f"    stopped, code {proc.returncode}")
    return None


def sweep_intro():
    rule()
    say(paint("  Moving the coins.", BOLD) + " You 'sweep' the old private key: one")
    say("  transaction that empties it into the wallet you chose. The key signs")
    say("  once, in memory, then it's done.")
    pause("  Ready? Press Enter. ")


MALWARE_PHRASE = "I accept the risks posed by malware"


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
    say("  3. Paste the private key, choose a fee, and create the transaction -")
    say(paint("     but do NOT broadcast it yet.", BOLD, RED))
    pause("     Transaction created? Press Enter. ")
    rule()
    say("  4. Check the destination matches your wallet's address, character for")
    say(paint("     character - address-swapping malware changes it.", BOLD, RED))
    pause("     Checked it, character for character? Press Enter. ")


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
        say("  Save the signed transaction, AirDrop yourself its hex, and paste it")
        say("  into mempool.space in Safari. (iOS has no Electrum, and PSBT apps")
        say("  can't read Electrum's sweep, so the hex is the way.)")
    elif choice == "3":
        say("  Save the transaction to the stick, open it on an online machine, and")
        say("  broadcast - in Electrum, or paste its hex at mempool.space.")
    else:
        say("  However you do it: only the signed transaction leaves this machine,")
        say("  never the key, the password, or the .key file.")
        return
    rule()
    pause("  Broadcast sent? Press Enter. ")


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
    rule()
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
    say(paint("  ON SCREEN ONLY, not saved. Paste into Electrum's Sweep box:", RED))
    say()
    for line in text.splitlines():
        line = line.strip()
        if line:
            say("    " + paint(line.split()[0], BOLD, GREEN))
    rule()
    say("  Keep it on screen for the sweep below. Clear the screen (type:  clear )")
    say("  once the coins have moved.")
    pause("  Got the key? Press Enter for the sweep. ")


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
    say()
    say("  Once the transaction confirms, retire the old wallet and this password.")


# ----------------------------------------------------------------------------
# main flow
# ----------------------------------------------------------------------------

def _ask_segment():
    """Ask the person for one segment of their password shape. Return it, or
    None when they're done."""
    rule()
    say("  Add the next part (left to right). What is it?")
    say("    1) a word or chunk I remember")
    say("    2) digits          (0-9)")
    say("    3) lowercase letters")
    say("    4) uppercase letters")
    say("    5) letters, either case")
    say("    6) symbols         (! ? @ # ...)")
    say("    7) any character   (letters, digits or symbols)")
    say("    8) exact text I'm sure of")
    say("    Enter) that's the whole shape - done")
    choice = ask("  choose 1-8 (or Enter to finish): ")
    if not choice:
        return None
    if choice == "1":
        return ("word",)
    if choice == "8":
        text = ask("    the exact text: ")
        return ("lit", text) if text else _ask_segment()
    classes = {"2": "d", "3": "l", "4": "u", "5": "L", "6": "s", "7": "a"}
    cls = classes.get(choice)
    if not cls:
        say("    I didn't catch that.")
        return _ask_segment()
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
        return _ask_segment()
    return ("set", cls, lo, hi)


def _run_plan(hashcat, plan, frags_for_bake):
    """Run one compiled plan (plain args, or a bake-into-wordlist job)."""
    if "args" in plan:
        return run_attack(hashcat, plan["args"], f"Shape: {plan['desc']}.",
                          plan["count"], confirm=False)

    if "combo" in plan:        # two remembered words: prepend one to the other
        wf = plan["combo"]
        if count_lines(wf) > 100_000:
            say("  That's two words drawn from a very large list - too many pairs")
            say("  to run quickly. Narrow it to specific chunks you remember.")
            return None
        write_prepend_rules(wf)
        args = ["-a", "0", wf, "-r", FRAG_RULE_FILE]
        return run_attack(hashcat, args, f"Shape: {plan['desc']}.",
                          plan["count"], confirm=False)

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
                      plan["count"], confirm=False)


def build_shape(hashcat, wordlist, frags):
    """Let the person describe their password's shape, then search exactly it."""
    banner("Describe the shape of your password")
    say("Lay it out left to right. For each part, say what KIND it is - digits,")
    say("letters, a word you remember, exact text. The more exactly you name each")
    say("part, the smaller and faster the search, and the less it repeats work.")
    say()
    say("Example: PIN then a word then a symbol  ->  '4 digits', 'a word', '1 symbol'.")

    word_source = frags or wordlist
    segments = []
    while True:
        seg = _ask_segment()
        if seg is None:
            break
        segments.append(seg)
        say(f"    so far: {describe_shape(segments)}")
    if not segments:
        say("  No shape given. Skipping.")
        return None

    if any(s[0] == "word" for s in segments):
        if frags:
            say(f"\n  For 'a word you remember' I'll use your chunks in frags.txt.")
        else:
            say(f"\n  For 'a word you remember' I'll use the password list.")
    n_words = count_lines(word_source)

    plans, reason = compile_shape(segments, word_source, n_words)
    if plans is None:
        say()
        say("  " + reason)
        return None

    total = sum(p["count"] for p in plans)
    rule()
    say(f"  Your shape: {describe_shape(segments)}")
    _say_estimate(total)
    if len(plans) > 1:
        say(f"  (run as {len(plans)} batches, one per length.)")
    if not yesno("  Go ahead and search this shape?", default_yes=True):
        return None

    for plan in plans:
        pw = _run_plan(hashcat, plan, word_source)
        if pw:
            return pw
    return None


def escalate(hashcat, frags, n_frags):
    """Blind 'chunk + unknown tail' search for when the shape isn't known. Pick
    ONE kind of character and climb the length, so no batch repeats a shorter
    one's guesses."""
    banner("Keep going?  (chunk + an unknown ending)")
    say("The quick batches didn't hit it. If you don't know the exact shape, I")
    say("can try each chunk you remember followed by an unknown ending.")
    rule()
    say("What do you think the ending is, if anything?")
    say("    1) digits only")
    say("    2) lowercase letters only")
    say("    3) could be anything (letters, digits, symbols) - slowest")
    choice = ask("  choose 1-3 (or Enter to stop): ")
    cls = {"1": "d", "2": "l", "3": "a"}.get(choice)
    if not cls:
        say("  Stopping here.")
        return None

    token, name = SET_TOKEN[cls], SET_NAME[cls]
    c1 = _sample_chunks(frags)[0]
    for length in range(1, 8):
        mask = token * length
        count = n_frags * (SET_SIZE[cls] ** length)
        rule()
        say(paint("▸ ", CYAN) + paint(f"a chunk + {length} {name}", BOLD))
        say(paint(f"    e.g. {c1}{SAMPLE_TAIL[cls][:length]}", BLUE))
        _say_estimate(count)
        if not yesno("  Try this batch?", default_yes=(length <= 2)):
            say("  Stopping here. Run me again any time to pick up where you left off.")
            return None
        pw = run_attack(hashcat, ["-a", "6", frags, mask],
                        None, count, confirm=False)
        if pw:
            return pw
    say()
    say("  That's as far as the built-in steps go. The README shows how to run")
    say("  hashcat by hand for other shapes.")
    return None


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


def main():
    banner("MultiBit .key password recovery")
    say("This helps you recover the password to YOUR OWN MultiBit Classic")
    say("wallet. It shows every command before running it and asks first.")
    say("Nothing is sent anywhere.")
    rule()
    say(paint("  First: work on a COPY of your .key file, never the original.", BOLD))
    pause("  Working on a copy? Press Enter. ")
    say()
    say("  The guessing needs no internet. If you need the password list I'll fetch")
    say("  it first, then tell you to disconnect before any guessing starts.")
    dest = plan_destination(load_prefs())
    rule()
    if not yesno("  Ready to start?"):
        sys.exit(0)

    hashcat = find_hashcat()

    key_path = None
    if Path("hash.txt").exists():
        rule()
        say(f"  There's already a hash.txt here: {Path('hash.txt').read_text().strip()}")
        if not yesno("  Reuse it?"):
            key_path = do_hash_step()
    else:
        key_path = do_hash_step()

    wordlist = do_rockyou_step()
    go_offline_now()
    frags = do_fragments_step()

    banner("Step 4 of 4:  try to recover the password")
    say("I'll go through batches of password guesses from most to least likely,")
    say("showing how big each batch is before it runs. If one works we stop. You")
    say("can quit any time.")
    say()
    say(paint("How to read each batch:", BOLD))
    say(f"  {paint('$ ...', DIM)}  the exact command (full output lands in {DETAIL_LOG})")
    say("  one live progress line while it runs - press Ctrl-C to stop it, nothing is lost")
    say("  a few seconds of graphics-card setup per batch is normal; the guessing is fast")

    n_words = count_lines(wordlist)
    n_frags = count_lines(frags) if frags else 0
    n_rules = rule_count(RULES)
    if frags:
        write_prepend_rules(frags)          # chunk-prepend rules for batches 3 & 4

    c1, c2, c3 = _sample_chunks(frags)

    # ordered batches, simplest / most-likely first. needs_frags = skip if the
    # person gave no fragments. Each row: args, needs_frags, heading, count,
    # and a couple of example passwords that batch would catch.
    batches = [
        (["-a", "0", wordlist], False,
         "Batch 1: every password in the list, as-is.",
         n_words,
         "sunshine, liverpool, butterfly"),
        (["-a", "0", wordlist, "-r", str(RULES)], False,
         "Batch 2: every list word, plus common tweaks\n"
         "  (capitals, a number or symbol on the end, letter-to-number swaps).",
         n_words * n_rules,
         "Sunshine, sunshine1, sunshine!, sunsh1ne"),
        (["-a", "0", wordlist, "-r", FRAG_RULE_FILE], True,
         "Batch 3: a chunk you remember, then a word from the list.",
         n_frags * n_words,
         f"{c1}sunshine, {c2}dragon, {c3}london"),
        (["-a", "0", frags, "-r", FRAG_RULE_FILE], True,
         "Batch 4: one chunk you remember, then another chunk.",
         n_frags * n_frags,
         f"{c1}{c2}, {c2}{c3}, {c3}{c1}"),
        (["-a", "6", frags, "?d?d?d?d"], True,
         "Batch 5: a chunk you remember, then up to 4 digits (a year or PIN).",
         n_frags * mask_keyspace("?d?d?d?d"),
         f"{c1}2013, {c2}07, {c3}1984"),
        (["-a", "6", frags, "?s?s"], True,
         "Batch 6: a chunk you remember, then one or two symbols.",
         n_frags * mask_keyspace("?s?s"),
         f"{c1}!, {c2}!@, {c3}#"),
    ]

    cracked_pw = None
    for batch_args, needs_frags, explain, count, example in batches:
        if needs_frags and not frags:
            continue
        cracked_pw = run_attack(hashcat, batch_args, explain, count, example=example)
        if cracked_pw:
            break

    if not cracked_pw:
        say()
        if yesno("Do you know the rough SHAPE of your password - for example a few\n"
                 "digits, then a word, then a couple of letters?", default_yes=False):
            cracked_pw = build_shape(hashcat, wordlist, frags)

    if not cracked_pw and frags:
        cracked_pw = escalate(hashcat, frags, n_frags)

    if cracked_pw:
        win(cracked_pw, key_path, dest)
    else:
        banner("No luck this round")
        say("Nothing matched yet. That's normal - it often takes a few tries.")
        say("Ideas for next time:")
        say("  - Add more fragments (run me again and type them in step 3).")
        say("  - Edit frags.txt by hand and add exact spellings you recall.")
        say("  - Your attempts are recorded in runlog.txt so you don't repeat them.")
        say()
        say("See the README for more guess shapes you can run by hand.")


if __name__ == "__main__":
    main()
