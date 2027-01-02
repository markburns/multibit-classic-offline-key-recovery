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
import getpass
import json
import os
import random
import re
import string
import subprocess
import sys
import tarfile
import warnings
from pathlib import Path

import keyboard_layouts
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


def _launch(args="", windows=None):
    """The command that starts this tool, for hints on screen. It names the
    launcher because the launcher starts Python with -E -s -S. Started with a
    bare `python3`, the tool would load whatever packages are installed for
    this user alongside itself."""
    if windows is None:
        windows = os.name == "nt"
    return " ".join(part for part in ("run.bat" if windows else "sh run.sh", args) if part)


_OWN_COLOUR = re.compile(r"\033\[(?:[012]|3[1-6])(?:;(?:[012]|3[1-6]))*m")


def _without_controls(text):
    return "".join(ch if ch in "\n\t" or ch.isprintable() else "\ufffd" for ch in text)


def _screen_safe(text):
    """What is about to be printed, with anything that would drive the terminal
    replaced by a visible mark. The run log, the chunk files and the saved
    paths are read back from the working folder and shown, and that folder may
    have arrived with the wallet; a word list is someone else's file. An escape
    sequence in any of them could clear the warning above it, rewrite a line
    already shown, or load the clipboard with an address. Only the colour codes
    paint() produces get through."""
    text = str(text)
    out, pos = [], 0
    for own in _OWN_COLOUR.finditer(text):
        out.append(_without_controls(text[pos:own.start()]))
        out.append(own.group())
        pos = own.end()
    out.append(_without_controls(text[pos:]))
    return "".join(out)


def say(msg=""):
    print(_screen_safe(msg))


def text(name):
    """Load a block of on-screen prose from messages/<name>.txt. Keeping the
    long wording in plain files makes it easy to read and audit without reading
    Python; the files hold no code, only what you see on screen."""
    return (HERE / "messages" / f"{name}.txt").read_text(encoding="utf-8").rstrip("\n")


def banner(title):
    line = paint("=" * 64, DIM)
    say()
    say(line)
    say(paint(title, BOLD, CYAN))
    say(line)


def ask(question):
    try:
        return input(_screen_safe(question)).strip()
    except (EOFError, KeyboardInterrupt):
        say("\nStopped. Your working files are kept; run me again to carry on.")
        sys.exit(0)


def _halves_joined(typed):
    """Each character that arrived in two halves, made whole. getpass on
    Windows reads the keyboard one UTF-16 unit at a time, and a character
    outside the first 65,536 (an emoji, a rarer Chinese character) is two of
    them. Left in halves the text cannot be turned into the bytes a wallet
    opens with. Everything else comes back as it was typed."""
    return typed.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def ask_secret(question):
    """Ask for something that must not be echoed as it is typed, so it never
    lands in the terminal's scrollback or a screen capture."""
    try:
        # Where getpass can't switch echo off it warns and reads the line with
        # echo on. For a wallet password that is the wrong fallback, so the
        # warning is turned into a stop before anything is typed.
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return _halves_joined(getpass.getpass(_screen_safe(question))).strip()
    except getpass.GetPassWarning:
        say(paint("  I can't hide what you type in this terminal, so I won't ask for", RED))
        say(paint("  the password here.", RED))
        say("  Run me in an ordinary terminal window, not through a pipe, an editor's")
        say("  run panel or a remote shell that has no terminal of its own.")
        sys.exit(1)
    except (EOFError, KeyboardInterrupt):
        say("\nStopped. Nothing was shown or saved.")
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


def _terminal_width():
    try:
        return os.get_terminal_size(sys.stdout.fileno()).columns
    except (OSError, ValueError, AttributeError):
        return 80


def _fit_progress(line, width):
    """The progress line made to fit on one row. An update rewrites only the
    row the cursor is on, so a line that wrapped would leave its first row
    behind on every update. Squeeze the gaps first; cut only if that is not
    enough."""
    if len(line) < width:
        return line
    return line.replace("   |   ", " | ")[:width - 1]


def _show_progress(line):
    """Print the progress line, overwriting it in place on a real terminal."""
    line = _screen_safe(line)
    if sys.stdout.isatty():
        sys.stdout.write("\r\033[K" + _fit_progress(line, _terminal_width()))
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

def _hashcat_is_a_windows_program():
    return sys.platform in ("win32", "cygwin", "msys")


def _names_hashcat_goes_by():
    """The download from hashcat.net holds hashcat.exe for Windows and
    hashcat.bin for Linux in one folder, so the folder alone does not say
    which to run."""
    if _hashcat_is_a_windows_program():
        return ("hashcat.exe", "hashcat")
    return ("hashcat", "hashcat.bin")


def _say_the_hashcat_net_steps():
    say("  1. Download the hashcat binaries from https://hashcat.net/hashcat/")
    say("  2. Unpack them somewhere you'll remember. It is a .7z file.")
    say("  3. Run me again - I'll ask you for that folder.")


def find_hashcat():
    exe = resolve_tool("hashcat")
    if exe:
        return exe

    banner("hashcat is not installed yet")
    say("hashcat is the free tool that does the actual work.")
    say(f"You're on {platform_label()}. Here's how to install it:")
    say()
    if sys.platform == "darwin":
        say("  1. If you don't have Homebrew yet, install it from https://brew.sh")
        say("  2. Then run:   brew install hashcat")
    else:
        _say_the_hashcat_net_steps()
        if not _hashcat_is_a_windows_program():
            say("  What a Linux system installs for you (apt, dnf) is often older than")
            say("  version 8, which I can't use.")
    say()
    say("If you already have it, tell me where it is. Otherwise press Enter to")
    say("stop, install it with the steps above, and run me again.")
    path = clean_path(ask("Path to the hashcat program (or Enter to stop): "))
    if not path:
        sys.exit(0)
    p = Path(resolve_input(path))
    if p.is_dir():
        for name in _names_hashcat_goes_by():
            if (p / name).exists():
                return _accept_hashcat_path(p / name)
    if p.exists():
        return _accept_hashcat_path(p)
    say("I couldn't find hashcat there. Install it and run me again.")
    sys.exit(1)


NO_RESUME_NOTE = (
    "  This hashcat can't pick a stopped batch back up, so a batch you stop starts",
    "  again from its beginning. hashcat 8 and later can. Finished batches are kept.",
)


def _say_no_resume_note(out=None, paint_as=()):
    for line in NO_RESUME_NOTE:
        (out or say)(paint(line, *paint_as))


def _confirm_hashcat_identity(hashcat):
    """hashcat is the one program here that isn't this tool's own code, and it
    runs with the person's full access. We can't vouch for it, so show which
    file will run and its SHA-256 the first time, to be checked against the
    publisher's, and stop if that file later changes underneath us. The
    fingerprint covers the executable only, not the kernels it loads, and it
    lives in the working folder - a tripwire for a swapped binary, not proof
    that the first one seen was genuine.

    Only a hashcat this tool will run is remembered. One it refuses as too
    old never ran a batch, and the hashcat installed in its place should be
    met as new and not as a swap."""
    path = str(Path(hashcat).resolve())
    try:
        seen = {"path": path, "sha256": sha256_of(path)}
    except OSError:
        say(paint(f"  (couldn't read {path} to fingerprint it)", DIM))
        return
    prefs = load_prefs()
    known = prefs.get("hashcat")
    if known == seen:
        return
    if known is None:
        say()
        say("  The guessing is done by hashcat, a separate program. This is the one I'll run:")
        say("    " + paint(seen["path"], CYAN))
        say("    SHA-256 " + paint(seen["sha256"], DIM))
        say("  It runs with your user's access, so it must be one you installed from a")
        say("  source you trust. docs/trust.md shows how to check it.")
        pause("  Noted which hashcat this is? Press Enter. ")
    else:
        rule()
        say(paint("  ⚠  hashcat is not the program I ran last time.", BOLD, RED))
        before = known if isinstance(known, dict) else {}
        say("    before: " + str(before.get("path", "?")))
        say("            SHA-256 " + str(before.get("sha256", "?")))
        say("    now:    " + seen["path"])
        say("            SHA-256 " + seen["sha256"])
        say("  If you upgraded or reinstalled hashcat yourself, that explains it.")
        say("  If you didn't, stop here and find out what changed it.")
        if not yesno("  Did you change hashcat yourself? Run the new one?", default_yes=False):
            say("  Stopping. Nothing was run.")
            sys.exit(1)
    if can_resume(hashcat):              # asked only now: it runs the file just shown
        prefs["hashcat"] = seen
        save_prefs(prefs)


def _in_lines_of(width, text):
    lines = [""]
    for word in text.split():
        if lines[-1] and len(lines[-1]) + 1 + len(word) > width:
            lines.append("")
        lines[-1] = (lines[-1] + " " + word).strip()
    return lines


def _say_hashcat_would_not_start(hashcat, reason):
    say(paint("  ⚠  hashcat would not start when I asked it what it can do:", BOLD, RED))
    say("       " + paint(hashcat, CYAN))
    for line in _in_lines_of(72, reason)[:3]:
        say("     " + line)
    say("  Check that it is the download for this computer, and that it runs when")
    say("  you start it yourself with --version.")


def _say_how_to_get_hashcat_8():
    if sys.platform == "darwin":
        say("  Get the current one with Homebrew:   " + paint("brew upgrade hashcat", CYAN))
        say("  If Homebrew did not install this one, remove it and run:")
        say("     " + paint("brew install hashcat", CYAN))
    elif _hashcat_is_a_windows_program():
        # Up to 7.1.2 that folder was where hashcat for Windows took its own
        # files to live, the library for each hash type among them: missing
        # here, so every batch fails, or present and not hashcat's.
        say("  Before version 8, hashcat for Windows also looked for its own files in")
        say("  the folder it is started from, and I start it in my working folder.")
        say("  Download the current hashcat from https://hashcat.net/hashcat/ and")
        say("  run me again with that one.")
    else:
        say("  What a Linux system installs for you is often older. To get version 8:")
        _say_the_hashcat_net_steps()
        say("  Before step 3, remove the old one, or I will find it again:")
        say("     " + paint("sudo apt remove hashcat", CYAN) + "     (or however it was installed)")


def refuse_a_hashcat_i_cannot_use(hashcat):
    """Stop over a hashcat that will not start, or is older than version 8.

    hashcat's notes for 8.0 list fixes that "close security issues in v7.1.2
    and earlier": a line of an input file written a byte past its buffer
    (CVE-2026-68767), and a restore file whose stored command line was run
    (CVE-2026-68766), which left no safe way to resume a stopped batch. One of
    this tool's batches also found nothing on 6.2.6 where 7.1.2 and 8.1.0 found
    the password, for a reason nobody tracked down. Only version 8 is tested.

    Asking runs hashcat, so this comes after its fingerprint has been read."""
    if can_resume(hashcat):
        return
    rule()
    reason = why_hashcat_would_not_start(hashcat)
    if reason is not None:
        _say_hashcat_would_not_start(hashcat, reason)
        sys.exit(1)
    say(paint("  ⚠  This hashcat is older than version 8. I can't use it:", BOLD, RED))
    say("       " + paint(hashcat, CYAN))
    say("  Version 8 fixed security bugs in how hashcat reads its files, and it is")
    say("  the first that can safely pick a stopped batch back up. It is also the")
    say("  only version I am tested with.")
    _say_how_to_get_hashcat_8()
    sys.exit(1)


KEEP_HASHCAT_FILES_HERE = "--hashcat-files-here"

HASHCAT_FILES_ELSEWHERE_NOTE = (
    "  ⚠  This hashcat is older than version 8, the first that can keep its own",
    "  files in my working folder. It keeps them in its own folders: its",
    "  sessions, and a record of each word list it reads.",
    "  Wiping my working folder does not reach them. docs/everyday-use.md, under",
    "  \"Wiping it all\", says where they are and how to clear them.",
)


HASHCAT_KEPT_FILES_OUTSIDE = "hashcat_kept_files_outside"


def _put_on_record_where_hashcat_keeps_its_files():
    """hashcat is about to read this folder's lists. When it keeps its own
    files in its own folders, say so in the prefs: a later start may have it
    keep them here, and a wipe then has to know the earlier ones are outside."""
    if hashcat_files_are_here():
        return
    prefs = load_prefs()
    if not prefs.get(HASHCAT_KEPT_FILES_OUTSIDE):
        prefs[HASHCAT_KEPT_FILES_OUTSIDE] = True
        save_prefs(prefs)


def _has_run_hashcat(prefs):
    """True for a working folder that has run a batch or timed hashcat. Before
    that was put on record, it shows in the run log and the measured rates."""
    return bool(prefs.get(HASHCAT_KEPT_FILES_OUTSIDE) or prefs.get("rates")
                or any(map(batch_started_on, run_log_lines(read_run_log()))))


def settle_where_hashcat_keeps_its_files(hashcat):
    """Have hashcat keep its cache and its sessions in the working folder when
    the working files are in memory, or when the person asked for it, on this
    start or an earlier one in this folder. Left alone they stay in hashcat's
    own folders, where the kernels it compiled last from one run to the next.
    A hashcat that cannot do it is said to keep them outside, once for a
    working folder, and again whenever the flag is typed."""
    prefs = load_prefs()
    typed = KEEP_HASHCAT_FILES_HERE in sys.argv[1:]
    asked = typed or bool(prefs.get("hashcat_files_here"))
    if not (asked or in_ram_mode()):
        return
    if not can_keep_its_files_here(hashcat):
        if typed or not prefs.get("said_hashcat_files_are_elsewhere"):
            for line in HASHCAT_FILES_ELSEWHERE_NOTE:
                say(paint(line, YELLOW))
            pause("  Noted? Press Enter. ")
            prefs["said_hashcat_files_are_elsewhere"] = True
            save_prefs(prefs)
        return
    try:
        keep_hashcat_files_here()
    except UnsafeWorkdir as unsafe:
        _stop_over_an_unsafe_folder(unsafe)
    if asked and not prefs.get("hashcat_files_here"):
        prefs["hashcat_files_here"] = True
        if _has_run_hashcat(prefs):
            prefs[HASHCAT_KEPT_FILES_OUTSIDE] = True
        save_prefs(prefs)
    say(paint("  hashcat's own cache and session files are kept in my working folder", DIM))
    say(paint("  too, and are wiped with it.", DIM))
    if prefs.get(HASHCAT_KEPT_FILES_OUTSIDE):
        say(paint("  What it kept on earlier runs is still in its own folders:", DIM))
        say(paint("  docs/everyday-use.md, under \"Wiping it all\", says where.", DIM))


def _stop_over_an_unsafe_folder(unsafe):
    say(paint("  I won't use this working folder:", BOLD, RED))
    say(f"    {unsafe}")
    say("  Something other than this tool put that there. Look at it, remove the")
    say("  folder if it isn't yours, and run me again.")
    sys.exit(1)


def _running_as_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def refuse_to_start_outside_my_folder():
    """The working folder is tmp/ under the folder the tool is started from,
    and a wipe clears it. Started from anywhere else that would be a tmp/ of
    the person's own, with whatever they keep in it."""
    if LAUNCH_DIR.resolve() == HERE:
        return
    rule()
    say(paint("  Start me from my own folder.", BOLD, RED))
    say("  My working files go in tmp/ inside the folder I am started from, and a")
    say("  wipe clears that folder. Here it would be a tmp/ of yours. Go to")
    say("    " + paint(str(HERE), CYAN))
    say("  and run " + paint(_launch(), CYAN) + " there.")
    sys.exit(1)


def refuse_root_unless_confirmed():
    """hashcat inherits whatever this process can do. As root that is the whole
    machine, which a password search never needs."""
    if not _running_as_root():
        return
    rule()
    say(paint("  ⚠  You're running this as root.", BOLD, RED))
    say("  hashcat would run as root too, with access to everything on this")
    say("  machine. Nothing here needs that. Run it again as an ordinary user.")
    if not yesno("  Carry on as root anyway?", default_yes=False):
        sys.exit(1)


def _accept_hashcat_path(p):
    """Accept a hashcat the person pointed us at, but refuse one that sits inside
    the working folder - the same guard resolve_tool applies to a PATH lookup. A
    binary planted next to the wallet (e.g. on a shared USB stick) must never be
    run in place of the real hashcat, even when its path is typed by hand."""
    if _inside_workdir(str(p)):
        say(paint("  That path is inside my working folder, so I won't run it - a program", RED))
        say("  planted there isn't one to trust. Point me at your installed hashcat.")
        sys.exit(1)
    return str(p)


# ----------------------------------------------------------------------------
# step 1 (cont.): turn the .key file into a hash
# ----------------------------------------------------------------------------

def _say_the_export_has_no_password():
    say(paint("  That export has no password on it.", BOLD))
    say("  The private keys are in the file as plain text, so there is nothing to")
    say("  search for. Anyone who reads that file can spend the coins: keep it")
    say("  off any machine that is online. docs/moving-your-coins.md says how to")
    say("  move them, starting from the step that puts the key into a wallet.")


def _say_what_the_file_looks_like(key_path):
    stray, left_over = export_faults(key_path)
    say()
    if not stray and not left_over:
        say("  The file is a whole number of blocks and holds no stray characters,")
        say("  which is all I can check without the password. A changed character")
        say("  inside the encrypted part would look the same as a right one.")
        return
    say(paint("  This file looks damaged.", YELLOW))
    if stray:
        say(f"  It holds {stray} character{'' if stray == 1 else 's'} "
            "that a .key export never has.")
    if left_over:
        say("  It ends partway through a block, as a file that was cut short does.")
    say("  The search still works: it reads only the start of the file, and that")
    say("  part is here. Once the password is found I'll show every key that")
    say("  still decrypts. A key from the damaged part may be missing, so use")
    say("  another copy of this file if you have one.")


def do_hash_step():
    banner("Step 1 of 4:  read your wallet .key file")
    say(text("step1-key"))
    say()
    path_hint()
    say()
    while True:
        key_path = resolve_input(clean_path(ask("Path to your .key file: ")))
        if not key_path:
            continue
        if not Path(key_path).exists():
            say(f"  I can't find a file there: {key_path}")
            continue
        h = extract_hash(key_path)
        if h is None:
            if holds_keys_in_the_clear(key_path):
                _say_the_export_has_no_password()
            else:
                say("  That doesn't look like a MultiBit Classic .key file.")
                say("  (It should start with the letters 'Salted__' once decoded.)")
            if not yesno("  Try a different file?"):
                sys.exit(1)
            continue
        Path("hash.txt").write_text(h + "\n", encoding="utf-8")
        say()
        say("  Done. I saved this one line to 'hash.txt':")
        say(f"    {h}")
        say("  It's a salt and the first 32 bytes of the encrypted file: what")
        say("  hashcat needs to test guesses against. There's no password in it.")
        say("  Keep it as private as the .key file all the same. Once the password")
        say("  is known, those 32 bytes give away most of your first private key.")
        _say_what_the_file_looks_like(key_path)
        _remember_key_path(key_path)
        return key_path


# ----------------------------------------------------------------------------
# step 2: get the rockyou wordlist (download + verify, or use your own)
# ----------------------------------------------------------------------------

def _accept_wordlist(path):
    """Let the person use a word list, but if it's named rockyou.txt check it
    against the pinned fingerprint first - that name promises the known list, so
    a file that doesn't match is worth flagging. A mismatch isn't refused (it may
    just be a different list, and nothing secret is ever sent to it), but it's
    shown and confirmed. A list under any other name is used as given."""
    if Path(path).name == "rockyou.txt":
        expected = read_pinned_checksum()
        got = sha256_of(path)
        if got != expected:
            rule()
            say(paint("  That rockyou.txt does NOT match the known fingerprint.", BOLD, YELLOW))
            say(f"    expected: {expected}")
            say(f"    got:      {got}")
            say("  It may just be a different word list. Nothing of yours is ever sent")
            say("  to it, so this isn't dangerous - but it isn't the list the docs pin.")
            if not yesno("  Use it anyway?", default_yes=False):
                return None
        else:
            say("  Fingerprint matches the known rockyou.txt.")
    _remember_wordlist(path)
    return path


def do_rockyou_step():
    banner("Step 2 of 4:  get the password list (rockyou)")
    if Path("rockyou.txt").exists():
        say("  Found rockyou.txt already in this folder; checking its fingerprint.")
        accepted = _accept_wordlist("rockyou.txt")
        if accepted:
            return accepted

    say(text("step2-rockyou"))
    say()
    existing = resolve_input(clean_path(ask("Path to your rockyou.txt (or press Enter to download): ")))
    if existing:
        if Path(existing).exists():
            accepted = _accept_wordlist(existing)
            if accepted:
                return accepted
        else:
            say("  I couldn't find that file; I'll offer to download instead.")

    say()
    say("  I'd download from:")
    say(f"    {ROCKYOU_URL}")
    expected = read_pinned_checksum()
    say("  and then confirm it matches this fingerprint (SHA-256):")
    say(f"    {expected}")
    if not yesno("  Download it now?"):
        say("  No problem. Download rockyou.txt yourself and put it in this folder,")
        say("  or point me at it next time. You can carry on without it for now.")
        return None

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
    Path("frags.txt").write_text("\n".join(frags) + "\n", encoding="utf-8")
    Path(FRAG_BASES_FILE).write_text("\n".join(bases) + "\n", encoding="utf-8")
    Path(FRAG_ENDINGS_FILE).write_text(json.dumps(endings), encoding="utf-8")
    _say_which_chunks_no_rule_can_carry(frags)
    return frags


def _say_which_chunks_no_rule_can_carry(frags):
    too_long = sum(1 for chunk in frags if len(chunk) > RULE_FUNCTIONS_MAX)
    if not too_long:
        return
    which = ("One variation of your chunks is" if too_long == 1 else
             f"{too_long} variations of your chunks are")
    say()
    say(paint(f"  {which} longer than {RULE_FUNCTIONS_MAX} characters.", YELLOW))
    say("  hashcat cannot put one that long beside a list word or another chunk,")
    say("  so the batches that do that leave those out. The batches that add")
    say("  digits or symbols to a chunk still try them. To have a long chunk")
    say("  tried everywhere, give it as two chunks.")


def _load_bases():
    p = Path(FRAG_BASES_FILE)
    return [b for b in p.read_text(encoding="utf-8").splitlines() if b.strip()] if p.is_file() else []


def _load_endings(wordlist):
    p = Path(FRAG_ENDINGS_FILE)
    if p.is_file():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            pass
    return _suggested_endings(wordlist)[0]


def _number_typed(raw):
    """The whole number typed at a prompt, or None for anything else. A
    superscript two passes str.isdigit(), and int() refuses it."""
    return int(raw) if raw.isascii() and raw.isdigit() else None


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
        n = _number_typed(raw[1:].strip()) if raw[0] == "-" else None
        if n is not None:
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

_HASH_TAG = "$multibit$"
_HASH_TAG_HEX = _HASH_TAG.encode().hex()


def _names_the_hash(piece):
    """True if a line of hashcat's output carries the wallet's hash, spelled out
    or hex-encoded (hashcat 8's JSON output). hashcat prints the hash beside the
    password it found, in whatever layout its options select, so a line naming
    the hash stays out of the detail log however it is laid out."""
    return _HASH_TAG in piece or _HASH_TAG_HEX in piece.lower()


def _plain_hashcat_found(piece):
    """What hashcat printed after the hash on the line that reports a find, or
    None for any other line. The end of the line is kept as it came: hashcat
    6.2.6 prints a password that ends in spaces as it is, where 7.1.2 and 8.1.0
    wrap it as $HEX[...], so trimming the line cuts those spaces off."""
    line = piece.lstrip()
    if not (line.startswith(_HASH_TAG) and ":" in line):
        return None
    return line.split(":", 1)[1]


def _masks_read_from(mask_file):
    """How many masks hashcat takes from a mask file: its lines, less the empty
    ones and the comments. None for a file that cannot be read."""
    try:
        lines = Path(mask_file).read_bytes().splitlines()
    except OSError:
        return None
    return sum(1 for line in lines if line and not line.startswith(b"#"))


def _runs_several_masks(args):
    """True for a batch hashcat runs as more than one mask: one that grows its
    mask with --increment, or reads a mask file of several. hashcat before
    version 8 refuses --skip beside either. A mask file that cannot be counted
    is taken to hold several, which only costs a run from the start."""
    if any(arg in ("--increment", "-i") for arg in args):
        return True
    return any(_masks_read_from(arg) != 1 for arg in args if arg.endswith(".hcmask"))


def _say_how_many_batches_hashcat_stopped(stopped):
    if stopped == 1:
        say(paint("  hashcat stopped one of those batches before it finished, so it was",
                  YELLOW))
        say(paint("  not searched.", YELLOW) + f" {DETAIL_LOG} has what hashcat said.")
    else:
        say(paint(f"  hashcat stopped {stopped} of those batches before they finished, so they",
                  YELLOW))
        say(paint("  were not searched.", YELLOW) + f" {DETAIL_LOG} has what hashcat said.")


_HASHCAT_LEFT_OUT = ("Cannot convert rule for use on", "Skipping invalid or unsupported rule",
                     "Skipping mask '", "Invalid mask")


def _says_hashcat_left_something_out(piece):
    """True for a line in which hashcat says it has dropped a rule or a mask
    and is going on without it. It ends such a batch as exhausted, with the
    exit code of a batch it searched in full, so these lines are the one sign
    that part of the batch was never tried. The words can follow hashcat's
    key prompt on the line. Its status lines are JSON and quote the mask, so
    no line of JSON is read as one of these.

    The lines are not counted up for the person: hashcat 8.1.0 gives its
    notice of a mask twice, and that notice does not say which mask."""
    return not piece.startswith("{") and any(words in piece for words in _HASHCAT_LEFT_OUT)


def _say_hashcat_left_part_out(out):
    out(paint("  hashcat left part of this batch out, so it was not searched in full.",
              YELLOW))
    out(f"  {DETAIL_LOG} has what hashcat said.")


class _NotFinished:
    """What a batch returns when hashcat did not search all of it: it stopped
    early, or it ran to the end with part of the batch left out. It is no
    password, so it reads as false, and it is no "no match" either."""

    def __bool__(self):
        return False


DID_NOT_FINISH = _NotFinished()

# Begins the run-log line that keeps a batch as it was asked for, when it ran
# as something else: chunks and a mask run as a file of masks, and the file's
# name says nothing about what was tried.
_ASKED = "asked "

# On a no match line of the run log: how many ways to wrap a word the batch
# was built without, each too long for hashcat to run.
_LEFT_OUT = "left_out="

# Begins the run-log line of a batch hashcat ran to its end with part of it
# left out. It opens as a stopped batch's line does, so everything that reads
# the log for what was searched takes it for a batch that was not.
_STOPPED_SHORT = "stopped short"


def _guesses_tried(searched, offset, count, every_mask_ran):
    """How many guesses a batch tried, for the run log. hashcat's own count is
    for the mask it ended on, so a batch of several masks that ran to its end
    is recorded at its known size."""
    if every_mask_ran and count:
        return count
    return (offset + searched) or (count or 0)


class _DetailLog:
    """hashcat's own words for a batch, kept for whoever wants to look. A
    line that cannot be written is let go: a full disk shows here first, and
    it must not stop a batch or cost a password hashcat has just handed over.
    Not being able to open the log at all is still an error, raised before
    hashcat starts."""

    def __init__(self):
        self._file = open(DETAIL_LOG, "a", **AS_TYPED)

    def write(self, text):
        try:
            self._file.write(text)
        except OSError:
            pass

    def close(self):
        try:
            self._file.close()
        except OSError:
            pass


def _note_the_find(args, tried, near, as_the_winner):
    """Put on record which batch found the password and where in it, so the
    password can be shown again without a search from the start. The password
    is in memory only and may have taken days to find, so a note that cannot
    be written is reported and the find goes on to the screen."""
    try:
        if as_the_winner:
            prefs = load_prefs()
            prefs["winner"] = {"args": args, "near": near,
                               "signature": _batch_signature(args)}
            save_prefs(prefs)
        log(f"    CRACKED (password kept in memory only, never written) "
            f"tried={tried} pos={near}")
    except OSError as e:
        say(paint(f"  ⚠  I couldn't note which batch found it ({e.strerror or e}).", YELLOW))
        say("  The password is not lost: it is in memory, and the next screens lead to")
        say("  it. Write it down when it is shown. To show it again later I would have")
        say("  to search again.")


def _set_aside_progress_saved_elsewhere(args):
    """Remove this batch's restore file if it records another folder (see
    recorded_in_this_folder). True if there was one."""
    kept = restore_path(args)
    if recorded_in_this_folder(kept) or not os.path.lexists(kept):
        return False
    secure_delete(kept)
    return True


def _lines_of(path):
    if not Path(path).is_file():
        return []
    return Path(path).read_text(encoding="utf-8", errors="replace").splitlines()


def _remembered_texts():
    return _load_bases() + _lines_of("frags.txt") + _lines_of(LAYOUT_CHUNKS_TYPED)


def run_attack(hashcat, args, explain, count=None, confirm=True, example=None,
               interruptible=False, skip=None, quiet=False, on_progress=None, left_out=0):
    """Run one batch of password guesses. Return the cracked password, None
    when every guess was tried and none matched, or DID_NOT_FINISH when hashcat
    stopped with an error or left part of the batch out.

    hashcat is chatty, which can look alarming. So we don't show its raw
    output. We ask it for a machine-readable status (--status-json), turn that
    into one calm progress line, and tuck the full technical output into
    hashcat-details.log in case you ever want to look.

    quiet means the caller draws the screen (the unattended coverage view): this
    prints no header, command or chatter, and sends each progress line to
    on_progress instead of straight to the screen. The command still lands in
    hashcat-details.log, so the detail is there when wanted.

    The command itself (including --potfile-disable, which stops hashcat writing
    the password anywhere) is built by recover_core.build_cmd. The password is
    read from hashcat's output and kept in memory only - never logged.

    args says what is searched, and is what the run log records. hashcat is
    given the same batch with any typed text moved into a file (see
    typed_text_in_a_file), so the two differ by that one word.

    left_out is how many guesses of the shape the batch was built without,
    each too long for hashcat to run. The run log keeps the figure beside a
    no match, which holds only for the guesses the batch did make.
    """
    show = (lambda *a, **k: None) if quiet else say
    emit_progress = on_progress or _show_progress
    asked = list(args)
    args = _fast_wordmask(args)      # turn a slow small-base -a 6 into a fast -a 3
    Path(RUNS_DIR).mkdir(exist_ok=True)
    if not quiet:
        rule() if confirm else say()
    if explain:
        show(paint("▸ ", CYAN) + paint(explain, BOLD))
    if example:
        show(paint("    e.g. " + example, BLUE))
    seen = _args_seen(args)

    if not confirm and skip is None:
        if _batch_cracked(args):     # this batch already found the password: re-run
            stored = _stored_winner()        # it rather than skip, fast if we know where -
            near = (stored[1] if stored and stored[0] == list(args)
                    and _winner_reads_as_it_did(stored[0], stored[2])
                    else _batch_crack_position(args))   # from prefs, or the runlog's tried=
            if near is not None:
                skip = max(0, int(near) - WINNER_SKIP_MARGIN)
            show(paint("  ↻ this batch already found your password - re-running to show it", CYAN))
            if skip is None:
                show(paint("    (searching it again from the start; this can take a while)", DIM))
        elif _batch_completed(args):
            show(paint("  ↻ already searched this batch - skipping", DIM))
            return None
    elif confirm and seen:
        say(paint("  ↻ already tried this exact batch (see runlog.txt)", YELLOW))
    elif confirm and count:
        _say_estimate(count)

    resumable = can_resume(hashcat)
    given = typed_text_in_a_file(chunk_lists_as_multibit_stored(args))
    from_the_start = skip is not None and not resumable and _runs_several_masks(given)
    if from_the_start:
        skip = 0
        show(paint("    (this hashcat cannot jump into a batch of several masks, so it runs"
                   " from the start)", DIM))
    offset = skip * (_amplifier(args) or 1) if skip is not None else 0
    if skip is not None:             # a fixed jump-in (winning-batch replay), not a resume
        resuming = False
        # Without a restore file of ours to point at, hashcat keeps one under the
        # default session name in its own folder, recording this folder's path
        # and the whole command, and leaves it there if the run is cut short.
        cmd = build_cmd(hashcat, given) + ["--restore-disable"]
        cmd += [] if from_the_start else ["--skip", str(skip)]
    else:
        if resumable and _set_aside_progress_saved_elsewhere(args):
            show(paint("  ⤸ the progress saved for this batch belongs to another folder, so the"
                       " batch runs from its start", DIM))
        resume = resume_flags(args, resumable)
        resuming = "--restore-position" in resume
        cmd = build_cmd(hashcat, given) + resume
    if resuming:
        show(paint("  ⤸ picking up where this batch left off last time", CYAN))
    shown = " ".join([os.path.basename(cmd[0]), *cmd[1:]])
    show(paint("    $ " + shown, DIM))
    if confirm and not yesno("  Run it?", default_yes=not seen):
        say(paint("  skipped", DIM))
        return None
    _put_on_record_where_hashcat_keeps_its_files()
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    log(f"[{stamp}] RUN {_batch_signature(args)}")
    if asked != list(args):
        log(f"    {_ASKED}{_signature(asked)}")

    def _consume(run_cmd):
        """Run hashcat once, stream its output, and return
        (password, returncode, searched, measured, interrupted, base_pos,
        dropped). base_pos is hashcat's restore point - the base-keyspace
        position in the unit --skip wants (words for -a 0), not the amplified
        candidate count. dropped says whether hashcat dropped a rule or a
        mask on the way."""
        emit_progress("  setting up on your graphics card (a few seconds)...")
        password = None
        searched = 0
        base_pos = 0
        measured = 0.0
        dropped = False
        detail = _DetailLog()
        detail.write(f"\n===== {stamp}  hashcat {' '.join(args)} =====\n")
        try:
            proc = subprocess.Popen(
                run_cmd, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, errors="replace", bufsize=1,
            )
        except OSError:
            detail.close()               # don't leak the handle if hashcat won't start
            raise
        try:
            for raw in proc.stdout:
                for piece in raw.replace("\r", "\n").split("\n"):
                    found = _plain_hashcat_found(piece)   # memory only, never logged
                    if found is not None:
                        password = decode_plain(found).decode("utf-8", "surrogateescape")
                        continue
                    piece = piece.strip()
                    if not piece:
                        continue
                    obj = None
                    if piece.startswith("{") and '"progress"' in piece:
                        try:
                            obj = json.loads(piece)
                        except ValueError:
                            pass
                    if obj is not None:
                        done = (obj.get("progress") or [0])[0]
                        searched = done
                        base_pos = obj.get("restore_point", base_pos)
                        if done >= 5_000_000:      # ignore tiny batches: their rate is
                            hs = sum(d.get("speed", 0)             # fixed overhead, not
                                     for d in obj.get("devices", []))  # throughput
                            record_speed(hs)
                            measured = max(measured, hs)
                        emit_progress(_progress_line(obj, count, offset))
                        continue
                    dropped = dropped or _says_hashcat_left_something_out(piece)
                    if _names_the_hash(piece):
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
            if password is not None:
                return password, proc.returncode, searched, measured, False, base_pos, dropped
            if "--restore-file-path" in run_cmd:
                show("  Stopped. Run this batch again and it picks up from here, not the start.")
            else:
                show("  Stopped.")
            if not resumable:
                _say_no_resume_note(out=show)
            log("    stopped by you")
            if interruptible:
                raise                   # let an unattended loop halt, not just this batch
            return password, proc.returncode, searched, measured, True, base_pos, dropped
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass
            detail.close()
        return password, proc.returncode, searched, measured, False, base_pos, dropped

    password, rc, searched, measured, interrupted, base_pos, dropped = _consume(cmd)

    if resuming and not interrupted and password is None and rc != 1 and searched == 0:
        # hashcat's restore file pins the directory it was created in and jumps
        # back there on resume; if the word list has since moved, it exits at
        # once finding nothing. Drop the stale restore and run from the start.
        restore_path(args).unlink(missing_ok=True)
        show(paint("  ⤸ couldn't pick up last time's progress - running this batch fresh", DIM))
        password, rc, searched, measured, interrupted, base_pos, dropped = _consume(
            build_cmd(hashcat, given) + resume_flags(args, resumable))

    if interrupted:
        return None

    if sys.stdout.isatty() and not quiet:
        print()          # finish the in-place progress line

    every_mask_ran = rc == 1 and skip is None and _runs_several_masks(given)
    tried = _guesses_tried(searched, offset, count, every_mask_ran)
    if password:
        show(paint("  🙌 🎉 🎉 FOUND IT! 🎉 🥳 🙌", BOLD, GREEN))
        _note_the_find(args, tried, int(base_pos), as_the_winner=skip is None)
        return password

    if measured:         # learn this machine's real rate for the batch's class
        save_prefs(remember_rate(load_prefs(), args, measured))
    if rc == 1 and dropped:
        _say_hashcat_left_part_out(show)
        log(f"    {_STOPPED_SHORT}, hashcat left part of the batch out tried={tried}")
        return DID_NOT_FINISH
    if rc == 1:
        show(paint("  no match - next", DIM))
        log(f"    no match tried={tried}" + (f" {_LEFT_OUT}{left_out}" if left_out else ""))
    else:
        show(paint(f"  hashcat stopped (code {rc}). See {DETAIL_LOG}.", YELLOW))
        log(f"    stopped, code {rc}")
        restore_path(args).unlink(missing_ok=True)
        return DID_NOT_FINISH
    return None


# ----------------------------------------------------------------------------
# where the coins go, and moving them
# ----------------------------------------------------------------------------


def _safe_secret(value):
    """A secret rendered so it can't drive the terminal and so all of it can be
    seen: a control byte (an ESC sequence, say) and a space or tab at either
    end are shown as a visible \\xNN escape. A space at the start cannot be
    told from the indent, and --reveal trims the ends of what is typed back.
    Returns (shown, had_escapes). An ordinary password or key is all printable,
    so it comes back unchanged and had_escapes is False."""
    inside = value.strip(" \t")
    starts = len(value) - len(value.lstrip(" \t")) if inside else len(value)
    ends = starts + len(inside)
    out, had_escapes = [], False
    for at, ch in enumerate(value):
        at_an_end = not starts <= at < ends
        if not at_an_end and (ch == "\t" or (ch.isprintable() and ch != "\x7f")):
            out.append(ch)
        else:
            had_escapes = True
            for b in ch.encode("utf-8", "surrogateescape"):
                out.append(f"\\x{b:02x}")
    return "".join(out), had_escapes


def _say_the_ending_was_lost():
    say()
    say(paint("  The end of this .key file is damaged or cut off, so not all of it", YELLOW))
    say(paint("  decrypted. The keys above are the ones that came through whole.", YELLOW))
    say("  A key from the damaged part may be missing. If the sweep finds fewer")
    say("  coins than you expect, look for an older copy of the file.")


def _print_wif(text_out, ending_lost=False):
    say()
    say("  Your private key(s) - WIF format, starting L/K/5.")
    say(paint("  ON SCREEN ONLY, not saved. It goes into a wallet on this offline machine:", RED))
    say()
    keys, others = wif_keys(text_out)
    for key in keys:
        say("    " + paint(key, BOLD, GREEN))
    if ending_lost:
        _say_the_ending_was_lost()
    elif others:
        say()
        left_out = ("1 other line in the file is not a valid key, so it is not shown."
                    if others == 1 else
                    f"{others} other lines in the file are not valid keys, so they are not shown.")
        say(paint("  " + left_out, YELLOW))
        say("  If the sweep finds fewer coins than you expect, the file may be")
        say("  damaged at that point.")


SWEEP_HERE = "here"      # unlock the key and sign on this machine
SWEEP_TAILS = "tails"    # carry the password to a clean machine and reveal there


def _print_password(pw):
    say()
    say("  Your password - write it on paper, exactly, character for character.")
    say(paint("  ON SCREEN ONLY, not saved. Keep the paper apart from your .key file:", RED))
    say()
    shown, had_escapes = _safe_secret(pw)
    say("    " + paint(shown, BOLD, GREEN))
    if had_escapes:
        say(paint("  (Part of your password would not show here: a space at either end, or", DIM))
        say(paint("  a byte that could disturb the terminal. Each is written above as \\xNN,", DIM))
        say(paint("  one real byte apiece. Write it down exactly as shown. Typed that way,", DIM))
        say(paint("  here or into --reveal, each \\xNN is read back as that byte.)", DIM))
    _say_how_the_stored_bytes_read_as_text(pw)
    _say_which_keys_were_meant(pw)


def _as_text_multibit_stored_that_way(pw):
    """Text that MultiBit would have stored as the bytes found, with a
    remembered chunk put back where it fits, or None where the password is
    text already or no text can be written down for it."""
    if not any(0xDC80 <= ord(ch) <= 0xDCFF for ch in pw):
        return None
    stored = pw.encode("utf-8", "surrogateescape")
    typed = as_it_was_typed(stored, _remembered_texts())
    fits = multibit_truncate(typed) == stored and typed.isprintable() and typed == typed.strip()
    return typed if fits else None


def _say_how_the_stored_bytes_read_as_text(pw):
    typed = _as_text_multibit_stored_that_way(pw)
    if not typed:
        return
    say()
    say("  MultiBit kept one byte of each character, and the line above is those")
    say("  bytes. They are what opens the wallet, so that line is the one to write")
    say("  down. Typed as text, this is stored as the same bytes:")
    say("    " + paint(typed, BOLD))
    say("  It may not be what you first typed: different characters can be stored")
    say("  as the same byte. Either line opens the wallet here and in --reveal.")


def _keys_meant(pw):
    """(mix-up, the text its keys were pressed for) where the password found
    is a remembered chunk as a keyboard mix-up types it, else None. Only the
    mix-ups picked for the keyboard pass are looked at, and only a text that
    holds a chunk counts: every password is some other text under some
    mix-up."""
    keyboards = _keyboards()
    chunks = [chunk.lower() for chunk in _load_bases()]
    if not keyboards or not chunks:
        return None
    received = as_it_was_typed(pw.encode("utf-8", "surrogateescape"),
                               _lines_of(LAYOUT_CHUNKS_TYPED))
    if any(chunk in received.lower() for chunk in chunks):
        return None
    for mixup in _mixups_picked(keyboards):
        for meant in keyboard_layouts.pressed_for(received, mixup, keyboards["system"]):
            if any(chunk in meant.lower() for chunk in chunks):
                return mixup, meant
    return None


def _say_which_keys_were_meant(pw):
    found = _keys_meant(pw)
    if not found:
        return
    (pressed_as, set_to), meant = found
    say()
    say("  This is what a computer set to " + paint(keyboard_layouts.layout_name(set_to), BOLD))
    say("  receives for the keys that type this on the "
        + paint(keyboard_layouts.layout_name(pressed_as), BOLD) + " layout:")
    say("    " + paint(meant, BOLD))
    say("  So the password you remember was right, and the keyboard setting changed")
    say("  what was stored. The line to write down is still the first one.")


def _say_the_paper_will_be_the_only_copy():
    say()
    say(paint("  ⚠  Get a pen and paper now. The paper will be the ONLY copy.", BOLD, RED))
    say("  I show the password and you write it down. Then you type it back, so I")
    say("  can check the copy. Before we finish I wipe my working folder, and with")
    say("  it everything on this computer that could find the password again.")
    say(paint("  Lose the paper, or get one character of it wrong, and", BOLD))
    say(paint("  the search starts over from nothing.", BOLD))


def _reads_back_as(typed, pw):
    """True when what was typed from the paper opens the wallet as the found
    password does: --reveal, given the same text, tries every byte string the
    found password may open the wallet with."""
    tried = password_bytes_to_try(typed)
    return all(opening in tried for opening in bytes_a_found_password_may_open_with(pw))


def _check_the_paper(pw):
    """Have the password typed back from the paper until it reads back as the
    one that was found, so a slip of the pen is caught while the password can
    still be shown. False when the person skips the check or gives up on it."""
    while True:
        rule()
        say(paint("  Now check your paper.", BOLD) + " Type the password back from it, exactly")
        say("  as you wrote it. It stays hidden as you type. Enter alone skips the check.")
        typed = ask_secret("  The password from your paper: ")
        if not typed:
            return False
        if _reads_back_as(typed, pw):
            say(paint("  ✓ That is the password. Your paper is right.", BOLD, GREEN))
            return True
        say(paint("  ✗ That is not the password I found.", BOLD, RED))
        say("  The paper or the typing is off by at least one character.")
        if not yesno("  Show it again to compare?"):
            return False
        with _SecretOnScreen():
            _print_password(pw)
            pause("  Paper put right? Press Enter to clear the screen. ")


def confirm_offline(what):
    """Check for a live network before any secret goes on screen. If there is
    one, warn hard and make the person either disconnect or type the risk
    phrase to go ahead anyway. Detection is a heuristic, so the typed override
    is the escape hatch - not a silent bypass."""
    while network_reachable():
        rule()
        say(paint("  ⚠  This machine is still on a network.", BOLD, RED))
        say("  " + what + " on an online machine is the dangerous case: malware")
        say("  can lift your key out of memory or straight off the screen and")
        say("  move the coins itself. The safe way is a clean, offline machine -")
        say("  Tails booted from a USB.")
        say()
        say("  Turn Wi-Fi off and unplug any cable, then press Enter to re-check.")
        say("  A VPN, a phone tether or a second adapter counts as a network too.")
        say("  Or, to go ahead ONLINE at your own risk, type this exactly:")
        say("    " + paint(MALWARE_PHRASE, YELLOW))
        if ask("  > ").strip() == MALWARE_PHRASE:
            say(paint("  Going ahead online, at your own risk.", RED))
            return


def _screen_is_a_terminal():
    return sys.stdout.isatty()


def _session_recorder():
    """The terminal recorder this session runs under, when it announces itself:
    asciinema and BSD script each set a variable in the shell they start.
    util-linux script and ttyrec set nothing, so None does not mean nothing is
    recording."""
    if os.environ.get("ASCIINEMA_REC"):
        return "asciinema"
    if os.environ.get("SCRIPT"):
        return "script"
    return None


def _remote_session():
    return any(os.environ.get(name) for name in ("SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT"))


class _Keeper:
    """Something this terminal runs inside that keeps what is shown in it:
    the variable that gives it away, the value that variable has there (any
    value when None), what to call it, and what it does with a secret."""

    def __init__(self, variable, value, where, *what_it_keeps):
        self.variable, self.value, self.where = variable, value, where
        self.what_it_keeps = what_it_keeps

    def is_here(self):
        found = os.environ.get(self.variable)
        return bool(found) and self.value in (None, found)


KEEPERS_OF_WHAT_IS_SHOWN = (
    _Keeper("TMUX", None, "tmux",
            "  Its server holds each pane's text where any program of yours can read",
            "  it, and a logging plugin saves it to disk."),
    _Keeper("STY", None, "GNU screen",
            "  It holds the window's text where any program of yours can read it,",
            "  and with logging on it saves it to disk."),
    _Keeper("TERM_PROGRAM", "vscode", "an editor's terminal (VS Code or one built on it)",
            "  The editor's extensions can read what a terminal shows, and an AI",
            "  assistant there may send it to its provider."),
    _Keeper("TERM_PROGRAM", "WarpTerminal", "the Warp terminal",
            "  It keeps what each command printed, and its AI and sharing features",
            "  can send that off this machine."),
    _Keeper("CLAUDECODE", None, "a shell started by an AI coding agent",
            "  What I print there is read by the agent and sent to its provider."),
)


def _keeper_of_what_is_shown():
    """The first of KEEPERS_OF_WHAT_IS_SHOWN this session runs inside, or
    None. Each sets a variable in the shells it starts. A terminal that logs
    its sessions sets nothing to say so, which the general checks ask about."""
    return next((keeper for keeper in KEEPERS_OF_WHAT_IS_SHOWN if keeper.is_here()), None)


def _nothing_else_is_watching():
    """Ask about the onlookers that can be seen from here, a recorder, a
    remote session and a terminal that keeps what it shows, before the general
    checks. None is refused outright: a demo with a throwaway wallet is
    recorded on purpose."""
    recorder = _session_recorder()
    if recorder:
        say(paint(f"  This terminal is being recorded by {recorder}.", BOLD, RED))
        say("  Anything I show goes into that recording, and wiping the screen")
        say("  afterwards won't take it back out. Stop the recorder and run me again,")
        say("  unless this is a demo with a wallet that holds nothing.")
        if not yesno("  Show it in the recording anyway?", default_yes=False):
            return False
    if _remote_session():
        say(paint("  You're connected to this machine over SSH.", BOLD, RED))
        say("  What I show travels to the computer you're sitting at and stays in")
        say("  its terminal. That computer has to be as clean and as private as this")
        say("  one, and a machine you can reach over SSH is not offline.")
        if not yesno("  Show it over this connection anyway?", default_yes=False):
            return False
    keeper = _keeper_of_what_is_shown()
    if keeper:
        say(paint(f"  I'm running inside {keeper.where}.", BOLD, RED))
        for line in keeper.what_it_keeps:
            say(line)
        say("  Wiping the screen afterwards won't take a secret back out of there.")
        say("  Start me in a plain terminal window instead.")
        if not yesno("  Show it here anyway?", default_yes=False):
            return False
    return True


CAMERA_CHECKS = [
    "Camera and phones away from the screen?",
    "Screen-share, calls, and recording all off?",
    "TV and second-display mirroring off?",
    "Clipboard history and sync off (Win+V, Universal Clipboard, apps)?",
    "No background screen capture (Windows Recall) or terminal logging?",
    "Alone, with no one able to read over your shoulder?",
]


def camera_warning(what):
    """A deliberate gate before a secret is shown: nothing appears until the
    person confirms their surroundings are private. Each check is its own
    question, asked one at a time, so none is skimmed; the first 'no' stops it
    and the secret stays hidden."""
    rule()
    if not _screen_is_a_terminal():
        say(paint("  My output isn't going to a terminal - it's being piped, redirected", RED))
        say("  or logged, so anything I showed would be saved wherever it leads.")
        say("  Run me directly in a terminal, without | or > or tee.")
        return False
    if not _nothing_else_is_watching():
        return False
    say(paint("  About to put " + what + " on screen.", BOLD, YELLOW))
    say("  Answer yes only if each is true. The first 'no' stops it - nothing shows.")
    say()
    for check in CAMERA_CHECKS:
        if not yesno("  " + check, default_yes=False):
            return False
    return True


class _SecretOnScreen:
    """Whatever is printed inside this block is wiped off the screen when the
    block ends, however it ends. ask() ends the program from inside whichever
    prompt is waiting when the person presses Ctrl-C or closes the input, so a
    wipe placed after the last prompt never ran for them and the secret stayed
    in the terminal."""

    def __enter__(self):
        return self

    def __exit__(self, kind, error, trace):
        clear_screen()
        if kind is not None:
            say("  Stopped, and wiped the screen first. Your working files are kept.")
        return False


def _unlocked(key_path, pw):
    """(the export's text, the password bytes that opened it, whether its
    ending was lost), or (None, None, False) when the password opens nothing."""
    wif, used = decrypt_best(key_path, pw)
    if wif:
        return wif, used, False
    wif, used = decrypt_what_survives(key_path, pw)
    return wif, used, bool(wif)


def _show_key_and_guide(wif, pw=None, ending_lost=False):
    """Show the WIF for as long as it takes to put it into an offline wallet,
    wipe it, then walk the signing and the broadcast one step at a time. Those
    later steps need only the address and files that hold no secret, so the key
    is off the screen before they start. Importing, signing and broadcasting
    are the person's to run; we only produce the key and talk them through it.
    When pw is given (path A, where the search found it and they've never seen
    it), show the password too, behind the same gate - the menu promises it and
    it's theirs to see."""
    with _SecretOnScreen():
        if pw:
            _print_password(pw)
        _print_wif(wif, ending_lost)
        import_walkthrough()
    paper_checked = bool(pw) and _check_the_paper(pw)
    sign_walkthrough()
    broadcast_step()
    closing_note()
    wiped = bool(pw) and _offer_wipe_now_it_is_found(
        paper_checked,
        paint("  The coins are on their way, so nothing here is needed now.", BOLD))
    when_to_reconnect(folder_is_still_here=bool(pw) and not wiped
                      and current_workdir() is not None)


def _must_confirm(question, *advice):
    """A check you can't skip past: ask, and keep asking until it's confirmed.
    On a 'no', say what to fix first. Ctrl-C still stops the whole thing."""
    while not yesno(question, default_yes=False):
        for line in advice:
            say("     " + paint(line, YELLOW))


def import_walkthrough():
    """Get the key off the screen and into a wallet on this machine, the one
    place it is needed. It ends on the prompt that wipes the screen."""
    rule()
    say(paint("  IMPORT - put the key into a wallet on this offline machine.", BOLD))
    say()
    say("  1. Open Electrum here and start a new wallet. Pick the kind that imports")
    say("     Bitcoin addresses or private keys.")
    say("       " + paint("https://electrum.readthedocs.io/en/latest/faq.html", CYAN))
    pause("     At the box that takes the keys? Press Enter. ")
    say("  2. Paste every private key shown above into it, one per line, and finish")
    say("     the wallet. Set a password when it asks: that encrypts the wallet file,")
    say("     which now holds the key.")
    pause("     Wallet made? Press Enter. ")
    say("     Now copy any ordinary word, so the key is off the clipboard.")
    pause("     Copied something else? Press Enter. ")
    pause("  Key in the wallet? Press Enter to wipe it off this screen. ")


def sign_walkthrough():
    """Guide the signing one action at a time, pausing after each so nothing is
    rushed. The key is in the offline wallet by now and off the screen. A second
    device, online, finds the coins and writes the transaction, because a
    wallet's sweep command does that lookup itself and so cannot run offline.
    That device may be compromised, so what it wrote is checked on this machine
    before it is signed. The destination, a second output, coins left behind
    and the fee are where a mistake loses coins, and each is a gate that asks
    and won't move on until confirmed."""
    rule()
    say(paint("  SIGN - the key stays on this machine. One step at a time.", BOLD))
    say()
    say("  A wallet's Sweep command looks your coins up on the network, so it only")
    say("  works online. Here the work is split instead: an online device finds the")
    say("  coins and writes the transaction, and this machine signs it. Electrum's")
    say("  own guide to it:")
    say("    " + paint("https://electrum.readthedocs.io/en/latest/coldstorage.html", CYAN))
    say()
    say("  1. The wallet you just made shows your old address, one for each key.")
    say("     Write it down. It is public, so paper or a USB stick is fine.")
    pause("     Address written down? Press Enter. ")
    say("  2. On the ONLINE device, start another new wallet of the same kind and")
    say("     give it that address instead of a key. It can see the coins and cannot")
    say("     spend them. Write the balance down: step 6 checks against it.")
    say(paint("     One computer, restarting between Tails and its everyday system?", DIM))
    say(paint("     Tails forgets the wallet you just made when it shuts down. Nothing", DIM))
    say(paint("     is lost: back in Tails with the transaction, run sh run.sh --reveal", DIM))
    say(paint("     again, put the key into a new wallet, and carry on from step 4.", DIM))
    pause("     Does it show your balance? Press Enter. ")
    say("  3. There, send the whole balance to your OWN receive address and set the")
    say("     fee. Preview it instead of sending, and save it as a file on a USB")
    say("     stick. A QR code leaves out what this machine needs to check the fee.")
    pause("     Unsigned transaction saved to the stick? Press Enter. ")
    say("  4. Bring the stick here and load the file into the offline wallet")
    say("     (Electrum: Tools ▸ Load transaction ▸ From file).")
    pause("     Transaction open on this machine? Press Enter. ")
    say("  5. Check it here. What this machine shows is what you sign.")
    _must_confirm("     Destination matches your address, character for character?",
                  "Don't sign. The online device wrote this, and address-swapping",
                  "malware there rewrites it. Make the transaction again - a hardware",
                  "wallet confirms its address on its own screen - then yes.")
    _must_confirm("     It pays that one address and no other?",
                  "Don't sign. A second output sends part of your coins somewhere",
                  "else, and the online device could have added it. Make the",
                  "transaction again with the amount set to Max, which leaves one.")
    say("  6. Read the amount and the TOTAL fee, in BTC and in your own currency.")
    _must_confirm("     Amount plus fee comes to the whole balance you wrote down?",
                  "Don't sign. What it leaves out stays at the old address, easy to",
                  "forget once you think the coins have moved. Make the transaction",
                  "again with the amount set to Max.")
    _must_confirm("     Fee read on this machine, and it looks right?",
                  "Don't sign. Too low only waits; too high is gone for good. Old",
                  "wallets sit in many pieces, so the fee can look large - read it,",
                  "don't guess. If the wallet says it could not verify the fee, the",
                  "file is missing data: save it again as a file, not a QR code.")
    say("  7. Sign it, and save the signed transaction back to the stick.")
    pause("     Signed and saved? Press Enter. ")


def broadcast_step():
    """The last step, paced. The signed transaction carries no key, so the
    online device that wrote it can send it. This machine stays offline
    throughout, and once the coins have confirmed the wallet made from the key
    is deleted, because that wallet's file still holds the key. When to go
    back online is said last of all, by when_to_reconnect."""
    rule()
    say(paint("  BROADCAST - the signed transaction holds no key, so this part is safe.", BOLD))
    say("  Take the stick back to the online device, load the signed file into the")
    say("  wallet there and press Broadcast.")
    rule()
    pause("  Broadcast it now. Sent? Press Enter. ")
    pause("  Find it by your receive address on a block explorer. Showing up? Press Enter. ")
    pause("  Wait for about six confirmations. There yet? Press Enter. ")
    say("  Now delete the wallet you made from the key on this machine (Electrum:")
    say("  File ▸ Delete). Its file still holds the key.")
    pause("  Wallet deleted? Press Enter. ")


def when_to_reconnect(folder_is_still_here):
    """The last thing said once a key has been shown. Until this process ends
    it holds the key and the password, so going back online waits for that."""
    rule()
    if folder_is_still_here:
        say(paint("  ⚠  My working folder is still here, and it can find the password", BOLD, YELLOW))
        say(paint("  again in seconds.", BOLD, YELLOW))
        say("  Wipe it before this machine goes online, or keep the machine offline.")
    say("  Until this window closes, the key and the password stay in this program's")
    say("  memory.")
    say(paint("  Close this window before you turn wifi back on.", BOLD))


def reveal_standalone():
    """`--reveal`: turn a .key file plus the password into the WIF, no hashcat,
    no network, nothing saved. For the clean, offline machine (Tails), where you
    type the password you wrote down."""
    _enable_utf8()
    banner("Reveal your key and sweep")
    say("  This turns your .key file plus the password into the private key that")
    say("  moves your coins. Do it on a clean, offline machine - Tails is ideal.")
    confirm_offline("Revealing your private key")
    rule()
    path_hint()
    key_path = resolve_input(clean_path(ask("  Path to your .key file: ")))
    if not key_path or not Path(key_path).exists():
        say(f"  I can't find a file there: {key_path}")
        return
    if not camera_warning("your PASSWORD and PRIVATE KEY (they control the coins)"):
        say("  Okay - not showing anything. Run this again when your screen is private.")
        return
    say("  Type the password from your paper. It stays hidden as you type.")
    pw = ask_secret("  The password: ")
    if not pw:
        say("  No password given - nothing to do.")
        return
    wif, _used, ending_lost = _unlocked(key_path, pw)
    if not wif:
        say("  Couldn't decrypt. Check the password character for character, and")
        say("  that this is the right .key file.")
        say("  Check the keyboard layout too: the password is hidden as you type,")
        say("  and this machine may not type what your keys show. Tails starts with a")
        say("  US layout unless you pick another on its welcome screen.")
        if any(export_faults(key_path)):
            say("  This .key file is damaged too, so even the right password may find")
            say("  no whole key in it. Try another copy of the file if you have one.")
        return
    _show_key_and_guide(wif, ending_lost=ending_lost)


ELECTRUM_SIGNATURE_GUIDE = "https://electrum.readthedocs.io/en/latest/gpg-check.html"
# As electrum.org and the guide above both gave it on 2027-01-01.
ELECTRUM_SIGNING_KEY = "6694 D8DE 7BE8 EE56 31BE D950 2BD5 824B 7F94 70E6"

SWEEP_DOCS = [
    ("Electrum: signing offline  ('cold storage', the way I walk you through)",
     "https://electrum.readthedocs.io/en/latest/coldstorage.html"),
    ("Electrum FAQ: a wallet from private keys, or from addresses to watch",
     "https://electrum.readthedocs.io/en/latest/faq.html"),
    ("Electrum: checking the signature on the copy you download",
     ELECTRUM_SIGNATURE_GUIDE),
    ("Electrum on Tails  (running the current version there)",
     "https://electrum.readthedocs.io/en/latest/tails.html"),
    ("Tails: the Electrum guide  (opening it; signing in an offline session)",
     "https://tails.net/doc/anonymous_internet/electrum/"),
    ("Tails: download, verify, and install to a USB stick",
     "https://tails.net/"),
]


def prep_before_offline():
    """The one online moment. Everything that needs the internet has to happen
    before you disconnect, because offline a web page won't open. So this lists
    what to get ready - crucially, opening the guide pages now - and names the
    one online step the tool itself takes (the word list, fetched already)."""
    banner("Before you go offline")
    say("  Once you disconnect, web pages won't open. So do everything that needs")
    say("  the internet NOW, while you still have it:")
    rule()
    say(paint("   • Open the guide pages below", BOLD) + " and leave them open, or save them.")
    say("     Offline, these links are dead - you'll want them when you move the coins:")
    for label, url in SWEEP_DOCS:
        say("       - " + label)
        say("         " + paint(url, CYAN))
    say(paint("   • Get Electrum onto two machines.", BOLD) + " The one that will hold the key")
    say("     signs, and is offline for as long as it does: this machine, or Tails,")
    say("     which has Electrum built in. A second one stays online. It finds your")
    say("     coins and sends the finished transaction, and never sees the key.")
    say("     Download it from electrum.org and nowhere else: fake copies have")
    say("     stolen coins. Check its signature before you open it, as the guide")
    say("     above describes. The key that signs it, ThomasV's, ends the check with")
    say("       " + paint(ELECTRUM_SIGNING_KEY, BOLD))
    say("     The Electrum inside Tails came with Tails and needs no check.")
    say("     Only one computer? Its everyday system can be the online one and Tails")
    say("     the offline one, if it can start Tails: most PCs can, a Mac with an")
    say("     Apple chip cannot. You restart between them.")
    say(paint("   • Have a USB stick ready", BOLD) + " to carry the transaction between the two,")
    say("     and make a Tails USB if you'll use one.")
    say(paint("   • Write down a receive ADDRESS you control.", BOLD) + " A hardware wallet is")
    say("     the safest place for the coins to land.")
    say(paint("   • Keep a pen and paper by you.", BOLD) + " The password is never saved. When")
    say("     it is found you write it down and I check your copy. Then I wipe")
    say("     everything here that could find it again, and the paper is the only")
    say("     copy.")
    rule()
    say("  The password list is already here, and the guessing itself needs no")
    say("  internet. Nothing secret happens until the password is found.")


def choose_sweep_location():
    """Ask, before going offline, where the sensitive part will happen: on this
    machine, or on a clean Tails machine the password is carried to. Stored, so
    the win screen knows which way to go. Returns SWEEP_HERE or SWEEP_TAILS."""
    rule()
    say(paint("  When the password turns up, you unlock the private key and sign -", BOLD))
    say(paint("  the one sensitive part. Where do you want to do that?", BOLD))
    say()
    say("   " + paint("1", BOLD) + "  Here on this machine. Simplest. You go offline now, and unlock")
    say("      and sign here. Fine if you accept that if this machine ever had")
    say("      malware, your key and password were on it.")
    say("   " + paint("2", BOLD) + "  On a clean Tails machine. Safest. You still crack here (Tails")
    say("      can't - no GPU), then carry the password on paper and your .key on a")
    say("      USB to Tails, and run " + paint("sh run.sh --reveal", CYAN) + " there.")
    say("      Tails starts on most PCs and some older Intel Macs, not on a Mac")
    say("      with an Apple chip (M1 or later).")
    say()
    say("  Either way a second device, online, looks your coins up and sends the")
    say("  finished transaction. It never sees the key.")
    say()
    choice = ask("  1 (here) or 2 (clean machine)?  [1] ").strip()
    where = SWEEP_TAILS if choice == "2" else SWEEP_HERE
    prefs = load_prefs()
    prefs["sweep_where"] = where
    save_prefs(prefs)
    return where


def win(pw):
    """The password is found. What happens next follows the choice made before
    going offline (choose_sweep_location): unlock and sign here, or carry the
    password to a clean machine. Either way the password is never casually
    printed - it only shows behind the camera gate, and only on path B, where it
    has to travel. Default to doing it here if no choice was stored."""
    banner("FOUND IT")
    say(paint("  The password is found. 🎉", BOLD, GREEN))
    say("  It stays on this computer - in memory, not saved, not sent anywhere.")
    _say_the_paper_will_be_the_only_copy()
    if load_prefs().get("sweep_where", SWEEP_HERE) == SWEEP_TAILS:
        return handoff_to_tails(pw)
    reveal_here(pw)


def reveal_here(pw):
    """Path A: unlock the key on this machine and guide the sweep. The private
    key only surfaces behind the offline re-check and the camera gate, and the
    screen is wiped after."""
    key_path = _saved_key_path()
    if not key_path:
        rule()
        path_hint()
        key_path = resolve_input(clean_path(ask("  Path to your .key file: ")))
    if not key_path or not Path(key_path).exists():
        say("  Couldn't find a .key file there. Re-run and give the path - nothing's lost.")
        return
    confirm_offline("Opening your wallet file")
    if not camera_warning("your PASSWORD and PRIVATE KEY (they control the coins)"):
        say("  Okay - not showing it. Come back from the menu when the screen's private.")
        return
    wif, used, ending_lost = _unlocked(key_path, pw)
    if not wif and any(export_faults(key_path)):
        say("  The password is right, but this .key file is damaged and no key in it")
        say("  decrypts whole. Look for another copy of the file: the same password")
        say("  opens it.")
        return
    if not wif:
        say("  Couldn't unlock the key (wrong password, or wrong .key file).")
        return
    if used != pw.encode("utf-8", "surrogateescape"):
        say(paint("  (your password had an invisible trailing character, or one "
                  "MultiBit stored specially; the key below already accounts for it)", DIM))
    _show_key_and_guide(wif, pw, ending_lost)


def handoff_to_tails(pw):
    """Path B: the reveal and signing happen on a clean machine, so the password
    has to travel there, on paper only. Show it behind the camera gate, let
    them write it, clear the screen, check the paper and offer to wipe the
    working folder, then lay out how to continue on Tails."""
    rule()
    say("  You'll sign on a clean machine, so the password travels there - on paper.")
    say("  Keep that paper apart from your .key file until you're at that machine.")
    confirm_offline("Showing your password")
    if not camera_warning("your PASSWORD (to write on paper)"):
        say("  Okay - not showing it. Come back from the menu when the screen's private.")
        return
    with _SecretOnScreen():
        _print_password(pw)
        pause("  Written down, character for character? Press Enter to clear the screen. ")
    wiped = _offer_wipe_now_it_is_found(
        _check_the_paper(pw), paint("  One thing is left on this machine: my working folder.", BOLD))
    rule()
    say(paint("  Now continue on your clean machine:", BOLD))
    say("   1. Put your .key file on a USB stick.")
    say("   2. Start Tails on the other computer.")
    say("   3. Get this tool onto it. Downloading it again there is safest: a copy")
    say("      carried over from this machine is only as clean as this machine.")
    say("      It is published at one address, and a copy from anywhere else is not")
    say("      this tool:")
    say("        " + paint(REPO_URL, CYAN))
    say("      Then take Tails offline, copy your .key across, and run:")
    say("        " + paint("sh run.sh --reveal", CYAN))
    say("   4. Give it the .key and the password you just wrote down. It reveals")
    say("      the private key offline and guides the sweep from there.")
    if wiped:
        _say_this_machine_has_seen_the_password()
    else:
        _say_to_look_after_this_machine()
    say()
    say("  The hard part is done.")


def _say_this_machine_has_seen_the_password():
    say()
    say("  This machine has seen the password, on its screen and its keyboard.")
    say(paint("  Keep this machine offline until the sweep has confirmed,", BOLD)
        + " and keep any")
    say("  copy of your .key off it.")


def _say_to_look_after_this_machine():
    say()
    say(paint("  Until the coins have moved, look after this machine too.", BOLD))
    say("  My working folder remembers which search found the password and where,")
    say("  so anyone who gets that folder can find the password again in seconds.")
    say("  It also holds hash.txt, and hash.txt plus the password gives away most")
    say("  of your first private key. The rest can be worked out if that address")
    say("  has ever sent coins.")
    say(paint("  Keep this machine offline until the sweep has confirmed,", BOLD)
        + " and keep any")
    say("  copy of your .key off it. Then come back and wipe the folder (menu 4,")
    say("  then w).")


def _do_wipe():
    """Shred the working files and remove the working folder. Steps out of it
    first so it can be removed. After this the session has no state, so callers
    end rather than continue. Only ever touches the dedicated working folder: if
    there isn't one, or it isn't safe to shred, nothing is removed.

    A .key file in that folder is no working file, and neither is any other
    file this tool did not write. Each kind is asked about here, in a step of
    its own, so that no wipe can reach one without asking, and it stays with
    its folder unless the answer is a typed yes."""
    workdir = current_workdir()
    if workdir is None:
        say(paint("  Nothing was written to disk this run - nothing to wipe.", DIM))
        return
    kept_outside_before = load_prefs().get(HASHCAT_KEPT_FILES_OUTSIDE)
    os.chdir(LAUNCH_DIR)
    key_files = key_files_under(workdir)
    not_mine = files_the_tool_did_not_write(workdir)
    kept = (([] if _delete_the_key_files_too(key_files) else key_files)
            + ([] if _delete_what_is_not_mine_too(not_mine) else not_mine))
    only_removed = files_a_wipe_only_removes(workdir, keep=kept)
    n = wipe_workdir(workdir, keep=kept)
    if n < 0:
        say(paint(f"  Left everything in place: {workdir} isn't the working folder, "
                  "so I won't shred it.", YELLOW))
        return
    deleted = [path for path in key_files + not_mine
               if path not in kept and not os.path.lexists(path)]
    say(paint(f"  Wiped {n - len(deleted)} working file(s).", GREEN))
    _say_what_became_of_the_key_files([path for path in deleted if path in key_files],
                                      [path for path in kept if path in key_files])
    _say_what_became_of_what_is_not_mine([path for path in deleted if path in not_mine],
                                         [path for path in kept if path in not_mine])
    _say_what_was_only_removed(only_removed)
    _say_what_would_not_go(workdir, kept)
    if not in_ram_mode():
        say(paint("  On an SSD or USB stick, overwriting can't fully guarantee the old", DIM))
        say(paint("  bytes are gone (wear-levelling). For that, use amnesic Tails or", DIM))
        say(paint("  full-disk encryption.", DIM))
    if not hashcat_files_are_here():
        say(paint("  Anything hashcat kept is in its own folders, outside that one: its", DIM))
    elif kept_outside_before:
        say(paint("  What hashcat kept on earlier runs is still in its own folders: its", DIM))
    else:
        return
    say(paint("  sessions, and a record of each word list it read. docs/everyday-use.md,", DIM))
    say(paint("  under \"Wiping it all\", says where they are and how to clear them.", DIM))


KEY_FILES_NAMED = 5


def _say_which_files(key_files):
    for path in key_files[:KEY_FILES_NAMED]:
        say("       " + _printable(str(path)))
    if len(key_files) > KEY_FILES_NAMED:
        say(f"       and {len(key_files) - KEY_FILES_NAMED} more")


def _delete_the_key_files_too(key_files):
    """The wipe's own step for the .key files in the folder it is about to
    remove. Names them and says what deleting the only copy of one costs.
    True only on a typed yes, so Enter keeps them, whatever Enter did at the
    question before. With no .key file there nothing is asked."""
    if not key_files:
        return False
    one = len(key_files) == 1
    rule()
    say(paint("  ⚠  A .key file is in the folder I am about to wipe:" if one else
              f"  ⚠  {len(key_files)} .key files are in the folder I am about to wipe:",
              BOLD, RED))
    _say_which_files(key_files)
    say("  No .key file is a working file of mine, and I cannot tell a copy from")
    say("  the only one you have. Deleting the only copy of a wallet's key")
    say(paint("  loses its coins for good:", BOLD)
        + " the password opens nothing without that file.")
    return yesno("  Delete this .key file too?" if one else "  Delete these .key files too?",
                 default_yes=False)


def _say_what_became_of_the_key_files(deleted, kept):
    if len(deleted) == 1:
        say("  Deleted the .key file too, as you asked.")
    elif deleted:
        say(f"  Deleted the {len(deleted)} .key files too, as you asked.")
    if not kept:
        return
    say(paint("  Left the .key file where it was:" if len(kept) == 1 else
              f"  Left the {len(kept)} .key files where they were:", BOLD))
    _say_which_files(kept)


def _delete_what_is_not_mine_too(not_mine):
    """The wipe's own step for the files in its folder that this tool never
    wrote. True only on a typed yes. With no such file nothing is asked."""
    if not not_mine:
        return False
    one = len(not_mine) == 1
    rule()
    say(paint("  ⚠  A file in the folder I am about to wipe is not one I made:" if one else
              f"  ⚠  {len(not_mine)} files in the folder I am about to wipe are not ones I made:",
              BOLD, RED))
    _say_which_files(not_mine)
    say("  I cannot tell what is in a file of yours. A wallet, or a backup of one,")
    say("  is overwritten like anything else, and the coins of a wallet whose only")
    say(paint("  copy is deleted are lost for good.", BOLD))
    return yesno("  Delete this file too?" if one else "  Delete these files too?",
                 default_yes=False)


def _say_what_became_of_what_is_not_mine(deleted, kept):
    if len(deleted) == 1:
        say("  Deleted that file too, as you asked.")
    elif deleted:
        say(f"  Deleted those {len(deleted)} files too, as you asked.")
    if not kept:
        return
    say(paint("  Left the file where it was:" if len(kept) == 1 else
              f"  Left the {len(kept)} files where they were:", BOLD))
    _say_which_files(kept)


def _say_what_was_only_removed(only_removed):
    if not only_removed:
        return
    say(paint(f"  ⚠  {only_removed} of them had a second name (a hard link).", BOLD, YELLOW))
    say("  Overwriting such a file destroys it under the other name too, so each was")
    say("  only removed from this folder.")


def _say_what_would_not_go(workdir, kept=()):
    left = left_behind(workdir, kept)
    if not left:
        return
    say(paint(f"  ⚠  {left} more would not go. What is left is in:", BOLD, YELLOW))
    say(f"    {workdir}")
    say("  Another program may have a file open, or a folder in there is closed to")
    say("  me. Once nothing is using it, delete that folder by hand.")


def _offer_wipe(default_yes, reason):
    """Offer to shred everything the tool wrote. Returns True if it wiped (the
    caller should then end, since the working folder is gone). When the run
    wrote nothing to disk - the --reveal flow - there is nothing to wipe, so it
    doesn't ask (and never risks the folder the tool was launched from)."""
    if current_workdir() is None:
        return False
    if load_prefs().get("winner"):
        return _offer_wipe_of_the_way_back(
            reason, "  ⚠  Your password was found here. Wipe only if it is on paper, checked.")
    rule()
    say(reason)
    _say_ram_mode_clears_anyway()
    say("  This overwrites and deletes the working files - your chunks, the hash,")
    _say_where_a_wipe_stops(
        "  the logs, and any word list downloaded into this folder.",
        "  the logs, and any word list downloaded into this folder. Your .key file,",
        "  and a word list you keep elsewhere, are not touched.")
    return _wipe_if_told_to(default_yes)


def _say_where_a_wipe_stops(cut_short, *in_full):
    """End an offer's account of what a wipe takes. The lines `in_full` close
    on the promise that the .key file is not touched, which holds for one
    kept elsewhere. With a .key file in the working folder the account is
    `cut_short` before that promise and says the file gets its own question."""
    key_files = key_files_under(current_workdir())
    not_mine = files_the_tool_did_not_write(current_workdir())
    if not key_files:
        for line in in_full:
            say(line)
    else:
        say(cut_short)
        say("  A word list you keep elsewhere is not touched.")
        say(paint("  ⚠  A .key file is in this folder too. I ask about it separately."
                  if len(key_files) == 1 else
                  f"  ⚠  {len(key_files)} .key files are in this folder too. "
                  "I ask about them separately.", BOLD, YELLOW))
    if not_mine:
        say(paint("  ⚠  1 file in this folder is not one I made. I ask about it separately."
                  if len(not_mine) == 1 else
                  f"  ⚠  {len(not_mine)} files in this folder are not ones I made. "
                  "I ask about them", BOLD, YELLOW))
        if len(not_mine) > 1:
            say(paint("  separately.", BOLD, YELLOW))


def _say_ram_mode_clears_anyway():
    if in_ram_mode():
        say(paint("  (RAM mode: these files are in memory and clear on reboot anyway.)", DIM))


def _wipe_if_told_to(default_yes):
    if not yesno("  Wipe the working files now?", default_yes=default_yes):
        say(paint("  Left in place.", DIM))
        return False
    _do_wipe()
    return True


def _offer_wipe_of_the_way_back(reason, headline):
    """Offer a wipe that may destroy the only good copy of a found password.
    Enter leaves the folder, so this wipe has to be asked for."""
    rule()
    say(reason)
    _say_ram_mode_clears_anyway()
    say(paint(headline, BOLD, RED))
    say("  My working folder is the only other way back to the password. Wipe it")
    say("  with the paper wrong or lost, and the password is gone:")
    say(paint("  the search starts over from nothing.", BOLD))
    say("  Wiping deletes your chunks, the hash, the logs, and any word list")
    _say_where_a_wipe_stops(
        "  downloaded into this folder.",
        "  downloaded into this folder. Your .key file, and a word list you keep",
        "  elsewhere, are not touched.")
    return _wipe_if_told_to(default_yes=False)


def _offer_wipe_now_it_is_found(paper_checked, reason):
    """After a find, offer to wipe the working folder and say what that costs.
    With the paper checked the folder is only a way to the password for whoever
    gets it, so Enter wipes it. Returns True if it wiped."""
    if current_workdir() is None:
        return False
    if not paper_checked:
        return _offer_wipe_of_the_way_back(reason, "  ⚠  Your paper has NOT been checked.")
    rule()
    say(reason)
    _say_ram_mode_clears_anyway()
    say(paint("  ⚠  Now I wipe my working folder. Your paper becomes the ONLY copy.", BOLD, RED))
    say("  The folder can still find the password again in seconds, for you and for")
    say("  anyone who gets it. Wiping removes that: your chunks, the hash, the logs,")
    _say_where_a_wipe_stops(
        "  and any word list downloaded into this folder.",
        "  and any word list downloaded into this folder. Your .key file, and a",
        "  word list you keep elsewhere, are not touched.")
    return _wipe_if_told_to(default_yes=True)


def closing_note():
    rule()
    say(paint("  Genuinely glad this worked out. 🎉", BOLD, GREEN))
    say()
    say(paint("  Keep the old key secret even now.", BOLD))
    say("  If these coins were at the old address before 1 August 2017, the same")
    say("  key also controls the same amount of Bitcoin Cash, and of a few smaller")
    say("  coins that split off later. Anyone who gets your .key file and its")
    say("  password can still take those. Guard both as before, and don't put the")
    say("  key into any site or app that offers to claim them for you.")
    if THANKS_CONTACT:
        say()
        say("  This tool is free, and that won't change. If it helped and you'd like")
        say("  to say thank you, the author would genuinely love to hear from you:")
        say("    " + paint(THANKS_CONTACT, CYAN))


# ----------------------------------------------------------------------------
# step 4: the shape-builder and the blind ladder
# ----------------------------------------------------------------------------

def _run_plan(hashcat, plan, frags_for_bake, interruptible=False, quiet=False, on_progress=None):
    """Run one compiled plan (plain args, or a bake-into-wordlist job)."""
    if "args" in plan:
        return run_attack(hashcat, plan["args"], f"Shape: {plan['desc']}.",
                          plan["count"], confirm=False, interruptible=interruptible,
                          quiet=quiet, on_progress=on_progress)

    if "combo" in plan:        # two remembered words: prepend one to the other
        wf = plan["combo"]
        if count_lines(wf) > 100_000:
            (on_progress or say)("  That's two words from a very large list - too many")
            return None
        write_prepend_rules(wf)
        args = ["-a", "0", wf, "-r", FRAG_RULE_FILE]
        return run_attack(hashcat, args, f"Shape: {plan['desc']}.",
                          plan["count"], confirm=False, interruptible=interruptible,
                          quiet=quiet, on_progress=on_progress,
                          left_out=_guesses_a_long_chunk_takes_out(wf, wf))

    bake = plan["bake"]
    base_words = Path(frags_for_bake).read_text(encoding="utf-8").splitlines()
    lines = [(a + w if bake["where"] == "prefix" else w + a)
             for w in base_words for a in bake["affixes"]]
    out = Path("shape-baked.txt")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if plan["mode"] == "6":
        args = plan["charset"] + ["-a", "6", str(out), plan["othermask"]]
    else:
        args = plan["charset"] + ["-a", "7", plan["othermask"], str(out)]
    return run_attack(hashcat, args, f"Shape: {plan['desc']}.",
                      plan["count"], confirm=False, interruptible=interruptible,
                      quiet=quiet, on_progress=on_progress)


# ----------------------------------------------------------------------------
# main flow
# ----------------------------------------------------------------------------

def prep_heads_up():
    """A lead-time nudge before the (offline) search: the safest destination is a
    hardware wallet, and those ship in days, so it's worth ordering one now. Not
    an instruction to prep online during the search - that comes later, with the
    full plan, once the password is found."""
    rule()
    say(paint("  One thing worth lining up now: where the coins will land.", BOLD))
    say("  The safest destination is a hardware wallet, and those ship in days —")
    say("  if you'll want one, order it now (phone's fine) so it's here in time.")
    say("  You'll also need Electrum, a second device that stays online, a USB")
    say("  stick, and optionally a Tails USB.")
    say("  When the password turns up, we lay out the full plan before you touch")
    say("  anything. Nothing secret happens until then.")
    say()


def warn_if_online(why):
    """A nudge, not a wall. Used before the search, where this tool sends
    nothing, so we point out a live network and move on rather than blocking.
    It matters all the same: other software on the machine can take what the
    search finds, and the search can finish while nobody is watching."""
    if network_reachable():
        rule()
        say(paint("  Heads up - this machine is still on a network.", YELLOW))
        say("  " + why)
        say("  I send nothing while guessing. But from the moment the search finds")
        say("  the password, this machine holds what opens your wallet, so it")
        say("  should be offline by then and not only when the key is shown.")
        pause()


def go_offline_now():
    """The online→offline boundary, reached once the word list is here. Get the
    internet-only things ready, choose where the sweep happens, then go offline -
    hard on path A (the key will be unlocked here), softer on path B (the whole
    key is never assembled here, but hash.txt plus a found password is most of
    the first one, so the person is told to stay offline and nudged if not)."""
    prep_before_offline()
    where = choose_sweep_location()
    rule()
    if where == SWEEP_TAILS:
        say(paint("  You'll unlock and sign on your clean machine, so the whole key is", BOLD))
        say(paint("  never put together on this one.", BOLD))
        say("  The copy of your .key that you just gave me is still here, though, and")
        say("  that copy plus the password is the key. The search only needs hash.txt,")
        say("  which I've already made. So move the .key copy onto your USB stick now")
        say("  and off this machine.")
        say("  hash.txt stays here, and with the password it gives away most of your")
        say("  first private key. The rest can be worked out if that address has ever")
        say("  sent coins. So switch Wi-Fi off for the search, and keep this machine")
        say("  offline from then until the coins have moved.")
        pause("  Ready to start the search? Press Enter. ")
        warn_if_online("The search needs no network, so disconnecting costs you nothing.")
        return
    say(paint("  You'll unlock and sign on this machine, so it stays offline from here.", BOLD))
    say(paint("  Switch Wi-Fi off now, and unplug any network cable.", BOLD, RED))
    say("  I'll re-check you're still offline before anything secret shows.")
    pause("  Offline? Press Enter. ")
    warn_if_online("You said you're offline, but this machine still has a network connection.")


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
     ["--increment", "-a", "6", "frags.txt", "?d?d?d?d"]),
    ("a couple of digits, then your chunk",
     ["-a", "7", "?d?d", "frags.txt"]),
    ("your chunks, then one or two symbols",
     ["--increment", "-a", "6", "frags.txt", "?s?s"]),
    ("a different wordlist you downloaded (edit the name)",
     ["-a", "0", "other-list.txt", "-r", "rules/mutations.rule"]),
    ("pure brute force: 8 lowercase letters - SLOW, narrow it first",
     ["-a", "3", "?l?l?l?l?l?l?l?l"]),
]

COMMON_FLAGS = "-m 22500 hash.txt --potfile-disable --logfile-disable --status --status-timer 5"


def _by_hand_flags():
    """COMMON_FLAGS and, when hashcat keeps its own files in the working
    folder, the two folders, so a run by hand keeps them there too."""
    return " ".join([COMMON_FLAGS, *hashcat_files_flags()])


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
        "#     sh run.sh --run -- -a 6 frags.txt '?d?d?d?d'",
        "#",
        "# Files here: hash.txt (your wallet), frags.txt (your chunks, expanded),",
        "# rockyou.txt (the list, if you downloaded it).",
        "",
        'cd "$(dirname "$0")"   # run from this script\'s own folder, wherever you call it',
        "HC=hashcat",
        "",
    ]
    for comment, args in ATTACK_EXAMPLES:
        sh.append(f"# {comment}")
        sh.append(f"# $HC {_by_hand_flags()} {_fmt_args(args, quote=True)}")
        sh.append("")
    Path("my-attacks.sh").write_text("\n".join(sh) + "\n", encoding="utf-8")

    bat = [
        "@echo off",
        "rem Your personal hashcat attack kit for this wallet. Edit it freely.",
        "rem Each block is one attack; delete the 'rem' to run its command.",
        "rem Prefer it logged? Run it through:  run.bat --run -- <args>",
        "rem Files here: hash.txt, frags.txt, rockyou.txt",
        "",
        'cd /d "%~dp0"',
        "",
    ]
    for comment, args in ATTACK_EXAMPLES:
        bat.append(f"rem {comment}")
        bat.append(f"rem hashcat {_by_hand_flags()} {_fmt_args(args, quote=False)}")
        bat.append("")
    Path("my-attacks.bat").write_text("\n".join(bat) + "\n", encoding="utf-8")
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
    say("     " + paint(_launch("--run -- -a 6 frags.txt '?d?d?d?d'"), CYAN))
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
    return [a for a in argv[i + 1:]
            if a not in ("--color", "--no-color", KEEP_HASHCAT_FILES_HERE)]


def run_custom(argv):
    """`sh run.sh --run -- <hashcat args>`: run any attack with the
    safe defaults and the attempt log, no wizard."""
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    args = _hashcat_args_from_argv(argv)
    banner("Custom hashcat attack")
    if not args:
        say("  Pass the hashcat args after --, for example:")
        say("    " + paint(_launch("--run -- -a 6 frags.txt '?d?d?d?d'"), CYAN))
        say("  See \"Running hashcat by hand\" in the README for more shapes.")
        return
    refused = unsafe_hashcat_args(args)
    if refused:
        say(paint("  I won't run this: " + " ".join(refused), RED))
        say("  I only pass on the hashcat options that choose what to guess and how")
        say("  hard to drive the hardware. Anything else is refused: options that")
        say("  write the password to a file, change how hashcat prints it (so it")
        say("  would land in my log), use the network or switch the hash mode, an")
        say("  attack mode other than 0, 1, 3, 6 or 7 (mode 8 loads a plugin), and")
        say("  any option I don't know. Spell options out in full (--increment, not")
        say("  --incr). docs/hashcat-by-hand.md lists the ones I accept. Take the")
        say("  refused ones out and the password still shows here, on screen only.")
        return
    if not Path("hash.txt").is_file():
        say("  There's no hash.txt here yet. Run " + paint(_launch(), CYAN))
        say("  first to make one from your .key file, then come back to --run.")
        return
    hashcat = find_hashcat()
    _confirm_hashcat_identity(hashcat)
    refuse_a_hashcat_i_cannot_use(hashcat)
    settle_where_hashcat_keeps_its_files(hashcat)
    say("  I'll add the safe defaults (" + paint(_by_hand_flags(), DIM) + ")")
    say("  and log this to runlog.txt. Everything else is exactly what you passed.")
    pw = run_attack(hashcat, args, "Custom attack", count=None, confirm=True)
    if pw:
        win(pw)
    elif pw is not DID_NOT_FINISH:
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
        return [ln for ln in Path(frags).read_text(encoding="utf-8").splitlines() if ln]
    return []


def _affix_compile(segments, word_index, frags, wordlist, common, chunk_bases=None):
    prefix, suffix = segments[:word_index], segments[word_index + 1:]
    src = _slot_source(segments[word_index], frags, wordlist, common)
    around = _affix_chunk_words(frags, chunk_bases)
    count = write_affix_rules(prefix, suffix, around, AFFIX_RULE_FILE, WORKSHOP_RULE_CAP)
    left_out = ways_too_long_to_wrap(prefix, suffix, around)
    return {"kind": "two",
            "args": ["-a", "0", src, "-r", AFFIX_RULE_FILE],
            "size": count * count_lines(src),
            "ways": count,
            "left_out": left_out,
            "guesses_left_out": left_out * count_lines(src),
            "label": _describe_built(segments)}


def _guesses_a_long_chunk_takes_out(baked, listed):
    """How many guesses a batch goes without when the chunks in one file are
    baked into rules and put beside each line of another."""
    return count_no_rule_can_carry(baked) * count_lines(listed)


def _say_which_ways_to_wrap_are_left_out(built):
    left_out = built.get("left_out")
    if not left_out:
        return
    say(paint(f"  ⚠  {left_out:,} of the {left_out + built['ways']:,} ways to wrap the word "
              "are left out.", YELLOW))
    say(f"  Each puts more than {RULE_FUNCTIONS_MAX} characters around the word, and hashcat takes")
    say("  no more than that around one word. The other ways are searched.")


def _wraps_a_word_in_chunks(segments):
    """True for a shape that has one word from a list with chunks around it,
    and more to it than the two side by side. Its chunks are baked into rules,
    and it is the one kind of shape that a typo in the chunk widens."""
    words = [s for s in segments if s[0] in _WORD_KINDS]
    listed = [s for s in segments if s[0] in ("list", "common")]
    chunks = [s for s in segments if s[0] == "chunks"]
    side_by_side = len(words) == 2 and len(segments) == 2
    return (not side_by_side and len(listed) == 1 and bool(chunks)
            and len(words) == 1 + len(chunks))


def _where_typos_widen(nodes):
    """The shapes among `nodes` whose allowed typos would be searched. Any
    other shape runs the same batch with typos allowed as without, so queueing
    it would show typos as searched when none were."""
    return [node for node in nodes if not node[1] or _wraps_a_word_in_chunks(node[0])]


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

    # two whole words, nothing else: combine them directly (bake the smaller as
    # rules onto the larger, or the combinator when both are big)
    if len(wordslots) == 2 and len(segments) == 2:
        def part(seg):
            return list_part(_slot_source(seg, frags, wordlist, common), _slot_label(seg))
        args, size, label = compile_attempt(part(segments[0]), part(segments[1]))
        left_out = 0
        if "-r" in args:
            listed = args[2]
            sources = [_slot_source(seg, frags, wordlist, common) for seg in segments]
            baked = next((source for source in sources if source != listed), listed)
            left_out = _guesses_a_long_chunk_takes_out(baked, listed)
        return {"kind": "two", "args": args, "size": size, "label": label,
                "guesses_left_out": left_out}

    # one dictionary word wrapped by chunks (+ symbols / text): keep that word's
    # list as the source and bake the wrap into rules
    if _wraps_a_word_in_chunks(segments):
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

    def nlines(seg):
        return count_lines(_slot_source(seg, frags, wordlist, common))

    if len(wordslots) == 2 and len(segments) == 2:
        a, b = nlines(segments[0]), nlines(segments[1])
        if min(a, b) > WORKSHOP_RULE_CAP:
            return a * b, "combinator"
        baked, listed = (segments[0], b) if a <= b else (segments[1], a)
        rules = count_a_rule_can_carry(_slot_source(baked, frags, wordlist, common))
        return (rules * listed, "rules") if rules else (float("inf"), None)
    if _wraps_a_word_in_chunks(segments):
        wi = wrapped[0]
        try:
            ways = ways_to_wrap(segments[:wi], segments[wi + 1:],
                                _affix_chunk_words(frags, pool), WORKSHOP_RULE_CAP)
        except ValueError:
            return float("inf"), None
        return ways * nlines(segments[wi]), "rules"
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
    picked = _number_typed(raw)
    if picked is None or not 1 <= picked <= len(opts):
        say("  Type one of the numbers above.")
        return _ask_part(frags, wordlist, segments)
    tag = opts[picked - 1][1]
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


def _ask_ram():
    """Ask whether to keep the working files in memory instead of on disk. The
    honest trade-off: memory leaves nothing behind but clears on reboot, so a
    search can't be stopped and resumed days later; disk resumes for weeks but
    the chunks sit there until wiped."""
    rule()
    say(paint("  Where should I keep the working files?", BOLD))
    say("  As it runs, this tool writes the chunks you remember into a working")
    say("  folder, along with word lists, the hash from your .key, and logs. I can")
    say("  keep that folder in memory instead of on your disk.")
    say()
    say("  " + paint("On disk", BOLD) + " lets a long search run for weeks. Stop any time,")
    say("  reboot, come back, and it picks up where it left off. The chunks you")
    say("  typed stay on disk until you wipe them (it offers to when you're done).")
    say("  " + paint("In memory", BOLD) + " leaves nothing on disk at all. Cleaner and safer,")
    say("  but it clears on reboot, so a search can't span reboots - each start is")
    say("  fresh.")
    return yesno("  Keep the working files in memory only?", default_yes=False)


def _decide_ram():
    """Decide where the working files go. Only Linux and Tails have a RAM disk,
    so elsewhere it's always disk and nothing is asked. A search already under
    way (on disk, or in memory this same boot) is resumed as it is; only a fresh
    start asks."""
    base = ram_workdir_base()
    if base is None:
        return False
    if (LAUNCH_DIR / WORK_DIR / "hash.txt").is_file():
        return False
    if (ram_workdir(base) / "hash.txt").is_file():
        return True
    return _ask_ram()


def _ask_nonlatin():
    """The start question: did the password have non-Latin or accented characters?
    MultiBit mangled those when it stored them, so they need a different pass.
    Stores the answer so the home screen and first run can offer that pass."""
    rule()
    say(paint("  Did your password have any non-Latin or accented characters?", BOLD))
    say("  For example Japanese, Arabic, Cyrillic or Greek letters, emoji, or Latin")
    say("  letters with accents like é, ñ, ü. Plain a-z, A-Z, 0-9 and symbols: no.")
    yes = yesno("  Any such characters (or not sure)?", default_yes=False)
    prefs = load_prefs()
    prefs["nonlatin"] = yes
    save_prefs(prefs)
    if yes:
        say(paint("  Noted. MultiBit had a bug that stored those wrong, so I'll also try", DIM))
        say(paint("  a pass that matches how it actually saved them.", DIM))
    return yes


def _multibit_hit(candidates, found_pw, suffix_len):
    """A non-Latin batch cracked. hashcat reports the matching BYTES (the buggy
    low-byte form MultiBit stored), which aren't readable, so rather than show
    those we find which remembered candidate - plus any trailing digits/symbols
    hashcat added - reproduces them exactly, and return its real, readable text.
    If nothing reproduces it, the bytes hashcat matched are handed on as they
    came: they open the wallet, and text made out of them might not.

    found_pw is hashcat's plain as text carrying the exact bytes through a
    surrogateescape round-trip; we compare in the byte domain, where the match
    is exact."""
    found = found_pw.encode("utf-8", "surrogateescape")
    for length in range(suffix_len or 0, -1, -1):
        suffix = found[len(found) - length:]
        for cand in candidates:
            if multibit_truncate(cand) + suffix == found:
                return cand + suffix.decode("latin-1")
    return found_pw


def multibit_nonlatin_fix(hashcat, wordlist):
    """The MultiBit non-Latin pass: re-encode the remembered text the buggy way
    MultiBit stored it, then test those exact bytes. Returns the cracked password
    (as readable text) or None."""
    banner("MultiBit non-Latin password fix")
    say(text("nonlatin"))
    bases = [b for b in _load_bases() if has_non_ascii(b)]
    if not bases:
        rule()
        say("  Type the part(s) of your password that had the non-Latin or accented")
        say("  characters, exactly as they looked - one per line, Enter to finish.")
        typed = []
        while True:
            line = ask(f"  part #{len(typed) + 1} (or Enter to finish): ")
            if not line:
                break
            typed.append(line)
        bases = [b for b in typed if has_non_ascii(b)]
        dropped = len(typed) - len(bases)
        if dropped:
            say(paint(f"  (ignored {dropped} with only plain characters - the bug "
                      f"doesn't change those)", DIM))
        if not bases:
            rule()
            say(paint("  Nothing with non-Latin characters to try.", YELLOW))
            return None

    candidates = expand_fragments(bases, _load_endings(wordlist))
    written = write_truncated_wordlist(candidates, MULTIBIT_WORDLIST)
    rule()
    if not written:
        say(paint("  Couldn't build any candidates from that.", YELLOW))
        return None
    say(paint(f"  Re-encoded {written} candidate(s) the way MultiBit stored them.", BOLD))
    say("  These are the parts you remember, plus common endings, in MultiBit's")
    say("  mangled form. Now testing them against your wallet.")

    attacks = [
        (["-a", "0", MULTIBIT_WORDLIST], None,
         "your remembered text, MultiBit-encoded"),
        (["--increment", "-a", "6", MULTIBIT_WORDLIST, "?d?d?d?d"], 4,
         "then up to 4 digits (a year or PIN)"),
        (["--increment", "-a", "6", MULTIBIT_WORDLIST, "?s?s"], 2,
         "then one or two symbols"),
    ]
    stopped = 0
    for args, suffix_len, title in attacks:
        pw = run_attack(hashcat, args, title, confirm=True)
        if pw:
            return _multibit_hit(candidates, pw, suffix_len)
        if pw is DID_NOT_FINISH:
            stopped += 1
    rule()
    if stopped:
        _say_how_many_batches_hashcat_stopped(stopped)
        say("  Run this pass again once that is sorted.")
        return None
    say("  No match from the non-Latin pass. If you remember more, add it")
    say("  (edit setup, then chunks) and run this again.")
    return None


# ----------------------------------------------------------------------------
# a password typed with the computer set to another keyboard layout
# ----------------------------------------------------------------------------

_SYSTEMS_BY_NUMBER = {"1": "windows", "2": "mac", "3": "linux"}

# Past this many word-and-mix-up pairs the common words are not retyped: the
# list of them would run to millions of lines before hashcat saw any.
LAYOUT_WORDS_CAP = 1_000_000


# The number-row batch tries fewer keys where this many guesses would be passed:
# with hundreds of mix-ups the keys of the number row type most of a byte.
LAYOUT_MASK_CAP = 1_000_000_000_000

MOST_LAYOUTS_LISTED = 30


def _keyboards():
    """The keyboards picked for the keyboard pass, or None when none were.
    The prefs file is read back from the working folder, which may have
    arrived from somewhere else, so anything but what _choose_keyboards
    writes reads as none picked."""
    picked = load_prefs().get("keyboards")
    if not isinstance(picked, dict):
        return None
    system, layouts, left_out = (picked.get(key) for key in ("system", "layouts", "left_out"))
    sound = ((system is None or system in keyboard_layouts.SYSTEMS)
             and isinstance(layouts, list) and all(map(keyboard_layouts.is_layout, layouts))
             and isinstance(picked.get("every"), bool)
             and isinstance(left_out, list)
             and all(isinstance(pair, list) and len(pair) == 2
                     and all(map(keyboard_layouts.is_layout, pair)) for pair in left_out))
    return picked if sound else None


def _mixups_picked(keyboards):
    system = keyboards["system"]
    if keyboards["every"]:
        return keyboard_layouts.every_mixup(system)
    left_out = {frozenset(pair) for pair in keyboards["left_out"]}
    return [mixup for mixup in keyboard_layouts.mixups(keyboards["layouts"], system)
            if frozenset(mixup) not in left_out]


def _say_the_places():
    places = keyboard_layouts.PLACES
    half = (len(places) + 1) // 2
    for row in range(half):
        line = ""
        for at in (row, row + half):
            if at < len(places):
                line += f"  {at + 1:>2}  {places[at]['name']:<28}"
        say(line.rstrip())


def _ask_the_system():
    rule()
    say(paint("  Which system was MultiBit running on when you set the password?", BOLD))
    say("  It decides which keyboard settings the computer could have had, and what")
    say("  some keys do.")
    say("     " + paint("1", BOLD, CYAN) + "  Windows     " + paint("2", BOLD, CYAN)
        + "  Mac     " + paint("3", BOLD, CYAN) + "  Linux     Enter  not sure")
    return _SYSTEMS_BY_NUMBER.get(ask("  number: ").strip())


def _layouts_picked_from(found, asked):
    """The layouts picked by number from the several a name fits."""
    say(f"  {len(found)} layouts are called {asked}:")
    for number, (name, ident) in enumerate(found[:MOST_LAYOUTS_LISTED], 1):
        shown_as = keyboard_layouts.layout_name(ident)
        say("  " + paint(f"{number:>2}", BOLD, CYAN) + f"  {name}"
            + ("" if shown_as == name else paint(f"   (the same keys as {shown_as})", DIM)))
    listed = min(len(found), MOST_LAYOUTS_LISTED)
    if len(found) > listed:
        say(paint(f"  ... and {len(found) - listed} more. Add a word to narrow it, such as "
                  f"the country or the variant.", DIM))
    while True:
        raw = ask("  which of these (numbers, or Enter for none): ")
        numbers = [_number_typed(part) for part in raw.replace(",", " ").split()]
        if all(number is not None and 1 <= number <= listed for number in numbers):
            return [found[number - 1][1] for number in numbers]
        say(f"  Type numbers from 1 to {listed}, or just Enter.")


def _layouts_named(answer):
    """(layouts, what named none) for an answer to the places question. Each
    part between commas is a place on the short list, by number or name, or
    else the name of any layout there is."""
    layouts, unknown = [], []
    for part in answer.replace(";", ",").split(","):
        part = " ".join(part.split())
        if not part:
            continue
        places, not_places = keyboard_layouts.places_named(part)
        if places and not not_places:
            layouts += keyboard_layouts.layouts_of(places)
            continue
        found = keyboard_layouts.layouts_called(part)
        if len(found) > 1:
            layouts += _layouts_picked_from(found, part)
        elif found:
            layouts.append(found[0][1])
        else:
            unknown.append(part)
    return layouts, unknown


def _names_of(layouts):
    names = [keyboard_layouts.layout_name(ident) for ident in layouts]
    return ", ".join(names[:-1]) + (" and " if names[:-1] else "") + names[-1]


def _layouts_to_start_from():
    """The layouts guessed from this computer's settings and from the letters
    in the chunks, where the person takes them, or none."""
    here = [ident for ident in keyboards_of_this_computer() if keyboard_layouts.is_layout(ident)]
    typed = keyboard_layouts.layouts_typing(_load_bases())
    if not here and not typed:
        return []
    if here:
        say(f"  This computer is set to {_names_of(here)}.")
    if typed:
        say(f"  Your chunks have letters that these keyboards have keys for: "
            f"{_names_of(typed)}.")
    say("  That is only a place to start: the wallet may have been made on another computer.")
    return list(dict.fromkeys(here + typed)) if yesno("  Start from those?") else []


def _say_what_named_nothing(unknown):
    for word in unknown:
        near = keyboard_layouts.names_like(word)
        say(f"  I don't know {word}."
            + (f" Did you mean {' or '.join(near)}?" if near else ""))
    say("  Pick from the list, or name a country, a language or a layout.")


def _ask_the_places():
    """The layouts picked, or None for the commonest ones, each against
    every other."""
    rule()
    say(paint("  Which countries or languages could the keyboards have been from?", BOLD))
    say("  Count each one that might be involved: the keyboard you set the password")
    say("  on, the one you have typed it on since, and what either computer was set")
    say("  up for. A laptop bought abroad counts, and so does a language you switch to.")
    say("  So does the layout a computer had before anyone set it up: a new install,")
    say("  a second account and a remote desktop often start on another one.")
    say()
    _say_the_places()
    say()
    say("  Not on the list? Type its country, its language or the layout's name,")
    say(f"  or the start of one: I know {keyboard_layouts.layout_count()} layouts.")
    layouts = _layouts_to_start_from()
    while True:
        if len(layouts) == 1:
            say(f"  A mix-up takes two keyboards, and that is one: "
                f"{keyboard_layouts.layout_name(layouts[0])}.")
            say("  Name the other too: the layout the computer may have been set to, or")
            say("  the one whose keys you pressed.")
        raw = ask("  the other one, or Enter to start again: " if len(layouts) == 1 else
                  "  others to add, with commas (Enter for just those): " if layouts else
                  f"  numbers or names, with commas (Enter for the "
                  f"{len(keyboard_layouts.LAYOUTS)} commonest layouts): ")
        if not raw and len(layouts) != 1:
            return layouts or None
        named, unknown = _layouts_named(raw)
        if unknown:
            _say_what_named_nothing(unknown)
        elif not raw:
            layouts = []
        elif not named:
            say("  Nothing picked.")
        else:
            layouts = list(dict.fromkeys(layouts + named))
            if len(layouts) > 1:
                return layouts


def _the_way_round_to_show(pair, system):
    one, other = pair
    return pair if keyboard_layouts.runs_on(other, system) else (other, one)


def _say_the_pairs(pairs, system):
    for number, pair in enumerate(pairs, 1):
        say("  " + paint(f"{number:>2}", BOLD, CYAN) + "  "
            + " and ".join(keyboard_layouts.layout_name(ident) for ident in pair))
        example = keyboard_layouts.example_of(_the_way_round_to_show(pair, system), system)
        if example:
            say(paint(f"        the keys for {example[0]} type {example[1]}", DIM))


def _ask_which_to_leave_out(pairs, system):
    rule()
    say(paint("  From that, these are the pairs of keyboards I'd try:", BOLD))
    say("  Each both ways round: the keys of one pressed with the computer set to")
    say("  the other.")
    if any("us-intl" in pair for pair in pairs):
        say("  US International is US English where the keys ' \" ` ~ ^ wait for the next key")
        say("  and put an accent on it.")
    say()
    _say_the_pairs(pairs, system)
    say()
    say(f"  If none of these is it, I'll offer to try them against all "
        f"{keyboard_layouts.layout_count()} layouts I know.")
    while True:
        raw = ask("  Enter to try all of these, or the numbers of any to leave out: ")
        numbers = [_number_typed(part) for part in raw.replace(",", " ").split()]
        if all(number is not None and 1 <= number <= len(pairs) for number in numbers):
            return [list(pairs[number - 1]) for number in sorted(set(numbers))]
        say(f"  Type numbers from 1 to {len(pairs)}, or just Enter.")


def _choose_keyboards():
    """Ask the system and the places, propose the mix-ups between them, and
    store what is picked. Returns it."""
    system = _ask_the_system()
    layouts = _ask_the_places()
    keyboards = {"system": system, "layouts": layouts or [], "every": layouts is None,
                 "left_out": []}
    if layouts is None:
        rule()
        say(f"  The {len(keyboard_layouts.LAYOUTS)} commonest layouts, then, each against "
            f"every other: {len(_mixups_picked(keyboards))} mix-ups.")
    else:
        keyboards["left_out"] = _ask_which_to_leave_out(
            keyboard_layouts.pairs(layouts, system), system)
    prefs = load_prefs()
    prefs["keyboards"] = keyboards
    save_prefs(prefs)
    return keyboards


def _ask_keyboards():
    """The start question: could the computer have been set to another
    keyboard layout than the keys that were pressed? A yes goes on to which
    ones, and stores them so the first run and the home screen can make the
    keyboard pass. A no forgets any picked before."""
    rule()
    say(paint("  Could the computer have been set to another keyboard than the one you", BOLD))
    say(paint("  typed on?", BOLD))
    say("  A computer reads key presses by its keyboard setting, whatever is printed")
    say("  on the keys. A laptop bought abroad, a setting that went back to US")
    say("  English, a Mac keyboard on a PC: each stores a different password from")
    say("  the one you remember. Some settings also join a quote and a letter into")
    say("  one accented letter. That is the usual setting in the Netherlands and")
    say("  Brazil.")
    if yesno("  Could that have happened (or not sure)?", default_yes=False):
        return _choose_keyboards()
    prefs = load_prefs()
    if prefs.pop("keyboards", None) is not None:
        save_prefs(prefs)
    return None


def _keyboards_for_the_pass(choose):
    keyboards = _keyboards()
    if not keyboards:
        return _choose_keyboards()
    if not choose:
        return keyboards
    rule()
    names = (f"the {len(keyboard_layouts.LAYOUTS)} commonest layouts" if keyboards["every"] else
             ", ".join(keyboard_layouts.layout_name(ident) for ident in keyboards["layouts"]))
    say("  The keyboards picked so far: " + paint(names, BOLD))
    return keyboards if yesno("  Use these?") else _choose_keyboards()


def _chunks_for_the_pass(wordlist):
    """Every form of the chunks to retype: the ones set up, or parts typed
    now when there are none."""
    bases = _load_bases()
    if not bases:
        rule()
        say("  Type the part(s) of your password you remember, as you would type them")
        say("  on your own keyboard - one per line, Enter to finish.")
        while True:
            line = ask(f"  part #{len(bases) + 1} (or Enter to finish): ")
            if not line:
                break
            bases.append(line)
    return expand_fragments(bases, _load_endings(wordlist))


def _common_words():
    path = _common_words_path()
    return [word for word in _lines_of(path) if word] if path else []


def _growing(keys, most):
    return sum(keys ** length for length in range(1, most + 1))


def _layout_batches(chunks, mixups, system):
    """Write the lists for these mix-ups and return the batches that search
    them, each as (hashcat arguments, title, how many guesses). Empty when no
    mix-up changes any chunk."""
    n_chunks = write_retyped_list(chunks, mixups, system, LAYOUT_CHUNKS, LAYOUT_CHUNKS_TYPED)
    if not n_chunks:
        return []
    digits = keys_as_stored_hex(number_row_keys(mixups, system))
    symbols = keys_as_stored_hex(symbol_keys(mixups, system))
    most = max([1] + [keys for keys in (2, 3, 4)
                      if n_chunks * _growing(len(digits) // 2, keys) <= LAYOUT_MASK_CAP])
    batches = [
        (["-a", "0", LAYOUT_CHUNKS],
         "a chunk you remember, as the other keyboard setting typed it.", n_chunks),
        (["-1", digits, "--hex-charset", "--increment", "-a", "6", LAYOUT_CHUNKS, "?1" * most],
         f"that, then up to {most} keys of the number row (a year or PIN).",
         n_chunks * _growing(len(digits) // 2, most)),
        (["-1", symbols, "--hex-charset", "--increment", "-a", "6", LAYOUT_CHUNKS, "?1?1"],
         "that, then one or two symbol keys.",
         n_chunks * _growing(len(symbols) // 2, 2)),
        (["-a", "1", LAYOUT_CHUNKS, LAYOUT_CHUNKS],
         "one chunk then another, both as the other setting typed them.",
         n_chunks * n_chunks),
    ]
    words = _common_words()
    if len(words) * len(mixups) > LAYOUT_WORDS_CAP:
        say(paint("  With this many mix-ups the common words are left out: retyping", DIM))
        say(paint("  each for every mix-up would make millions of lines. They are tried", DIM))
        say(paint("  when fewer keyboards are picked.", DIM))
        return batches
    n_words = write_retyped_list(words, mixups, system, LAYOUT_WORDS) if words else 0
    if n_words:
        batches += [
            (["-a", "1", LAYOUT_CHUNKS, LAYOUT_WORDS],
             "a chunk, then a common word, both as the other setting typed them.",
             n_chunks * n_words),
            (["-a", "1", LAYOUT_WORDS, LAYOUT_CHUNKS],
             "a common word, then a chunk, both as the other setting typed them.",
             n_words * n_chunks),
        ]
    return batches


def _run_the_mixups(hashcat, chunks, mixups, system):
    """(password or None, how many batches hashcat stopped in, whether any
    batch ran) for one round of the keyboard pass."""
    rule()
    say(f"  Retyping your chunks for {len(mixups)} mix-ups...")
    batches = _layout_batches(chunks, mixups, system)
    if not batches:
        say("  None of those mix-ups changes your chunks: they are made of keys that")
        say("  sit in the same place on each of those keyboards.")
        return None, 0, False
    say(paint(f"  {batches[0][2]} form(s) of your chunks to try.", BOLD))
    stopped = 0
    for args, title, count in batches:
        pw = run_attack(hashcat, args, title, count, confirm=True)
        if pw is DID_NOT_FINISH:
            stopped += 1
        elif pw:
            return pw, stopped, True
    return None, stopped, True


def keyboard_layout_pass(hashcat, wordlist, choose=True):
    """The keyboard pass: try the remembered chunks as they come out when the
    computer was set to another keyboard layout than the keys pressed.
    Returns the cracked password, as the bytes hashcat matched, or None.
    choose=False takes the keyboards already picked without asking again."""
    banner("Keyboard layout mix-ups")
    say(text("keyboard"))
    keyboards = _keyboards_for_the_pass(choose)
    system = keyboards["system"]
    chunks = _chunks_for_the_pass(wordlist)
    if not chunks:
        rule()
        say(paint("  Nothing to retype. Give me a chunk you remember and run this again.",
                  YELLOW))
        return None
    mixups = _mixups_picked(keyboards)
    pw, stopped, ran = _run_the_mixups(hashcat, chunks, mixups, system)
    if pw:
        return pw
    if not stopped and not keyboards["every"]:
        rule()
        if ran:
            say("  No match from those mix-ups.")
        if yesno(f"  Try the keyboards you picked against each of the "
                 f"{keyboard_layouts.layout_count()} layouts I know?"):
            wider = keyboard_layouts.against_every(keyboards["layouts"], system)
            pw, stopped, ran = _run_the_mixups(hashcat, chunks, wider, system)
            if pw:
                return pw
    rule()
    if stopped:
        _say_how_many_batches_hashcat_stopped(stopped)
        say("  Run this pass again once that is sorted.")
        return None
    say("  No match from the keyboard pass. It retypes the chunks you gave and the")
    say("  common words, so a part of the password you have not given as a chunk is")
    say("  not retyped. If you remember more, add it (edit setup, then chunks) and")
    say("  run this again.")
    return None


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
        _say_which_ways_to_wrap_are_left_out(built)
        _say_estimate(built["size"])
        if not yesno("  Run it?", default_yes=True):
            if yesno("  Build a different shape?", default_yes=True):
                continue
            return None
        pw = _run_built(hashcat, built, _describe_built(segments))
        if pw:
            return pw
        outcome = "That shape was not searched." if pw is DID_NOT_FINISH else "No match."
        if yesno(f"  {outcome} Build another shape?", default_yes=True):
            continue
        return None


def _run_built(hashcat, built, label, interruptible=False, quiet=False, on_progress=None):
    """Run a compiled plan of any kind and return what run_attack would: the
    cracked password, None, or DID_NOT_FINISH if any part of it stopped."""
    if built["kind"] == "two":
        return run_attack(hashcat, built["args"], label, built["size"],
                          confirm=False, interruptible=interruptible,
                          quiet=quiet, on_progress=on_progress,
                          left_out=built.get("guesses_left_out", 0))
    all_searched = True
    for plan in built["plans"]:
        pw = _run_plan(hashcat, plan, built["source"], interruptible=interruptible,
                       quiet=quiet, on_progress=on_progress)
        if pw:
            return pw
        all_searched = all_searched and pw is not DID_NOT_FINISH
    return None if all_searched else DID_NOT_FINISH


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
    for below, unit, length in ((60, "s", 1), (3600, "m", 60), (86400, "h", 3600),
                                (60 * 86400, "d", 86400)):
        if s < below:
            return f"{s // length}{unit}"
    return f"{s // 2_592_000}mo"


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


_NUM_HEAD = "Number of passwords"
_NUM_W = len(_NUM_HEAD)                         # the size column, headed by its own label
_GUTTER_W = 4 + 2 + _NUM_W + 2                  # eta + number columns
_PATTERN_MIN_W = 46
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _vlen(s):
    return len(_ANSI.sub("", s))


def _printable(text):
    """Strip control characters from text taken from a word list before it is
    printed. A third-party list could carry terminal escape sequences, which the
    terminal would act on if shown raw; a replacement dot is shown instead."""
    return "".join(ch if ch == "\t" or (ch.isprintable() and ch != "\x7f") else "\ufffd"
                   for ch in text)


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
                out.append(_printable(word))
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


def _examples(node, frags, wordlist, n):
    """Up to n distinct coloured example candidates for a shape, stable per
    shape (seeded from it), so you can see what it actually throws at the hash."""
    rng = random.Random(repr(node))
    seen, out = set(), []
    for _ in range(n * 6):
        parts = _example_parts(node, frags, wordlist, rng)
        text = "".join(t for t, _c in parts)
        if text in seen:
            continue
        seen.add(text)
        out.append("".join(paint(t, c) for t, c in parts))
        if len(out) >= n:
            break
    return out


def _render_tree(snapshot, frags, wordlist, current=None, next_peek=2, examples=2):
    """The search as a coloured tree: a left gutter of ETA and the number of
    passwords, then the lineage and the pattern, then a trailing EXAMPLES column
    of `examples` believable candidates for that pattern. Shows every pattern
    that has run and, under each, the cheapest `next_peek` queued ones - the rest
    collapse into a '...N more queued' line, so a long run stays readable.
    current is the node running now."""
    by_node = {e["node"]: e for e in snapshot}
    children = {}
    roots = []
    for e in snapshot:
        (roots if e["parent"] is None else children.setdefault(e["parent"], [])).append(e["node"])
    order = lambda node: by_node[node]["seconds"]
    status_of = lambda node: "running" if node == current else by_node[node]["status"]
    rows = []

    def emit(node, prefix, is_last, is_root):
        e = by_node[node]
        status = status_of(node)
        size, _cls = _node_cost(node, frags, wordlist)
        glyph, gcolour = _GLYPH[status]
        connector = "" if is_root else ("└─ " if is_last else "├─ ")
        gutter = f"{_short_eta(e['seconds']):>4}  {_size_words(size):>{_NUM_W}}  "
        tree = (paint(prefix + connector, DIM) + paint(glyph, gcolour)
                + " " + _paint_shape(node[0], node[1]))
        rows.append((gutter, tree, _examples(node, frags, wordlist, examples) if examples else []))
        kids = sorted(children.get(node, []), key=order)
        covered = [k for k in kids if status_of(k) != "pending"]
        queued = [k for k in kids if status_of(k) == "pending"]
        shown = sorted(covered + queued[:next_peek], key=order)
        hidden = len(queued) - min(len(queued), next_peek)
        spine = prefix + ("" if is_root else ("   " if is_last else "│  "))
        for i, ch in enumerate(shown):
            emit(ch, spine, i == len(shown) - 1 and not hidden, False)
        if hidden:
            rows.append((" " * _GUTTER_W,
                         paint(spine + "└─ " + f"...{hidden} more queued", DIM), []))

    roots = sorted(roots, key=order)
    for i, r in enumerate(roots):
        emit(r, "", i == len(roots) - 1, True)
    width = max([_PATTERN_MIN_W] + [_vlen(tree) + 2 for _, tree, shown in rows if shown])
    heading = f"{'ETA':>4}  {_NUM_HEAD:>{_NUM_W}}  {'PATTERN':<{width}}EXAMPLES"
    return "\n".join([paint(heading, BOLD)] + [
        gutter + tree + (" " * (width - _vlen(tree)) if shown else "")
        + paint("   ", DIM).join(shown)
        for gutter, tree, shown in rows])


# A chunk alone and with a short ending: what the first batches search, as
# shapes. They compile to those same batches, so in a folder where the first
# run got through them they are skipped as already searched.
_QUICK_CHUNK_SHAPES = (
    ((("chunks",),), 0),
    ((("chunks",), ("set", "d", 1, 4)), 0),
    ((("chunks",), ("set", "s", 1, 2)), 0),
)


def _have_chunks(frags):
    return bool(frags and Path(frags).is_file() and _load_bases())


def _seeds_with_a_word(frags, wordlist):
    """The chunk next to a word, and the chunk wrapped around a word with a
    symbol or two."""
    seeds = []
    if _have_chunks(frags) and _common_words_path():
        seeds.append(((("chunks",), ("common",)), 0))
    if _have_chunks(frags) and wordlist:
        seeds.append(((("chunks",), ("list",)), 0))
        seeds.append(((("chunks",), ("set", "s", 1, 2), ("list",)), 0))
    return seeds


def _seed_shapes(frags, wordlist):
    """The shapes the unattended search starts from, built from what's
    available: the quick chunk shapes, then the ones with a word in them. The
    frontier widens and deepens these from there."""
    seeds = list(_QUICK_CHUNK_SHAPES) if _have_chunks(frags) else []
    seeds += _seeds_with_a_word(frags, wordlist)
    if not seeds and wordlist:
        seeds.append(((("list",),), 0))
    return seeds


def _beyond(seeds, nodes):
    """The shapes among `nodes` that are no part of one of `seeds`."""
    return [node for node in nodes if not any(shape_within(node, seed) for seed in seeds)]


def _steps_out(node, seeds, frontier, wordlist):
    """The shapes one step out from `node` that are worth a place in the
    queue: each has what it reads, searches its typos if it allows any, and is
    no part of a seed the search is set to run. Those seeds run before
    anything reached from them, so a shape wholly within one has been searched
    by the time it would come up. A seed parked as too long covers nothing."""
    run_first = [seed for seed in seeds if frontier.set_to_run(seed)]
    return _beyond(run_first, _where_typos_widen(_runnable(shape_neighbours(node), wordlist)))


def _seed_probe_args(frags, wordlist):
    """One representative batch per attack class to measure this machine's real
    rate before any long run: the rules/combinator batches the seeds actually
    compile to, plus a mask and a bare wordlist (the other axes the search
    expands into). Combinator and hybrid, which the tool mostly avoids on Apple
    Silicon, are left to be learned from the first live run of each."""
    out = {}
    for node in _seeds_with_a_word(frags, wordlist):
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
    _put_on_record_where_hashcat_keeps_its_files()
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


def _draw_coverage(snapshot, frags, wordlist, current=None, resumable=True):
    """Clear the screen and redraw the search as the coverage tree, with counts
    above it and the running shape marked. The live progress for that shape
    prints on the line just below, updated in place (see _show_progress)."""
    clear_screen()
    tally = {"done": 0, "pending": 0, "parked": 0}
    for e in snapshot:
        tally[e["status"]] += 1
    pause_hint = ("   Ctrl-C to pause." if resumable
                  else "   Ctrl-C to pause; the batch running then starts over.")
    say(paint("  Searching on its own.", BOLD) + paint(pause_hint, DIM))
    say(paint(f"  {tally['done']} done · {tally['pending']} queued · "
              f"{tally['parked']} parked", DIM))
    say()
    say(_render_tree(snapshot, frags, wordlist, current=current))
    say()


def _search_paused(hashcat, frontier, frags, wordlist, current=None, out_of_quick=False):
    """Paused by Ctrl-C, or out of quick shapes. Show the coverage and let them
    keep searching, start a parked long-shot, or quit. Details for every attempt
    live in the logs. Returns (action, password): action is 'resume', 'quit',
    'found', or 'stopped' when hashcat gave up on a long-shot started here."""
    resumable = can_resume(hashcat)
    while True:
        _draw_coverage(frontier.snapshot(), frags, wordlist, current=current, resumable=resumable)
        current = None
        parked = frontier.parked()
        say(paint("  Every quick shape has been tried." if out_of_quick else "  Paused.", BOLD))
        if not (out_of_quick or resumable):
            _say_no_resume_note(paint_as=(DIM,))
        say(paint(f"  The exact command for every attempt is in runlog.txt and "
                  f"{DETAIL_LOG}.", DIM))
        say()
        if parked:
            say(paint("  Parked long-shots (slow) you can start:", BOLD))
            for i, (_k, node, secs) in enumerate(parked, 1):
                say(f"    {paint(f'{i:>2}', BOLD, CYAN)}  {human_duration(secs):<17} "
                    + _paint_shape(node[0], node[1]))
            say()
        if not out_of_quick:
            say("    Enter   keep searching the quick shapes")
        if parked:
            say("    number  start that parked long-shot (can run a long time)")
        say("    q       stop and go back to the menu")
        raw = ask("  > ").strip().lower()
        if raw == "q" or (raw == "" and out_of_quick):
            return ("quit", None)
        if raw == "":
            return ("resume", None)
        picked = _number_typed(raw)
        if picked is not None and 1 <= picked <= len(parked):
            key, node, _secs = parked[picked - 1]
            frontier.unpark(key)
            try:
                built = _node_plan(node, frags, wordlist)
            except ValueError as why_not:
                frontier.set_aside(node)
                rule()
                say(paint("  I can't build that one: " + str(why_not), YELLOW))
                say("  It is not counted as searched.")
                pause("  Press Enter. ")
                continue
            _draw_coverage(frontier.snapshot(), frags, wordlist, current=node, resumable=resumable)
            try:
                pw = _run_built(hashcat, built, _describe_built(list(node[0])),
                                interruptible=True, quiet=True, on_progress=_show_progress)
            except KeyboardInterrupt:
                current = node
                continue
            if pw is DID_NOT_FINISH:
                _say_hashcat_stopped(
                    frontier, frags, wordlist, resumable,
                    "  Run me again once that is sorted. The long-shot will be parked",
                    "  again, for you to start by its number.")
                return ("stopped", None)
            frontier.ran(node)
            if pw:
                return ("found", pw)
            return ("resume", None)
        # unrecognised: redraw and ask again


def _runnable(nodes, wordlist):
    """The shapes among `nodes` that have what they read: one that takes words
    from the list is left out when there is no list."""
    return [node for node in nodes if wordlist or ("list",) not in node[0]]


def _say_hashcat_stopped(frontier, frags, wordlist, resumable, *what_to_do):
    _draw_coverage(frontier.snapshot(), frags, wordlist, resumable=resumable)
    say(paint("  hashcat stopped before that shape was searched, so I have "
              "stopped too.", YELLOW))
    say(f"  It is not counted as searched. {DETAIL_LOG} has what hashcat said.")
    for line in what_to_do:
        say(line)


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
    rates = measured_rates(load_prefs())
    rates = _calibrate(hashcat, frags, wordlist, rates)
    frontier = Frontier(seeds, lambda node: _steps_out(node, seeds, frontier, wordlist),
                        lambda node: _node_seconds(node, frags, wordlist, rates),
                        ceiling=ceiling)
    resumable = can_resume(hashcat)
    started = datetime.datetime.now()
    ran = 0
    while ran < max_shapes:
        if budget_seconds and (datetime.datetime.now() - started).total_seconds() > budget_seconds:
            _draw_coverage(frontier.snapshot(), frags, wordlist, resumable=resumable)
            say(paint("  Reached the time budget. Run me again to carry on.", BOLD))
            return None
        node = frontier.next()
        if node is None:
            action, pw = _search_paused(hashcat, frontier, frags, wordlist, out_of_quick=True)
            if action == "found":
                return pw
            if action == "resume":
                continue
            return None
        try:
            built = _node_plan(node, frags, wordlist)
        except ValueError:
            frontier.set_aside(node)
            continue
        _draw_coverage(frontier.snapshot(), frags, wordlist, current=node, resumable=resumable)
        try:
            pw = _run_built(hashcat, built, _describe_built(list(node[0])),
                            interruptible=True, quiet=True, on_progress=_show_progress)
        except KeyboardInterrupt:
            action, pw = _search_paused(hashcat, frontier, frags, wordlist, current=node)
            if action == "found":
                return pw
            if action in ("quit", "stopped"):
                return None
            # resume: run the interrupted shape again (hashcat picks up from its
            # restore file where it can). Don't mark it done - it never finished, so
            # its neighbours shouldn't be queued as if it had been fully searched.
            frontier.requeue(node)
            continue
        if pw is DID_NOT_FINISH:
            frontier.requeue(node)
            _say_hashcat_stopped(
                frontier, frags, wordlist, resumable,
                "  Run me again once that is sorted and I carry on from this shape.")
            return None
        ran += 1
        if pw:
            return pw
        rates.update(measured_rates(load_prefs()))   # fold in what the run just measured
        frontier.ran(node)
    # hit the per-run shape cap: say so rather than returning as if exhausted
    _draw_coverage(frontier.snapshot(), frags, wordlist, resumable=resumable)
    say(paint(f"  Searched {ran} shapes this run. Run me again to keep going "
              "from here.", BOLD))
    return None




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
    of (time_text, signature, outcome_text), oldest first. Where the log also
    says what was asked for, that is the signature given."""
    entries, current = [], None
    for ln in run_log_lines(body):
        started = batch_started_on(ln)
        if started:
            stamp, signature = started
            when = stamp.split(" ", 1)[1] if " " in stamp else stamp
            current = [when, signature, "ran"]
            entries.append(current)
        elif current is not None and ln.strip().startswith(_ASKED):
            current[1] = ln.strip()[len(_ASKED):]
        elif current is not None and ln.strip():
            current[2] = ln.strip()
    return entries


def _outcome_phrase(line):
    low = line.lower()
    if low.startswith("cracked"):
        return "FOUND IT", GREEN
    if "no match" in low:
        left_out = _parse_field(low, _LEFT_OUT)
        if left_out:
            return f"no match ({left_out:,} guesses too long for hashcat were left out)", DIM
        return "no match", DIM
    if "stopped by you" in low:
        return "you stopped this one", YELLOW
    if low.startswith(_STOPPED_SHORT):
        return "hashcat left part of it out", YELLOW
    if low.startswith("stopped"):
        return "hashcat stopped early", YELLOW
    return line, DIM


def _show_history():
    rule()
    body = read_run_log()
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
    runs = sum(1 for ln in run_log_lines(read_run_log()) if batch_started_on(ln))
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
    say(paint("  (To wipe everything, wallet and all, delete the tmp/ folder.)", DIM))


def _remember_key_path(path):
    prefs = load_prefs()
    prefs["key_path"] = str(path)
    save_prefs(prefs)


def _saved_key_path():
    kp = load_prefs().get("key_path")
    return kp if kp and isinstance(kp, str) and Path(kp).exists() else None


def _remember_wordlist(path):
    prefs = load_prefs()
    prefs["wordlist"] = str(path)
    save_prefs(prefs)


def _current_wordlist():
    """The word list to use: rockyou.txt in the working folder if it's here,
    otherwise a custom one chosen on an earlier run and still present. Without
    this, a list the person kept outside the folder was forgotten next run."""
    if Path("rockyou.txt").is_file():
        return "rockyou.txt"
    saved = load_prefs().get("wordlist")
    if not (isinstance(saved, str) and os.path.isabs(saved)):
        return None      # this path becomes a hashcat argument; a bare name read
        #                  back from the folder could be an option in disguise
    return saved if Path(saved).exists() else None


def _setup_status(frags, wordlist):
    """One line describing what's on disk, so the hub shows where you left off."""
    bases = _load_bases()
    parts = [paint("wallet loaded", GREEN) if Path("hash.txt").is_file()
             else paint("no wallet yet", RED),
             f"{len(bases)} chunk{'' if len(bases) == 1 else 's'}" if bases
             else "no chunks yet",
             "word list ready" if wordlist else "no word list"]
    tried = cumulative_tried(read_run_log())
    if tried:
        parts.append(f"{_human(tried)} guesses tried")
    return "  " + paint("  ·  ", DIM).join(parts)


def _history_menu():
    _show_history()
    say()
    say("  " + paint("c", BOLD, CYAN) + "  start over (clear attempts, keep your setup)")
    say("  " + paint("w", BOLD, CYAN)
        + "  wipe everything from this computer (chunks, wallet, logs)")
    say("  " + paint("Enter", BOLD) + "  back")
    choice = ask("  > ").strip().lower()
    if choice == "c":
        _clear_history()
    elif choice == "w":
        if _offer_wipe(default_yes=False,
                       reason=paint("  Wipe everything the tool wrote on this computer.", BOLD)):
            say("  Done. Run " + paint(_launch(), CYAN) + " to start over.")
            sys.exit(0)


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


WINNER_SKIP_MARGIN = 50_000           # re-run this many base-keyspace steps (words
                                      # for -a 0) before the crack point. Small: one
                                      # status tick is well under this, and the rules
                                      # amplify each step into many candidates.


def _stored_winner():
    """The batch that found the password, the place it found it and what its
    lists held at the time, as (args, near, signature), read back from the
    working folder - or None if what is stored there is not something this tool
    could have written. Those arguments go to hashcat without being shown for
    approval, and the folder may have arrived with the wallet, so they get the
    same check as arguments typed after --run. The signature is None in a
    record written before signatures were kept."""
    winner = load_prefs().get("winner")
    if not isinstance(winner, dict):
        return None
    args, near = winner.get("args"), winner.get("near")
    if not (isinstance(args, list) and all(isinstance(a, str) for a in args)):
        return None
    if unsafe_hashcat_args(args):
        return None
    if isinstance(near, bool) or not isinstance(near, int) or near < 0:
        return None
    signature = winner.get("signature")
    if signature is not None and not isinstance(signature, str):
        return None
    return args, near, signature


def _winner_reads_as_it_did(args, signature):
    """True if the lists the winning batch read, and the wallet it ran against,
    are what they were when it won. The stored place is a count into those
    lists, and several of them (the mask file, a baked list, the expanded
    chunks) are rewritten by later batches under the same name. In a rewritten
    list the same count points at other guesses, and a jump there finds
    nothing. A record from before signatures were kept cannot be checked."""
    return signature is None or signature == _batch_signature(args)


def _reshow_password(hashcat):
    """Re-run the batch that cracked, jumping in just before where it found the
    password, so a password lost to a stray Ctrl-C comes back in seconds without
    re-searching from zero. We stored the position (a number), never the
    password itself."""
    if not load_prefs().get("winner"):
        return None
    stored = _stored_winner()
    if stored is None:
        rule()
        say(paint(f"  I won't re-run the batch stored in {PREFS_FILE}.", RED))
        say("  It isn't what I write there: it holds options that save the password")
        say("  to a file, use the network or switch hashcat to another mode, or it")
        say("  isn't a batch at all. That file was edited by something other than")
        say("  me. Run the search again from the menu instead.")
        return None
    args, near, signature = stored
    if not _winner_reads_as_it_did(args, signature):
        rule()
        say(paint("  I can't jump back to where the password was found.", YELLOW))
        say("  A list that search read has changed since, so the place I stored now")
        say("  points at different guesses. Search again from the menu instead; what")
        say("  it has already ruled out is skipped.")
        return None
    skip = max(0, near - WINNER_SKIP_MARGIN)
    rule()
    say(paint("  Re-running the search that found your password.", BOLD))
    say("  It jumps back in near where it found it, so this is quick.")
    return run_attack(hashcat, list(args),
                      "the search that found your password",
                      confirm=False, skip=skip)


def home(hashcat):
    """The hub you land on once a wallet is set up. It continues from whatever's
    on disk - no setup questions re-asked - and leads with the search."""
    while True:
        frags = "frags.txt" if Path("frags.txt").is_file() else None
        wordlist = _current_wordlist()
        winner = load_prefs().get("winner")
        rule()
        say(paint("  Where to from here?", BOLD, CYAN))
        say(_setup_status(frags, wordlist))
        say()
        if winner:
            say("  " + paint(" p", BOLD, GREEN) + "  "
                + paint("show your password / sweep again", BOLD)
                + paint("   re-runs the search that found it", DIM))
        say("  " + paint(" 1", BOLD, CYAN) + "  " + paint("search on its own", BOLD)
            + paint("   recommended - point it at the hash and walk away", DIM))
        say("  " + paint(" 2", BOLD, CYAN) + "  build an attempt myself")
        say("  " + paint(" 3", BOLD, CYAN) + "  edit my setup (chunks, word list, wallet)")
        say("  " + paint(" 4", BOLD, CYAN) + "  what I've tried, or start over")
        say("  " + paint(" 5", BOLD, CYAN) + "  write hashcat scripts to run myself (advanced)")
        say("  " + paint(" 6", BOLD, CYAN) + "  try the MultiBit non-Latin password fix"
            + paint("   (Japanese, Cyrillic, accents, ...)", DIM))
        say("  " + paint(" 7", BOLD, CYAN) + "  try keyboard layout mix-ups"
            + paint("   (the computer set to another country's keyboard)", DIM))
        say("  " + paint(" 0", BOLD) + "  quit")
        say()
        raw = ask("  number, or Enter to search: ").strip() or "1"
        if winner and raw.lower() == "p":
            pw = _reshow_password(hashcat)
            if pw:
                win(pw)
                return
            continue
        choice = _number_typed(raw)
        if choice is None or not 0 <= choice <= 7:
            say("  Type a number from 0 to 7, or just Enter to search.")
            continue
        if choice == 0:
            if _offer_wipe(default_yes=False, reason=paint("  Stopping for now.", BOLD)):
                say("  All clear. Run " + paint(_launch(), CYAN)
                    + " to start fresh.")
            else:
                say("  Stopped for now. Run " + paint(_launch(), CYAN)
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
        elif choice == 6:
            pw = multibit_nonlatin_fix(hashcat, wordlist)
        elif choice == 7:
            pw = keyboard_layout_pass(hashcat, wordlist)
        if pw:
            win(pw)
            return


def _enable_utf8():
    try:        # legacy Windows consoles default to a codec that can't print
        sys.stdout.reconfigure(encoding="utf-8")     # the ▸ ≈ · ↻ ✓ glyphs
    except Exception:
        pass


def clear_screen():
    """Wipe the screen so each setup question stands on its own. Only on a real
    terminal - piped or captured output (the tests) stays plain."""
    if not sys.stdout.isatty():
        return
    if os.name == "nt":
        os.system("cls")
    else:
        # The history goes last. tmux and GNOME's terminals clear the screen by
        # moving its lines into the history, so emptied first it would get the
        # secret straight back.
        sys.stdout.write("\033[H\033[2J\033[3J")
        sys.stdout.flush()


def _go_back_prompt():
    return ask("  Press Enter for the next step, or 'b' to go back: ").strip().lower() == "b"


def _collect_setup():
    """The three setup questions, one cleared screen each, with a one-step back.
    The back/next prompt sits at the foot of a step, under what it just showed,
    so it never lands on a cleared screen. It stays its own prompt, not folded
    into a question, so a fragment that happens to be 'b' is never mistaken for
    it. Returns (key_path, wordlist, frags)."""
    key_path = wordlist = frags = None
    i = 0
    while i < 3:
        clear_screen()
        if i == 0:
            key_path = do_hash_step()
            pause("  Press Enter for the next step. ")
            i = 1
        elif i == 1:
            wordlist = do_rockyou_step()
            i = 0 if _go_back_prompt() else 2
        else:
            frags = do_fragments_step(wordlist)
            i = 3
    return key_path, wordlist, frags


def _say_how_to_read_a_batch(resumable):
    stopping = ("Ctrl-C stops it, nothing is lost" if resumable
                else "Ctrl-C stops it and it starts over")
    say(paint("How to read each batch:", BOLD))
    say(f"  {paint('$ ...', DIM)}  the exact command (full output lands in {DETAIL_LOG})")
    say(f"  one live progress line while it runs - {stopping}")
    say("  a few seconds of graphics-card setup per batch is normal; the guessing is fast")


def _lines_of_the_chunk_list_to_show(frags):
    """Up to three lines of the chunk list for an example: a chunk as it was
    typed, the same in other capitals, and one with an ending, then whatever
    other lines there are."""
    if not (frags and Path(frags).is_file()):
        return ", ".join(_sample_chunks(frags))
    lines = [line for line in
             Path(frags).read_text(encoding="utf-8", errors="replace").splitlines() if line]
    typed = _sample_chunks(frags, n=1)[0]
    in_other_capitals = [line for line in lines
                         if line != typed and line.lower() == typed.lower()]
    with_an_ending = [line for line in lines if line != typed and line.startswith(typed)]
    as_typed = [typed] if typed in lines else []
    shown = []
    for line in as_typed + in_other_capitals[:1] + with_an_ending[:1] + lines:
        if line not in shown:
            shown.append(line)
    return ", ".join(shown[:3])


def _first_run_batches(frags, wordlist):
    """The first-run batches in the order they run, each as (hashcat arguments,
    whether it needs chunks, title, how many guesses, a few examples)."""
    n_words = count_lines(wordlist)
    n_frags = count_lines(frags) if frags else 0
    n_carried = len(chunks_a_rule_can_carry(frags)) if frags else 0
    n_rules = rule_count(RULES)
    c1, c2, c3 = _sample_chunks(frags)

    # Ordered by what to try first. When you've given fragments we lead with the
    # batches that USE them - the cheap, high-signal shapes you told us you
    # remember - then fall back to the plain whole-list sweeps. With no fragments
    # only those two plain-list batches run; needs_frags filters the rest out.
    # Each row: args, needs_frags, title, keyspace, a few example passwords.
    batches = [
        (["-a", "0", frags], True,
         "a chunk you remember, on its own or with a common ending.",
         n_frags,
         _lines_of_the_chunk_list_to_show(frags)),
        (["--increment", "-a", "6", frags, "?d?d?d?d"], True,
         "a chunk you remember, then up to 4 digits (a year or PIN).",
         n_frags * growing_mask_keyspace("?d?d?d?d"),
         f"{c1}2013, {c2}07, {c3}1984"),
        (["--increment", "-a", "6", frags, "?s?s"], True,
         "a chunk you remember, then one or two symbols.",
         n_frags * growing_mask_keyspace("?s?s"),
         f"{c1}!, {c2}!@, {c3}#"),
        (["-1", WS_CHARSET_HEX, "--hex-charset", "--increment", "-a", "6", frags, "?1?1"], True,
         "a chunk you remember, then a stray space, tab or line break\n"
         "  (an invisible slip from pasting - MultiBit kept those bytes).",
         n_frags * (4 + 4 * 4),
         f"'{c1} ', '{c2}' + a line break, '{c3}' + tab"),
        (["-a", "0", wordlist, "-r", FRAG_RULE_FILE], True,
         "a chunk you remember, then a word from the list.",
         n_carried * n_words,
         f"{c1}sunshine, {c2}dragon, {c3}london"),
        (["-a", "0", frags, "-r", FRAG_RULE_FILE], True,
         "one chunk you remember, then another chunk.",
         n_carried * n_frags,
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
    return batches


def keep_the_original_key_elsewhere():
    """The tool only reads the .key, and cannot tell a copy from the one file
    there is. So before it is given one it asks, and a bare Enter is a no."""
    say(paint("  First: work on a COPY of your .key file, never the original.", BOLD))
    say("  That file is the only thing that holds your coins. If the only copy is")
    say("  lost, so are the coins, whatever password is found. I only read it, but")
    say("  a wipe of my folder can delete a .key left inside it, and a disk can")
    say("  fail. Keep the original on another drive or a USB stick you unplug.")
    while not yesno("  Is the original .key safe somewhere else?", default_yes=False):
        say(paint("  Make the copy first. Copy the file, don't move it, and put the", YELLOW))
        say(paint("  original away. Then answer yes.", YELLOW))


def first_run_setup(hashcat):
    """Set up a wallet the first time: read the .key, get the word list, gather
    the chunks, then run the cheap common shapes once. Returns a cracked
    password or None. Only reached when there's no wallet on disk yet."""
    clear_screen()
    banner("MultiBit .key password recovery")
    say(text("welcome"))
    rule()
    keep_the_original_key_elsewhere()
    say()
    say("  The guessing needs no internet. If you need the password list I'll fetch")
    say("  it first, then tell you to disconnect before any guessing starts.")
    _ask_nonlatin()
    _ask_keyboards()
    prep_heads_up()
    rule()
    if not yesno("  Ready to start?"):
        sys.exit(0)

    key_path, wordlist, frags = _collect_setup()
    go_offline_now()

    clear_screen()
    banner("Try the common shapes first")
    say(text("step4-batches"))
    say()
    _say_how_to_read_a_batch(can_resume(hashcat))
    return _run_the_common_shapes(hashcat, frags, wordlist)


def _run_the_common_shapes(hashcat, frags, wordlist):
    if frags:
        write_prepend_rules(frags)          # chunk-prepend rules for the chunk+word batches
    batches = _first_run_batches(frags, wordlist)

    # a batch whose args reference a missing word list (None) can't run; skip it
    runnable = [b for b in batches if (frags or not b[1]) and None not in b[0]]
    stopped = 0
    for i, (batch_args, _needs, title, count, example) in enumerate(runnable, 1):
        left_out = (_guesses_a_long_chunk_takes_out(frags, batch_args[2])
                    if FRAG_RULE_FILE in batch_args else 0)
        pw = run_attack(hashcat, batch_args, f"Batch {i}: {title}", count, example=example,
                        left_out=left_out)
        if pw:
            return pw
        if pw is DID_NOT_FINISH:
            stopped += 1
    if load_prefs().get("nonlatin") or any(has_non_ascii(base) for base in _load_bases()):
        pw = multibit_nonlatin_fix(hashcat, wordlist)
        if pw:
            return pw
    if _keyboards():
        pw = keyboard_layout_pass(hashcat, wordlist, choose=False)
        if pw:
            return pw
    say()
    if stopped:
        _say_how_many_batches_hashcat_stopped(stopped)
        say()
    if not (stopped and stopped == len(runnable)):
        say(text("no-luck"))
    pause("  Press Enter for the home screen, where you can keep searching. ")
    return None


def refuse_a_synced_folder(ask=True):
    """Stop, unless told to go on, when the working folder sits where a sync
    service would copy it to its servers. With ask=False (a batch started from
    a script) the warning is shown and the run goes ahead."""
    service = None if in_ram_mode() or current_workdir() is None \
        else sync_service_for(current_workdir())
    if not service:
        return
    rule()
    say(paint(f"  ⚠  This folder is synced by {service}.", BOLD, RED))
    say("  My working files live here: the chunks you remember, hash.txt and where")
    say("  the password was found. A synced folder is copied off this machine as")
    say("  it changes, so all of that would go to the service's servers.")
    say("  Move this tool's folder somewhere that isn't synced (straight under")
    say("  your home folder usually isn't) and start me there.")
    if ask and not yesno("  Carry on here anyway?", default_yes=False):
        say("  Stopping here. Move the folder, then start me again.")
        sys.exit(1)


_OPEN_FOLDER_REASONS = {
    FOLDER_IGNORES_PERMISSIONS: (
        "  The drive it is on does not keep file permissions. A USB stick or an SD",
        "  card formatted FAT or exFAT is like that."),
    FOLDER_OUTSIDE_HOME: (
        "  It is outside your user folder, and Windows lets every account on this",
        "  PC read most folders there."),
}


def warn_if_folder_is_shared(wait=True):
    """Say so when other accounts on this computer can read the working folder.
    It is a notice and not a stop: on a machine with one account nothing is
    exposed, and only the person knows whether that is the case."""
    folder = current_workdir()
    reason = folder_open_to_others(folder) if folder is not None else None
    if not reason:
        return
    rule()
    say(paint("  Heads up - I can't keep this working folder private.", YELLOW))
    for line in _OPEN_FOLDER_REASONS[reason]:
        say(line)
    say("  Anyone else with an account on this computer can read the chunks and")
    say("  hash.txt in it. Running this tool from your home folder avoids that.")
    if wait:
        pause()


def main():
    _enable_utf8()
    forbid_core_dumps()
    if "--reveal" in sys.argv[1:]:
        return reveal_standalone()
    refuse_to_start_outside_my_folder()
    refuse_root_unless_confirmed()
    try:
        enter_workdir(ram=_decide_ram())
    except UnsafeWorkdir as unsafe:
        _stop_over_an_unsafe_folder(unsafe)
    if in_ram_mode():
        say(paint("  Keeping the working files in memory only. Nothing is written to "
                  "disk, and it clears on reboot.", DIM))
    scripted = "--run" in sys.argv[1:]
    refuse_a_synced_folder(ask=not scripted)
    warn_if_folder_is_shared(wait=not scripted)
    if scripted:
        return run_custom(sys.argv[1:])
    hashcat = find_hashcat()
    _confirm_hashcat_identity(hashcat)
    refuse_a_hashcat_i_cannot_use(hashcat)
    settle_where_hashcat_keeps_its_files(hashcat)
    if not Path("hash.txt").is_file():
        if "--workshop" in sys.argv[1:]:
            rule()
            say("  No wallet set up yet. Run " + paint(_launch(), CYAN)
                + " to read your .key file first.")
            return
        pw = first_run_setup(hashcat)
        if pw:
            win(pw)
            return
    try:
        home(hashcat)
    except KeyboardInterrupt:
        say()
        say("  Stopped for now. Run " + paint(_launch(), CYAN)
            + " to pick up where you left off.")


if __name__ == "__main__":
    main()
