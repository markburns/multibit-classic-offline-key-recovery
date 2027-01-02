#!/usr/bin/env python3
"""
The trust-critical core of the MultiBit .key recovery helper.

If you want to satisfy yourself the tool is safe, this is the file to read.
Everything that could matter for your wallet lives here: reading the .key,
building the hashcat command, the optional on-screen decrypt, and the one
network fetch (the public wordlist, verified against a pinned fingerprint).

Nothing in here prompts you or prints guidance - it takes inputs and returns
results. All the wording, menus and colour are in recover_ui.py, and the files
it writes stay in the folder you run from. The things worth checking first:

    extract_hash()   turns your .key into the one hash.txt line. Reads, never
                     writes the .key.
    build_cmd()      the exact hashcat command a batch runs. Note
                     --potfile-disable and --logfile-disable: hashcat never
                     writes the cracked password, nor logs the run.
    download_file()  one of the tool's two network calls - the wordlist fetch.
    network_reachable() the other: a bare TCP connect to each of a few fixed IPs
                     to tell whether you're online. It sends nothing, does no DNS
                     lookup, and nothing of yours leaves the machine.
    decrypt_to_wif() the optional private-key reveal: pure-Python AES
                     (aes_cbc.py), no external program, writes nothing.
"""

import base64
import hashlib
import heapq
import itertools
import json
import os
import plistlib
import re
import shlex
import shutil
import socket
import stat
import string
import subprocess
import sys
import tarfile
import urllib.parse
import urllib.request
from pathlib import Path

import aes_cbc
import keyboard_layouts

try:
    import winreg
except ImportError:      # the registry is Windows' alone
    winreg = None

try:
    import resource
except ImportError:      # Windows has no resource limits
    resource = None

HERE = Path(__file__).resolve().parent
MODE = "22500"  # hashcat's number for "MultiBit Classic .key"
RULES = HERE / "rules" / "mutations.rule"

# Everything the tool generates (hash.txt, the word list, logs, prefs, paused
# batches) lives in ./tmp under the tool's own folder, where it is started, so
# the repo root stays clean and clearing state is one `rm -rf tmp`. Shipped assets
# (rules/, messages/) resolve through HERE, so they survive the chdir.
WORK_DIR = "tmp"
LAUNCH_DIR = Path.cwd()
_IN_WORKDIR = False
_RAM_MODE = False
_WORKDIR_PATH = None


def forbid_core_dumps():
    """Ask the system to keep no memory image if this process or one it starts
    crashes. Such an image lands on disk and can hold the chunks, the guesses
    in flight, the password or the key. hashcat is where a crash is likeliest
    (it drives the graphics driver), and it inherits the limit. A plain core
    file and systemd-coredump both honour it. Ubuntu's apport does not, so
    docs/trust.md says to switch that off by hand. True if the limit was set."""
    if resource is None:
        return False
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        return False
    return True


def ram_workdir_base():
    """A RAM-backed directory to hold the working files, or None if this system
    has no obvious one. Linux and Tails expose a tmpfs at /dev/shm; nothing is
    written to persistent disk there, and it clears on reboot. macOS and Windows
    have no standard equivalent, so there RAM mode isn't offered."""
    p = Path("/dev/shm")
    try:
        return p if p.is_dir() and os.access(p, os.W_OK) else None
    except OSError:
        return None


class UnsafeWorkdir(Exception):
    """The working folder already exists but isn't safely ours (a symlink, or
    owned by another user). We refuse rather than write secrets into it."""


def ram_workdir(base):
    """The RAM working folder for this user under `base`. The uid in the name
    keeps separate users on a shared machine out of each other's folder."""
    suffix = f"-{os.getuid()}" if hasattr(os, "getuid") else ""
    return base / f"multibit-recover{suffix}"


# The bit Windows sets in the reparse tag of an entry that stands for another
# path ("name surrogate"): a symlink, a directory junction, a mounted volume.
_STANDS_FOR_ANOTHER_PATH = 0x20000000


def _is_a_link(path):
    """True for a symlink, and for a Windows directory junction or anything
    else there that stands for another path. A junction takes no privilege to
    make, os.path.islink and Path.is_symlink take it for a plain folder, and
    os.walk goes into it. A folder a sync service has marked carries a tag of
    another kind and is no link: its files are in it."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    if not hasattr(info, "st_reparse_tag"):
        return False
    marked = info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
    return bool(marked and info.st_reparse_tag & _STANDS_FOR_ANOTHER_PATH)


def _named_twice(info):
    return stat.S_ISREG(info.st_mode) and info.st_nlink > 1


def _has_a_second_name(path):
    """True for a file that can also be reached under another name (a hard
    link). The two names are one file, so overwriting it here destroys it
    under the other name too. No link test sees one: each name is an ordinary
    file.

    A working folder that holds one is not refused over it. ntfs-3g, which
    Linux opens a Windows disk with, counts a file's short DOS name as a
    second name unless it is told not to, so there a file Windows wrote
    under a long name has two."""
    try:
        return _named_twice(os.lstat(path))
    except OSError:
        return False


def _own_private_dir(d):
    """Create `d` (and parents) owned only by us, mode 0700, or raise
    UnsafeWorkdir if something already there isn't safely ours. A plain
    pre-existing directory of ours is kept but tightened to 0700."""
    d.parent.mkdir(parents=True, exist_ok=True)
    try:
        d.mkdir(mode=0o700)
        return d
    except FileExistsError:
        pass
    try:
        info = d.lstat()
    except OSError as e:
        raise UnsafeWorkdir(str(d)) from e
    if _is_a_link(d) or not stat.S_ISDIR(info.st_mode):
        raise UnsafeWorkdir(f"{d} is not a directory we can trust")
    if hasattr(os, "getuid") and info.st_uid != os.getuid():
        raise UnsafeWorkdir(f"{d} is owned by another user")
    if hasattr(os, "chmod"):
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return d


def _refuse_links_inside(d):
    """Raise UnsafeWorkdir if anything under `d` is a link (_is_a_link). The
    tool never creates one, and it writes to fixed names in here (hash.txt, the
    logs, the downloaded list), so a link waiting under one of those names in a
    folder that came with the wallet would send that write to a file somewhere
    else. A folder that is a link is refused before os.walk goes into it."""
    for root, dirs, files in os.walk(d):
        for name in dirs + files:
            path = os.path.join(root, name)
            if _is_a_link(path):
                raise UnsafeWorkdir(
                    f"{path} is a link to somewhere else, which I never create")


def _is_inside(folder, parent):
    folder, parent = (os.path.normcase(os.path.realpath(p)) for p in (folder, parent))
    try:
        return os.path.commonpath([folder, parent]) == parent
    except ValueError:      # on Windows, two drives have no common path
        return False


FOLDER_IGNORES_PERMISSIONS = "ignores-permissions"
FOLDER_OUTSIDE_HOME = "outside-home"


def folder_open_to_others(d, windows=None, home=None):
    """Why other accounts on this computer could read folder `d`, as one of the
    two constants above, or None when nothing says they can.

    Mode 0700 is a request, and not every drive grants it: FAT and exFAT (most
    USB sticks and SD cards) keep no permissions at all, and some network
    shares ignore them. Windows has no such mode. A folder there takes its
    permissions from where it sits, which inside your user folder means you
    alone and almost anywhere else means every account."""
    if windows is None:
        windows = os.name == "nt"
    if windows:
        return None if _is_inside(d, home or Path.home()) else FOLDER_OUTSIDE_HOME
    if stat.S_IMODE(os.stat(d).st_mode) & 0o077:
        return FOLDER_IGNORES_PERMISSIONS
    return None


# The folder names sync services give the folder they copy to their servers,
# lower-cased. A folder matches when its name is one of these, or starts with
# one and goes on with a space, a dash or a bracket: "OneDrive - Example Ltd",
# "Dropbox (Personal)". "toolbox" and "megaphone" do not match.
SYNC_FOLDER_NAMES = (
    ("dropbox", "Dropbox"),
    ("onedrive", "OneDrive"),
    ("google drive", "Google Drive"),
    ("googledrive", "Google Drive"),
    ("my drive", "Google Drive"),
    ("icloud drive", "iCloud Drive"),
    ("iclouddrive", "iCloud Drive"),
    ("mobile documents", "iCloud Drive"),
    ("box sync", "Box"),
    ("pcloud", "pCloud"),
    ("nextcloud", "Nextcloud"),
    ("owncloud", "ownCloud"),
    ("proton drive", "Proton Drive"),
    ("protondrive", "Proton Drive"),
    ("mega", "MEGA"),
    ("megasync", "MEGA"),
    ("synologydrive", "Synology Drive"),
    ("tresorit", "Tresorit"),
    ("syncthing", "Syncthing"),
)
ICLOUD_SYNCED_HOME_FOLDERS = ("Desktop", "Documents")


def _sync_folder_name(part):
    for prefix, service in SYNC_FOLDER_NAMES:
        if part == prefix or (part.startswith(prefix) and part[len(prefix)] in " -("):
            return service
    return None


def _macos_cloud_storage(parts):
    """macOS keeps every sync app's folder under ~/Library/CloudStorage, named
    for the app and the account: GoogleDrive-you@example.com, Box-Box."""
    for i in range(len(parts) - 2):
        if parts[i:i + 2] == ["library", "cloudstorage"]:
            app = parts[i + 2].split("-")[0]
            return _sync_folder_name(app) or app
    return None


def _icloud_synced_home_folder(folder, home):
    """iCloud can sync the Desktop and Documents folders where they are. It
    leaves a link to each one it syncs inside its own folder."""
    cloud = Path(home) / "Library" / "Mobile Documents" / "com~apple~CloudDocs"
    for name in ICLOUD_SYNCED_HOME_FOLDERS:
        if os.path.lexists(cloud / name) and _is_inside(folder, Path(home) / name):
            return f"iCloud Drive (it syncs your {name})"
    return None


def sync_service_for(folder, home=None, mac=None):
    """The sync service that would copy `folder` off this machine, by name, or
    None if nothing about where it sits says one would. The chunks, hash.txt
    and the place the password was found all live in the working folder, and a
    synced folder hands them to that service as they are written. This goes by
    the names those services give their folders, so it misses a folder synced
    under a name of its owner's choosing, and it cannot see a backup program."""
    if mac is None:
        mac = sys.platform == "darwin"
    home = home or Path.home()
    parts = [part.lower() for part in Path(os.path.realpath(folder)).parts]
    named = _macos_cloud_storage(parts) or next(
        (service for service in map(_sync_folder_name, parts) if service), None)
    if named or not mac:
        return named
    return _icloud_synced_home_folder(folder, home)


def enter_workdir(ram=False):
    """Switch into the working directory where every generated file lives. With
    ram=True and a tmpfs available, that directory is in RAM (nothing touches the
    disk); otherwise it's ./tmp under the launch folder. Either way it is created
    private to this user (mode 0700), and an existing one that isn't safely ours
    is refused. Returns the directory."""
    global _IN_WORKDIR, _RAM_MODE, _WORKDIR_PATH
    base = ram_workdir_base() if ram else None
    if base is not None:
        d = ram_workdir(base)
        _RAM_MODE = True
    else:
        d = LAUNCH_DIR / WORK_DIR
        _RAM_MODE = False
    if hasattr(os, "umask"):
        os.umask(0o077)
    _own_private_dir(d)
    _refuse_links_inside(d)
    os.chdir(d)
    _IN_WORKDIR = True
    _WORKDIR_PATH = d
    return d


def in_ram_mode():
    return _RAM_MODE


def current_workdir():
    """The dedicated working folder this run created, or None if the tool never
    entered one. The --reveal flow writes nothing to disk and so has no workdir;
    None is the signal that there is nothing to wipe."""
    return _WORKDIR_PATH


SHRED_BLOCK = 1 << 20


def _overwrite_with_random(path, size):
    with open(path, "r+b", buffering=0) as f:
        left = size
        while left > 0:
            n = min(left, SHRED_BLOCK)
            f.write(os.urandom(n))
            left -= n
        os.fsync(f.fileno())


def secure_delete(path):
    """Overwrite a file with random bytes, then remove it. Best effort: the
    overwrite is skipped on any error, and on an SSD or USB stick it is not a
    guarantee (wear-levelling can leave the old bytes in a spare block). A
    link is only removed, and so is a file that has a second name somewhere
    else: overwriting either would destroy a file that lives outside the
    working folder. Returns True if the file is gone afterwards."""
    path = Path(path)
    try:
        info = path.lstat()
        if stat.S_ISREG(info.st_mode) and not _named_twice(info):
            _overwrite_with_random(path, info.st_size)
    except OSError:
        pass
    try:
        path.unlink()
    except OSError:
        return not (path.exists() or _is_a_link(path))
    return True


def unsafe_wipe_target(workdir):
    """True if `workdir` is a directory we must never shred: the launch folder,
    the tool's own folder, the home directory, a filesystem root, or any parent
    of the tool or the launch folder. Only a dedicated sub-folder is safe to
    wipe - this is the guard that stops a wipe from eating the whole repo when
    the caller's idea of the working directory is wrong (e.g. the --reveal flow,
    which never changes into one)."""
    try:
        target = workdir.resolve()
    except OSError:
        return True
    launch = LAUNCH_DIR.resolve()
    guarded = {Path(target.anchor or "/"), Path.home().resolve(), launch, HERE}
    if target in guarded:
        return True
    return any(target in anchor.parents for anchor in (HERE, launch))


def wipe_workdir(workdir, keep=()):
    """Shred every file under `workdir` (overwrite then unlink) and remove the
    tree. Returns the count of files removed, or -1 if `workdir` is not a safe
    dedicated working folder (see unsafe_wipe_target) and nothing was touched.
    Idempotent: a missing directory is zero. A path in `keep` is left as it
    is, and so is each folder above it. The caller must not be inside
    `workdir` (chdir out first), or the directory itself can't be removed on
    some systems."""
    workdir = Path(workdir)
    if not workdir.exists():
        return 0
    if unsafe_wipe_target(workdir):
        return -1
    return _shred_tree(workdir, keep)


def _folders_under(top):
    """Each folder under `top`, itself first, with the paths in it that are
    not folders to go into: its files, and its links, which are never gone
    into whatever they lead to. A folder that cannot be listed comes with
    None, and a `top` that is a link gives nothing.

    os.walk is not used: it goes into a Windows junction as if it were a
    folder of the tree."""
    to_visit = [] if _is_a_link(top) else [Path(top)]
    while to_visit:
        folder = to_visit.pop()
        try:
            paths = [folder / name for name in os.listdir(folder)]
        except FileNotFoundError:
            continue
        except OSError:
            yield folder, None
            continue
        files = []
        for path in paths:
            if not _is_a_link(path) and path.is_dir():
                to_visit.append(path)
            else:
                files.append(path)
        yield folder, files


def _shred_tree(top, keep=()):
    """Shred every file under the folder `top` and remove its folders, `top`
    included. A link is removed and never followed, whether it is inside
    `top` or is `top`. A path in `keep` stays, and so the folders above it
    stay too. Returns how many files and links went."""
    if _is_a_link(top):
        return int(secure_delete(top))
    removed, emptied = 0, []
    for folder, files in _folders_under(top):
        emptied.append(folder)
        removed += sum(1 for path in files or ()
                       if path not in keep and secure_delete(path))
    for folder in reversed(emptied):
        try:
            folder.rmdir()
        except OSError:
            pass
    return removed


def files_a_wipe_only_removes(workdir, keep=()):
    """How many files a wipe of `workdir` will remove without overwriting,
    each for having a second name (_has_a_second_name). A folder the wipe
    refuses is not searched, and a path in `keep` is not removed at all."""
    if unsafe_wipe_target(workdir):
        return 0
    return sum(1 for _, files in _folders_under(workdir) for path in files or ()
               if path not in keep and _has_a_second_name(path))


def left_behind(folder, kept=()):
    """How many things a wipe of `folder` did not remove and was not told to
    keep: each file still under it, each link (which is not gone into), and
    each folder that cannot be listed, which counts once for whatever it
    holds."""
    if _is_a_link(folder):
        return 1
    return sum(1 if files is None else len([path for path in files if path not in kept])
               for _, files in _folders_under(folder))


KEY_FILE_NAME_HOLDS = ".key"
_KEY_EXPORT_OPENS_WITH = b"U2FsdGVkX1"      # 'Salted__' in base64
_KEY_EXPORT_HEAD = 4096
_UTF8_BYTE_ORDER_MARK = b"\xef\xbb\xbf"


def _opens_as_a_key_export(path):
    """True for a file that starts as a MultiBit Classic key export does,
    whatever it is called. Only its start is read: the word list that shares
    the folder is over a hundred megabytes."""
    try:
        with open(path, "rb") as f:
            head = f.read(_KEY_EXPORT_HEAD)
    except OSError:
        return False
    if head.startswith(_UTF8_BYTE_ORDER_MARK):
        head = head[len(_UTF8_BYTE_ORDER_MARK):]
    return b"".join(head.split()).startswith(_KEY_EXPORT_OPENS_WITH)


def _is_a_key_file(path):
    try:
        regular = stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False
    if not regular or _is_a_link(path):
        return False
    return KEY_FILE_NAME_HOLDS in path.name.lower() or _opens_as_a_key_export(path)


def key_files_under(workdir):
    """The wallet key files a wipe of `workdir` would destroy, in the order of
    their paths: each file with .key in its name, and each that starts as a
    key export does under any other name. None of them is a working file, and
    nothing here can tell a copy from the only one there is, so a wipe asks
    about them on their own.

    A link is left out, since a wipe removes the link and leaves what it
    leads to. A folder the wipe refuses is not searched."""
    if unsafe_wipe_target(workdir):
        return []
    return sorted(path for _, files in _folders_under(workdir) for path in files or ()
                  if _is_a_key_file(path))


_LEFT_BY_A_FILE_MANAGER = (".DS_Store", "Thumbs.db", "desktop.ini")


def _working_file_names():
    return {"hash.txt", "runlog.txt", "rockyou.txt", "rockyou.txt.tar.gz",
            "my-attacks.sh", "my-attacks.bat", CHUNK_LIST, DETAIL_LOG, PREFS_FILE,
            FRAG_RULE_FILE, FRAG_BASES_FILE, FRAG_ENDINGS_FILE, MASK_FILE, TYPED_MASK_FILE,
            MULTIBIT_WORDLIST, LAYOUT_CHUNKS, LAYOUT_CHUNKS_TYPED, LAYOUT_WORDS,
            AFFIX_RULE_FILE, WORKSHOP_RULE_FILE, DELTA_FILE, BAKED_LIST,
            *STORED_CHUNK_LISTS.values(), *_LEFT_BY_A_FILE_MANAGER}


def _is_a_working_file(path, workdir):
    where = path.relative_to(workdir).parts
    if len(where) == 1:
        return where[0] in _working_file_names()
    return where[0] in (RUNS_DIR, HASHCAT_CACHE, HASHCAT_PROFILE)


def files_the_tool_did_not_write(workdir):
    """The files a wipe of `workdir` would destroy that this tool never
    made, in the order of their paths: anything under a name it does not
    write, and anything in a folder that is not one of its own. A wallet can
    be kept under many names (multibit.wallet, wallet.dat, an export with no
    password saved as text), and no test of a file's contents knows them all,
    so a wipe asks about every such file.

    The key files are left out, since the wipe asks about those on their
    own, and so is a link, which a wipe removes without touching what it
    leads to. A folder the wipe refuses is not searched."""
    if unsafe_wipe_target(workdir):
        return []
    workdir = Path(workdir)
    return sorted(path for _, files in _folders_under(workdir) for path in files or ()
                  if not _is_a_link(path) and not _is_a_key_file(path)
                  and not _is_a_working_file(path, workdir))


# hashcat keeps files of its own: the kernels it compiled, an entry for each
# word list it read (the list's name, its size and a hash of its contents) and
# a folder for each session. They sit in hashcat's own folders, where a wipe of
# the working folder does not reach. From version 8 hashcat can be told where
# to keep them, and these are the two folders in the working folder it is given.
HASHCAT_CACHE = "hashcat-cache"
HASHCAT_PROFILE = "hashcat-profile"
_HASHCAT_FILES_HERE = False


def keep_hashcat_files_here():
    """Give hashcat two empty folders in the working folder for its own files,
    and have every hashcat command from here on name them.

    Whatever is under those names already is removed first. hashcat loads the
    compiled kernels it finds in its cache, and a working folder can arrive
    holding files this tool never wrote, so nothing found there is handed to
    it. The price is that hashcat compiles its kernels again each time the
    tool starts. Raises UnsafeWorkdir if a name cannot be cleared."""
    global _HASHCAT_FILES_HERE
    for folder in (Path(HASHCAT_CACHE), Path(HASHCAT_PROFILE)):
        if _is_a_link(folder) or not folder.is_dir():
            secure_delete(folder)
        else:
            _shred_tree(folder)
        try:
            folder.mkdir(mode=0o700)
        except OSError as e:
            raise UnsafeWorkdir(f"{folder.absolute()} holds files I could not remove") from e
    _HASHCAT_FILES_HERE = True


def hashcat_files_are_here():
    return _HASHCAT_FILES_HERE


def hashcat_files_flags():
    """The folders are named without the path to them: hashcat is started in
    the working folder, and the command is shown on screen."""
    if not _HASHCAT_FILES_HERE:
        return []
    return ["--cache-path", HASHCAT_CACHE, "--profile-dir", HASHCAT_PROFILE]


PROBE_HOSTS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")   # Cloudflare, Google, Quad9
# Addresses set aside for documentation (RFC 5737, RFC 3849): the internet
# carries no route to them, so asking how to reach one says whether this machine
# has a way off itself without there being anyone at the other end.
ROUTE_PROBES = ("192.0.2.1", "2001:db8::1")


def _route_off_this_machine():
    """True if the system would send a packet for a public address out through
    some network. connect() on a UDP socket only consults the routing table and
    sends nothing. This catches what the handshakes in network_reachable miss:
    a machine that is on a network but can't open those three addresses. Tails
    is the case that matters, since its firewall lets nothing out except
    through Tor, so a Tails session that is online would otherwise read as
    offline. A VPN or a tether left running counts as a way off the machine
    too, which is the safe direction to be wrong in."""
    for address in ROUTE_PROBES:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as probe:
                probe.connect((address, 9))
                return True
        except OSError:
            continue
    return False


def network_reachable(hosts=PROBE_HOSTS, port=443, timeout=1.5):
    """Best-effort check for a live network. First the routing table (see
    _route_off_this_machine): a route off this machine counts as online and
    nothing is sent. Only without one, a bare TCP handshake to each of a few
    fixed IPs, online if any one opens. No HTTP, no DNS lookup, nothing
    identifying is sent - just whether a socket opens. Trying several addresses
    (not one) means a single blocked route can't masquerade as being offline,
    which is the dangerous direction here: it would let a secret show on a
    machine that is really online. Only no route and every host failing or
    timing out is treated as offline. Still a heuristic, never a guarantee."""
    if _route_off_this_machine():
        return True
    if isinstance(hosts, str):
        hosts = (hosts,)
    for host in hosts:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def resolve_input(path):
    """A path the person typed is meant relative to where they launched the
    tool, not the tmp/ directory we switched into."""
    if path and _IN_WORKDIR and not os.path.isabs(path):
        return os.path.join(str(LAUNCH_DIR), path)
    return path

# The public rockyou list, from SecLists (the security industry's standard
# collection). The fingerprint below is checked after download - if the file
# doesn't match exactly, byte for byte, the tool refuses to use it.
ROCKYOU_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Leaked-Databases/rockyou.txt.tar.gz"
ROCKYOU_SHA256 = "6dfa76aa0e02303994fd1062d0ac983f0b69ece5474d85a5bba36362e19c1076"
ROCKYOU_TGZ_SHA256 = "47c070a029bcdb4cbd0e02c69fed136ef46dce4048ddbadf177daa5e885b8172"

DETAIL_LOG = "hashcat-details.log"
PREFS_FILE = "recover-prefs.json"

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
FRAG_ENDINGS_FILE = "frags-endings.json"    # the endings chosen in step 3, so the
#                                             chunks can be rebuilt when edited later

# hashcat's hybrid mode (-a 6, "chunk + mask") has the same problem as the
# combinator: it only parallelizes over the chunk list, so a handful of chunks
# starves the GPU - about 0.1 MH/s here, versus ~370 MH/s for a pure mask. So
# when the chunk list is small we fold each chunk into its OWN pure mask,
# '<chunk><mask>', and run them all as one -a 3 mask file. Same guesses, keeps
# the GPU full. A big base (e.g. rockyou) already saturates, so it's left alone.
MASK_FILE = "chunk-masks.hcmask"
SMALL_BASE = 100_000

MALWARE_PHRASE = "I accept the risks posed by malware"

# A contact link shown once the sweep is done, so someone can say thanks if they
# like. A GitHub Discussions page for the repo fits well - no email to harvest,
# no real identity to leak. Empty by default: with nothing set, the closing note
# just wishes them well and invites nothing.
# The one place this tool is published. A person told to fetch it again is
# given this address, so that a search engine does not choose the copy for them.
REPO_URL = "https://github.com/markburns/multibit-classic-offline-key-recovery"

THANKS_CONTACT = ""

__all__ = [
    "HERE", "MODE", "RULES", "WORK_DIR", "LAUNCH_DIR", "enter_workdir", "resolve_input",
    "ram_workdir_base", "ram_workdir", "in_ram_mode", "current_workdir", "secure_delete", "SHRED_BLOCK",
    "UnsafeWorkdir",
    "unsafe_wipe_target", "wipe_workdir", "files_a_wipe_only_removes", "left_behind",
    "key_files_under", "files_the_tool_did_not_write",
    "network_reachable", "PROBE_HOSTS", "ROUTE_PROBES", "forbid_core_dumps",
    "folder_open_to_others", "FOLDER_IGNORES_PERMISSIONS", "FOLDER_OUTSIDE_HOME",
    "sync_service_for", "SYNC_FOLDER_NAMES",
    "ROCKYOU_URL", "ROCKYOU_SHA256", "ROCKYOU_TGZ_SHA256",
    "DETAIL_LOG", "PREFS_FILE", "FRAG_RULE_FILE", "FRAG_BASES_FILE",
    "FRAG_ENDINGS_FILE", "MASK_FILE", "growing_mask_keyspace",
    "RULE_FUNCTIONS_MAX", "chunks_a_rule_can_carry", "count_a_rule_can_carry", "holds_keys_in_the_clear", "count_no_rule_can_carry",
    "rule_functions", "ways_too_long_to_wrap",
    "SMALL_BASE", "MALWARE_PHRASE", "THANKS_CONTACT", "REPO_URL", "CHARSET_SIZES", "SET_TOKEN", "SET_SIZE",
    "SET_NAME", "SAMPLE_TAIL", "SET_CHARS", "AFFIX_CAP", "LINE_CAP", "_SYMBOLS",
    "read_pinned_checksum", "resolve_tool", "_inside_workdir", "platform_label", "_wants_ignore_opencl",
    "backend_flags", "extract_hash", "export_faults", "sha256_of", "_safe_extract", "download_file", "_require_https", "unsafe_hashcat_args",
    "SEARCH_LONG_OPTIONS", "SEARCH_SHORT_FLAGS", "SEARCH_SHORT_VALUED",
    "zero_swaps", "expand_fragments", "MULTIBIT_WORDLIST", "multibit_truncate", "as_it_was_typed",
    "LAYOUT_CHUNKS", "LAYOUT_CHUNKS_TYPED", "LAYOUT_WORDS", "write_retyped_list",
    "number_row_keys", "symbol_keys", "keys_as_stored_hex", "keyboards_of_this_computer",
    "has_non_ascii", "write_truncated_wordlist", "looks_like_wif", "wif_checksum_ok", "wif_keys", "confirmed_wif", "decode_plain", "decrypt_best", "decrypt_what_survives", "bytes_from_shown", "password_bytes_to_try",
    "bytes_a_found_password_may_open_with",
    "WS_CHARSET_HEX", "ws_trailings",
    "log", "AS_TYPED", "read_run_log", "run_log_lines", "batch_started_on", "load_prefs", "save_prefs",
    "measured_rates", "_human",
    "_eta", "_progress_line", "mask_keyspace", "count_lines", "rule_count",
    "_prepend_rule", "_sample_chunks", "write_prepend_rules", "_mask_escape",
    "_fast_wordmask", "typed_text_in_a_file", "TYPED_MASK_FILE",
    "chunk_lists_as_multibit_stored", "STORED_CHUNK_LISTS",
    "record_speed", "last_speed", "human_duration",
    "_file_fingerprint", "_signature", "_batch_signature", "_args_seen", "_batch_completed",
    "_batch_cracked", "_batch_crack_position", "_amplifier",
    "restore_path", "resume_flags", "recorded_in_this_folder", "can_resume", "_escape_literal",
    "why_hashcat_would_not_start",
    "can_keep_its_files_here", "keep_hashcat_files_here", "hashcat_files_are_here",
    "hashcat_files_flags",
    "describe_shape", "_length_choices", "_mask_of", "_enumerate_side", "shape_within",
    "compile_shape", "decrypt_to_wif", "build_cmd", "clean_path",
    "_append_rule", "affix_stats", "cumulative_tried", "explain_run",
    "NO_PART", "list_part", "mask_part", "write_append_rules", "compile_attempt",
    "WORKSHOP_RULE_FILE", "WORKSHOP_RULE_CAP", "AFFIX_RULE_FILE",
    "write_affix_rules", "ways_to_wrap", "_side_count", "_parse_field",
    "RUNS_DIR", "DELTA_FILE", "plan_incremental", "mark_completed",
    "completed_hashes",
    "DEFAULT_RATES", "PARK_CEILING_DEFAULT", "attack_class", "class_rate",
    "estimate_seconds", "is_parked", "parse_speed", "remember_rate", "probe_speed",
    "Frontier", "shape_neighbours", "_edits1", "chunk_pool", "CHUNK_POOL_CAP",
]


def clean_path(raw):
    """Turn whatever the person typed, pasted, or dragged in into a usable path.

    Terminals hand paths over in several shapes: bare, wrapped in quotes (what
    Windows' "Copy as path" and a paste of a spaced path give), or - on
    macOS/Linux when you drag a file in - with spaces and other characters
    escaped by backslashes. Unpick all of those, then expand a leading ~.
    """
    raw = raw.strip()
    if not raw:
        return ""
    if os.name == "nt":
        raw = raw.strip('"').strip("'")          # keep backslashes: they're path separators
    else:
        try:
            parts = shlex.split(raw)              # unescapes "\ " and strips quotes
            if len(parts) == 1:
                raw = parts[0]
        except ValueError:
            raw = raw.strip('"').strip("'")
    return os.path.expanduser(raw)


def _inside_workdir(path):
    """True if `path` sits inside the working folder we switched into. An
    executable found there is not one to trust - it would be whatever happened
    to be copied alongside the wallet (e.g. on a shared USB stick)."""
    wd = _WORKDIR_PATH
    if wd is None:
        return False
    try:
        return Path(path).resolve() == wd.resolve() or wd.resolve() in Path(path).resolve().parents
    except OSError:
        return True


def resolve_tool(name):
    """The absolute path of a helper program (hashcat), or None if it
    isn't found. Resolving it ourselves, and refusing one that resolves into the
    working folder, keeps a planted executable next to the wallet from being run
    in place of the real one - the cwd-on-PATH hijack that mainly bites on
    Windows."""
    exe = shutil.which(name)
    if exe is None or _inside_workdir(exe):
        return None
    return exe


def read_pinned_checksum(filename="rockyou.txt", fallback=ROCKYOU_SHA256):
    """Read a pinned fingerprint from CHECKSUMS.txt so there's one source of truth."""
    f = HERE / "CHECKSUMS.txt"
    if not f.exists():
        return fallback
    for line in f.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("#") or not line:
            continue
        parts = line.split()
        if len(parts) == 2 and parts[1] == filename:
            return parts[0]
    return fallback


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
        info = subprocess.run([hashcat, "-I", *hashcat_files_flags()], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, errors="replace", timeout=60).stdout
    except Exception:
        return _BACKEND_FLAGS
    if _wants_ignore_opencl(info):
        _BACKEND_FLAGS = ["--backend-ignore-opencl"]
    return _BACKEND_FLAGS


_HELP_LISTING = None
_COULD_NOT_RUN = None


def _options_listed(hashcat):
    """hashcat's own list of its options (asked once), or nothing if it could
    not be run at all, which _COULD_NOT_RUN then holds the reason for."""
    global _HELP_LISTING, _COULD_NOT_RUN
    if _HELP_LISTING is None:
        _COULD_NOT_RUN = None
        try:
            _HELP_LISTING = subprocess.run(
                [hashcat, "--help"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, errors="replace", timeout=60).stdout
        except Exception as e:
            _HELP_LISTING, _COULD_NOT_RUN = "", str(e)
    return _HELP_LISTING


def why_hashcat_would_not_start(hashcat):
    """None for a hashcat that started and listed its options. Otherwise what
    stood in their place: the system's reason if it could not be run, or
    whatever it printed.

    A program that will not start lists nothing, so it fails every test of
    what it can do, as a hashcat that is too old does. This tells the two
    apart."""
    listed = _options_listed(hashcat)
    if "--hash-type" in listed:
        return None
    return _COULD_NOT_RUN or listed.strip() or "it printed nothing"


def can_resume(hashcat):
    """True when this hashcat can pick a stopped batch back up.

    That takes --restore-position, new in hashcat 8: it takes the position, and
    the folder to run in, from the restore file and runs the command we give
    it there. Before 8 the one way to resume is --restore, which runs whatever
    command line the restore file holds, so a file in the working folder would
    pick hashcat's options, the ones that write the password out included
    (hashcat fixed this as CVE-2026-68766). On those versions a stopped batch
    starts over instead."""
    return "--restore-position" in _options_listed(hashcat)


def can_keep_its_files_here(hashcat):
    """True when this hashcat can be told where to keep its cache and its
    sessions, which takes two options new in hashcat 8."""
    listed = _options_listed(hashcat)
    return "--cache-path" in listed and "--profile-dir" in listed


_UTF16_BYTE_ORDER_MARKS = (b"\xff\xfe", b"\xfe\xff")


def _as_the_wallet_wrote_it(raw):
    """A key export's bytes as MultiBit wrote them: plain ASCII. An editor that
    opened the file and saved it again may have put a byte-order mark in front
    or written every character as two bytes, and neither changes what it says."""
    if raw.startswith(_UTF8_BYTE_ORDER_MARK):
        return raw[len(_UTF8_BYTE_ORDER_MARK):]
    if raw.startswith(_UTF16_BYTE_ORDER_MARKS):
        return raw.decode("utf-16", "replace").encode("utf-8")
    for offset, encoding in ((1, "utf-16-le"), (0, "utf-16-be")):
        if len(raw) > 1 and not any(raw[offset:64:2]):
            return raw.decode(encoding, "replace").encode("utf-8")
    return raw


def read_key_export(key_path):
    return _as_the_wallet_wrote_it(Path(key_path).read_bytes())


_A_KEY_IN_THE_CLEAR = re.compile(rb"^[5KL][1-9A-HJ-NP-Za-km-z]{50,51}(\s|$)", re.MULTILINE)


def holds_keys_in_the_clear(key_path):
    """True for an export MultiBit wrote with no password: its private keys
    are in the file as text, one to a line."""
    try:
        return bool(_A_KEY_IN_THE_CLEAR.search(read_key_export(key_path)))
    except OSError:
        return False


def extract_hash(key_path):
    """Read a MultiBit Classic .key file and return the $multibit$ hash line."""
    raw = read_key_export(key_path)
    b64 = b"".join(raw.split())          # drop any line breaks or spaces
    try:
        data = base64.b64decode(b64[:64])
    except Exception:
        data = b""
    if data[:8] != b"Salted__" or len(data) < 48:
        return None                       # need the 8-byte salt and 32 of ciphertext
    salt = data[8:16].hex()               # 8-byte salt
    ciphertext = data[16:48].hex()        # first 32 bytes of ciphertext
    return f"$multibit$1*{salt}*{ciphertext}"


_BASE64_CHARACTERS = frozenset((string.ascii_letters + string.digits + "+/").encode("ascii"))


def export_faults(key_path):
    """What can be seen to be wrong with an encrypted export without its
    password: (characters base64 never holds, bytes left over after the last
    whole 16-byte block). (0, 0) for a file that looks whole. That is all
    there is to see: encrypted bytes look random whatever they are, so a
    changed character that is still base64 shows nothing, and neither does a
    file cut off exactly where a block ends."""
    body = b"".join(read_key_export(key_path).split()).rstrip(b"=")
    kept = [byte for byte in body if byte in _BASE64_CHARACTERS]
    decoded_length = len(kept) * 3 // 4
    return len(body) - len(kept), (decoded_length - 16) % 16


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_extract(tar, member):
    """Extract one named member to the current directory, by its basename, as a
    plain file. Reading the one member's bytes and writing them out ourselves
    means a member that is a symlink, device, or a traversal path is never
    honoured as such on any Python version (the 3.12 'data' filter did this only
    there). Belt-and-suspenders: the archive's own fingerprint is verified before
    it is opened."""
    info = tar.getmember(member)
    if not info.isfile():
        raise ValueError(f"{member} in the archive is not a regular file")
    src = tar.extractfile(info)
    if src is None:
        raise ValueError(f"could not read {member} from the archive")
    with src, open(os.path.basename(member), "wb") as out:
        shutil.copyfileobj(src, out)


DOWNLOAD_TIMEOUT = 60          # seconds to wait for the wordlist server
DOWNLOAD_CAP = 200 * 1024 * 1024   # refuse a body larger than this (rockyou is ~53 MB)


def _require_https(url, what):
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError(f"refusing a non-HTTPS {what}: {url!r}")


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _require_https(newurl, "redirect target")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _https_only_opener():
    """An opener that can speak HTTPS and nothing else. urllib's default opener
    also handles http://, ftp:// and file://, follows a redirect to any of them,
    and routes through whatever proxy the environment names. This one is built
    from the HTTPS handler alone, checks each redirect target before requesting
    it, and reads no proxy settings, so the only connection it can make is TLS
    straight to the host in the URL."""
    opener = urllib.request.OpenerDirector()
    for handler in (urllib.request.HTTPSHandler(),
                    _HttpsOnlyRedirects(),
                    urllib.request.HTTPDefaultErrorHandler(),
                    urllib.request.HTTPErrorProcessor()):
        opener.add_handler(handler)
    return opener


def download_file(url, dest, timeout=DOWNLOAD_TIMEOUT, cap=DOWNLOAD_CAP):
    """One of the tool's two network calls: download `url` to `dest`. Used only
    to get the public rockyou wordlist, which is then checked against a pinned
    SHA-256 before anything reads it. A timeout stops a stalled server hanging
    the tool, and a size cap stops a surprise huge body filling the disk; the
    fingerprint check is what actually establishes trust in the bytes.

    The request goes through _https_only_opener, so an http://, file:// or
    ftp:// hop is refused before it is requested rather than noticed afterwards.
    The final URL is checked once more before a byte is written. The SHA-256 pin
    is the real trust anchor; this keeps a downgrade from ever leaving the
    machine."""
    _require_https(url, "download URL")
    with _https_only_opener().open(url, timeout=timeout) as resp:
        _require_https(resp.geturl(), "final URL")
        with open(dest, "wb") as out:
            read = 0
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                read += len(chunk)
                if read > cap:
                    out.close()
                    os.remove(dest)
                    raise ValueError(f"download exceeded {cap} bytes; refusing it")
                out.write(chunk)
    return dest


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


# ----------------------------------------------------------------------------
# the MultiBit non-ASCII password bug (Pascal Bergeron's finding)
#
# MultiBit Classic passed the typed password to Spongy Castle's
# PKCS5PasswordToBytes, which narrows each 16-bit Java char to one byte with a
# plain (byte) cast - keeping the low byte, discarding the high. So a character
# above U+00FF (Cyrillic, Arabic, CJK, emoji) was stored as just its low byte,
# and even a Latin-1 accented letter (e.g. é) was stored as one byte, not its
# UTF-8 form. A cracker feeding UTF-8 candidates therefore hashes the wrong bytes
# and misses, even with the right password. We replicate what MultiBit actually
# hashed so hashcat tests the exact bytes the wallet used.
#   pascal-bergeron.com/en/posts/multibit-corrupt-password

MULTIBIT_WORDLIST = "frags-multibit.txt"


def multibit_truncate(text):
    """The bytes MultiBit Classic actually hashed for `text`: the low byte of
    each UTF-16 code unit (what a Java (byte) cast of each char keeps). ASCII is
    unchanged; anything above U+00FF loses its high byte(s). Verified against
    Bergeron's examples: 't' -> 74, '€' -> AC."""
    return text.encode("utf-16-be")[1::2]


def as_it_was_typed(stored, remembered):
    """A found password as text a person would know. hashcat reports the bytes
    MultiBit stored. Where a remembered chunk with characters outside ASCII
    was stored as some of them, the chunk is put back. Other bytes that are
    not UTF-8 read as the characters with those code points, which MultiBit
    stored as exactly those bytes, so the reveal opens the wallet with the
    text either way."""
    for text in sorted({chunk for chunk in remembered if has_non_ascii(chunk)},
                       key=len, reverse=True):
        kept = multibit_truncate(text)
        at = stored.find(kept)
        if at >= 0:
            return (as_it_was_typed(stored[:at], remembered) + text
                    + as_it_was_typed(stored[at + len(kept):], remembered))
    try:
        return stored.decode("utf-8")
    except UnicodeDecodeError:
        return stored.decode("latin-1")


def has_non_ascii(text):
    return any(ord(c) > 0x7F for c in text)


def _as_a_wordlist_line(stored):
    """Stored bytes as hashcat reads them back from one line of a word list.
    hashcat ends a line at a line break, cannot hold a NUL, trims a carriage
    return or space off the end, and decodes a line written as $HEX[...], so
    bytes any of that would change are written in that hex form."""
    awkward = (any(byte in stored for byte in (0x00, 0x0A, 0x0D))
               or stored.startswith(b"$HEX[") or stored != stored.strip())
    return b"$HEX[" + stored.hex().encode() + b"]" if awkward else stored


def write_truncated_wordlist(words, out_path=MULTIBIT_WORDLIST):
    """Write each candidate as the bytes MultiBit would have hashed, one per
    line, for hashcat to test. Deduped. Returns how many were written."""
    seen = set()
    with open(out_path, "wb") as f:
        for w in words:
            b = multibit_truncate(w)
            if not b or b in seen:
                continue
            seen.add(b)
            f.write(_as_a_wordlist_line(b) + b"\n")
    return len(seen)


# ----------------------------------------------------------------------------
# a password typed with the computer set to another keyboard layout
#
# keyboard_layouts.retype says what the computer received. These turn that
# into what hashcat reads: lists of the chunks and of common words as each
# mix-up types them, and the keys of the number row and the symbol keys as
# sets for a mask. Everything is written as the bytes MultiBit stored, since
# most mix-ups type characters outside ASCII.

LAYOUT_CHUNKS = "frags-layouts.txt"
LAYOUT_CHUNKS_TYPED = "frags-layouts-typed.txt"
LAYOUT_WORDS = "words-layouts.txt"

_SYMBOL_KEYS = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"


def write_retyped_list(texts, mixups, system, out_path, typed_path=None):
    """Write each text as every mix-up that changes it types it, in the bytes
    MultiBit stored, and return how many lines that made. typed_path gets the
    same as text, which is what a find is shown as: the stored bytes of a
    Cyrillic or Greek letter do not say which letter it was."""
    typed = sorted(keyboard_layouts.retyped(texts, mixups, system))
    if typed_path:
        Path(typed_path).write_text("".join(line + "\n" for line in typed), encoding="utf-8")
    return write_truncated_wordlist(typed, out_path)


def _with_what_their_keys_type(characters, mixups, system):
    typed = keyboard_layouts.keys_retyped(characters, mixups, system)
    return list(characters) + [key for key in typed if key not in characters]


def number_row_keys(mixups, system):
    """The ten digits and whatever their keys type under these mix-ups. On a
    French computer the number row types letters and symbols until Shift is
    held, so a year on the end of a password is four of those."""
    return _with_what_their_keys_type(string.digits, mixups, system)


def symbol_keys(mixups, system):
    return _with_what_their_keys_type(_SYMBOL_KEYS, mixups, system)


def keys_as_stored_hex(characters):
    """A set of characters as hashcat takes it under --hex-charset: the byte
    MultiBit stored for each, once. A zero byte cannot go in a set."""
    stored = []
    for character in characters:
        stored += [byte for byte in multibit_truncate(character)
                   if byte and byte not in stored]
    return bytes(stored).hex()


# Which layouts this computer is set to is a place to start the keyboard
# questions from. Each system keeps them in its own settings, and they are
# read from there: a file on macOS and Linux, the registry on Windows. No
# program is started for it and nothing is written.
MAC_KEYBOARD_SETTINGS = Path("Library") / "Preferences" / "com.apple.HIToolbox.plist"
XKB_KEYBOARD_FILE = Path("/etc/default/keyboard")
WINDOWS_KEYBOARD_KEY = "Keyboard Layout\\Preload"


def mac_keyboard_names(path):
    """The names of the keyboard layouts enabled in a macOS settings file."""
    try:
        sources = plistlib.loads(Path(path).read_bytes()).get("AppleEnabledInputSources")
    except (OSError, ValueError, AttributeError, plistlib.InvalidFileException):
        return []
    return [source.get("KeyboardLayout Name") for source in sources or []
            if isinstance(source, dict) and source.get("InputSourceKind") == "Keyboard Layout"]


def xkb_settings(path):
    """(layouts, variants) as a Linux keyboard file gives them, each a list
    with commas between."""
    held = {}
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines:
        name, _, value = line.partition("=")
        held[name.strip()] = value.strip().strip("\"'")
    return held.get("XKBLAYOUT", ""), held.get("XKBVARIANT", "")


def windows_keyboard_ids():
    """The numbers of the keyboard layouts this Windows user has loaded."""
    if winreg is None:
        raise OSError("this system has no registry")
    ids = []
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WINDOWS_KEYBOARD_KEY) as key:
        for at in range(winreg.QueryInfoKey(key)[1]):
            ids.append(winreg.EnumValue(key, at)[1])
    return ids


def keyboards_of_this_computer():
    """The layouts this computer is set to, or none where its settings cannot
    be read. The wallet may have been made on another computer, so this is a
    guess to offer and never an answer."""
    try:
        if sys.platform == "darwin":
            return keyboard_layouts.layouts_for_mac_names(
                mac_keyboard_names(Path.home() / MAC_KEYBOARD_SETTINGS))
        if sys.platform == "win32":
            return keyboard_layouts.layouts_for_windows_ids(windows_keyboard_ids())
        return keyboard_layouts.layouts_for_xkb(*xkb_settings(XKB_KEYBOARD_FILE))
    except (OSError, RuntimeError, ValueError, ImportError):
        return []


# A password pasted from a spreadsheet or another field often carries a stray
# trailing space, tab, or line break the person never sees. MultiBit hashed
# those bytes as part of the password, so the real password can be "theirs" plus
# one or two of these. hashcat tests them as a mask of this exact byte set (given
# as hex so a carriage return and newline survive - a .hcchr file would have them
# stripped as its own line ending). The same bytes drive the reveal's fallback.
WS_CHARSET_HEX = "20090d0a"           # space, tab, CR, LF
_WS_BYTES = bytes.fromhex(WS_CHARSET_HEX)


def ws_trailings(max_len=2):
    """Every trailing run of 1..max_len whitespace/control bytes a pasted
    password might carry, as bytes - for the reveal to retry a found or typed
    password that is right but for an invisible trailing character."""
    out = []
    for n in range(1, max_len + 1):
        out.extend(bytes(combo) for combo in itertools.product(_WS_BYTES, repeat=n))
    return out


_B58 = set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")


_B58_INDEX = {ch: i for i, ch in enumerate(
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")}


def _b58decode(s):
    """Decode a Base58 string to bytes, or None if it holds a non-Base58
    character. Leading '1's are leading zero bytes, as Bitcoin's Base58 does."""
    n = 0
    for ch in s:
        if ch not in _B58_INDEX:
            return None
        n = n * 58 + _B58_INDEX[ch]
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


def wif_checksum_ok(token):
    """True if `token` is a valid Base58Check WIF private key: it decodes, carries
    the 0x80 version byte, and its last four bytes are the double-SHA256 checksum
    of the rest. This is the real test that a decrypt produced a key, where
    looks_like_wif only checks the shape."""
    raw = _b58decode(token)
    if raw is None or len(raw) < 5 or raw[0] != 0x80:
        return False
    body, checksum = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] == checksum


def wif_keys(text):
    """The private keys in a decrypted export, in file order, and how many of
    its other lines are not one. A line is a key only when its first word
    passes the Base58Check test, so nothing else in the file is ever handed on
    as a key. Blank lines and the '#' comment header MultiBit writes are
    expected and not counted."""
    keys, others = [], 0
    for line in (text or "").splitlines():
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        if wif_checksum_ok(words[0]):
            keys.append(words[0])
        else:
            others += 1
    return keys, others


def confirmed_wif(text):
    """True if `text` holds at least one checksum-valid WIF key. Used at the
    reveal gate, so a wrong password's random output is never shown as if it
    were the private key."""
    return bool(wif_keys(text)[0])


def decode_plain(text):
    """The raw password bytes behind one of hashcat's cracked plains. hashcat
    wraps a plain that holds awkward bytes - a control byte, anything
    non-printable, and from version 7 a space at the end - as $HEX[...], so
    the literal string is not the password. Unwrap that to the exact bytes; a
    plain token is just its UTF-8."""
    if text.startswith("$HEX[") and text.endswith("]"):
        try:
            return bytes.fromhex(text[5:-1])
        except ValueError:
            pass
    return text.encode("utf-8", "surrogateescape")


def looks_like_wif(text):
    """True if the decrypted text holds at least one WIF private key (base58,
    starting 5/K/L, ~51-52 chars). Distinguishes a correct decrypt from the
    random bytes a wrong password yields, so a reveal can try more than one
    password encoding and keep the one that works."""
    if not text:
        return False
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        tok = line.split()[0]
        if tok[:1] in "5KL" and 50 <= len(tok) <= 53 and set(tok) <= _B58:
            return True
    return False


# A batch can hold a byte that is no UTF-8: --run hands on a mask as it was
# typed, and what MultiBit kept of an accented letter is one such byte. Python
# carries it through text as a lone surrogate, and it is written to the run log
# and read back the same way, so that the batch is known again by its words.
AS_TYPED = {"encoding": "utf-8", "errors": "surrogateescape"}


def log(line):
    with open("runlog.txt", "a", **AS_TYPED) as f:
        f.write(line + "\n")


def read_run_log():
    """The run log as text, or empty when nothing has been run."""
    try:
        return Path("runlog.txt").read_text(**AS_TYPED)
    except FileNotFoundError:
        return ""


def run_log_lines(text):
    """A run log's lines as log() wrote them. str.splitlines() also breaks a
    line at a form feed and at the Unicode line separators, and text typed
    into a shape can hold those."""
    return text.split("\n")


_STARTS_A_BATCH = re.compile(r"\[([^\]]*)\] RUN ")


def batch_started_on(line):
    """(time, signature) of the batch a run-log line starts, or None. Such a
    line begins with its time in brackets. The lines under it are indented, and
    one of them holds the batch as it was asked for: text typed into a shape
    can read like anything, the start of a batch included."""
    start = _STARTS_A_BATCH.match(line)
    return (start.group(1), line[start.end():].strip()) if start else None


def load_prefs():
    """The settings kept in the working folder, or none for a file that is
    missing, is not JSON, or holds something other than settings."""
    try:
        held = json.loads(Path(PREFS_FILE).read_text(encoding="utf-8"))
    except Exception:
        return {}
    return held if isinstance(held, dict) else {}


def save_prefs(prefs):
    try:
        Path(PREFS_FILE).write_text(json.dumps(prefs, indent=2) + "\n", encoding="utf-8")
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


def _progress_line(obj, batch_total=None, offset=0):
    """Turn one hashcat JSON status block into a short, calm line.

    A mask FILE runs as several masks back to back, and hashcat's progress
    counts only the CURRENT mask - it resets to zero each time a new mask
    starts, so a naive percentage jumps backwards. guess_base_offset/_count say
    which mask of how many we're on, which turns the per-mask progress into one
    smooth figure across the whole batch.

    offset is for a --skip jump-in: hashcat then counts candidates from the skip
    point and reports only the keyspace past it, so its percentage looks like a
    fresh start near 0%. offset (the candidates skipped) folds them back in, so
    the line shows the true place in the whole keyspace."""
    done, seg_total = (obj.get("progress") or [0, 0])[:2]
    guess = obj.get("guess") or {}
    base_count = guess.get("guess_base_count") or 1
    base_offset = guess.get("guess_base_offset") or 1
    within = (done / seg_total) if seg_total else 0.0
    frac = (((base_offset - 1) + within) / base_count) if base_count > 1 else within
    frac = min(1.0, max(0.0, frac))
    grand = batch_total or (seg_total * base_count if base_count > 1 else seg_total)
    done_now = int(frac * grand)
    if offset:
        grand = offset + seg_total
        done_now = offset + done
        frac = (done_now / grand) if grand else 0.0
    speed = sum(d.get("speed", 0) for d in obj.get("devices", []))
    parts = [f"  working {100.0 * frac:5.1f}%",
             f"{_human(done_now)} / {_human(grand)} guesses"]
    # For tiny batches the "speed" is startup overhead, not real throughput -
    # showing it just misleads. Only report a rate once the batch is big enough.
    if grand >= 5_000_000:
        parts.append(f"{_human(speed)} passwords/sec")
        if speed > 0:
            parts.append(_eta((grand - done_now) / speed))
    return "   |   ".join(parts)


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


def _mask_positions(mask):
    """A mask taken apart: each position is a set such as ?d, or one character
    that stands for itself."""
    positions, at = [], 0
    while at < len(mask):
        step = 2 if mask[at] == "?" and at + 1 < len(mask) else 1
        positions.append(mask[at:at + step])
        at += step
    return positions


def _mask_lengths(mask):
    """The mask at every length hashcat's --increment would try: its first
    position alone, its first two, and so on up to all of it."""
    positions = _mask_positions(mask)
    return ["".join(positions[:length]) for length in range(1, len(positions) + 1)]


def growing_mask_keyspace(mask):
    """How many strings a mask matches when it runs with --increment."""
    return sum(mask_keyspace(shorter) for shorter in _mask_lengths(mask))


_LINE_COUNTS = {}


def count_lines(path):
    if not path or not Path(path).exists():
        return 0
    stat = Path(path).stat()
    key = (str(path), stat.st_size, stat.st_mtime)
    if key not in _LINE_COUNTS:          # counting 14M rockyou lines is slow; the
        with open(path, "rb") as f:      # menu re-renders often, so cache per file
            _LINE_COUNTS[key] = sum(1 for _ in f)
    return _LINE_COUNTS[key]


def rule_count(path):
    if not Path(path).exists():
        return 1
    n = sum(1 for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#"))
    return max(n, 1)


# hashcat drops a rule with more functions than this from a rule file and
# carries on with the rest, and a chunk costs one function a character.
RULE_FUNCTIONS_MAX = 31


def rule_functions(text):
    """How many functions a rule spends on putting `text` beside a word: one
    for each byte MultiBit stored."""
    return len(multibit_truncate(text))


def _in_a_rule(byte):
    """One stored byte as the character a rule function adds. hashcat reads
    \\xNN there as the byte itself, which carries what is not plain text."""
    return chr(byte) if 0x20 <= byte < 0x7F else f"\\x{byte:02x}"


def chunks_a_rule_can_carry(words_path):
    """The chunks in a file that fit in one hashcat rule."""
    chunks = Path(words_path).read_text(encoding="utf-8").splitlines()
    return [chunk for chunk in chunks if chunk and rule_functions(chunk) <= RULE_FUNCTIONS_MAX]


def count_no_rule_can_carry(words_path):
    """How many chunks in a file are too long for one hashcat rule."""
    chunks = Path(words_path).read_text(encoding="utf-8").splitlines()
    return sum(1 for chunk in chunks if rule_functions(chunk) > RULE_FUNCTIONS_MAX)


_CARRIED_COUNTS = {}


def count_a_rule_can_carry(words_path):
    """How many lines of a list fit in one hashcat rule each, which is how
    many rules the list makes. Nothing for a list that cannot be read. The
    search sizes every shape it might run, so the count is kept for as long
    as the file stays as it is."""
    try:
        stat = os.stat(words_path)
        key = (str(words_path), stat.st_size, stat.st_mtime)
        if key not in _CARRIED_COUNTS:
            _CARRIED_COUNTS[key] = len(chunks_a_rule_can_carry(words_path))
    except (OSError, UnicodeError):
        return 0
    return _CARRIED_COUNTS[key]


def _prepend_rule(word):
    """A hashcat rule that prepends `word` to each candidate (insert each
    character at the front, last first, so the order comes out right)."""
    return "".join("^" + _in_a_rule(byte) for byte in reversed(multibit_truncate(word)))


def _append_rule(word):
    """A hashcat rule that appends `word` to each candidate."""
    return "".join("$" + _in_a_rule(byte) for byte in multibit_truncate(word))


# ----------------------------------------------------------------------------
# baking a "wrap" around a big word into a rule file
#
# hashcat draws from one word list per run. To search e.g. a chunk, then "!@",
# then a rockyou word, we keep rockyou as the list and bake everything around
# the word (the chunk and the symbols) into rules - one rule per combination,
# prepending what comes before the word and appending what comes after. This is
# the same mechanism that recovered the real wallet.

AFFIX_RULE_FILE = "shape.rule"
# The symbols baked into a rule file are the 33 a hashcat ?s mask tries, the
# space among them (see _SYMBOLS below). hashcat reads the character after ^
# or $ as the one to add, so a space there is the space itself and not the
# gap between two functions.
_RULE_SYMBOLS = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
_CHARSETS = {
    "d": string.digits,
    "l": string.ascii_lowercase,
    "u": string.ascii_uppercase,
    "s": _RULE_SYMBOLS,
}
_CHARSETS["a"] = _CHARSETS["l"] + _CHARSETS["u"] + _CHARSETS["d"] + _CHARSETS["s"]


def _segment_costs(seg, chunk_words):
    """How many of a wrap segment's concrete strings cost each number of rule
    functions, as {functions: strings}, or None if it isn't a kind we can
    bake (anything but the big word)."""
    kind = seg[0]
    if kind == "lit":
        return {rule_functions(seg[1]): 1}
    if kind == "chunks":
        costs = {}
        for chunk in chunk_words:
            costs[rule_functions(chunk)] = costs.get(rule_functions(chunk), 0) + 1
        return costs
    if kind == "set" and seg[1] in _CHARSETS:
        _cls, lo, hi = seg[1], seg[2], seg[3]
        return {length: len(_CHARSETS[seg[1]]) ** length for length in range(lo, hi + 1)}
    return None


def _segment_count(seg, chunk_words):
    """How many concrete strings a wrap segment stands for, or None if it isn't
    a kind we can bake."""
    costs = _segment_costs(seg, chunk_words)
    return None if costs is None else sum(costs.values())


def _segment_strings(seg, chunk_words):
    kind = seg[0]
    if kind == "lit":
        return [seg[1]]
    if kind == "chunks":
        return list(chunk_words)
    _cls, lo, hi = seg[1], seg[2], seg[3]
    chars = _CHARSETS[seg[1]]
    out = []
    for length in range(lo, hi + 1):
        out.extend("".join(combo) for combo in itertools.product(chars, repeat=length))
    return out


def _side_count(segments, chunk_words):
    """Concrete strings one side of the word expands to, or None if unbakeable.
    An empty side is one empty string."""
    total = 1
    for seg in segments:
        n = _segment_count(seg, chunk_words)
        if n is None:
            return None
        total *= n
    return total


def _side_strings(segments, chunk_words):
    options = [_segment_strings(seg, chunk_words) for seg in segments]
    return ["".join(combo) for combo in itertools.product(*options)]


def _side_costs(segments, chunk_words):
    """How many of one side's concrete strings cost each number of rule
    functions, as {functions: strings}. An empty side is one string that
    costs nothing."""
    side = {0: 1}
    for seg in segments:
        joined = {}
        for so_far, ways in side.items():
            for more, strings in _segment_costs(seg, chunk_words).items():
                joined[so_far + more] = joined.get(so_far + more, 0) + ways * strings
        side = joined
    return side


def _all_ways_to_wrap(prefix_segs, suffix_segs, chunk_words):
    """Every way the parts before and after a word go around it, whether or
    not hashcat can run it. Raises ValueError if a part can't be baked or
    there is nothing to wrap with."""
    before = _side_count(prefix_segs, chunk_words)
    after = _side_count(suffix_segs, chunk_words)
    if before is None or after is None:
        raise ValueError(
            "I can't bake that kind of part around a word. Use your chunks, "
            "digits, symbols, letters, or exact text around 'a word from the list'.")
    if before * after == 0:
        raise ValueError("there's nothing to wrap around the word (did you add any chunks?)")
    return before * after


def _ways_a_rule_can_carry(prefix_segs, suffix_segs, chunk_words):
    after = _side_costs(suffix_segs, chunk_words)
    return sum(prefixes * suffixes
               for before, prefixes in _side_costs(prefix_segs, chunk_words).items()
               for behind, suffixes in after.items()
               if before + behind <= RULE_FUNCTIONS_MAX)


def ways_too_long_to_wrap(prefix_segs, suffix_segs, chunk_words):
    """How many ways to wrap the word a batch leaves out, each for costing
    more functions than hashcat takes in one rule."""
    return (_all_ways_to_wrap(prefix_segs, suffix_segs, chunk_words)
            - _ways_a_rule_can_carry(prefix_segs, suffix_segs, chunk_words))


def ways_to_wrap(prefix_segs, suffix_segs, chunk_words, cap):
    """How many ways the parts before and after a word go around it in a rule
    hashcat will run, each of them one rule to bake. The ways that come to
    more than RULE_FUNCTIONS_MAX characters are not among them (see
    ways_too_long_to_wrap). Raises ValueError if a part can't be baked, if
    there is nothing to wrap with, if there are more ways than cap, or if
    every way is too long."""
    total = _all_ways_to_wrap(prefix_segs, suffix_segs, chunk_words)
    if total > cap:
        raise ValueError(
            f"that would make {total:,} ways to wrap the word, too many to bake in "
            f"(limit {cap:,}). Narrow it: fewer symbols or letters, a known length "
            f"instead of a range, or exact text if you remember it.")
    carried = _ways_a_rule_can_carry(prefix_segs, suffix_segs, chunk_words)
    if not carried:
        raise ValueError(
            f"everything this shape puts around the word comes to more than "
            f"{RULE_FUNCTIONS_MAX} characters, and hashcat takes no more than that "
            f"around one word. Put less around the word, or use shorter chunks.")
    return carried


def write_affix_rules(prefix_segs, suffix_segs, chunk_words, out_path, cap):
    """Bake the parts before and after the word into a rule file: one rule per
    (prefix, suffix) pair hashcat will run, prepending the prefix and
    appending the suffix. Returns the number of rules. Raises ValueError
    where ways_to_wrap does.

    A pair that costs more than RULE_FUNCTIONS_MAX functions is not written.
    hashcat would drop its rule and end the batch as searched all the same."""
    ways_to_wrap(prefix_segs, suffix_segs, chunk_words, cap)
    prefixes = _side_strings(prefix_segs, chunk_words)
    suffixes = _side_strings(suffix_segs, chunk_words)
    lines = []
    for pre in prefixes:
        pre_rule = _prepend_rule(pre)
        for suf in suffixes:
            if rule_functions(pre) + rule_functions(suf) > RULE_FUNCTIONS_MAX:
                continue
            suf_rule = _append_rule(suf)
            rule = " ".join(part for part in (pre_rule, suf_rule) if part)
            lines.append(rule or ":")
    Path(out_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


def affix_stats(path, side="suffix", top_n=12, limit=2_000_000):
    """The most common affixes in a wordlist, as evidence for the workshop's
    suggested pools. An affix is the run of non-letters at the end (suffix) or
    start (prefix) of a line - e.g. "love123" -> "123". Returns
    [(token, count, percent_of_lines_scanned)], most common first. Scans at most
    `limit` lines so a 14M-line list stays quick."""
    pattern = re.compile(r"[^a-zA-Z]+$" if side == "suffix" else r"^[^a-zA-Z]+")
    counts = {}
    scanned = 0
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            if scanned >= limit:
                break
            scanned += 1
            match = pattern.search(line.rstrip("\n"))
            if match:
                tok = match.group()
                counts[tok] = counts.get(tok, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:top_n]
    return [(tok, c, 100.0 * c / max(scanned, 1)) for tok, c in ranked]


def cumulative_tried(log_text):
    """How many candidates every completed run has searched, totalled from the
    `tried=<n>` marker on each outcome line of runlog.txt. Old lines without
    one count as zero. The other lines name a batch by its words, and text
    typed into a shape may read like a marker."""
    total = 0
    for line in run_log_lines(log_text):
        outcome = line.strip().lower()
        if outcome.startswith(("no match", "cracked")):
            total += _parse_field(outcome, "tried=") or 0
    return total


# ----------------------------------------------------------------------------
# the workshop: compose a two-part attempt and compile it to a hashcat command
#
# A part is ("list"|"mask"|"none", value, size, label). An attempt is a left
# part and a right part, read in that order. The pair maps onto hashcat's fast
# modes: a list alone is -a 0, a mask alone is -a 3, list+mask is -a 6, mask+list
# is -a 7, mask+mask folds into one -a 3, and list+list prepends/appends the
# smaller list to the larger as a rule file (-a 0 ... -r). Two large lists are
# refused - that is the slow -a 1 combinator, which we never want.
# ----------------------------------------------------------------------------
WORKSHOP_RULE_FILE = "workshop.rule"
WORKSHOP_RULE_CAP = 100_000       # most rules (= smaller list's lines) we'll build

NO_PART = ("none", None, 0, "")


def list_part(path, label=None):
    n = count_lines(path)
    return ("list", path, n, label or f"{Path(path).name} ({_human(n)})")


def mask_part(tokens, label=None):
    return ("mask", tokens, mask_keyspace(tokens), label or tokens)


def write_append_rules(words_path, out_path=WORKSHOP_RULE_FILE):
    """Turn a list of chunks into a rule file that appends each one hashcat
    would accept, and return how many that is."""
    rules = [_append_rule(chunk) for chunk in chunks_a_rule_can_carry(words_path)]
    Path(out_path).write_text("\n".join(rules) + "\n", encoding="utf-8")
    return len(rules)


def _off_the_option_parser(charset, mask):
    """(charset flags, mask) with the mask fit to be a command-line word.

    hashcat reads any word that starts with a dash as options. A mask built
    from the chunk '-office' and two digits would be taken as '-o ffice?d?d':
    save what you find to a file of that name. hashcat then runs its default
    mask instead, writes a match to that file and prints nothing, so the search
    reports no match while the password sits on disk. A leading dash is
    therefore spelled as a custom charset holding only the dash, which guesses
    exactly the same strings. The slot is the first one the flags leave free;
    they are filled in order, which _split_custom_charsets relies on too."""
    if not mask.startswith("-"):
        return charset, mask
    slot = str(len(charset) // 2 + 1)
    return charset + ["-" + slot, "-"], "?" + slot + mask[1:]


def compile_attempt(left, right):
    """Turn a two-part composition into (hashcat_args, keyspace, label)."""
    parts = [p for p in (left, right) if p[0] != "none"]
    if not parts:
        raise ValueError("nothing to try")
    if len(parts) == 1:
        kind, value, size, label = parts[0]
        if kind != "mask":
            return (["-a", "0", value], size, label)
        charset, mask = _off_the_option_parser([], value)
        return (charset + ["-a", "3", mask], size, label)
    (ak, av, asz, al), (bk, bv, bsz, bl) = parts
    label = f"{al} + {bl}"
    size = asz * bsz
    if ak == "list" and bk == "mask":
        charset, mask = _off_the_option_parser([], bv)
        return (charset + ["-a", "6", av, mask], size, label)
    if ak == "mask" and bk == "list":
        charset, mask = _off_the_option_parser([], av)
        return (charset + ["-a", "7", mask, bv], size, label)
    if ak == "mask" and bk == "mask":
        charset, mask = _off_the_option_parser([], av + bv)
        return (charset + ["-a", "3", mask], size, label)
    if min(asz, bsz) > WORKSHOP_RULE_CAP:
        # both sides are big word lists: the combinator glues every word of one
        # to every word of the other. The caller shows the (large) size first.
        return (["-a", "1", av, bv], size, label)
    baked, listed, listed_size = (av, bv, bsz) if asz <= bsz else (bv, av, asz)
    if not count_a_rule_can_carry(baked):
        raise ValueError(
            f"every line of {Path(baked).name} is longer than {RULE_FUNCTIONS_MAX} "
            f"characters, and hashcat puts no more than that beside a word.")
    if asz <= bsz:
        rules = write_prepend_rules(av, WORKSHOP_RULE_FILE)      # av in front of each bv word
    else:
        rules = write_append_rules(bv, WORKSHOP_RULE_FILE)       # bv after each av word
    return (["-a", "0", listed, "-r", WORKSHOP_RULE_FILE], rules * listed_size, label)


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
        chunks = [w for w in Path(src).read_text(encoding="utf-8").splitlines() if w][:n]
    if not chunks:
        return placeholders[:n]
    return [chunks[i % len(chunks)] for i in range(n)]


def write_prepend_rules(words_path, out_path=FRAG_RULE_FILE):
    """Turn a list of chunks into a rule file that prepends each one hashcat
    would accept, and return how many that is."""
    rules = [_prepend_rule(chunk) for chunk in chunks_a_rule_can_carry(words_path)]
    Path(out_path).write_text("\n".join(rules) + "\n", encoding="utf-8")
    return len(rules)


def _in_mask_file(mask):
    """A command-line mask or character set, written so that a mask file reads
    it the same. On the command line a comma and a backslash are plain
    characters. In a mask file a comma ends a character-set column and a
    backslash escapes what follows."""
    return mask.replace("\\", "\\\\").replace(",", "\\,")


def _mask_escape(text):
    """Literal text as part of a mask-file line: '?' -> '??', then the comma
    and backslash as _in_mask_file writes them."""
    return _in_mask_file(text.replace("?", "??"))


_CHARSET_FLAG = {"-1": 0, "-2": 1, "-3": 2, "-4": 3}


def _split_custom_charsets(flags):
    """Separate custom-charset flags (-1 ?l?u, ...) from the rest. Returns the
    charset values in slot order (?1, ?2, ...) and the other flags unchanged."""
    found, kept, j = {}, [], 0
    while j < len(flags):
        if flags[j] in _CHARSET_FLAG and j + 1 < len(flags):
            found[_CHARSET_FLAG[flags[j]]] = flags[j + 1]
            j += 2
        else:
            kept.append(flags[j])
            j += 1
    return [found[k] for k in sorted(found)], kept


def _fast_wordmask(args):
    """Rewrite a slow '-a 6 <small list> <mask>' to a fast '-a 3' mask file.

    hashcat rejects --custom-charsetX (-1 ?l?u) alongside a mask FILE, so any
    custom charsets move INTO the file as leading comma columns on each line
    (?l?u,word?1?1) instead of staying on the command line. A mask that grows
    (--increment) is written out one length to a line, so the file says what is
    searched whatever the installed hashcat makes of --increment beside a mask
    file. Anything that isn't this shape is returned unchanged."""
    if "-a" not in args or "--hex-charset" in args:
        return args          # a hex-charset hybrid (the whitespace pass) can't be
        #                      folded into a comma-column mask file; run it as-is
    i = args.index("-a")
    rest = args[i + 2:]
    if args[i + 1] != "6" or len(rest) != 2:
        return args
    wordlist, mask = rest
    if not Path(wordlist).is_file() or count_lines(wordlist) > SMALL_BASE:
        return args
    if any(has_non_ascii(word) for word in args):
        return args          # typed text outside ASCII reaches hashcat as the
        #                      bytes MultiBit stored (see typed_text_in_a_file)
    try:
        text = Path(wordlist).read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return args          # a raw-byte list (the MultiBit non-Latin one): let
        #                      hashcat read it natively instead of rewriting it
    if "$HEX[" in text or not text.isascii():
        return args          # hashcat decodes such a line of a word list and
        #                      would read it as plain text in a mask, and text
        #                      outside ASCII is tested as the bytes of its list
    charsets, kept = _split_custom_charsets(args[:i])
    masks = [mask]
    if "--increment" in kept or "-i" in kept:
        if any(option.startswith("--increment-") for option in kept):
            return args
        kept = [option for option in kept if option not in ("--increment", "-i")]
        masks = _mask_lengths(mask)
    prefix = "".join(_in_mask_file(c) + "," for c in charsets)
    words = [w for w in text.splitlines() if w]
    lines = [prefix + _mask_escape(w) + _in_mask_file(m) for w in words for m in masks]
    if any(line.startswith("#") for line in lines):
        return args          # a .hcmask line starting with '#' is read as a
        #                      comment and dropped; run as -a 6 so the chunk (e.g.
        #                      one starting with '#') is still tested
    Path(MASK_FILE).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return kept + ["-a", "3", MASK_FILE]


TYPED_MASK_FILE = "typed-mask.hcmask"

# attack mode -> (how many operands follow it, which of them is the mask)
_MASK_OPERAND = {"3": (1, 0), "6": (2, 1), "7": (2, 0)}


def _holds_typed_text(mask):
    """True if a mask, or a custom set, has a position somebody typed: a
    character that stands for itself, a doubled question mark included."""
    return any(len(position) == 1 or position == "??" for position in _mask_positions(mask))


def _leading_custom_sets(args):
    """(values, rest): the '-1 ?l?u' pairs a batch built here starts with,
    which fill the slots in order, and the words that follow them."""
    values = []
    while len(values) < 4:
        pair = args[2 * len(values):2 * len(values) + 2]
        if len(pair) < 2 or pair[0] != f"-{len(values) + 1}":
            break
        values.append(pair[1])
    return values, args[2 * len(values):]


def _names_a_file(word):
    try:
        return Path(word).is_file()
    except (OSError, ValueError):
        return False


def _stored_bytes(character):
    """The bytes MultiBit stored for one typed character. A byte that came in
    as itself, carried by surrogateescape, stays that byte."""
    if 0xDC80 <= ord(character) <= 0xDCFF:
        return bytes([ord(character) - 0xDC00])
    return multibit_truncate(character)


def _mask_in_stored_bytes(mask):
    """A mask or custom set as hashcat reads it under --hex-charset: each
    typed character as the hex of the bytes MultiBit stored for it, and each
    set such as ?d as it is."""
    return "".join(
        position if len(position) == 2 and position != "??"
        else _stored_bytes(position[-1]).hex()
        for position in _mask_positions(mask))


def typed_text_in_a_file(args):
    """The batch as hashcat is given it. A mask holding text somebody typed is
    read from TYPED_MASK_FILE: a command line can be read from the process
    list by every account on the machine for as long as the batch runs, and a
    file in the working folder only by its owner. The custom sets go into the
    file with it, since hashcat refuses them beside a mask file.

    Only the layout this tool builds is rewritten: the custom sets in slot
    order, then -a with mode 3, 6 or 7, then the mask and the list and nothing
    else. Any other batch was typed after --run, on a command line of this
    tool's own, and is returned as it came."""
    sets, rest = _leading_custom_sets(args)
    if len(rest) < 2 or rest[0] != "-a":
        return args
    mode, operands = rest[1], list(rest[2:])
    expected, mask_at = _MASK_OPERAND.get(mode, (None, None))
    if len(operands) != expected or any(word.startswith("-") for word in operands):
        return args
    mask = operands[mask_at]
    if _names_a_file(mask) or not any(_holds_typed_text(part) for part in sets + [mask]):
        return args
    if any(has_non_ascii(part) for part in sets + [mask]):
        line = ",".join(_mask_in_stored_bytes(part) for part in sets + [mask])
        Path(TYPED_MASK_FILE).write_text(line + "\n", encoding="ascii")
        operands[mask_at] = TYPED_MASK_FILE
        return ["--hex-charset", "-a", mode] + operands
    line = "".join(_in_mask_file(part) + "," for part in sets + [mask])[:-1]
    if "\n" in line or "\r" in line:
        return args
    if line.startswith("#"):
        line = "\\" + line     # hashcat drops a line that starts with '#' as a comment
    Path(TYPED_MASK_FILE).write_bytes((line + "\n").encode("utf-8", "surrogateescape"))
    operands[mask_at] = TYPED_MASK_FILE
    return ["-a", mode] + operands


# The real guesses-per-second this machine reached on the LAST batch we ran,
# read from hashcat's live status. We estimate the next batch from this, not
# from hashcat's synthetic benchmark: the benchmark runs flat out on an ideal
# workload and can be a hundred times faster than a real list- or chunk-based
# batch, so estimating from it promised seconds for batches that took minutes.
_LAST_SPEED = None


def record_speed(hs):
    """Remember the fastest real speed we've seen, for the next estimate."""
    global _LAST_SPEED
    if hs and (_LAST_SPEED is None or hs > _LAST_SPEED):
        _LAST_SPEED = hs


def last_speed():
    return _LAST_SPEED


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


# The lists this tool writes from the chunks, and the copy of each that
# hashcat reads when a line holds text MultiBit stored as other bytes.
STORED_CHUNK_LISTS = {"frags.txt": "frags-stored.txt",
                      "shape-baked.txt": "shape-baked-stored.txt"}


def _as_multibit_stored(path):
    """A chunk list as the bytes MultiBit stored, a line for a line, or None
    for a list of plain text, one that is no chunk list, or one that cannot
    be read. Words from any other list are tested as the bytes in the file."""
    if str(path) not in STORED_CHUNK_LISTS:
        return None
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    if text.isascii():
        return None
    return b"".join(_as_a_wordlist_line(multibit_truncate(line)) + b"\n"
                    for line in text.splitlines())


def chunk_lists_as_multibit_stored(args):
    """The batch with each chunk list that holds text outside ASCII swapped
    for a copy in the bytes MultiBit stored. MultiBit kept the low byte of
    each character, so the text as typed cannot open a wallet it made."""
    given = []
    for arg in args:
        stored = _as_multibit_stored(arg)
        if stored is not None:
            Path(STORED_CHUNK_LISTS[arg]).write_bytes(stored)
            arg = STORED_CHUNK_LISTS[arg]
        given.append(arg)
    return given


def _fingerprint_as_searched(path):
    """A short hash of the guesses a list stands for: the stored bytes of a
    chunk list that has them, the file's contents otherwise. A batch logged
    when such a list was searched as typed text keeps its old identity, so
    it does not count as searched."""
    stored = _as_multibit_stored(path)
    if stored is None:
        return _file_fingerprint(path)
    return hashlib.sha256(stored).hexdigest()[:12]


def _file_fingerprint(path):
    """A short hash of a file's CONTENTS, so a batch counts as 'already run'
    only when the actual guesses match - not just the file name. Change the
    fragments in frags.txt and this changes, even though the path is the same."""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()[:12]


def _on_one_line(word):
    return word.replace("\r", "\\r").replace("\n", "\\n")


def _signature(args):
    """Identify a batch by its flags AND the contents of any list it reads. It
    is one line whatever the words hold, since the run log keeps a batch to a
    line."""
    out = []
    for a in args:
        fp = _fingerprint_as_searched(a) if _names_a_file(a) else None
        out.append(_on_one_line(f"{a}#{fp}" if fp else a))
    return " ".join(out)


def _current_hash_id():
    """A short id for the wallet being attacked, from the hash in hash.txt, so
    'already tried' means 'against THIS wallet'. Without it, the same batch run
    against a different .key in the same folder would be skipped as a duplicate."""
    try:
        return hashlib.sha256(Path("hash.txt").read_bytes()).hexdigest()[:12]
    except OSError:
        return "nohash"


_HASH_MARKER = " ##"
# Ends the identity of a batch whose typed text went to hashcat as the bytes
# MultiBit stored. One logged before that searched the text as UTF-8, and
# does not count as searched.
_AS_STORED = "~stored"


def _batch_signature(args):
    """The runlog identity of a batch: its flags and list contents, tied to the
    wallet it ran against."""
    typed = [word for word in args if has_non_ascii(word) and not _names_a_file(word)]
    return f"{_signature(args)}{_HASH_MARKER}{_current_hash_id()}{_AS_STORED if typed else ''}"


def _restore_key(args):
    return "mbr" + hashlib.sha1(_batch_signature(args).encode(**AS_TYPED)).hexdigest()[:16]


def restore_path(args):
    """Where hashcat keeps this batch's resume point. The name is derived from
    the batch's identity, so re-running the same batch finds the same file - and
    hashcat deletes it when the batch finishes, so its presence means 'stopped
    partway, resume me'."""
    return Path(RUNS_DIR) / f"{_restore_key(args)}.restore"


# hashcat's restore file opens with a version number in four bytes. The folder
# the batch ran in follows as a C string in the next 256, of which hashcat
# reads 255 at most (restore_data_t in its types.h, read_restore in restore.c).
_FOLDER_FIELD_ENDS = 260
_FOLDER_AS_HASHCAT_READS_IT = slice(4, 259)


def _folder_recorded_in(restore_file):
    """The folder a restore file records, in the bytes hashcat would hand to
    chdir(), or None for a file too short to hold one."""
    try:
        with open(restore_file, "rb") as f:
            start = f.read(_FOLDER_FIELD_ENDS)
    except OSError:
        return None
    if len(start) < _FOLDER_FIELD_ENDS:
        return None
    return start[_FOLDER_AS_HASHCAT_READS_IT].split(b"\0", 1)[0]


def _path_as_the_system_reads_it(named):
    """chdir() on Windows reads a path's bytes in the system's code page,
    where Python would read them as UTF-8."""
    return named.decode("mbcs") if os.name == "nt" else named


def recorded_in_this_folder(restore_file):
    """True if the restore file records the folder the tool is in now, under
    any of that folder's names.

    On a resume hashcat changes into the folder its restore file records and
    takes everything its command line names from there: the wallet's hash,
    the lists, and the folders for its own files. A file that records another
    folder came here when its folder was moved or copied, or was planted.
    Either way the position in it is not one a batch in this folder reached,
    and with a folder planted to go with it the batch would search another
    wallet and load compiled kernels this tool never emptied out."""
    named = _folder_recorded_in(restore_file)
    if named is None:
        return False
    try:
        return os.path.samefile(_path_as_the_system_reads_it(named), os.curdir)
    except (OSError, ValueError):
        return False


def resume_flags(args, resumable):
    """Flags that make a run resumable, and pick up where it left off if it was
    stopped before. --restore-position takes the keyspace position from the
    restore file, changes into the folder recorded there, and runs our command
    (not --restore, which in hashcat 8 just prints the stored command and
    stops). So it is passed only for a file that records this folder. A
    hashcat that cannot resume (see can_resume) is told to keep no restore
    file at all, since nothing would ever read it."""
    if not resumable:
        return ["--restore-disable"]
    rp = restore_path(args)
    flags = ["--session", _restore_key(args), "--restore-file-path", str(rp)]
    if recorded_in_this_folder(rp):
        flags.append("--restore-position")
    return flags


def _args_seen(args):
    """True if this batch was already run against THIS wallet (recorded in
    runlog.txt). Different fragments, or a different wallet, count as not seen."""
    sig = _batch_signature(args)
    started = map(batch_started_on, run_log_lines(read_run_log()))
    return any(batch and batch[1] == sig for batch in started)


def _batch_completed(args):
    """True only if a run of this exact batch against THIS wallet FINISHED - a
    'no match' or a crack. A batch that was started and then interrupted does
    not count, so an unattended search resumes it instead of skipping it."""
    sig = _batch_signature(args)
    current = None
    for line in run_log_lines(read_run_log()):
        started = batch_started_on(line)
        if started:
            current = started[1]
            continue
        if current == sig:
            low = line.strip().lower()
            if low.startswith("no match") or low.startswith("cracked"):
                return True
            if low.startswith("stopped"):
                current = None          # that run didn't finish; keep looking
    return False


def _batch_cracked(args):
    """True if the runlog shows a finished run of this exact batch that CRACKED
    the password (not a 'no match'). An unattended search uses this to re-run the
    winning batch and resurface the password, instead of skipping it like an
    exhausted one."""
    sig = _batch_signature(args)
    current = None
    for line in run_log_lines(read_run_log()):
        started = batch_started_on(line)
        if started:
            current = started[1]
            continue
        if current == sig:
            low = line.strip().lower()
            if low.startswith("cracked"):
                return True
            if low.startswith("no match") or low.startswith("stopped"):
                current = None
    return False


def _amplifier(args):
    """Candidates produced per base-keyspace step, for converting a candidate
    count into the --skip position. For -a 0 that's the product of the rule
    counts of its -r files (1 with no rules), since hashcat counts the dictionary
    as the keyspace and amplifies each word by the rules. Returns None for other
    attack modes, where the relationship differs and we don't convert."""
    mode = "0"
    amp = 1
    i = 0
    while i < len(args):
        if args[i] == "-a" and i + 1 < len(args):
            mode = args[i + 1]
            i += 2
            continue
        if args[i] == "-r" and i + 1 < len(args):
            amp *= rule_count(args[i + 1])
            i += 2
            continue
        i += 1
    return amp if mode == "0" else None


def _parse_field(line, key):
    """The count written after key on a run-log line, or None where there is
    none to read: a line that was cut short, or a run of digits too long to be
    a count of guesses."""
    written = re.search(re.escape(key) + r"(\d{1,18})(?!\S)", line)
    return int(written.group(1)) if written else None


def _batch_crack_position(args):
    """The base-keyspace position where this batch cracked - the unit --skip
    wants - so a re-run jumps back near it instead of searching from zero. Reads
    'pos=N' straight. Older logs recorded only the candidate count ('tried=N');
    for -a 0 that converts exactly by dividing by the rule count. None when there
    is nothing usable."""
    sig = _batch_signature(args)
    current = pos = tried = None
    for line in run_log_lines(read_run_log()):
        started = batch_started_on(line)
        if started:
            current = started[1]
            continue
        if current == sig and line.strip().lower().startswith("cracked"):
            low = line.strip().lower()
            pos = _parse_field(low, "pos=") if "pos=" in low else pos
            tried = _parse_field(low, "tried=") if "tried=" in low else tried
    if pos is not None:
        return pos
    if tried is not None:
        amp = _amplifier(args)
        if amp:
            return tried // amp
    return None


# ----------------------------------------------------------------------------
# resuming a batch: run only the lines not already searched
#
# The dedup above skips a batch only when it is byte-for-byte identical to one
# already run. But people EDIT their fragments - add a word, fix a typo - and
# then the whole list would start again from the top. This layer tracks, per
# wallet and per attack, the individual lines of the one file that grows when
# you add a fragment: the wordlist itself, or the rule file the chunks get baked
# into. Appending a word then runs only the new word, not the millions already
# tried. Lines are tracked by a short hash of their text, so reordering or
# removing a line never loses progress. A line counts as done only once the run
# that covered it finished - an interrupted run marks nothing.

RUNS_DIR = ".recover-runs"
DELTA_FILE = ".recover-delta"
_FLAG_TAKES_VALUE = {"-a", "-r", "-1", "-2", "-3", "-4", "-m", "-j", "-k"}


def _parse_attack(args):
    """Pull the mode, the positional operands' indices, and the -r rule index
    out of a hashcat attack's args."""
    mode, positionals, rules_idx = None, [], None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-a" and i + 1 < len(args):
            mode, i = args[i + 1], i + 2
            continue
        if a == "-r" and i + 1 < len(args):
            rules_idx, i = i + 1, i + 2
            continue
        if a in _FLAG_TAKES_VALUE:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        positionals.append(i)
        i += 1
    return mode, positionals, rules_idx


def _delta_arg_index(args):
    """Index in args of the file that grows when you add a fragment - the one we
    track line by line. That's the rule file when chunks are baked into rules,
    otherwise the wordlist (modes 0/6/7). A pure mask (-a 3) and the combinator
    (-a 1) have no such file and fall back to whole-batch dedup."""
    mode, positionals, rules_idx = _parse_attack(args)
    if rules_idx is not None:
        return rules_idx
    if mode in ("0", "6") and positionals:
        return positionals[0]
    if mode == "7" and len(positionals) >= 2:
        return positionals[1]
    return None


def _line_entries(path):
    """[(line, short_hash)] for each non-blank line, order preserved."""
    out = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.rstrip("\n")
                if s:
                    digest = hashlib.sha256(s.encode("utf-8", "ignore")).hexdigest()
                    out.append((s, digest[:12]))
    except OSError:
        pass
    return out


def _run_key(args):
    """An id for this attack that ignores the CONTENTS of the tracked file but
    changes if anything else does: the wallet, the mode, the static list, the
    mask, or the rules when it's the list being tracked. A changed key means a
    different search, so progress starts fresh."""
    delta = _delta_arg_index(args)
    parts = [_current_hash_id()]
    for i, a in enumerate(args):
        if i == delta:
            parts.append("delta:" + Path(a).name)
        elif _names_a_file(a):
            parts.append(_file_fingerprint(a) or a)
        else:
            parts.append(a)
    return hashlib.sha256(" ".join(parts).encode(**AS_TYPED)).hexdigest()[:16]


def _done_path(run_key):
    return Path(RUNS_DIR) / f"{run_key}.done"


def completed_hashes(run_key):
    """The line hashes already searched for this attack against this wallet."""
    if not run_key:
        return set()
    p = _done_path(run_key)
    if not p.exists():
        return set()
    return {ln.strip() for ln in p.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")}


def mark_completed(run_key, hashes, header=None):
    """Record that these line hashes have now been fully searched. Call only
    after the run that covered them finished, never mid-run."""
    if not run_key or not hashes:
        return
    Path(RUNS_DIR).mkdir(exist_ok=True)
    p = _done_path(run_key)
    is_new = not p.exists()
    existing = completed_hashes(run_key)
    fresh = [h for h in hashes if h not in existing]
    if not fresh:
        return
    with open(p, "a", encoding="utf-8") as f:
        if is_new and header:
            f.write(f"# {header}\n")
        f.write("\n".join(fresh) + "\n")


def plan_incremental(args):
    """Work out what actually needs running, given what's already been searched
    against this wallet. Returns (kind, run_args, run_key, hashes):

        ("full",  args,     key,  all_hashes)  run the whole thing, then mark
        ("full",  args,     None, [])          not trackable (mask / combinator)
        ("delta", new_args, key,  new_hashes)  run only the new lines, then mark
        ("skip",  None,     key,  [])          already fully searched

    For a delta run, new_args points the tracked file at DELTA_FILE, which holds
    just the lines not yet searched. On a completed run the caller passes the
    returned hashes to mark_completed.
    """
    delta = _delta_arg_index(args)
    if delta is None:
        return ("full", args, None, [])
    if count_lines(args[delta]) > SMALL_BASE:
        # a big static list (e.g. rockyou) is never edited, so tracking it line
        # by line would store millions of hashes to no purpose. Leave it
        # untracked: a completed shape is remembered by the frontier, and
        # mid-run position by hashcat's own restore file.
        return ("full", args, None, [])
    run_key = _run_key(args)
    done = completed_hashes(run_key)
    entries = _line_entries(args[delta])
    if not entries:
        return ("full", args, run_key, [])
    todo = [(ln, h) for ln, h in entries if h not in done]
    if not todo:
        return ("skip", None, run_key, [])
    if len(todo) == len(entries):
        return ("full", args, run_key, [h for _, h in entries])
    Path(DELTA_FILE).write_text("\n".join(ln for ln, _ in todo) + "\n", encoding="utf-8")
    new_args = list(args)
    new_args[delta] = DELTA_FILE
    return ("delta", new_args, run_key, [h for _, h in todo])


# ----------------------------------------------------------------------------
# how long a batch will take, measured on THIS machine
#
# A keyspace size only becomes an ETA once you know how fast the machine hashes,
# and that rate varies about 7x by attack kind: a pure mask runs the GPU flat
# out, a plain wordlist starves it. So we keep a rate per kind. Until a machine
# has run a given kind we estimate from the measured defaults below; the moment
# one real batch of that kind finishes we replace the default with its real
# rate. The time estimate is what decides whether a batch runs unattended or
# gets parked for you to approve.

# Guesses/sec measured on an M4 Pro, by attack kind. Starting points only.
DEFAULT_RATES = {
    "mask": 340_000_000,        # -a 3, generated on the GPU
    "combinator": 230_000_000,  # -a 1
    "hybrid": 150_000_000,      # -a 6 / -a 7, wordlist + mask
    "rules": 99_000_000,        # -a 0 with -r, the amplifier keeps the GPU busy
    "wordlist": 50_000_000,     # -a 0 bare, GPU starved by the host feed
}
PARK_CEILING_DEFAULT = 3600     # a batch past this many seconds isn't run unattended


def attack_class(args):
    """Which speed class a batch falls in, for estimating its rate."""
    mode, _positionals, rules_idx = _parse_attack(args)
    if mode == "3":
        return "mask"
    if mode == "1":
        return "combinator"
    if mode in ("6", "7"):
        return "hybrid"
    if mode == "0" and rules_idx is not None:
        return "rules"
    return "wordlist"


def class_rate(args, learned=None):
    """The guesses/sec to estimate this batch at: the real rate measured for its
    class if we have one, otherwise the measured default."""
    cls = attack_class(args)
    if learned and learned.get(cls):
        return learned[cls]
    return DEFAULT_RATES.get(cls, DEFAULT_RATES["wordlist"])


def estimate_seconds(size, rate):
    if rate <= 0:
        return float("inf")
    return size / rate


def is_parked(seconds, ceiling=PARK_CEILING_DEFAULT):
    """True if a batch is too long to run unattended without being asked."""
    return seconds > ceiling


_SPEED_RE = re.compile(r"Speed\.#(\d+|\*)\.+:\s+([\d.]+)\s*([kMGT]?)H/s")
_SPEED_MULT = {"": 1, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}


def parse_speed(text):
    """Guesses/sec from hashcat's Speed lines (e.g. '--speed-only' output). Uses
    the combined '#*' total when present, otherwise sums the per-device lines.
    Returns None if there's no speed line."""
    total_star, per_device = None, 0.0
    for dev, num, unit in _SPEED_RE.findall(text):
        value = float(num) * _SPEED_MULT[unit]
        if dev == "*":
            total_star = value
        else:
            per_device += value
    if total_star is not None:
        return total_star
    return per_device if per_device > 0 else None


def measured_rates(prefs):
    """The guesses a second measured for each class of batch, as the prefs
    hold them. Whatever is not a rate is left out: the file is read back from
    the working folder, which may have arrived from somewhere else."""
    kept = prefs.get("rates")
    if not isinstance(kept, dict):
        return {}
    return {cls: rate for cls, rate in kept.items()
            if isinstance(rate, (int, float)) and not isinstance(rate, bool)
            and 0 < rate < float("inf")}


def remember_rate(prefs, args, hs):
    """Store the fastest guesses/sec seen for this batch's class, so the next
    estimate for a like batch uses the real rate. Returns updated prefs."""
    if not hs or hs <= 0:
        return prefs
    cls = attack_class(args)
    rates = measured_rates(prefs)
    if rates.get(cls, 0) < hs:
        rates[cls] = hs
    out = dict(prefs)
    out["rates"] = rates
    return out


def probe_speed(hashcat, args, timeout=90):
    """Measure this batch's real rate with hashcat --speed-only, without running
    the search. Returns guesses/sec, or None if hashcat couldn't be measured.
    hashcat 8 stops before guessing anything here, but the probe still names the
    real hash and the real lists, so it carries the same write-nothing flags as
    a batch rather than leaning on that."""
    try:
        out = subprocess.run(
            [hashcat, "-m", MODE, "hash.txt", *args, "--speed-only",
             "--potfile-disable", "--logfile-disable", "--restore-disable",
             *hashcat_files_flags(), *backend_flags(hashcat)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, errors="replace", timeout=timeout,
        ).stdout
    except Exception:
        return None
    return parse_speed(out)


# ----------------------------------------------------------------------------
# the frontier: search shapes outward from the ones you know
#
# Unattended mode is a best-first search over SHAPES (not password strings - the
# string space is infinite, the shape space is small). Each shape you've run can
# spawn neighbours one step out - the `neighbours` function decides how. The
# frontier runs the closest, cheapest shape first, and when it misses, pushes
# that shape's neighbours. The "gaps" are just the open set: every shape reached
# but not yet run. Two mechanics keep "outward" from exploding: a canonical key
# so a shape reached by two different paths runs once, and bounds - a maximum
# ring (steps from the seed) and a time ceiling. A shape past the ceiling is
# PARKED, not run, but kept so you can choose to run it anyway (the long-shot,
# leave-it-a-month case). Pure and deterministic: this decides order and park
# status, it doesn't run hashcat - the driver does that and feeds results back.
# ----------------------------------------------------------------------------


class Frontier:
    def __init__(self, seeds, neighbours, est_seconds, *,
                 max_ring=None, ceiling=PARK_CEILING_DEFAULT, key=None):
        self._neighbours = neighbours
        self._est = est_seconds
        self._max_ring = max_ring
        self._ceiling = ceiling
        self._key = key or (lambda node: node)
        self._open = []                 # heap of (ring, seconds, order, node)
        self._seen = set()              # canonical keys ever added
        self._ring = {}                 # key -> ring it entered at
        self._node = {}                 # key -> node (runnable or parked, not dropped)
        self._parent = {}               # key -> the node it was spawned from
        self._secs = {}                 # key -> estimated seconds
        self._done = set()              # keys that have been run
        self._parked = {}               # key -> (node, ring, seconds)
        self._order = itertools.count()
        for seed in seeds:
            self._add(seed, 0, None)

    def _add(self, node, ring, parent):
        k = self._key(node)
        if k in self._seen:
            return
        self._seen.add(k)
        seconds = self._est(node)
        if seconds == float("inf"):
            return                      # a shape that can't be run at all: drop it
        self._ring[k] = ring
        self._node[k] = node
        self._parent[k] = parent
        self._secs[k] = seconds
        if seconds > self._ceiling:
            self._parked[k] = (node, ring, seconds)
            return
        heapq.heappush(self._open, (ring, seconds, next(self._order), node))

    def next(self):
        """The next shape to run, or None when the open set is exhausted. Parked
        shapes are not returned here - they wait in parked() until unparked."""
        if not self._open:
            return None
        _ring, _secs, _ord, node = heapq.heappop(self._open)
        return node

    def ran(self, node):
        """Record that `node` ran and missed; push its neighbours one ring out.

        Depth is unbounded by default: how many mutations deep a shape can go
        (five typos, say) can't be known up front, so the queue keeps throwing
        deeper shapes in - ranked lower and parked once they pass the time
        ceiling - rather than a fixed limit deciding for you. max_ring is an
        optional safety stop, off by default; the real bounds are the ceiling,
        your budget, and stopping it."""
        self._done.add(self._key(node))
        ring = self._ring.get(self._key(node), 0)
        if self._max_ring is not None and ring >= self._max_ring:
            return
        for nb in self._neighbours(node):
            self._add(nb, ring + 1, node)

    def snapshot(self):
        """The whole search as the view needs it: one entry per shape with its
        node, ring (depth from the seed), parent node, estimated seconds, and
        status - done, parked, or pending. Dropped (unrunnable) shapes are not
        included."""
        out = []
        for k, node in self._node.items():
            status = "parked" if k in self._parked else "done" if k in self._done else "pending"
            out.append({"node": node, "ring": self._ring[k], "parent": self._parent.get(k),
                        "seconds": self._secs[k], "status": status})
        return out

    def parked(self):
        """The shapes held back for being over the time ceiling:
        [(key, node, seconds)], longest-shot (biggest) last."""
        return [(k, n, s) for k, (n, _r, s) in
                sorted(self._parked.items(), key=lambda kv: kv[1][2])]

    def set_to_run(self, node):
        """True for a shape that is in the queue or has run. False for one that
        is parked, was dropped as unrunnable, or was never added."""
        k = self._key(node)
        return k in self._node and k not in self._parked

    def set_aside(self, node):
        """Take out a shape that turned out not to run. It does not count as
        searched, nothing is reached from it, and it is not added again."""
        k = self._key(node)
        for kept in (self._node, self._ring, self._parent, self._secs, self._parked):
            kept.pop(k, None)

    def requeue(self, node):
        """Put back a node that next() handed out but that didn't finish (the
        person interrupted it), so it runs again - hashcat resumes it from its
        restore file. Its neighbours are NOT spawned, because it never completed;
        only ran() does that. Returns False for a node already finished or never
        in the frontier."""
        k = self._key(node)
        if k in self._done or k not in self._node:
            return False
        heapq.heappush(self._open, (self._ring.get(k, 0), self._secs.get(k, 0),
                                    next(self._order), node))
        return True

    def unpark(self, key):
        """Promote a parked shape into the run queue regardless of the ceiling
        (the 'run it for a month anyway' choice). Returns True if it was parked."""
        entry = self._parked.pop(key, None)
        if entry is None:
            return False
        node, ring, seconds = entry
        heapq.heappush(self._open, (ring, seconds, next(self._order), node))
        return True


# ----------------------------------------------------------------------------
# the neighbour operators: what "one step out" means for a shape
#
# A frontier node is (segments, edit_radius): the shape read left to right, plus
# how many typos we allow in the chunk. Each operator below makes the small,
# finite set of shapes one step away - a different glue, a trailing number, the
# word widened to a bigger list, the parts reversed, two neighbouring parts
# swapped, or one more allowed typo.
# Case and leet forms aren't here: the compile layer already tries every case
# and o-to-0 form of a chunk on every run, so they come free. These are pure:
# they shuffle segment tuples and the radius, and the driver turns a node into
# an actual hashcat batch (and the radius into a pool of typo'd chunks).

_EDIT_ALPHABET = (string.ascii_lowercase + string.ascii_uppercase
                  + string.digits + "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
_SOURCE_LADDER = {"common": "list"}     # widen a dictionary word one rung
_WORD_SOURCES = ("chunks", "list", "common")


def _edits1(word, alphabet=_EDIT_ALPHABET):
    """Every string one edit from `word` - a deleted, swapped, substituted or
    inserted character. The chunk-typo pool for edit radius 1; applied again for
    radius 2, and so on."""
    splits = [(word[:i], word[i:]) for i in range(len(word) + 1)]
    deletes = [a + b[1:] for a, b in splits if b]
    transposes = [a + b[1] + b[0] + b[2:] for a, b in splits if len(b) > 1]
    replaces = [a + c + b[1:] for a, b in splits if b for c in alphabet]
    inserts = [a + c + b for a, b in splits for c in alphabet]
    return set(deletes + transposes + replaces + inserts) - {word}


CHUNK_POOL_CAP = 500_000


def chunk_pool(bases, radius, cap=CHUNK_POOL_CAP):
    """The chunk strings within `radius` typos of the bases, inclusive - built by
    applying the one-edit operator `radius` times. Stops once it passes `cap`:
    beyond that the shape is so large it parks anyway, so there's no point
    enumerating the rest. Radius 0 is just the bases (whose case and leet forms
    the compile layer adds on top)."""
    pool = set(bases)
    frontier = set(bases)
    for _ in range(max(0, radius)):
        nxt = set()
        for word in frontier:
            nxt |= _edits1(word) - pool
            if len(pool) + len(nxt) >= cap:
                break
        frontier = nxt
        pool |= frontier
        if len(pool) >= cap:
            break
    return pool


def _is_symbol_set(seg):
    return seg[0] == "set" and seg[1] == "s"


def _is_trailing_fill(seg):
    return seg[0] == "set" and seg[1] in ("d", "a")


def shape_within(inner, outer):
    """True if every password of shape `inner` is one of shape `outer`: the
    same parts in the same order with the same typos allowed, and each run of
    one kind no shorter and no longer than the other shape lets it be."""
    (inner_parts, inner_radius), (outer_parts, outer_radius) = inner, outer
    if inner_radius != outer_radius or len(inner_parts) != len(outer_parts):
        return False
    for part, allowed in zip(inner_parts, outer_parts):
        both_runs = part[0] == "set" and allowed[0] == "set" and part[1] == allowed[1]
        if both_runs and allowed[2] <= part[2] and part[3] <= allowed[3]:
            continue
        if tuple(part) != tuple(allowed):
            return False
    return True


def shape_neighbours(node):
    """The shapes one step out from `node`, deduped, never the node itself."""
    segments, radius = node
    segs = list(segments)
    out = []

    def shape(new_segs, new_radius=radius):
        out.append((tuple(new_segs), new_radius))

    for i, s in enumerate(segs):
        # widen a dictionary word to a bigger list (common -> rockyou)
        if s[0] in _SOURCE_LADDER:
            shape(segs[:i] + [(_SOURCE_LADDER[s[0]],)] + segs[i + 1:])
        # one more symbol in a symbol run
        if _is_symbol_set(s):
            shape(segs[:i] + [("set", "s", s[3] + 1, s[3] + 1)] + segs[i + 1:])
        # a fixed symbol glue -> any symbols of that length
        if s[0] == "lit" and s[1] and all(c in _SYMBOLS for c in s[1]):
            shape(segs[:i] + [("set", "s", len(s[1]), len(s[1]))] + segs[i + 1:])

    # a trailing number or year, if there isn't already a trailing fill
    if not segs or not _is_trailing_fill(segs[-1]):
        shape(segs + [("set", "d", 1, 2)])
        shape(segs + [("set", "d", 4, 4)])          # a year-ish run

    # the parts in the other order
    if len(segs) >= 2 and tuple(reversed(segs)) != tuple(segs):
        shape(list(reversed(segs)))

    # two parts that sit side by side, swapped: step by step this reaches
    # every order of the parts, where the reversal alone reaches only one
    for i in range(len(segs) - 1):
        if segs[i] != segs[i + 1]:
            shape(segs[:i] + [segs[i + 1], segs[i]] + segs[i + 2:])

    # one more allowed typo in the chunk
    if any(s[0] == "chunks" for s in segs):
        shape(segs, radius + 1)

    seen, uniq = set(), []
    for nd in out:
        if nd != node and nd not in seen:
            seen.add(nd)
            uniq.append(nd)
    return uniq


# ----------------------------------------------------------------------------
# turning a logged run back into plain English, for the history view
#
# runlog.txt stores each run by its hashcat flags (so duplicates can be
# skipped), which is unreadable to a beginner. explain_run reads those flags
# and says, in words, what was tried - plus an example guess for masks.

_CLASS_WORD = {"d": "digits", "l": "lowercase letters", "u": "uppercase letters",
               "s": "symbols", "a": "characters of any type", "h": "hex digits",
               "H": "hex digits", "b": "bytes"}
_CLASS_EG = {"d": "0", "l": "a", "u": "A", "s": "!", "a": "x", "h": "f", "H": "F", "b": "?"}


def _singular(name):
    return name[:-1] if name.endswith("s") else name


def _class_words(cls):
    name = _CLASS_WORD.get(cls, "characters")
    return name, _singular(name), _CLASS_EG.get(cls, "x")


_STRAY_SPACE_WORDS = ("spaces, tabs or line breaks", "space, tab or line break", "")


_SYMBOL_KEY_WORDS = ("symbol keys", "symbol key", "!")
_NUMBER_ROW_WORDS = ("keys of the number row", "key of the number row", "1")


def _words_for_a_hex_set(value):
    """(plural, singular, sample) for a set this tool builds itself, or None.
    The sets of the keyboard pass differ with the layouts picked, so they are
    known by what they hold."""
    if value == WS_CHARSET_HEX:
        return _STRAY_SPACE_WORDS
    try:
        held = set(bytes.fromhex(value))
    except ValueError:
        return None
    if held.issuperset(_SYMBOL_KEYS.encode()):
        return _SYMBOL_KEY_WORDS
    if held.issuperset(string.digits.encode()):
        return _NUMBER_ROW_WORDS
    return None


def _sets_known_by_sight(toks):
    """(plural, singular, sample) for each of ?1 to ?4 in a logged run whose
    set this tool builds itself: the stray spaces of the first batches, and
    the number row and the symbol keys of the keyboard pass. Any other set
    reads as plain "characters"."""
    if "--hex-charset" not in toks:
        return {}
    known = {flag[1]: _words_for_a_hex_set(value) for flag, value in zip(toks, toks[1:])
             if flag in _CHARSET_FLAG}
    return {slot: words for slot, words in known.items() if words}


def _is_a_set(position):
    """True for a mask position such as ?d. A doubled question mark is a
    question mark that stands for itself."""
    return len(position) == 2 and position != "??"


def _runs_of_a_kind(mask):
    """A mask as its runs, left to right: (set letter, how many in a row), or
    (None, the typed text) for characters that stand for themselves."""
    runs = []
    for position in _mask_positions(mask):
        kind = position[1] if _is_a_set(position) else None
        if runs and runs[-1][0] == kind:
            runs[-1][1] += 1 if kind else position[-1]
        else:
            runs.append([kind, 1 if kind else position[-1]])
    return runs


def _describe_mask(mask, growing, known_sets):
    """A hashcat mask like '?d?d?s' -> ('2 digits, then 1 symbol', '00!').
    growing is --increment, which tries every shorter start of the mask too."""
    desc, example = [], []
    runs = _runs_of_a_kind(mask)
    for kind, run in runs:
        if kind is None:
            desc.append(f"the character '{run}'" if len(run) == 1 else f"the text '{run}'")
            example.append(run)
        else:
            plural, single, sample = known_sets.get(kind) or _class_words(kind)
            desc.append(f"{run} {plural}" if run != 1 else f"1 {single}")
            example.append(sample * run)
    english = ", then ".join(desc)
    one_kind_of_set = len(runs) == 1 and runs[0][0] is not None
    if growing and len(_mask_positions(mask)) > 1:
        if one_kind_of_set:
            english = "up to " + english
        else:
            english += ", or any shorter start of that"
    return english, "".join(example)


def _rule_phrase(rule_file):
    name = Path(rule_file).name.lower()
    if "prepend" in name:
        return ", each with one of your chunks added to the front"
    if "append" in name:
        return ", each with one of your chunks added to the end"
    if "mutation" in name:
        return ", each tweaked the common ways (capitals, leetspeak, short endings)"
    if "workshop" in name:
        return ", each combined with one of your chunks"
    return f", with the rules in {Path(rule_file).name}"


CHUNK_LIST = "frags.txt"
BAKED_LIST = "shape-baked.txt"


def _is_the_chunk_list(path):
    return Path(path).name == CHUNK_LIST


_RETYPED_LISTS = {LAYOUT_CHUNKS: "each of your chunks as another keyboard layout types it",
                  LAYOUT_WORDS: "each common word as another keyboard layout types it"}


def _wordlist_phrase(path):
    if _is_the_chunk_list(path):
        return "each of your chunks"
    return _RETYPED_LISTS.get(Path(path).name) or f"every word in {Path(path).name}"


def _stand_in_for(path):
    """What an example guess shows in place of a line of this list."""
    of_chunks = _is_the_chunk_list(path) or Path(path).name == LAYOUT_CHUNKS
    return "<chunk>" if of_chunks else "<word>"


def _mask_or_file(token, growing, known_sets):
    """A mode-3 argument is either a mask string or a .hcmask file of masks."""
    if token.endswith(".hcmask"):
        if "chunk" in Path(token).name.lower():
            return ("each of your chunks, then every possible short ending - the "
                    "computer tries each combination of a few characters in turn"), ""
        return (f"every combination from the patterns in {Path(token).name}, "
                f"tried one by one"), ""
    return _describe_mask(token, growing, known_sets)


def explain_run(signature):
    """Turn a runlog signature (the hashcat flags of one run) into
    (plain_english, example_guess). example_guess is '' when there's nothing
    concrete to show."""
    signature = signature.split(_HASH_MARKER)[0]      # drop the per-wallet marker
    words = [word.split("#", 1)[0] for word in signature.split()]   # drop each content fingerprint
    mode, positional_at, rule_at = _parse_attack(words)
    positional = [words[at] for at in positional_at]
    rule_file = words[rule_at] if rule_at is not None else None
    growing = "--increment" in words or "-i" in words
    known_sets = _sets_known_by_sight(words)

    if mode == "0" and positional:
        english = _wordlist_phrase(positional[0])
        if rule_file:
            english += _rule_phrase(rule_file)
        return english, ""
    if mode == "3" and positional:
        return _mask_or_file(positional[0], growing, known_sets)
    if mode == "6" and len(positional) >= 2:
        desc, eg = _describe_mask(positional[1], growing, known_sets)
        return (f"{_wordlist_phrase(positional[0])}, then {desc}",
                eg and _stand_in_for(positional[0]) + eg)
    if mode == "7" and len(positional) >= 2:
        desc, eg = _describe_mask(positional[0], growing, known_sets)
        return (f"{desc}, then {_wordlist_phrase(positional[1])}",
                eg and eg + _stand_in_for(positional[1]))
    if mode == "1" and len(positional) >= 2:
        return (f"{_wordlist_phrase(positional[0])} joined to "
                f"{_wordlist_phrase(positional[1])}", "")
    return signature, ""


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


def _lone_growing_ending(segments):
    """(kind, longest) for a shape that is one word then a single run of one
    kind, anything from one character up: what --increment covers in one batch.
    None for every other shape."""
    if len(segments) == 2 and tuple(segments[0]) == ("word",) and segments[1][0] == "set":
        _, cls, shortest, longest = segments[1]
        if shortest == 1 and longest > 1:
            return cls, longest
    return None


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
    # On a list short enough for _fast_wordmask the lengths run as lines of one
    # mask file. A longer list would run as a growing hybrid, which hashcat
    # before version 8 will not jump into, so it keeps a batch for each length.
    growing = _lone_growing_ending(segments)
    if growing and n_words <= SMALL_BASE:
        cls, longest = growing
        every_length = sum(SET_SIZE[cls] ** length for length in range(1, longest + 1))
        return [{"args": charset + ["--increment", "-a", "6", wordfile,
                                    SET_TOKEN[cls] * longest],
                 "count": n_words * every_length,
                 "desc": describe_shape(segments)}], None
    plans = []
    for lengths in _length_choices(segments):
        desc = describe_shape(segments)
        indexed = list(enumerate(segments))

        if not word_at:
            mask, size = _mask_of(indexed, lengths)
            flags, mask = _off_the_option_parser(charset, mask)
            plans.append({"args": flags + ["-a", "3", mask],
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
            flags, amask = _off_the_option_parser(charset, amask)
            plans.append({"args": flags + ["-a", "6", wordfile, amask],
                          "count": n_words * asize, "desc": desc})
        elif not after:
            flags, bmask = _off_the_option_parser(charset, bmask)
            plans.append({"args": flags + ["-a", "7", bmask, wordfile],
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
            flags, othermask = _off_the_option_parser(
                charset, bmask if small == "suffix" else amask)
            plans.append({
                "bake": {"where": small, "affixes": affixes},
                "othermask": othermask,
                "mode": ("7" if small == "suffix" else "6"),
                "charset": flags,
                "count": n_words * asize * bsize, "desc": desc})
    return plans, None


def _as_much_as_decodes(b64):
    """The bytes of base64 text whose end is cut off or spoiled: a cut leaves a
    last group short of its four characters, and that group is dropped."""
    try:
        return base64.b64decode(b64)
    except ValueError:
        kept = b64.rstrip(b"=")
        return base64.b64decode(kept[:len(kept) - len(kept) % 4])


def decrypt_to_wif(key_path, pw, pw_bytes=None, damaged=False):
    """Decrypt the .key to its private-key text, on screen only. Return text or None.

    The AES step is done in pure Python (aes_cbc.decrypt_salted), so there is no
    external openssl dependency and the reveal runs anywhere Python 3 does. The
    password bytes stay in memory; nothing is written to disk or passed to
    another process.

    pw_bytes, when given, is the exact password byte sequence to use instead of
    pw's UTF-8 form - needed for a password MultiBit stored with its high bytes
    stripped (see multibit_truncate), and for the exact bytes a found password
    carried through surrogateescape.

    damaged asks for what can be read of an export whose end is cut off or
    spoiled (aes_cbc.decrypt_salted_blocks). That gives back text for a wrong
    password too, so the caller has to check it for real keys.
    """
    decode, decrypt = ((_as_much_as_decodes, aes_cbc.decrypt_salted_blocks) if damaged
                       else (base64.b64decode, aes_cbc.decrypt_salted))
    try:
        blob = decode(b"".join(read_key_export(key_path).split()))
    except Exception:
        return None
    secret = pw_bytes if pw_bytes is not None else pw.encode("utf-8", "surrogateescape")
    plaintext = decrypt(blob, secret)
    if plaintext is None:
        return None
    text = plaintext.decode("utf-8", "replace")
    return text if text.strip() else None


_SHOWN_BYTE = re.compile(rb"\\x([0-9a-fA-F]{2})")


def bytes_from_shown(pw):
    """The password behind text typed in the notation this tool shows an
    unprintable byte in: every \\xNN becomes the one byte it stands for. A
    password found on one machine is carried to the clean one on paper, and a
    byte with no key on the keyboard can only travel written out like that."""
    return _SHOWN_BYTE.sub(lambda shown: bytes([int(shown.group(1), 16)]),
                           pw.encode("utf-8", "surrogateescape"))


def _carries_raw_bytes(text):
    """True for a found password that is not text: its bytes were carried
    through a string by surrogateescape, and there are no characters in it for
    MultiBit to have cut down."""
    return any(0xDC80 <= ord(ch) <= 0xDCFF for ch in text)


def _as_multibit_kept(text):
    """[what MultiBit kept of text] (multibit_truncate), or [] where it kept
    every byte: plain ASCII, and bytes that are not text at all."""
    if has_non_ascii(text) and not _carries_raw_bytes(text):
        return [multibit_truncate(text)]
    return []


def password_bytes_to_try(pw):
    """Every byte string a typed or found password may stand for, the password
    as given first:

      - pw as UTF-8 (the ordinary case)
      - pw high-byte-stripped (multibit_truncate), only when pw is text with
        non-ASCII in it
      - pw with each \\xNN read as one byte (bytes_from_shown), only when pw
        holds that notation; a password that really contains those four
        characters comes first, as typed
      - the text those bytes spell, high-byte-stripped: a character that shows
        as nothing (a zero-width joiner, a space at the end) is on the paper
        as the \\xNN of its UTF-8 bytes, and MultiBit hashed the character
      - any of those plus a trailing space / tab / CR / LF run (1-2 bytes), the
        invisible paste artifact"""
    exact = pw.encode("utf-8", "surrogateescape")
    bases = [exact] + _as_multibit_kept(pw)
    written_out = bytes_from_shown(pw)
    if written_out != exact:
        spelled = written_out.decode("utf-8", "surrogateescape")
        bases += [written_out] + _as_multibit_kept(spelled)
    in_order = [base + tail for base in bases for tail in [b""] + ws_trailings()]
    return list(dict.fromkeys(in_order))


def bytes_a_found_password_may_open_with(pw):
    """The byte strings one of which opens the wallet for a password the search
    found: the bytes hashcat matched, and what MultiBit kept of them as text.
    The non-Latin pass hands its find on as the text that was remembered, so
    from the password alone there is no telling which of the two it was."""
    return [pw.encode("utf-8", "surrogateescape")] + _as_multibit_kept(pw)


def decrypt_best(key_path, pw):
    """Reveal the key for a typed or found password, trying each byte string
    it may stand for (password_bytes_to_try) and keeping whichever decrypts to
    a checksum-valid WIF. Returns (wif_text, pw_bytes_used), or (None, None)
    when none produces a real key - so a wrong password never yields garbage
    that a caller could mistake for the private key.

    An ordinary password decrypts on the first try, so the extra attempts only run
    when the plain one fails - they never change a clean result. Success is the
    Base58Check test (confirmed_wif), not just the WIF shape."""
    return _first_to_hold_a_key(key_path, pw, damaged=False)


def decrypt_what_survives(key_path, pw):
    """decrypt_best for an export whose end is cut off or spoiled: the text of
    every block that still decrypts, for the first of the password's byte
    strings to give a checksum-valid key. hashcat tests a guess against the
    start of the file only, so it finds the password of such an export, and
    decrypt_best then refuses the whole file for its bad ending. Returns
    (text, pw_bytes_used), or (None, None) when no key comes through."""
    return _first_to_hold_a_key(key_path, pw, damaged=True)


def _first_to_hold_a_key(key_path, pw, damaged):
    for candidate in password_bytes_to_try(pw):
        wif = decrypt_to_wif(key_path, pw, pw_bytes=candidate, damaged=damaged)
        if confirmed_wif(wif):
            return wif, candidate
    return None, None


# The hashcat options a batch may carry: the ones that choose what to guess and
# how hard to drive the hardware. Everything else is refused, the options this
# tool has never heard of included. A list of the dangerous ones was tried
# first and fell behind twice: hashcat 8 brought --json (the cracked line
# becomes a JSON object, which the reader below takes for ordinary output and
# writes to the detail log) and --encrypt-with-pubkey, and nothing here knew
# to refuse them. Names from hashcat 6 and 7 are kept so an older install
# still works.
SEARCH_LONG_OPTIONS = frozenset({
    "attack-mode", "rules-file", "rule-left", "rule-right",
    "generate-rules", "generate-rules-func-min", "generate-rules-func-max",
    "generate-rules-func-sel", "generate-rules-seed",
    "custom-charset1", "custom-charset2", "custom-charset3", "custom-charset4",
    "custom-charset5", "custom-charset6", "custom-charset7", "custom-charset8",
    "hex-charset", "hex-wordlist", "encoding-from", "encoding-to",
    "increment", "increment-min", "increment-max",
    "markov-disable", "markov-classic", "markov-inverse", "markov-threshold",
    "skip", "limit", "runtime", "slow-candidates", "keep-guessing",
    "wordlist-autohex-disable",
    "optimized-kernel-enable", "multiply-accel-disable", "workload-profile",
    "kernel-accel", "kernel-loops", "kernel-threads", "segment-size",
    "bitmap-min", "bitmap-max", "cpu-affinity", "hook-threads", "spin-damp",
    "backend-devices", "backend-devices-virtmulti", "backend-devices-virthost",
    "backend-vector-width", "backend-ignore-cuda", "backend-ignore-hip",
    "backend-ignore-metal", "backend-ignore-opencl",
    "opencl-device-types", "opencl-devices", "opencl-platforms", "opencl-vector-width",
    "hwmon-disable", "hwmon-temp-abort", "metal-compiler-runtime",
    "force", "self-test-disable", "deprecated-check-disable", "quiet",
    "status", "status-json", "status-timer",
    "potfile-disable", "logfile-disable", "restore-disable",
})
SEARCH_SHORT_FLAGS = frozenset("OMSi")
SEARCH_SHORT_VALUED = frozenset("arjkgtslwcnuTdDYR12345678")


def _is_search_option(arg):
    """True if this one command-line word is a hashcat option that only shapes
    the search. Long options must be spelled out in full: hashcat itself
    accepts any unambiguous prefix, so a shortened name means whatever the
    installed version makes of it. A cluster of short flags is read the way
    hashcat's getopt reads it, flag by flag, stopping at the first one that
    takes a value (the rest of the word is that value)."""
    if arg.startswith("--"):
        return arg[2:].split("=", 1)[0] in SEARCH_LONG_OPTIONS
    for flag in arg[1:]:
        if flag in SEARCH_SHORT_VALUED:
            return True
        if flag not in SEARCH_SHORT_FLAGS:
            return False
    return True


# Word list, two lists, mask, and the two hybrids: the attack modes this tool
# builds. hashcat 8 added mode 8, which loads the library its first word names,
# so a mode is passed on only if it is one of these.
ATTACK_MODES = frozenset("01367")


def _attack_modes_asked_for(args):
    """Every value given to -a or --attack-mode, read the way hashcat's getopt
    reads the words: attached (-a3, -Oa3, --attack-mode=3) or as the word that
    follows."""
    asked = []
    for at, arg in enumerate(args):
        following = args[at + 1] if at + 1 < len(args) else ""
        if arg.startswith("--"):
            name, attached, value = arg[2:].partition("=")
            if name == "attack-mode":
                asked.append(value if attached else following)
        elif arg.startswith("-"):
            for position, flag in enumerate(arg[1:], 2):
                if flag in SEARCH_SHORT_VALUED:
                    if flag == "a":
                        asked.append(arg[position:] or following)
                    break
    return asked


def unsafe_hashcat_args(args):
    """The hashcat arguments this tool will not pass on: every option outside
    SEARCH_LONG_OPTIONS and the two short sets, and an attack mode outside
    ATTACK_MODES. That takes in the ones that put
    the cracked password (or the word and rule that produced it) in a file, the
    ones that change how hashcat prints it, the "brain" options, which send
    every candidate's hash to a server, a different hash mode or a bridge
    plugin, the ones that move hashcat's own session and cache files, and a
    bare "--", after which hashcat reads the safety flags this tool appends as
    file names. Applied to arguments typed after --run and to a batch read
    back from the working folder. Masks, word lists and option values are not
    options and pass, unless one starts with a dash; write those as
    --custom-charset1=-_ so the value stays attached."""
    refused = [arg for arg in args
               if arg.startswith("-") and len(arg) > 1 and not _is_search_option(arg)]
    return refused + [f"-a {mode}".rstrip() for mode in _attack_modes_asked_for(args)
                      if mode not in ATTACK_MODES]


def build_cmd(hashcat, args):
    """The exact hashcat command one batch runs.

    --potfile-disable means hashcat never writes the cracked password to its pot
    file; --logfile-disable stops it logging the run (which would name the files
    searched). recover_ui reads the password from hashcat's output and keeps it in
    memory only. hashcat still wraps an awkward plain as $HEX[...], which
    decode_plain unwraps. --status-json gives the live progress line.
    backend_flags() may add a machine-specific speed-up (see above), and once
    keep_hashcat_files_here() has run the command names the two folders for
    hashcat's own files.
    """
    return [hashcat, "-m", MODE, "hash.txt", *args,
            "--potfile-disable", "--logfile-disable",
            *hashcat_files_flags(), *backend_flags(hashcat),
            "--status", "--status-json", "--status-timer", "1"]
