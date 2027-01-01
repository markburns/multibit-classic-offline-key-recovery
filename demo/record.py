#!/usr/bin/env python3
"""Record the demos in docs/ with a script at the keyboard.

usage: python3 -m demo.record [NAME ...] [--rockyou PATH] [--out DIR] [--quick]

Run it from the top of the checkout.

NAME is one of the demos listed by --list; with no name, all of them.

Each demo runs the real tool from a copy of this checkout against a wallet
forged for it (demo/forge_wallet.py), with the network denied to that one
process, so the tool's offline checks pass while this machine stays connected.
A script types the answers at a human pace, asciinema records the screen, and
agg turns the recording into the GIF the README shows. A page in docs/ that
shows a recording as text (demo/transcript.py lists them) is rewritten from it.

It needs macOS (sandbox-exec is what cuts the network), hashcat, asciinema, agg
and a rockyou.txt matching CHECKSUMS.txt. By default it looks for the list
where the tool keeps it, in tmp/ or beside this checkout's files.

Nothing here touches the tool's real working folder: each demo gets a fresh
copy under a temporary directory, removed afterwards unless --keep is given.
"""
import argparse
import codecs
import fcntl
import getpass
import hashlib
import json
import os
import pty
import random
import select
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

from demo import forge_wallet, scenarios, transcript
from recover_core import REPO_URL

REPO = Path(__file__).resolve().parent.parent

NO_NETWORK = "(version 1)(allow default)(deny network*)"
IDLE_TIME_LIMIT = 2.0

# Each demo's copy of the tool lives here while it is recorded. The tool prints
# the folder it runs from in some of its commands, and the usual place for
# temporary files has a name that is particular to this machine's user.
STAGES = Path("/tmp")

# The colours of the first recordings, so a new one sits beside an old one
# without a seam. asciinema reads them from the terminal it runs in; recording
# with no terminal attached leaves them out, so they are written in afterwards.
THEME = {
    "fg": "#bbc0ca",
    "bg": "#282c33",
    "palette": ("#282c33:#db888a:#afcb92:#d3ac80:#84bcee:#c994df:#7dc0cc:#bbc0ca:"
                "#707682:#db888a:#afcb92:#d3ac80:#84bcee:#c994df:#7dc0cc:#ffffff"),
}

ESCAPES = transcript.ESCAPES


class Stuck(Exception):
    """The tool never showed what the script was waiting for."""


class Pace:
    """How long a person takes to read a screen and to hit each key."""

    QUICK = 0.02

    def __init__(self, scale=1.0):
        self.scale = scale
        self.jitter = random.Random(22500)

    def reading(self, characters):
        return self.scale * min(IDLE_TIME_LIMIT - 0.2, 0.7 + characters / 350)

    def keystroke(self):
        return self.scale * self.jitter.uniform(0.05, 0.14)

    def before_enter(self):
        return self.scale * 0.3

    def seconds(self, real):
        return self.scale * real


TELLS_OF_THE_TERMINAL_WE_RUN_IN = ("TMUX", "STY", "TERM_PROGRAM", "CLAUDECODE")


def environment_of_a_plain_terminal():
    return {name: value for name, value in os.environ.items()
            if name not in TELLS_OF_THE_TERMINAL_WE_RUN_IN}


class Player:
    """The tool on a terminal of its own, with this process at the keyboard.
    Everything the tool prints is passed straight to our own stdout, which is
    the terminal asciinema records."""

    def __init__(self, argv, cwd, pace, size, out=1):
        self.pace = pace
        self.out = out
        self.unread = ""
        self.transcript = []
        self.decode = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                os.chdir(cwd)
                cols, rows = size
                fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
                os.execvpe(argv[0], argv, environment_of_a_plain_terminal())
            finally:
                os._exit(127)

    def pump(self, seconds):
        """Pass on what the tool prints for this long. False once it has exited."""
        deadline = time.monotonic() + seconds
        while True:
            wait = max(0.0, deadline - time.monotonic())
            ready, _, _ = select.select([self.fd], [], [], wait)
            if not ready:
                return True
            try:
                data = os.read(self.fd, 65536)
            except OSError:
                data = b""
            if not data:
                return False
            os.write(self.out, data)
            text = self.decode.decode(data)
            self.unread += text
            self.transcript.append(text)

    def screen_text(self):
        return ESCAPES.sub("", self.unread)

    def wait_for(self, text, timeout):
        """Block until `text` is on screen, then forget everything up to it, so
        the next wait starts after this one. Returns how much was new."""
        deadline = time.monotonic() + timeout
        while text not in self.screen_text():
            if time.monotonic() > deadline or not self.pump(0.01):
                raise Stuck(f"waited for {text!r}\n--- the screen since the last answer ---\n"
                            + self.screen_text()[-3000:])
        seen = self.screen_text()
        new = seen.index(text) + len(text)
        self.unread = seen[new:]
        return new

    def type(self, keys, enter=True):
        for key in keys:
            os.write(self.fd, key.encode())
            self.pump(self.pace.keystroke())
        if enter:
            self.pump(self.pace.before_enter())
            os.write(self.fd, b"\r")

    def play(self, steps):
        for step in steps:
            new = self.wait_for(step.expect, step.timeout)
            self.pump(self.pace.seconds(step.hold) if step.hold is not None
                      else self.pace.reading(new))
            self.type(step.reply, enter=step.enter)

    def finish(self, timeout=60):
        deadline = time.monotonic() + timeout
        while self.pump(0.2):
            if time.monotonic() > deadline:
                raise Stuck("the tool was still running after the last step\n"
                            + self.screen_text()[-3000:])
        _, status = os.waitpid(self.pid, 0)
        return os.waitstatus_to_exitcode(status)

    def stop(self):
        try:
            os.killpg(self.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def play(name, stage, quick):
    """Run one demo to the end. This is the command asciinema records."""
    scenario = scenarios.ALL[name]
    size = os.get_terminal_size(1) if os.isatty(1) else os.terminal_size(scenario.size)
    pace = Pace(Pace.QUICK if quick else 1.0)
    player = Player(["sandbox-exec", "-p", NO_NETWORK, "sh", "run.sh"], stage, pace, size)
    try:
        player.play(scenario.steps)
        code = player.finish()
    except Stuck as stuck:
        player.stop()
        (Path(stage) / "stuck.txt").write_text(str(stuck), encoding="utf-8")
        return 3
    finally:
        (Path(stage) / "transcript.txt").write_text(
            ESCAPES.sub("", "".join(player.transcript)), encoding="utf-8")
    return code


def tracked_files():
    listing = subprocess.run(["git", "ls-files", "-z"], cwd=REPO, check=True,
                             stdout=subprocess.PIPE).stdout.decode()
    return [name for name in listing.split("\0") if name and not name.startswith("docs/")]


def build_stage(scenario, rockyou, parent):
    """A copy of the tool as it is in this checkout, with the demo's wallet and
    the word list already in its working folder."""
    stage = Path(tempfile.mkdtemp(prefix="multibit-recovery-", dir=parent))
    for name in tracked_files():
        target = stage / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, target)
    forge_wallet.main(stage / scenarios.WALLET, scenario.password)
    workdir = stage / "tmp"
    workdir.mkdir(mode=0o700)
    shutil.copyfile(rockyou, workdir / "rockyou.txt")
    return stage


def pinned_rockyou_fingerprint():
    for line in (REPO / "CHECKSUMS.txt").read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1] == "rockyou.txt":
            return fields[0]
    sys.exit("CHECKSUMS.txt has no line for rockyou.txt")


def find_rockyou(given):
    candidates = [Path(given)] if given else [REPO / "tmp" / "rockyou.txt", REPO / "rockyou.txt"]
    for path in candidates:
        if path.is_file():
            digest = hashlib.sha256()
            with open(path, "rb") as handle:
                for block in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(block)
            if digest.hexdigest() != pinned_rockyou_fingerprint():
                sys.exit(f"{path} is not the rockyou.txt that CHECKSUMS.txt pins")
            return path
    sys.exit("I need rockyou.txt. Run the tool once and let it download the list, "
             "or pass --rockyou PATH.")


def need(program):
    path = shutil.which(program)
    if not path:
        sys.exit(f"I need {program} on the PATH.")
    return path


def tidy_header(cast):
    """Give the recording its colours, and name the command a person runs in
    place of the recorder's own, which is full of this machine's paths."""
    lines = cast.read_text(encoding="utf-8").split("\n", 1)
    header = json.loads(lines[0])
    header.setdefault("term", {})["theme"] = THEME
    header["command"] = "sh run.sh"
    cast.write_text(json.dumps(header, separators=(",", ":")) + "\n" + lines[1], encoding="utf-8")


def names_this_machine(cast):
    """Anything in the recording that says whose machine made it."""
    text = cast.read_text(encoding="utf-8").replace(REPO_URL, "")
    temporary = tempfile.gettempdir()
    private = {str(Path.home()), getpass.getuser(), str(REPO),
               temporary, os.path.realpath(temporary)} - {str(STAGES), str(STAGES.resolve())}
    return sorted(word for word in private if word and word in text)


def record(name, rockyou, out, quick, keep):
    scenario = scenarios.ALL[name]
    stage = build_stage(scenario, rockyou, STAGES)
    try:
        with tempfile.TemporaryDirectory(prefix="recover-demo-") as scratch:
            cast = Path(scratch) / scenario.cast
            started = time.monotonic()
            code = run_under_asciinema(name, scenario, stage, cast, quick)
            if keep:
                print(f"  kept the demo's folder at {keep_a_copy(name, stage)}")
            stuck = stage / "stuck.txt"
            if stuck.exists():
                sys.exit(f"{name}: {stuck.read_text(encoding='utf-8')}")
            if code != 0:
                sys.exit(f"{name}: the tool ended with exit code {code}")
            tidy_header(cast)
            found = names_this_machine(cast)
            if found:
                sys.exit(f"{name}: the recording names this machine ({', '.join(found)}); not saved")
            out.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(cast, out / scenario.cast)
            print(f"  {out / scenario.cast}  ({time.monotonic() - started:.0f}s to record)")
            print(f"  {render_gif(scenario, out / scenario.cast)}")
            page = transcript.refresh(out, scenario.cast)
            if page:
                print(f"  {page}")
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def run_under_asciinema(name, scenario, stage, cast, quick):
    cols, rows = scenario.size
    command = [sys.executable, "-m", "demo.record", "--play", name,
               "--stage", str(stage)] + (["--quick"] if quick else [])
    return subprocess.run(
        [need("asciinema"), "rec", "--headless", "--quiet", "--overwrite", "--return",
         "--window-size", f"{cols}x{rows}", "--idle-time-limit", str(IDLE_TIME_LIMIT),
         "--command", shlex.join(command), str(cast)], cwd=REPO).returncode


def keep_a_copy(name, stage):
    kept = Path(tempfile.mkdtemp(prefix=f"recover-demo-{name}-"))
    shutil.copytree(stage, kept, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("rockyou.txt"))
    return kept


def render_gif(scenario, cast):
    gif = cast.with_suffix(".gif")
    subprocess.run([need("agg"), "--quiet", "--font-size", str(scenario.font_size),
                    "--rows", str(scenarios.SHOWN_ROWS),
                    "--idle-time-limit", str(scenarios.SHOWN_IDLE_LIMIT),
                    "--speed", str(scenarios.SHOWN_SPEED),
                    str(cast), str(gif)], check=True)
    return gif


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("names", nargs="*", metavar="NAME")
    parser.add_argument("--list", action="store_true", help="name the demos and stop")
    parser.add_argument("--rockyou", metavar="PATH", help="the word list to search with")
    parser.add_argument("--out", metavar="DIR", default=str(REPO / "docs"),
                        help="where the recordings go (default: docs/)")
    parser.add_argument("--quick", action="store_true",
                        help="answer without pausing, to check a script still fits the tool")
    parser.add_argument("--keep", action="store_true",
                        help="keep each demo's folder, with its transcript, for a look")
    parser.add_argument("--play", metavar="NAME", help=argparse.SUPPRESS)
    parser.add_argument("--stage", help=argparse.SUPPRESS)
    options = parser.parse_args()

    if options.play:
        sys.exit(play(options.play, options.stage, options.quick))
    if options.list:
        for name, scenario in scenarios.ALL.items():
            print(f"{name:<12} docs/{scenario.cast:<18} {scenario.about}")
        return
    unknown = [name for name in options.names if name not in scenarios.ALL]
    if unknown:
        sys.exit(f"no demo called {', '.join(unknown)}; --list names them")
    if sys.platform != "darwin":
        sys.exit("This needs macOS: sandbox-exec is what keeps the tool off the network.")
    for program in ("sandbox-exec", "hashcat", "asciinema", "agg"):
        need(program)
    rockyou = find_rockyou(options.rockyou)
    for name in options.names or list(scenarios.ALL):
        print(f"recording {name} ...")
        record(name, rockyou, Path(options.out), options.quick, options.keep)


if __name__ == "__main__":
    main()
