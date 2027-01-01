"""End-to-end tests that run REAL hashcat against a forged wallet.

The unit tests mock hashcat out, so they can't see the places our code and
hashcat actually disagree - and every bug found by running the tool for real
lived exactly there: a flag hashcat rejects, a resume flag that doesn't resume,
a status field that means something other than we assumed. Each test here is a
regression for one of those. They're slower than the unit tests (a few seconds
of real cracking) and skip themselves when hashcat or openssl isn't installed.

Forged key only: a throwaway AES key built from a plaintext we choose, with a
password we choose. No real wallet is ever touched.
"""

import base64
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import recover_core as core
import recover_ui as ui

HASHCAT = shutil.which("hashcat")
OPENSSL = shutil.which("openssl")
REASON = "needs hashcat and openssl on PATH"

# Set in CI, where a failure cannot be re-run by hand: what hashcat itself said
# is then in the log beside the test that failed.
SHOW_HASHCAT_OUTPUT = bool(os.environ.get("SHOW_HASHCAT_OUTPUT"))

# A base58-ish plaintext, so a cracked key decodes to something WIF-shaped - the
# same shape a real MultiBit key holds.
PLAINTEXT = b"L4rK9tWxYpQmZnBvCdEfGhJaKmSoTuVwXyZ23456789abcdefghij"


def forge_wallet(password):
    """Write a hash.txt in the current dir for a key encrypted with `password`,
    the way a real MultiBit Classic .key would hash. Returns nothing; leaves
    hash.txt in place."""
    enc = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-md", "md5", "-pass", "env:FORGEPW"],
        input=PLAINTEXT, stdout=subprocess.PIPE,
        env=dict(os.environ, FORGEPW=password), check=True).stdout
    Path("wallet.key").write_text(base64.b64encode(enc).decode())
    Path("hash.txt").write_text(core.extract_hash("wallet.key") + "\n")


def files_in_hashcats_own_folders():
    """Every file in the folders hashcat keeps for itself when nothing tells
    it where: one set for each user, or beside the program when it runs from
    Homebrew, or the whole folder it was unpacked into when it runs from the
    hashcat.net download."""
    home, program = Path.home(), Path(HASHCAT).resolve().parent
    folders = [Path(os.environ.get("XDG_CACHE_HOME") or home / ".cache") / "hashcat",
               Path(os.environ.get("XDG_DATA_HOME") or home / ".local" / "share") / "hashcat",
               home / ".hashcat",
               program.parent / "share" / "hashcat" / "sessions"]
    if (program / "modules").is_dir():
        folders.append(program)
    return {str(found) for folder in folders if folder.is_dir() for found in folder.rglob("*")}


# restore_data_t in hashcat's types.h: a version, the folder, two positions of
# four bytes each, then words_cur, which the compiler aligns to eight bytes.
_WORDS_DONE_IS_AT = 272


def words_done_in(restore_file):
    """The position a resume would start from, as hashcat wrote it, or None
    for a file too short to hold one."""
    data = Path(restore_file).read_bytes()
    if len(data) < _WORDS_DONE_IS_AT + 8:
        return None
    return struct.unpack_from("<Q", data, _WORDS_DONE_IS_AT)[0]


def sessionless(args):
    """The command for a batch that is not testing resume. Without a session of
    its own hashcat keeps hashcat.restore in its profile folder, outside the
    test's temp dir, and rotates a dated copy there on every run."""
    return core.build_cmd(HASHCAT, args) + ["--restore-disable"]


def run_cmd(cmd, interrupt_when=None):
    """Run a hashcat command, collecting each --status-json line it prints.
    interrupt_when(status) -> True sends one SIGINT. Returns
    (returncode, statuses, cracked_password_or_None)."""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, bufsize=1)
    progress, cracked, fired = [], None, False
    for raw in proc.stdout:
        for piece in raw.replace("\r", "\n").split("\n"):
            found = ui._plain_hashcat_found(piece)
            piece = piece.strip()
            if found is not None:
                cracked = found
            elif piece.startswith("{") and '"progress"' in piece:
                try:
                    obj = json.loads(piece)
                except ValueError:
                    continue
                progress.append(obj)
                if interrupt_when and not fired and interrupt_when(obj):
                    proc.send_signal(signal.SIGINT)
                    fired = True
                continue
            if SHOW_HASHCAT_OUTPUT and piece:
                print("    hashcat: " + piece, file=sys.stderr)
    proc.stdout.close()
    proc.wait()
    if SHOW_HASHCAT_OUTPUT:
        if progress:
            print("    hashcat: last status " + json.dumps(progress[-1])[:400], file=sys.stderr)
        print(f"    hashcat exit code {proc.returncode}", file=sys.stderr)
    return proc.returncode, progress, cracked


@unittest.skipUnless(HASHCAT and OPENSSL, REASON)
class HashcatIntegrationTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self._cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, self._cwd)
        os.makedirs(core.RUNS_DIR, exist_ok=True)

    def test_mode_22500_cracks_a_known_password(self):
        # the format, the extractor and build_cmd all line up on a real crack
        forge_wallet("sesame")
        Path("words.txt").write_text("nope\nsesame\nalso-no\n")
        rc, _prog, pw = run_cmd(sessionless(["-a", "0", "words.txt"]))
        self.assertEqual(pw, "sesame")

    def test_a_shape_that_starts_with_a_dash_cracks_and_saves_nothing(self):
        # regression: the mask '-ob?d' went to hashcat as a command-line word and
        # was read as '-o b?d'. hashcat then ran its default mask, wrote a match
        # to a file called 'b?d' and printed nothing, so the tool saw no match.
        forge_wallet("-ob7")
        before = set(os.listdir("."))
        (plan,), _reason = core.compile_shape([("lit", "-ob"), ("set", "d", 1, 1)], "unused", 1)
        rc, _prog, pw = run_cmd(sessionless(plan["args"]))
        self.assertEqual(pw, "-ob7")
        self.assertEqual(set(os.listdir(".")) - before, set())

    def test_a_word_then_a_dash_then_digits_cracks(self):
        forge_wallet("bravo-42")
        Path("words.txt").write_text("alpha\nbravo\n")
        (plan,), _reason = core.compile_shape(
            [("word",), ("lit", "-"), ("set", "d", 2, 2)], "words.txt", 2)
        for args in (plan["args"], core._fast_wordmask(plan["args"])):
            rc, _prog, pw = run_cmd(sessionless(args))
            self.assertEqual(pw, "bravo-42", args)

    def test_letters_mask_batch_runs_without_code_254(self):
        # regression: -1 ?u -a 6 word ?1?1 used to hit hashcat 254 ("custom
        # charset with mask files is misleading"); _fast_wordmask now inlines
        # the charset into the mask file. Password = word + two capitals.
        forge_wallet("catZZ")
        Path("words.txt").write_text("cat\ndog\n")
        args = core._fast_wordmask(["-1", "?u", "-a", "6", "words.txt", "?1?1"])
        rc, _prog, pw = run_cmd(sessionless(args))
        self.assertNotEqual(rc, 254)
        self.assertEqual(pw, "catZZ")

    def test_text_typed_into_a_shape_cracks_from_a_file_in_each_attack_mode(self):
        # the mask of modes 3, 6 and 7 is read from a file when the word that
        # stands for it names one, and its custom sets from that file's columns
        Path("words.txt").write_text("alpha\nbravo\n")
        for password, segments in (
                ("sesame42", [("lit", "sesame"), ("set", "d", 2, 2)]),
                ("bravosesame4", [("word",), ("lit", "sesame"), ("set", "d", 1, 1)]),
                ("4sesamebravo", [("set", "d", 1, 1), ("lit", "sesame"), ("word",)]),
                ("sesameQz", [("lit", "sesame"), ("set", "L", 2, 2)]),
                ("bravo-Qz", [("word",), ("lit", "-"), ("set", "L", 2, 2)])):
            forge_wallet(password)
            (plan,), _reason = core.compile_shape(segments, "words.txt", 2)
            given = core.typed_text_in_a_file(plan["args"])
            self.assertIn(core.TYPED_MASK_FILE, given, plan["args"])
            rc, _prog, pw = run_cmd(sessionless(given))
            self.assertEqual(pw, password, plan["args"])

    def test_typed_text_that_a_mask_file_reads_specially_cracks_as_typed(self):
        # in a mask file a comma ends a column, a backslash escapes what
        # follows, and a line that starts with '#' is a comment; the last case
        # is a line that ends in a space. The accented letter makes the third
        # a mask in hex, holding the byte MultiBit stored for it.
        digit = ("set", "d", 1, 1)
        for stored, segments in (
                (b"#a,b\\c?d7", [("lit", "#a,b\\c?d"), digit]),
                (b"7x ", [digit, ("lit", "x ")]),
                (b"#a,b\\c?d\xe97", [("lit", "#a,b\\c?d\u00e9"), digit])):
            forge_wallet(stored.decode("utf-8", "surrogateescape"))
            (plan,), _reason = core.compile_shape(segments, "unused", 1)
            given = core.typed_text_in_a_file(plan["args"])
            self.assertIn(core.TYPED_MASK_FILE, given, stored)
            rc, _prog, pw = run_cmd(sessionless(given))
            self.assertIsNotNone(pw, stored)
            self.assertEqual(core.decode_plain(pw), stored, stored)

    RULES_PER_WORD = 250

    def _stopped_partway(self, password="not-in-this-wordlist-at-all"):
        """Run a wordlist+rules batch and interrupt it with a restore point
        inside the list. Returns (args, words).

        hashcat moves the restore point only when a whole chunk of base words
        is done, and how many words make a chunk depends on the device. On a
        list too short for the device, the first status arrives with the batch
        finished or still inside its first chunk, and a restore file left then
        resumes at the end or at the start, which proves nothing. So the list
        grows until a run is caught between two chunks.

        What counts is the position in the restore file, which is where a
        resume starts. hashcat reports a chunk as done in its status before
        it writes the file, so a batch stopped in between leaves a file that
        still says the start."""
        forge_wallet(password)
        appended = [f"${a}${b}${c}" for a in "0123456789" for b in "0123456789"
                    for c in "0123456789"]
        Path("r.rule").write_text("\n".join(appended[:self.RULES_PER_WORD]) + "\n")
        args = ["-a", "0", "words.txt", "-r", "r.rule"]
        for count in (250_000, 1_000_000, 4_000_000):
            words = [f"w{i:07d}" for i in range(count)]
            Path("words.txt").write_text("\n".join(words) + "\n")

            def inside(status):
                return 0 < status.get("restore_point", 0) < count

            run_cmd(core.build_cmd(HASHCAT, args) + core.resume_flags(args, True),
                    interrupt_when=inside)
            restore = core.restore_path(args)
            if restore.exists() and 0 < (words_done_in(restore) or 0) < count:
                return args, words
            restore.unlink(missing_ok=True)
        self.fail("this device finished every list before hashcat reported a restore point inside it")

    def _needs_a_hashcat_that_resumes(self):
        if not core.can_resume(HASHCAT):
            self.skipTest("this hashcat has no --restore-position (new in hashcat 8)")

    def test_a_resumed_batch_does_not_search_its_first_part_again(self):
        # regression: resume used to drop the whole batch (wrong flag), and a
        # later version of this test passed on a batch that had already
        # finished when it was interrupted. The proof here does not depend on
        # how fast the device is: after the batch is stopped partway, the
        # password is planted in the part already searched. Resumed, the batch
        # must not find it. Run from the start, the same batch must.
        self._needs_a_hashcat_that_resumes()
        args, words = self._stopped_partway(password="zebra05000")
        resumed = core.build_cmd(HASHCAT, args) + core.resume_flags(args, True)
        self.assertIn("--restore-position", resumed)
        restore = core.restore_path(args)

        words[5] = "zebra05"
        Path("words.txt").write_text("\n".join(words) + "\n")

        rc, _statuses, found = run_cmd(resumed)
        self.assertIsNone(found, "the resumed run went back over the start of the list")
        self.assertEqual(rc, 1, "the resumed run should reach the end of the list")
        self.assertFalse(restore.exists(), "finishing should clear the restore point")

        from_the_start = core.build_cmd(HASHCAT, args) + core.resume_flags(args, True)
        self.assertNotIn("--restore-position", from_the_start)
        _rc, _statuses, found = run_cmd(from_the_start)
        self.assertEqual(found, "zebra05000", "run from the start, the batch does find it")

    def test_a_hashcat_that_cannot_resume_keeps_no_restore_file_and_starts_over(self):
        # hashcat before 8 resumes only with --restore, which runs the command
        # line stored in the restore file. The tool never passes that: it keeps
        # no restore file there, and a stopped batch is searched again in full.
        if core.can_resume(HASHCAT):
            self.skipTest("this hashcat resumes with --restore-position")
        forge_wallet("not-in-this-wordlist-at-all")
        Path("words.txt").write_text("\n".join(f"w{i:05d}" for i in range(60000)) + "\n")
        Path("r.rule").write_text("\n".join(f"${a}${b}${c}"
                                            for a in "0123" for b in "0123"
                                            for c in "0123456789") + "\n")
        args = ["-a", "0", "words.txt", "-r", "r.rule"]

        run_cmd(core.build_cmd(HASHCAT, args) + core.resume_flags(args, False),
                interrupt_when=lambda status: status["progress"][0] > 0)
        self.assertEqual(os.listdir(core.RUNS_DIR), [], "there is nothing to keep a restore file for")

        said = self._silence_ui()
        out = ui.run_attack(HASHCAT, args, "x", count=None, confirm=False)
        blob = "\n".join(said)
        self.assertNotIn("picking up", blob)
        self.assertNotIn("couldn't pick up", blob)
        self.assertIn("no match", blob, "the batch should run through to its end")
        self.assertIsNone(out)
        self.assertEqual(os.listdir(core.RUNS_DIR), [])

    def _hashcat_keeps_its_files_here(self):
        if not core.can_keep_its_files_here(HASHCAT):
            self.skipTest("this hashcat cannot be told where to keep its files (new in hashcat 8)")
        self.addCleanup(setattr, core, "_HASHCAT_FILES_HERE", False)
        self.addCleanup(setattr, core, "_BACKEND_FLAGS", core._BACKEND_FLAGS)
        core._BACKEND_FLAGS = None
        core.keep_hashcat_files_here()

    def test_told_to_keep_its_files_here_hashcat_adds_none_to_its_own_folders(self):
        # the list is new on every run, so hashcat has no entry for it anywhere
        # and one written outside the working folder would show up as a new file.
        # Asking hashcat for its options has already left its table of module
        # options in its own cache by the time the folders are listed.
        self._hashcat_keeps_its_files_here()
        forge_wallet("sesame")
        Path("words.txt").write_text(f"nope\n{os.urandom(12).hex()}\nsesame\n")
        outside = files_in_hashcats_own_folders()
        self._silence_ui()
        args = ["-a", "0", "words.txt"]

        core.backend_flags(HASHCAT)
        core.probe_speed(HASHCAT, args)
        found = ui.run_attack(HASHCAT, args, "x", count=None, confirm=False)

        self.assertEqual(found, "sesame")
        self.assertEqual(files_in_hashcats_own_folders() - outside, set())
        kept = {str(path.relative_to(core.HASHCAT_CACHE))
                for path in Path(core.HASHCAT_CACHE).rglob("*") if path.is_file()}
        self.assertTrue([name for name in kept if "kernel" in name], kept)
        self.assertTrue([name for name in kept if "wordlist" in name or "dictstat" in name], kept)
        self.assertTrue(Path(core.HASHCAT_PROFILE, "sessions").is_dir())

    def test_a_stopped_batch_is_picked_up_with_hashcats_files_kept_here(self):
        # the two folders are named without a path, and a resumed hashcat
        # changes into the folder its restore file names before it runs
        self._needs_a_hashcat_that_resumes()
        self._hashcat_keeps_its_files_here()
        args, words = self._stopped_partway(password="zebra05000")
        resumed = core.build_cmd(HASHCAT, args) + core.resume_flags(args, True)
        self.assertIn("--restore-position", resumed)
        self.assertIn(core.HASHCAT_CACHE, resumed)

        words[5] = "zebra05"
        Path("words.txt").write_text("\n".join(words) + "\n")
        rc, _statuses, found = run_cmd(resumed)

        self.assertIsNone(found, "the resumed run went back over the start of the list")
        self.assertEqual(rc, 1, "the resumed run should reach the end of the list")

    def test_build_shape_chunk_symbols_common_word_cracks(self):
        # regression: "chunk + symbols + a common word" used to be rejected as
        # two un-weavable words and never run. It compiles now - prove the
        # compiled command actually finds a password of that shape.
        forge_wallet("myprefix!@andmore")
        Path("frags.txt").write_text("myprefix\n")
        Path("common.txt").write_text("andmore\ndragon\npassword\n")
        orig = ui._common_words_path
        ui._common_words_path = lambda: "common.txt"
        self.addCleanup(lambda: setattr(ui, "_common_words_path", orig))
        seg = [("chunks",), ("set", "s", 2, 2), ("common",)]
        built = ui._compile_built(seg, "frags.txt", "rockyou.txt" if Path("rockyou.txt").exists() else "common.txt")
        _rc, _prog, pw = run_cmd(sessionless(built["args"]))
        self.assertEqual(pw, "myprefix!@andmore")

    AROUND_A_WORD = [("chunks",), ("list",), ("chunks",)]

    def test_a_wrap_of_31_characters_is_found(self):
        # 18 characters before the word and 13 after it: the most one rule carries
        forge_wallet("correcthorsebatter" + "bravo" + "staple2013xyz")
        Path("words.txt").write_text("alpha\nbravo\n")
        self._silence_ui()
        ui._rebuild_frags(["correcthorsebatter", "staple2013xyz"], [""])
        built = ui._compile_built(self.AROUND_A_WORD, "frags.txt", "words.txt")
        self.assertEqual(ui._run_built(HASHCAT, built, "x"),
                         "correcthorsebatterbravostaple2013xyz", self._what_hashcat_printed())

    def test_a_shape_built_without_its_longer_wraps_runs_the_rest_to_its_end(self):
        # one character more in front, and the same pair no longer fits a rule.
        # hashcat is given only the rules it runs, so it drops none and the
        # batch ends as a no match for the wraps it did try.
        forge_wallet("correcthorsebattery" + "bravo" + "staple2013xyz")
        Path("words.txt").write_text("alpha\nbravo\n")
        self._silence_ui()
        ui._rebuild_frags(["correcthorsebattery", "staple2013xyz"], [""])
        built = ui._compile_built(self.AROUND_A_WORD, "frags.txt", "words.txt")
        self.assertGreater(built["left_out"], 0)
        self.assertIsNone(ui._run_built(HASHCAT, built, "x"), self._what_hashcat_printed())

    def test_a_space_between_a_chunk_and_a_list_word_is_found(self):
        forge_wallet("hunter sunshine")
        Path("words.txt").write_text("dragon\nsunshine\n")
        self._silence_ui()
        ui._rebuild_frags(["hunter"], [""])
        built = ui._compile_built([("chunks",), ("set", "s", 1, 1), ("list",)],
                                  "frags.txt", "words.txt")
        self.assertEqual(ui._run_built(HASHCAT, built, "x"), "hunter sunshine",
                         self._what_hashcat_printed())

    def test_text_stored_as_a_carriage_return_is_found_with_two_digits_after_it(self):
        # MultiBit kept the low byte of each character: U+010D was stored as 0x0D
        forge_wallet("\rab07")
        self._silence_ui()
        core.write_truncated_wordlist(["\u010dab", "other"], core.MULTIBIT_WORDLIST)
        found = ui.run_attack(HASHCAT, ["--increment", "-a", "6", core.MULTIBIT_WORDLIST,
                                        "?d?d?d?d"], "x", confirm=False)
        self.assertIsNotNone(found, self._what_hashcat_printed())
        self.assertEqual(ui._multibit_hit(["\u010dab"], found, 4), "\u010dab07")

    def test_an_accented_chunk_in_front_of_a_list_word_is_found_as_multibit_stored_it(self):
        forge_wallet("caf\udce9sunshine")
        Path("words.txt").write_text("".join(f"word{n}\n" for n in range(60)) + "sunshine\n")
        self._silence_ui()
        ui._rebuild_frags(["caf\u00e9"], [""])
        built = ui._compile_built([("chunks",), ("list",)], "frags.txt", "words.txt")
        found = ui._run_built(HASHCAT, built, "x")
        self.assertEqual(found, "caf\udce9sunshine", self._what_hashcat_printed())

    def test_an_accented_chunk_then_digits_is_found_as_multibit_stored_it(self):
        forge_wallet("caf\udce907")
        self._silence_ui()
        ui._rebuild_frags(["caf\u00e9"], [""])
        found = ui.run_attack(HASHCAT, ["--increment", "-a", "6", "frags.txt", "?d?d?d?d"],
                              "x", confirm=False)
        self.assertEqual(found, "caf\udce907", self._what_hashcat_printed())

    def test_an_accented_chunk_behind_a_list_word_is_found_as_multibit_stored_it(self):
        forge_wallet("sunshinecaf\udce9")
        Path("words.txt").write_text("dragon\nsunshine\n")
        self._silence_ui()
        ui._rebuild_frags(["caf\u00e9"], [""])
        built = ui._compile_built([("list",), ("chunks",)], "frags.txt", "words.txt")
        found = ui._run_built(HASHCAT, built, "x")
        self.assertEqual(found, "sunshinecaf\udce9", self._what_hashcat_printed())

    def test_accented_text_typed_into_a_shape_is_found_as_multibit_stored_it(self):
        forge_wallet("caf\udce9?42")
        self._silence_ui()
        built = ui._compile_built([("lit", "caf\u00e9?"), ("set", "d", 2, 2)], None, None)
        found = ui._run_built(HASHCAT, built, "x")
        self.assertEqual(found, "caf\udce9?42", self._what_hashcat_printed())

    def _silence_ui(self):
        said = []
        for name, fn in [("say", lambda m="": said.append(str(m))),
                         ("_show_progress", lambda *a, **k: None),
                         ("rule", lambda *a, **k: None),
                         ("pause", lambda *a, **k: None),
                         ("log", lambda *a, **k: None)]:
            old = getattr(ui, name)
            setattr(ui, name, fn)
            self.addCleanup(setattr, ui, name, old)
        return said

    def test_progress_saved_in_another_folder_is_not_picked_up(self):
        # hashcat changes into the folder its restore file records and takes
        # the wallet's hash, the lists and the folders for its own files from
        # there. The file records another folder when this one was moved or
        # copied, and when the file was planted. Here the other folder is
        # whole, and its wallet's password lies in the part of the list still
        # to search: a batch that went there would come back with it.
        self._needs_a_hashcat_that_resumes()
        args, words = self._stopped_partway()
        stopped_in = os.getcwd()
        restore = core.restore_path(args)

        os.makedirs(os.path.join("tmp", core.RUNS_DIR))
        for name in ("hash.txt", "r.rule", "words.txt", str(restore)):
            shutil.copy(name, os.path.join("tmp", name))
        forge_wallet(words[-1] + "000")
        os.chdir("tmp")
        self.addCleanup(os.chdir, stopped_in)

        said = self._silence_ui()
        out = ui.run_attack(HASHCAT, args, "x", count=None, confirm=False)
        blob = "\n".join(said)
        self.assertIsNone(out, "the batch searched the folder its restore file named")
        self.assertIn("belongs to another folder", blob)
        self.assertIn("no match", blob, "run here from the start, the batch ends without a find")
        self.assertFalse(core.restore_path(args).exists(), "the other folder's progress is dropped")

    def test_a_win_in_a_mask_file_can_be_shown_again_on_this_hashcat(self):
        # regression: showing the password again jumped back in with --skip,
        # which hashcat before version 8 refuses beside a mask file
        forge_wallet("bravo7")
        Path("masks.hcmask").write_text("alpha?d\nbravo?d\n")
        self._silence_ui()
        found = ui.run_attack(HASHCAT, ["-a", "3", "masks.hcmask"], "x", count=None, confirm=False)
        self.assertEqual(found, "bravo7")
        self.assertEqual(self._shown_again_from(1), "bravo7")

    def test_a_win_in_a_growing_mask_can_be_shown_again_on_this_hashcat(self):
        # the other kind of batch hashcat before version 8 will not jump into
        forge_wallet("742")
        self._silence_ui()
        found = ui.run_attack(HASHCAT, ["--increment", "-a", "3", "?d?d?d"], "x",
                              count=None, confirm=False)
        self.assertEqual(found, "742")
        self.assertEqual(self._shown_again_from(1), "742")

    def test_a_win_in_a_shape_with_typed_text_can_be_shown_again_on_this_hashcat(self):
        # the typed text is in a file of one mask, which hashcat before
        # version 8 still accepts --skip beside
        forge_wallet("bravosesame4")
        Path("words.txt").write_text("alpha\nbravo\n")
        self._silence_ui()
        args = ["-a", "6", "words.txt", "sesame?d"]
        found = ui.run_attack(HASHCAT, args, "x", count=None, confirm=False)
        self.assertEqual(found, "bravosesame4")
        self.assertEqual(self._shown_again_from(1), "bravosesame4")

    def test_the_stray_space_batch_keeps_the_space_on_the_password_it_finds(self):
        # hashcat 6.2.6 prints a password that ends in a space as it is, where
        # 7.1.2 and 8.1.0 wrap it as $HEX[...]
        forge_wallet("sesame ")
        Path("frags.txt").write_text("sesame\n")
        Path("words.txt").write_text("alpha\n")
        self._silence_ui()
        args = next(batch[0] for batch in ui._first_run_batches("frags.txt", "words.txt")
                    if "stray space" in batch[2])
        found = ui.run_attack(HASHCAT, args, "x", count=None, confirm=False)
        self.assertEqual(found, "sesame ", self._what_hashcat_printed())

    def test_a_byte_that_is_no_utf8_in_a_typed_mask_reaches_hashcat_as_that_byte(self):
        # what MultiBit kept of an e-acute is the one byte 0xe9, and --run
        # hands on a mask as it was typed
        forge_wallet(b"caf\xe97".decode("utf-8", "surrogateescape"))
        self._silence_ui()
        typed = ["-a", "3", b"caf\xe9?d".decode("utf-8", "surrogateescape")]
        found = ui.run_attack(HASHCAT, typed, "x", count=None, confirm=False)
        self.assertEqual(found, "caf\udce97", self._what_hashcat_printed())

    def test_a_rule_hashcat_drops_keeps_the_batch_from_reading_as_searched(self):
        # hashcat runs no rule of more than 31 functions. It says so in a line,
        # goes on with the other rules, and ends the batch as exhausted, with
        # the exit code of a batch it searched in full.
        forge_wallet("not-in-this-wordlist-at-all")
        Path("words.txt").write_text("alpha\nbravo\n")
        Path("r.rule").write_text(":\n" + "$x" * 32 + "\n")
        said = self._silence_ui()
        found = ui.run_attack(HASHCAT, ["-a", "0", "words.txt", "-r", "r.rule"], "x",
                              count=None, confirm=False)
        self.assertIs(found, ui.DID_NOT_FINISH, self._what_hashcat_printed())
        self.assertIn("hashcat left part of this batch out", "\n".join(said))

    def test_a_mask_hashcat_drops_keeps_the_batch_from_reading_as_searched(self):
        # a mask too long to run is passed over when another follows it, and
        # the batch ends as exhausted. As the last mask of its file it ends
        # the batch with an error instead.
        forge_wallet("not-found-by-these-masks")
        Path("masks.hcmask").write_text("?d\n" + "?d" * 300 + "\n?d?d\n")
        said = self._silence_ui()
        found = ui.run_attack(HASHCAT, ["-a", "3", "masks.hcmask"], "x",
                              count=None, confirm=False)
        self.assertIs(found, ui.DID_NOT_FINISH, self._what_hashcat_printed())
        self.assertIn("hashcat left part of this batch out", "\n".join(said))

    def _keyboard_pass_finds(self, chunks, layouts, common_words=()):
        """What the batches of the keyboard pass find for these chunks and
        layouts, run in order by real hashcat until one of them cracks."""
        self._silence_ui()
        ui._rebuild_frags(chunks, [""])
        Path("common.txt").write_text("".join(word + "\n" for word in common_words))
        self.addCleanup(setattr, ui, "_common_words_path", ui._common_words_path)
        ui._common_words_path = lambda: "common.txt"
        core.save_prefs({"keyboards": {"system": None, "layouts": layouts, "every": False,
                                       "left_out": []}})
        mixups = ui._mixups_picked(ui._keyboards())
        for args, title, count in ui._layout_batches(core.expand_fragments(chunks, [""]),
                                                     mixups, None):
            found = ui.run_attack(HASHCAT, args, title, count, confirm=False)
            if found:
                return found
        return None

    def test_us_keys_on_a_french_computer_are_found_with_a_year_from_its_number_row(self):
        # Crazy12 pressed as on a US keyboard: the French a, z and number row
        forge_wallet("Crqwy&\udce9")
        found = self._keyboard_pass_finds(["Crazy"], ["fr", "us"])
        self.assertEqual(found, "Crqwy&\udce9", self._what_hashcat_printed())
        self.assertEqual(ui._keys_meant(found), (("us", "fr"), "Crazy12"))

    def test_a_quote_and_a_vowel_joined_by_us_international_are_found(self):
        forge_wallet("caf\udce92013")
        found = self._keyboard_pass_finds(["caf'e"], ["us-intl", "us"])
        self.assertEqual(found, "caf\udce92013", self._what_hashcat_printed())
        self.assertEqual(ui._keys_meant(found), (("us", "us-intl"), "caf'e2013"))

    def test_two_chunks_typed_as_cyrillic_are_found_where_one_is_stored_with_a_space(self):
        # U+0420, the Cyrillic capital the H key types, was stored as a space
        stored = core.multibit_truncate(
            "\u0420\u0438\u043c\u043f\u0430\u0440\u043e\u043b\u044c").decode("ascii")
        self.assertEqual(stored, " 8<?0@>;L")
        forge_wallet(stored)
        found = self._keyboard_pass_finds(["Hbv", "gfhjkm"], ["ru", "us"])
        self.assertEqual(found, stored, self._what_hashcat_printed())
        self.assertEqual(ui._keys_meant(found), (("us", "ru"), "Hbvgfhjkm"))

    def test_a_common_word_in_front_of_a_chunk_is_found_with_both_retyped(self):
        forge_wallet("layzCrayz")
        found = self._keyboard_pass_finds(["Crazy"], ["de", "us"],
                                          common_words=["hello", "lazy"])
        self.assertEqual(found, "layzCrayz", self._what_hashcat_printed())

    def test_us_keys_on_a_japanese_computer_are_found_from_the_generated_layouts(self):
        forge_wallet('Crazy"12')
        found = self._keyboard_pass_finds(["Crazy@"], ["jp", "us"])
        self.assertEqual(found, 'Crazy"12', self._what_hashcat_printed())
        self.assertEqual(ui._keys_meant(found), (("us", "jp"), "Crazy@12"))

    def _what_hashcat_printed(self):
        printed = Path(ui.DETAIL_LOG).read_text(encoding="utf-8", errors="replace")
        return "hashcat printed:\n" + printed[-4000:]

    def _shown_again_from(self, position):
        # a batch this small is stored as won at position 0, and a replay from
        # there asks hashcat for no jump; a real win lies further in
        prefs = ui.load_prefs()
        prefs["winner"]["near"] = position
        ui.save_prefs(prefs)
        self.addCleanup(setattr, ui, "WINNER_SKIP_MARGIN", ui.WINNER_SKIP_MARGIN)
        ui.WINNER_SKIP_MARGIN = 0
        return ui._reshow_password(HASHCAT)

    def test_multi_mask_progress_only_climbs(self):
        # regression: on a mask FILE hashcat reports per-mask progress that
        # resets each mask, so the bar jumped backward. _progress_line folds it
        # into one overall figure. Four masks, batch total = 4 x one mask.
        forge_wallet("never-found-here")
        Path("many.hcmask").write_text("?a?a?a?a?a\n" * 4)
        total = 4 * 95 ** 5
        cmd = sessionless(["-a", "3", "many.hcmask"])
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1)
        pcts, seen = [], 0
        for raw in proc.stdout:
            for piece in raw.replace("\r", "\n").split("\n"):
                piece = piece.strip()
                if piece.startswith("{") and '"progress"' in piece:
                    try:
                        obj = json.loads(piece)
                    except ValueError:
                        continue
                    line = core._progress_line(obj, total)
                    pcts.append(float(line.split("%")[0].split()[-1]))
                    seen += 1
            if seen >= 8:
                proc.send_signal(signal.SIGINT)
                break
        proc.stdout.close()
        proc.wait()
        self.assertGreaterEqual(len(pcts), 3)
        self.assertTrue(all(b >= a - 0.1 for a, b in zip(pcts, pcts[1:])),
                        f"progress jumped backward: {pcts}")


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(HASHCAT, "needs hashcat on PATH")
class WhichHashcatIsRunTests(unittest.TestCase):
    """The tool runs hashcat 8 or later and refuses an older one. It tells
    them apart, and tells both from a program that will not start, by what the
    real program lists as its options."""

    def setUp(self):
        self.said = []
        for name, stand_in in (("say", lambda msg="": self.said.append(str(msg))),
                               ("rule", lambda: None)):
            self.addCleanup(setattr, ui, name, getattr(ui, name))
            setattr(ui, name, stand_in)

    def test_a_hashcat_that_can_resume_is_run_with_nothing_said(self):
        if not core.can_resume(HASHCAT):
            self.skipTest("this hashcat is older than version 8")
        ui.refuse_a_hashcat_i_cannot_use(HASHCAT)
        self.assertEqual(self.said, [])

    def test_an_older_hashcat_is_refused_as_old_and_not_as_broken(self):
        if core.can_resume(HASHCAT):
            self.skipTest("this hashcat is version 8 or later")
        with self.assertRaises(SystemExit):
            ui.refuse_a_hashcat_i_cannot_use(HASHCAT)
        screen = " ".join(self.said)
        self.assertIn("older than version 8", screen)
        self.assertNotIn("would not start", screen)
