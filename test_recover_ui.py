"""Tests for the thin UI layer in recover_ui.py (loader + colour helpers).

The prompts and flow in recover_ui are interactive and belong to an integration
run, not a unit test; what's worth pinning here is the message loader and the
colour helpers.
"""

import os
import shutil
import tempfile
import unittest
from pathlib import Path

import recover_core
import recover_ui


REFERENCED_BLOCKS = ("welcome", "step1-key", "step2-rockyou", "step3-fragments",
                     "step4-batches", "shape-intro", "no-luck")


class TextLoaderTests(unittest.TestCase):
    def test_loads_a_message_block(self):
        body = recover_ui.text("welcome")
        self.assertIn("MultiBit Classic", body)
        self.assertFalse(body.endswith("\n"))     # trailing newline trimmed

    def test_every_block_the_ui_names_exists_and_is_non_empty(self):
        for name in REFERENCED_BLOCKS:
            self.assertTrue(recover_ui.text(name).strip(), name)


class PaintTests(unittest.TestCase):
    def _with_colour(self, on):
        old = recover_ui._USE_COLOR
        recover_ui._USE_COLOR = on
        self.addCleanup(setattr, recover_ui, "_USE_COLOR", old)

    def test_wraps_with_ansi_when_colour_on(self):
        self._with_colour(True)
        self.assertEqual(recover_ui.paint("hi", recover_ui.RED), "\033[31mhi\033[0m")

    def test_plain_when_colour_off(self):
        self._with_colour(False)
        self.assertEqual(recover_ui.paint("hi", recover_ui.RED), "hi")

    def test_no_codes_is_always_plain(self):
        self._with_colour(True)
        self.assertEqual(recover_ui.paint("hi"), "hi")


class ColorDefaultTests(unittest.TestCase):
    def _env(self, **changes):
        old = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(old)))
        for k in ("NO_COLOR", "FORCE_COLOR"):
            os.environ.pop(k, None)
        os.environ.update(changes)

    def test_no_color_forces_off(self):
        self._env(NO_COLOR="1")
        self.assertFalse(recover_ui._color_default())

    def test_force_color_forces_on(self):
        self._env(FORCE_COLOR="1")
        self.assertTrue(recover_ui._color_default())


class WorkshopPartTests(unittest.TestCase):
    def test_digits_spec_becomes_a_digit_mask(self):
        p = recover_ui.part_for(("digits", 4), None, None)
        self.assertEqual(p[0], "mask")
        self.assertEqual(p[1], "?d?d?d?d")

    def test_symbols_spec_becomes_a_symbol_mask(self):
        p = recover_ui.part_for(("symbols", 2), None, None)
        self.assertEqual(p[1], "?s?s")

    def test_none_spec_is_the_empty_part(self):
        self.assertEqual(recover_ui.part_for(("none",), None, None), recover_ui.NO_PART)

    def test_chunks_spec_reads_the_frags_file(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "frags.txt"
            f.write_text("a\nb\nc\n")
            p = recover_ui.part_for(("chunks",), str(f), None)
            self.assertEqual(p[0], "list")
            self.assertEqual(p[2], 3)


class SuggestedEndingsTests(unittest.TestCase):
    def test_endings_come_from_the_list_lead_with_empty_and_skip_long_tails(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "w.txt"
            f.write_text("\n".join(["love1", "love1", "love1", "cat12", "cat12",
                                     "a1234567", "a1234567", "a1234567", "a1234567"]))
            endings, _pct = recover_ui._suggested_endings(str(f))
            self.assertEqual(endings[0], "")              # always try the bare chunk
            self.assertIn("1", endings)
            self.assertIn("12", endings)
            self.assertNotIn("1234567", endings)          # too long to bake in
            self.assertNotIn("!@", endings)               # no longer a hand-picked default


class ChunkEditTests(unittest.TestCase):
    def _in_tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        old = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, old)

    def test_rebuild_saves_bases_and_endings_and_reloads_them(self):
        self._in_tmp()
        recover_ui._rebuild_frags(["monkey", "sunny"], ["", "1", "!"])
        self.assertEqual(recover_ui._load_bases(), ["monkey", "sunny"])
        self.assertEqual(recover_ui._load_endings(None), ["", "1", "!"])
        self.assertTrue(Path("frags.txt").is_file())

    def test_rebuild_with_no_bases_removes_the_files(self):
        self._in_tmp()
        recover_ui._rebuild_frags(["x"], [""])
        recover_ui._rebuild_frags([], [""])
        self.assertFalse(Path("frags.txt").exists())
        self.assertFalse(Path(recover_ui.FRAG_BASES_FILE).exists())
        self.assertEqual(recover_ui._load_bases(), [])


class WorkshopComposeTests(unittest.TestCase):
    def test_ready_made_leads_with_a_chunk_attempt_when_chunks_exist(self):
        items = recover_ui._ready_made("frags.txt", "rockyou.txt")
        self.assertEqual(items[0][1], ("chunks",))

    def test_ready_made_without_chunks_never_uses_chunks(self):
        items = recover_ui._ready_made(None, "rockyou.txt")
        self.assertTrue(items)
        for _label, left, right in items:
            self.assertNotEqual(left, ("chunks",))
            self.assertNotEqual(right, ("chunks",))

    def test_ready_made_with_nothing_falls_back_to_a_mask(self):
        items = recover_ui._ready_made(None, None)
        self.assertEqual(items[0][1][0], "digits")

    def test_attempt_size_multiplies_piece_sizes(self):
        size, _lp, _rp = recover_ui._attempt_size(("digits", 2), ("symbols", 1), None, None)
        self.assertEqual(size, 100 * recover_core.mask_keyspace("?s"))

    def test_empty_attempt_is_refused(self):
        with self.assertRaises(ValueError):
            recover_ui._attempt_size(("none",), ("none",), None, None)


class CustomRunArgvTests(unittest.TestCase):
    def test_takes_everything_after_the_double_dash(self):
        argv = ["--color", "--run", "--", "-a", "6", "frags.txt", "?d?d?d?d"]
        self.assertEqual(recover_ui._hashcat_args_from_argv(argv),
                         ["-a", "6", "frags.txt", "?d?d?d?d"])

    def test_without_double_dash_drops_our_own_ui_flags(self):
        argv = ["--run", "-a", "0", "rockyou.txt", "--no-color"]
        self.assertEqual(recover_ui._hashcat_args_from_argv(argv),
                         ["-a", "0", "rockyou.txt"])

    def test_double_dash_keeps_a_later_literal_flag_verbatim(self):
        # a hashcat flag that happens to look like ours must survive after --
        argv = ["--run", "--", "-a", "3", "--increment"]
        self.assertEqual(recover_ui._hashcat_args_from_argv(argv),
                         ["-a", "3", "--increment"])


class AttackKitTests(unittest.TestCase):
    def test_writes_both_scripts_with_the_safe_prefix(self):
        with tempfile.TemporaryDirectory() as d:
            old = os.getcwd()
            os.chdir(d)
            self.addCleanup(os.chdir, old)
            names = recover_ui.write_attack_kit()
            self.assertEqual(names, ["my-attacks.sh", "my-attacks.bat"])
            sh = Path("my-attacks.sh").read_text()
            bat = Path("my-attacks.bat").read_text()
            self.assertIn("-m 22500 hash.txt --potfile-disable", sh)
            self.assertIn("frags.txt", sh)
            self.assertIn("-m 22500 hash.txt --potfile-disable", bat)

    def test_posix_script_quotes_masks_but_the_bat_does_not(self):
        with tempfile.TemporaryDirectory() as d:
            old = os.getcwd()
            os.chdir(d)
            self.addCleanup(os.chdir, old)
            recover_ui.write_attack_kit()
            sh = Path("my-attacks.sh").read_text()
            bat = Path("my-attacks.bat").read_text()
            self.assertIn("'?d?d?d?d'", sh)      # masks quoted so the shell won't glob them
            self.assertIn(" ?d?d?d?d", bat)       # bat needs no quoting


if __name__ == "__main__":
    unittest.main()
