"""Tests for the thin UI layer in recover_ui.py (loader + colour helpers).

The prompts and flow in recover_ui are interactive and belong to an integration
run, not a unit test; what's worth pinning here is the message loader and the
colour helpers.
"""

import base64
import builtins
import contextlib
import io
import itertools
import os
import re
import shutil
import sys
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

    def test_the_first_screen_says_nobody_needs_the_files_to_help(self):
        body = " ".join(recover_ui.text("welcome").split())
        self.assertIn("Nobody needs your .key file, your password", body)
        for line in recover_ui.text("welcome").splitlines():
            self.assertLessEqual(len(line), 76, line)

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


class DescribeBuiltTests(unittest.TestCase):
    def test_describes_parts_left_to_right(self):
        self.assertEqual(
            recover_ui._describe_built([("chunks",), ("set", "d", 4, 4)]),
            "your chunk, then 4 digits")
        self.assertEqual(
            recover_ui._describe_built([("list",), ("lit", "!@")]),
            "a word from the list, then '!@'")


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


class CompileBuiltTests(unittest.TestCase):
    def _in_tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        old = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, old)

    def _f(self, name, lines):
        Path(name).write_text("\n".join(lines) + "\n")
        return name

    def test_one_word_then_digits_uses_the_shape_compiler(self):
        self._in_tmp()
        fr = self._f("frags.txt", ["monkey", "tiger"])
        built = recover_ui._compile_built([("chunks",), ("set", "d", 2, 2)], fr, None)
        self.assertEqual(built["kind"], "shape")
        self.assertEqual(built["size"], 2 * 100)

    def test_chunk_then_word_uses_the_two_list_compiler(self):
        self._in_tmp()
        fr = self._f("frags.txt", ["a", "b"])
        wl = self._f("words.txt", ["x", "y", "z"])
        built = recover_ui._compile_built([("chunks",), ("list",)], fr, wl)
        self.assertEqual(built["kind"], "two")
        self.assertIn("-r", built["args"])
        self.assertEqual(built["size"], 2 * 3)

    def test_masks_only_needs_no_word_list(self):
        self._in_tmp()
        built = recover_ui._compile_built([("set", "d", 3, 3)], None, None)
        self.assertEqual(built["kind"], "shape")
        self.assertEqual(built["size"], 1000)

    def test_chunk_symbols_word_bakes_affix_rules(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("ab\n")
        fr = self._f("frags.txt", ["ab"])
        wl = self._f("words.txt", ["x", "y", "z"])
        built = recover_ui._compile_built(
            [("chunks",), ("set", "s", 1, 1), ("list",)], fr, wl)
        self.assertEqual(built["kind"], "two")
        self.assertIn("-r", built["args"])
        chunks = len(recover_core.expand_fragments(["ab"], [""]))
        self.assertEqual(built["size"], chunks * 33 * 3)   # chunk forms x symbols x words

    def test_injected_typo_pool_widens_the_baked_chunks(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("ab\n")
        fr = self._f("frags.txt", ["ab"])
        wl = self._f("words.txt", ["x", "y", "z"])
        shape = [("chunks",), ("set", "s", 1, 1), ("list",)]
        base = recover_ui._compile_built(shape, fr, wl)
        pool = recover_core.chunk_pool(["ab"], 1)                 # ab + its typos
        widened = recover_ui._compile_built(shape, fr, wl, chunk_bases=pool)
        self.assertGreater(widened["size"], base["size"])        # more chunks baked
        expected = len(recover_core.expand_fragments(sorted(pool), [""])) * 33 * 3
        self.assertEqual(widened["size"], expected)

    def test_word_in_the_middle_bakes_prefix_and_suffix(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("12\n")
        fr = self._f("frags.txt", ["12"])
        wl = self._f("words.txt", ["x", "y"])
        built = recover_ui._compile_built(
            [("chunks",), ("list",), ("set", "d", 1, 1)], fr, wl)
        self.assertEqual(built["kind"], "two")
        self.assertIn("-r", built["args"])

    def test_node_plan_widens_the_chunk_by_its_radius(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("ab\n")
        fr = self._f("frags.txt", ["ab"])
        wl = self._f("words.txt", ["x", "y", "z"])
        shape = (("chunks",), ("set", "s", 1, 1), ("list",))
        base = recover_ui._node_plan((shape, 0), fr, wl)
        wider = recover_ui._node_plan((shape, 1), fr, wl)
        self.assertGreater(wider["size"], base["size"])

    def test_node_seconds_is_size_over_the_class_rate(self):
        self._in_tmp()
        fr = self._f("frags.txt", ["monkey"])
        node = ((("chunks",), ("set", "d", 2, 2)), 0)
        built = recover_ui._node_plan(node, fr, None)
        rate = recover_core.DEFAULT_RATES[recover_ui._built_class(built)]
        self.assertAlmostEqual(recover_ui._node_seconds(node, fr, None, {}),
                               built["size"] / rate)

    def test_node_cost_matches_the_compiled_size_without_writing_files(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("ab\n")
        fr = self._f("frags.txt", ["ab"])
        wl = self._f("words.txt", ["x", "y", "z"])
        node = ((("chunks",), ("set", "s", 1, 1), ("list",)), 0)
        before = set(os.listdir("."))
        size, cls = recover_ui._node_cost(node, fr, wl)
        self.assertEqual(set(os.listdir(".")), before)       # nothing written
        self.assertEqual(size, recover_ui._node_plan(node, fr, wl)["size"])
        self.assertEqual(cls, "rules")

    def test_every_order_of_chunk_symbols_and_word_is_sized_as_it_compiles(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("ab\n")
        fr = self._f("frags.txt", ["ab"])
        wl = self._f("words.txt", ["x", "y", "z"])
        chunks = len(recover_core.expand_fragments(["ab"], [""]))
        for parts in itertools.permutations((("chunks",), ("set", "s", 1, 1), ("list",))):
            with self.subTest(parts=parts):
                size, _cls = recover_ui._node_cost((parts, 0), fr, wl)
                self.assertEqual(size, chunks * 33 * 3)
                self.assertEqual(size, recover_ui._node_plan((parts, 0), fr, wl)["size"])

    def test_a_shape_hashcat_cannot_run_is_forever(self):
        self._in_tmp()
        node = ((("list",), ("set", "d", 1, 1), ("list",)), 0)   # two words, a gap
        self.assertEqual(recover_ui._node_seconds(node, None, "w.txt", {}), float("inf"))

    def test_a_wrap_with_more_ways_than_can_be_baked_is_forever(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("hunter\nTiger\n")
        fr = self._f("frags.txt", ["hunter", "Tiger"])
        wl = self._f("words.txt", ["x", "y", "z"])
        for node in (((("set", "d", 1, 2), ("list",), ("chunks",), ("set", "d", 4, 4)), 0),
                     ((("chunks",), ("list",), ("set", "d", 1, 2)), 1)):
            with self.subTest(node=node):
                with self.assertRaises(ValueError):
                    recover_ui._node_plan(node, fr, wl)
                self.assertEqual(recover_ui._node_seconds(node, fr, wl, {}), float("inf"))

    def test_seed_shapes_from_chunks_and_a_wordlist(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("ab\n")
        self._f("frags.txt", ["ab"])
        self._f("words.txt", ["x"])
        seeds = recover_ui._seed_shapes("frags.txt", "words.txt")
        self.assertIn(((("chunks",), ("list",)), 0), seeds)
        self.assertIn(((("chunks",), ("set", "s", 1, 2), ("list",)), 0), seeds)

    def test_seed_shapes_fall_back_to_the_wordlist_without_chunks(self):
        self._in_tmp()
        self._f("words.txt", ["x"])
        self.assertEqual(recover_ui._seed_shapes(None, "words.txt"),
                         [((("list",),), 0)])

    def test_typos_reach_only_a_chunk_wrapped_around_a_list_word(self):
        chunk, word, symbols = ("chunks",), ("list",), ("set", "s", 1, 2)
        self.assertTrue(recover_ui._wraps_a_word_in_chunks([chunk, symbols, word]))
        self.assertTrue(recover_ui._wraps_a_word_in_chunks([chunk, ("common",), symbols]))
        for segments in ([chunk], [chunk, ("set", "d", 1, 4)], [chunk, word], [word, chunk],
                         [word, symbols], [("lit", "x"), chunk]):
            self.assertFalse(recover_ui._wraps_a_word_in_chunks(segments), segments)

    def test_a_typo_step_that_would_search_nothing_new_is_dropped(self):
        chunk, word, symbols = ("chunks",), ("list",), ("set", "s", 1, 2)
        kept = ((chunk, symbols, word), 1)
        nodes = [((chunk,), 1), ((chunk, word), 2), kept, ((chunk, word), 0)]
        self.assertEqual(recover_ui._where_typos_widen(nodes), [kept, ((chunk, word), 0)])

    QUICK = [((("chunks",),), 0),
             ((("chunks",), ("set", "d", 1, 4)), 0),
             ((("chunks",), ("set", "s", 1, 2)), 0)]

    def _chunks_and_a_list(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("ab\n")
        self._f("frags.txt", ["ab", "Ab"])
        self._f("words.txt", ["x"])

    def test_the_search_starts_with_the_quick_chunk_shapes(self):
        self._chunks_and_a_list()
        self.assertEqual(recover_ui._seed_shapes("frags.txt", "words.txt")[:3], self.QUICK)

    def test_chunks_alone_are_enough_to_start_from(self):
        self._chunks_and_a_list()
        self.addCleanup(setattr, recover_ui, "_common_words_path", recover_ui._common_words_path)
        recover_ui._common_words_path = lambda: None
        self.assertEqual(recover_ui._seed_shapes("frags.txt", None), self.QUICK)

    def test_the_quick_shapes_are_the_batches_the_first_run_searches(self):
        self._chunks_and_a_list()
        first_run = [args for args, *_ in recover_ui._first_run_batches("frags.txt", "words.txt")]
        for node in self.QUICK:
            built = recover_ui._node_plan(node, "frags.txt", "words.txt")
            (plan,) = built["plans"]
            self.assertIn(plan["args"], first_run, node)

    def test_a_quick_shape_is_sized_as_the_first_run_sizes_it(self):
        self._chunks_and_a_list()
        sizes = {tuple(args): count
                 for args, _needs, _title, count, _eg in
                 recover_ui._first_run_batches("frags.txt", "words.txt")}
        for node in self.QUICK:
            built = recover_ui._node_plan(node, "frags.txt", "words.txt")
            self.assertEqual(built["size"], sizes[tuple(built["plans"][0]["args"])], node)
            self.assertEqual(recover_ui._node_cost(node, "frags.txt", "words.txt")[0],
                             built["size"], node)

    def test_two_big_words_with_a_gap_is_refused(self):
        self._in_tmp()
        with self.assertRaises(ValueError):
            recover_ui._compile_built(
                [("list",), ("set", "d", 1, 1), ("list",)], None, "w.txt")

    def test_common_word_slot_uses_the_bundled_list(self):
        self._in_tmp()
        built = recover_ui._compile_built([("common",), ("set", "d", 2, 2)], None, None)
        self.assertEqual(built["kind"], "shape")
        n = recover_core.count_lines(recover_ui._common_words_path())
        self.assertEqual(built["size"], n * 100)

    def test_common_word_next_to_a_big_word_combines(self):
        self._in_tmp()
        wl = self._f("words.txt", [f"w{i}" for i in range(5)])
        built = recover_ui._compile_built([("common",), ("list",)], None, wl)
        self.assertEqual(built["kind"], "two")

    def test_two_dictionary_words_with_a_gap_is_refused(self):
        self._in_tmp()
        with self.assertRaises(ValueError):
            recover_ui._compile_built(
                [("common",), ("set", "d", 1, 1), ("list",)], None, "w.txt")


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
    def _in_tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        old = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, old)   # restore cwd before rmtree (Windows)

    def test_writes_both_scripts_with_the_safe_prefix(self):
        self._in_tmp()
        names = recover_ui.write_attack_kit()
        self.assertEqual(names, ["my-attacks.sh", "my-attacks.bat"])
        sh = Path("my-attacks.sh").read_text()
        bat = Path("my-attacks.bat").read_text()
        self.assertIn("-m 22500 hash.txt --potfile-disable --logfile-disable", sh)
        self.assertIn("frags.txt", sh)
        self.assertIn("-m 22500 hash.txt --potfile-disable --logfile-disable", bat)

    def test_posix_script_quotes_masks_but_the_bat_does_not(self):
        self._in_tmp()
        recover_ui.write_attack_kit()
        sh = Path("my-attacks.sh").read_text()
        bat = Path("my-attacks.bat").read_text()
        self.assertIn("'?d?d?d?d'", sh)      # masks quoted so the shell won't glob them
        self.assertIn(" ?d?d?d?d", bat)       # bat needs no quoting


class RenderTreeTests(unittest.TestCase):
    def _in_tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        old = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, old)

    def test_draws_lineage_status_and_typed_parts(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("ab\n")
        Path("frags.txt").write_text("ab\n")
        Path("words.txt").write_text("x\ny\nz\n")
        seed = ((("chunks",), ("list",)), 0)
        child = ((("chunks",), ("list",), ("set", "d", 1, 2)), 0)
        snap = [
            {"node": seed, "ring": 0, "parent": None, "seconds": 2, "status": "done"},
            {"node": child, "ring": 1, "parent": seed, "seconds": 40, "status": "pending"},
        ]
        out = recover_ui._render_tree(snap, "frags.txt", "words.txt")  # colour off under test
        self.assertIn("chunk", out)
        self.assertIn("word", out)
        self.assertIn("digits", out)
        self.assertIn("└─", out)             # the child hangs off the seed
        self.assertIn("✓", out)              # seed is done
        self.assertIn("·", out)              # child is pending

    def test_queued_leaves_collapse_past_the_peek(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("ab\n")
        Path("frags.txt").write_text("ab\n")
        Path("words.txt").write_text("x\ny\nz\n")
        seed = ((("chunks",), ("list",)), 0)
        snap = [{"node": seed, "ring": 0, "parent": None, "seconds": 2, "status": "done"}]
        for i in range(4):                                   # four queued children
            child = ((("chunks",), ("list",), ("set", "d", i + 1, i + 1)), 0)
            snap.append({"node": child, "ring": 1, "parent": seed,
                         "seconds": 10 + i, "status": "pending"})
        out = recover_ui._render_tree(snap, "frags.txt", "words.txt", next_peek=2)
        self.assertIn("...2 more queued", out)               # 4 queued, 2 shown, 2 hidden
        self.assertEqual(out.count("· "), 2)                 # only two queued leaves drawn

    def test_shows_example_candidates_in_their_own_column(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("hunter\n")
        Path("frags.txt").write_text("hunter\n")
        Path("words.txt").write_text("dragon\nsummer\n")
        node = ((("chunks",), ("list",)), 0)
        snap = [{"node": node, "ring": 0, "parent": None, "seconds": 2, "status": "done"}]
        out = recover_ui._render_tree(snap, "frags.txt", "words.txt", examples=2)
        self.assertIn("EXAMPLE", out)                        # the column has a header
        self.assertIn("hunter", out)                         # a sample from the chunk
        bare = recover_ui._render_tree(snap, "frags.txt", "words.txt", examples=0)
        self.assertNotIn("hunter", bare)                     # examples can be turned off

    def test_examples_start_in_one_column_under_their_heading(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("hunter\n")
        Path("frags.txt").write_text("hunter\n")
        Path("words.txt").write_text("dragon\nsummer\n")
        seed = ((("chunks",), ("list",)), 0)
        with_a_typo = ((("chunks",), ("list",)), 1)
        deeper = ((("chunks",), ("list",), ("set", "d", 4, 4)), 1)
        snap = [
            {"node": seed, "ring": 0, "parent": None, "seconds": 2, "status": "done"},
            {"node": with_a_typo, "ring": 1, "parent": seed, "seconds": 40, "status": "done"},
            {"node": deeper, "ring": 2, "parent": with_a_typo, "seconds": 90, "status": "pending"},
        ]
        heading, *rows = recover_ui._render_tree(snap, "frags.txt", "words.txt").split("\n")
        self.assertEqual(len(rows), len(snap))
        starts = [row.index(recover_ui._examples(e["node"], "frags.txt", "words.txt", 2)[0])
                  for row, e in zip(rows, snap)]
        self.assertEqual(starts, [heading.index("EXAMPLES")] * len(snap))

    def test_size_in_words_and_short_eta(self):
        self.assertEqual(recover_ui._size_words(41000), "41 thousand")
        self.assertEqual(recover_ui._size_words(2_100_000), "2.1 million")
        self.assertEqual(recover_ui._short_eta(5), "5s")
        self.assertEqual(recover_ui._short_eta(180), "3m")

    def test_a_short_eta_counts_whole_units_of_the_one_it_names(self):
        for seconds, shown in ((0.4, "<1s"), (59, "59s"), (60, "1m"), (3599, "59m"),
                               (3600, "1h"), (4285, "1h"), (7200, "2h"), (86399, "23h"),
                               (86400, "1d"), (59 * 86400, "59d"), (60 * 86400, "2mo")):
            self.assertEqual(recover_ui._short_eta(seconds), shown, seconds)


class CalibrationTests(unittest.TestCase):
    def _in_tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        old = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, old)

    def test_probe_set_covers_the_early_classes(self):
        self._in_tmp()
        Path("frags-bases.txt").write_text("ab\n")
        Path("frags.txt").write_text("ab\n")
        Path("words.txt").write_text("x\ny\nz\n")
        probes = recover_ui._seed_probe_args("frags.txt", "words.txt")
        self.assertEqual(probes["mask"][:2], ["-a", "3"])        # mask always measured
        self.assertIn("wordlist", probes)                        # a list is present
        self.assertTrue(any(c in probes for c in ("rules", "combinator")))

    def test_the_quick_chunk_shapes_are_not_what_the_card_is_measured_on(self):
        # a handful of chunks measures the start-up, and hashcat refuses
        # --increment beside --speed-only
        self._in_tmp()
        Path("frags-bases.txt").write_text("ab\n")
        Path("frags.txt").write_text("ab\n")
        Path("words.txt").write_text("x\ny\nz\n")
        probes = recover_ui._seed_probe_args("frags.txt", "words.txt")
        self.assertEqual(probes["wordlist"], ["-a", "0", "words.txt"])
        for args in probes.values():
            self.assertNotIn("--increment", args)

    def test_probe_set_without_a_list_still_measures_mask(self):
        self._in_tmp()
        probes = recover_ui._seed_probe_args(None, None)
        self.assertIn("mask", probes)
        self.assertNotIn("wordlist", probes)


class CompileAffixTests(unittest.TestCase):
    """A chunk wrapping a single dictionary word - from the big list OR the
    short common list - is runnable; two separate words with parts between them
    are not (and get blocked when picked)."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        Path("frags.txt").write_text("myprefix\n")
        Path("rockyou.txt").write_text("andmore\npassword\n")
        Path("common.txt").write_text("andmore\ndragon\n")
        self._orig = recover_ui._common_words_path
        recover_ui._common_words_path = lambda: "common.txt"
        self.addCleanup(lambda: setattr(recover_ui, "_common_words_path", self._orig))

    def test_chunk_symbols_common_word_compiles(self):
        seg = [("chunks",), ("set", "s", 2, 2), ("common",)]
        built = recover_ui._compile_built(seg, "frags.txt", "rockyou.txt")
        self.assertEqual(built["kind"], "two")
        self.assertIn("common.txt", built["args"])     # wraps the common list, not rockyou

    def test_chunk_symbols_list_word_compiles(self):
        seg = [("chunks",), ("set", "s", 2, 2), ("list",)]
        built = recover_ui._compile_built(seg, "frags.txt", "rockyou.txt")
        self.assertEqual(built["kind"], "two")
        self.assertIn("rockyou.txt", built["args"])

    def test_two_separate_words_are_not_runnable(self):
        seg = [("chunks",), ("set", "s", 2, 2), ("common",), ("common",)]
        self.assertIsNone(recover_ui._node_cost((tuple(seg), 0), "frags.txt", "rockyou.txt")[1])
        with self.assertRaises(ValueError):
            recover_ui._compile_built(seg, "frags.txt", "rockyou.txt")

    def test_affix_rule_file_is_byte_identical_across_runs(self):
        seg = [("chunks",), ("set", "s", 2, 2), ("common",)]
        recover_ui._compile_built(seg, "frags.txt", "rockyou.txt")
        first = Path(recover_core.AFFIX_RULE_FILE).read_bytes()
        recover_ui._compile_built(seg, "frags.txt", "rockyou.txt")
        self.assertEqual(first, Path(recover_core.AFFIX_RULE_FILE).read_bytes())


class ClearHistoryTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        Path("runlog.txt").write_text("[t] RUN sig\n    no match\n")
        os.makedirs(recover_ui.RUNS_DIR, exist_ok=True)
        Path(recover_ui.RUNS_DIR, "mrbdeadbeef.restore").write_text("pos")

    def _answer(self, text):
        sys.stdin = io.StringIO(text)
        self.addCleanup(lambda: setattr(sys, "stdin", sys.__stdin__))

    def test_confirming_removes_runlog_and_resume_points(self):
        self._answer("y\n")
        recover_ui._clear_history()
        self.assertFalse(Path("runlog.txt").exists())
        self.assertEqual(list(Path(recover_ui.RUNS_DIR).glob("*.restore")), [])

    def test_the_count_of_batches_leaves_out_text_typed_under_one(self):
        Path("runlog.txt").write_text(
            "[t] RUN sig\n    asked -a 6 frags.txt#abc [x] RUN y\n    no match\n")
        out = io.StringIO()
        self._answer("n\n")
        with contextlib.redirect_stdout(out):
            recover_ui._clear_history()
        self.assertIn("1 batch(es) logged", out.getvalue())

    def test_declining_keeps_everything(self):
        self._answer("n\n")
        recover_ui._clear_history()
        self.assertTrue(Path("runlog.txt").exists())
        self.assertEqual(len(list(Path(recover_ui.RUNS_DIR).glob("*.restore"))), 1)


class MultibitHitTests(unittest.TestCase):
    """_multibit_hit maps hashcat's reported (lossy) match bytes back to the
    readable remembered text, including any digits/symbols hashcat appended."""

    def _found(self, text):
        # what run_attack now hands back: the exact matched bytes carried through
        # a surrogateescape round-trip (decode_plain unwraps hashcat's $HEX[...])
        return recover_ui.multibit_truncate(text).decode("utf-8", "surrogateescape")

    def test_plain_wordlist_hit_returns_the_candidate(self):
        cands = ["caf\u00e9", "th\u00e9"]
        hit = recover_ui._multibit_hit(cands, self._found("caf\u00e9"), None)
        self.assertEqual(hit, "caf\u00e9")

    def test_hybrid_hit_reattaches_the_digit_suffix(self):
        cands = ["\u30d1\u30b9", "caf\u00e9"]            # 'パス', 'café'
        hit = recover_ui._multibit_hit(cands, self._found("caf\u00e92013"), 4)
        self.assertEqual(hit, "caf\u00e92013")

    def test_a_suffix_shorter_than_the_mask_is_reattached_too(self):
        hit = recover_ui._multibit_hit(["th\u00e9", "caf\u00e9"], self._found("caf\u00e9!"), 2)
        self.assertEqual(hit, "caf\u00e9!")

    def test_unreconstructable_falls_back_to_hashcats_text(self):
        hit = recover_ui._multibit_hit(["caf\u00e9"], "something-else", None)
        self.assertEqual(hit, "something-else")

    def test_a_match_nothing_reproduces_is_handed_on_as_the_bytes_hashcat_matched(self):
        matched = b"caf\xe9!".decode("utf-8", "surrogateescape")
        hit = recover_ui._multibit_hit(["th\u00e9"], matched, None)
        self.assertEqual(hit.encode("utf-8", "surrogateescape"), b"caf\xe9!")


class NonLatinQuestionTests(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        d = tempfile.mkdtemp()
        os.chdir(d)
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self._old_ask = recover_ui.ask
        self._old_say = recover_ui.say
        recover_ui.say = lambda *a, **k: None
        self.addCleanup(setattr, recover_ui, "ask", self._old_ask)
        self.addCleanup(setattr, recover_ui, "say", self._old_say)

    def test_yes_is_stored(self):
        recover_ui.ask = lambda q: "y"
        self.assertTrue(recover_ui._ask_nonlatin())
        self.assertTrue(recover_ui.load_prefs().get("nonlatin"))

    def test_no_is_stored(self):
        recover_ui.ask = lambda q: "n"
        self.assertFalse(recover_ui._ask_nonlatin())
        self.assertFalse(recover_ui.load_prefs().get("nonlatin"))


class RamQuestionTests(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        self.d = Path(tempfile.mkdtemp())
        os.chdir(self.d)
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.addCleanup(setattr, recover_ui, "say", recover_ui.say)
        self.addCleanup(setattr, recover_ui, "rule", recover_ui.rule)
        self.addCleanup(setattr, recover_ui, "yesno", recover_ui.yesno)
        self.addCleanup(setattr, recover_ui, "ram_workdir_base", recover_ui.ram_workdir_base)
        self.addCleanup(setattr, recover_ui, "LAUNCH_DIR", recover_ui.LAUNCH_DIR)
        recover_ui.say = lambda *a, **k: None
        recover_ui.rule = lambda *a, **k: None
        recover_ui.LAUNCH_DIR = self.d

    def test_no_ram_disk_means_disk_without_asking(self):
        recover_ui.ram_workdir_base = lambda: None
        recover_ui.yesno = lambda *a, **k: self.fail("should not ask")
        self.assertFalse(recover_ui._decide_ram())

    def test_a_disk_session_already_under_way_resumes_on_disk(self):
        recover_ui.ram_workdir_base = lambda: self.d / "shm"
        (self.d / recover_ui.WORK_DIR).mkdir()
        (self.d / recover_ui.WORK_DIR / "hash.txt").write_text("x")
        recover_ui.yesno = lambda *a, **k: self.fail("should not ask")
        self.assertFalse(recover_ui._decide_ram())

    def test_a_ram_session_already_under_way_resumes_in_ram(self):
        shm = self.d / "shm"
        ram = recover_ui.ram_workdir(shm)
        ram.mkdir(parents=True)
        (ram / "hash.txt").write_text("x")
        recover_ui.ram_workdir_base = lambda: shm
        recover_ui.yesno = lambda *a, **k: self.fail("should not ask")
        self.assertTrue(recover_ui._decide_ram())

    def test_a_fresh_start_asks(self):
        recover_ui.ram_workdir_base = lambda: self.d / "shm"
        asked = []
        recover_ui.yesno = lambda *a, **k: asked.append(True) or True
        self.assertTrue(recover_ui._decide_ram())
        self.assertEqual(asked, [True])


class ProgressLineFitTests(unittest.TestCase):
    LONG = ("  working   3.7%   |   9.4M / 258.2M guesses   |   99.2M passwords/sec"
            "   |   ~2s left")

    class Terminal:
        def __init__(self):
            self.written = []

        def isatty(self):
            return True

        def write(self, text):
            self.written.append(text)

        def flush(self):
            pass

    def test_a_line_that_fits_is_left_alone(self):
        self.assertEqual(recover_ui._fit_progress(self.LONG, 132), self.LONG)

    def test_on_80_columns_it_is_squeezed_and_still_says_how_long_is_left(self):
        fitted = recover_ui._fit_progress(self.LONG, 80)
        self.assertLess(len(fitted), 80)
        self.assertIn("99.2M passwords/sec", fitted)
        self.assertIn("~2s left", fitted)

    def test_too_narrow_for_all_of_it_the_line_is_cut_rather_than_wrapped(self):
        self.assertEqual(len(recover_ui._fit_progress(self.LONG, 40)), 39)

    def test_what_reaches_the_terminal_never_runs_onto_a_second_row(self):
        # a line that wraps is not cleared by the next update, which rewrites
        # only the row the cursor is on, so each update would leave one behind
        terminal = self.Terminal()
        old_out, old_width = sys.stdout, recover_ui._terminal_width
        sys.stdout, recover_ui._terminal_width = terminal, lambda: 80
        try:
            recover_ui._show_progress(self.LONG)
        finally:
            sys.stdout, recover_ui._terminal_width = old_out, old_width
        shown = "".join(terminal.written).replace("\r\033[K", "")
        self.assertLess(len(shown), 80)
        self.assertIn("~2s left", shown)


class WipeFlowTests(unittest.TestCase):
    def setUp(self):
        self.said = []
        self.addCleanup(os.chdir, os.getcwd())   # _do_wipe chdirs to LAUNCH_DIR
        self._save = {n: getattr(recover_ui, n)
                      for n in ("current_workdir", "wipe_workdir", "say", "yesno",
                                "rule", "in_ram_mode", "hashcat_files_are_here", "load_prefs",
                                "files_a_wipe_only_removes")}
        for n, v in self._save.items():
            self.addCleanup(setattr, recover_ui, n, v)
        recover_ui.say = lambda msg="": self.said.append(msg)
        recover_ui.rule = lambda: None
        recover_ui.in_ram_mode = lambda: False
        recover_ui.hashcat_files_are_here = lambda: False
        recover_ui.load_prefs = lambda: {}

    def test_offer_does_not_prompt_or_wipe_when_nothing_was_written(self):
        # the --reveal flow: no working folder exists, so it must not ask and
        # must not wipe (this is the path that used to shred the repo).
        recover_ui.current_workdir = lambda: None
        recover_ui.yesno = lambda *a, **k: self.fail("must not ask to wipe")
        recover_ui.wipe_workdir = lambda *a, **k: self.fail("must not wipe")
        self.assertFalse(recover_ui._offer_wipe(default_yes=True, reason="r"))

    def test_do_wipe_with_no_workdir_wipes_nothing(self):
        recover_ui.current_workdir = lambda: None
        recover_ui.wipe_workdir = lambda *a, **k: self.fail("must not wipe")
        recover_ui._do_wipe()
        self.assertIn("nothing to wipe", "\n".join(self.said))

    def _wipe_that_leaves(self, *names):
        """A working folder whose wipe removes three files and leaves these."""
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        for name in names:
            (work / name).write_text("x")
        recover_ui.current_workdir = lambda: work
        recover_ui.wipe_workdir = lambda workdir, keep=(): 3
        recover_ui._do_wipe()
        return work, " ".join(" ".join(self.said).split())

    def test_a_wipe_that_could_not_remove_everything_says_so(self):
        # a file another program holds open on Windows, a folder that cannot
        # be listed: the folder is still there and still holds what it held
        work, prose = self._wipe_that_leaves("runlog.txt", "recover-prefs.json")
        self.assertIn("2 more would not go", prose)
        self.assertIn(str(work), prose)
        self.assertIn("by hand", prose)

    def test_a_wipe_that_removed_everything_says_nothing_of_leftovers(self):
        work, prose = self._wipe_that_leaves()
        self.assertIn("Wiped 3 working file(s).", prose)
        self.assertNotIn("would not go", prose)

    def _wipe_of_five_files(self, only_removed):
        recover_ui.current_workdir = lambda: Path("/some/launch/tmp")
        recover_ui.files_a_wipe_only_removes = lambda workdir, keep=(): only_removed
        recover_ui.wipe_workdir = lambda workdir, keep=(): 5
        recover_ui._do_wipe()
        return " ".join(" ".join(self.said).split())

    def test_a_wipe_says_how_many_files_it_removed_without_overwriting(self):
        prose = self._wipe_of_five_files(only_removed=2)
        self.assertIn("2 of them had a second name", prose)
        self.assertIn("only removed", prose)

    def test_a_wipe_that_overwrote_every_file_says_nothing_of_second_names(self):
        self.assertNotIn("second name", self._wipe_of_five_files(only_removed=0))

    def test_do_wipe_targets_the_working_folder_not_the_cwd(self):
        target = Path("/some/launch/tmp")
        got = []
        recover_ui.current_workdir = lambda: target
        recover_ui.wipe_workdir = lambda wd, keep=(): got.append(wd) or 3
        recover_ui._do_wipe()
        self.assertEqual(got, [target])
        self.assertIn("Wiped 3 working file(s).", "\n".join(self.said))

    def test_the_note_about_ssds_fits_an_80_column_terminal(self):
        recover_ui.current_workdir = lambda: Path("/some/launch/tmp")
        recover_ui.wipe_workdir = lambda wd, keep=(): 3
        recover_ui._do_wipe()
        plain = [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in self.said]
        self.assertIn("wear-levelling", " ".join(plain))
        for line in plain:
            self.assertLessEqual(len(line), 80, line)

    def _wiped(self):
        recover_ui.current_workdir = lambda: Path("/some/launch/tmp")
        recover_ui.wipe_workdir = lambda wd, keep=(): 3
        recover_ui._do_wipe()
        return " ".join(" ".join(self.said).split())

    def test_after_a_wipe_it_says_hashcats_own_folders_were_not_reached(self):
        said = self._wiped()
        self.assertIn("Anything hashcat kept is in its own folders, outside that one", said)
        self.assertIn("docs/everyday-use.md", said)

    def test_with_hashcats_files_in_the_working_folder_there_is_nothing_left_to_say(self):
        recover_ui.hashcat_files_are_here = lambda: True
        self.assertNotIn("its own folders", self._wiped())

    def test_after_a_wipe_it_says_what_earlier_runs_left_in_hashcats_own_folders(self):
        # the folder ran batches before hashcat was told to keep its files in it
        recover_ui.hashcat_files_are_here = lambda: True
        recover_ui.load_prefs = lambda: {"hashcat_kept_files_outside": True}
        said = self._wiped()
        self.assertIn("is still in its own folders", said)
        self.assertIn("docs/everyday-use.md", said)
        for line in self.said:
            self.assertLessEqual(len(re.sub(r"\x1b\[[0-9;]*m", "", line)), 80, line)

    def test_what_earlier_runs_left_is_read_before_the_folder_that_says_so_is_gone(self):
        recover_ui.hashcat_files_are_here = lambda: True
        record = [{"hashcat_kept_files_outside": True}]
        recover_ui.load_prefs = lambda: record[0]
        recover_ui.current_workdir = lambda: Path("/some/launch/tmp")
        recover_ui.wipe_workdir = lambda wd, keep=(): record.__setitem__(0, {}) or 3
        recover_ui._do_wipe()
        self.assertIn("is still in its own folders", " ".join(" ".join(self.said).split()))

    def test_do_wipe_reports_a_guard_refusal(self):
        recover_ui.current_workdir = lambda: Path("/not/the/workdir")
        recover_ui.wipe_workdir = lambda wd, keep=(): -1
        recover_ui._do_wipe()
        self.assertIn("won't shred it", "\n".join(self.said))


class AKeyFileInTheWipeTests(unittest.TestCase):
    """A wipe takes whatever the working folder holds. A .key file in there
    is asked about in a step of its own, and Enter keeps it."""

    def setUp(self):
        self.said, self.asked, self.answers = [], [], []
        self.addCleanup(os.chdir, os.getcwd())   # _do_wipe chdirs to LAUNCH_DIR
        for name in ("current_workdir", "say", "ask", "rule", "in_ram_mode",
                     "hashcat_files_are_here", "load_prefs"):
            self.addCleanup(setattr, recover_ui, name, getattr(recover_ui, name))
        recover_ui.say = lambda msg="": self.said.append(msg)
        recover_ui.ask = self._answer
        recover_ui.rule = lambda: None
        recover_ui.in_ram_mode = lambda: False
        recover_ui.hashcat_files_are_here = lambda: True
        recover_ui.load_prefs = lambda: {}
        self.work = Path(tempfile.mkdtemp()) / "tmp"
        self.addCleanup(shutil.rmtree, self.work.parent, ignore_errors=True)
        self.work.mkdir()
        (self.work / "hash.txt").write_text("$multibit$1*aa*bb\n")
        (self.work / "frags.txt").write_text("hunter\n")
        recover_ui.current_workdir = lambda: self.work

    def _answer(self, question=""):
        self.asked.append(question)
        self.said.append(question)
        return self.answers.pop(0) if self.answers else ""

    def _key_file(self, name="mywallet.key"):
        path = self.work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(base64.encodebytes(b"Salted__" + bytes(8) + bytes(range(96))))
        return path

    def _prose(self):
        return " ".join(re.sub(r"\x1b\[[0-9;]*m", "", " ".join(self.said)).split())

    def _wipe(self, *answers, default_yes=False):
        self.answers = list(answers)
        return recover_ui._wipe_if_told_to(default_yes=default_yes)

    def test_enter_at_its_own_question_keeps_the_key_file(self):
        key = self._key_file()
        as_it_was = key.read_bytes()
        self.assertTrue(self._wipe("y", ""))
        self.assertEqual(len(self.asked), 2)
        self.assertIn("Delete this .key file too? [y/N]", self.asked[1])
        self.assertEqual(os.listdir(self.work), ["mywallet.key"])
        self.assertEqual(key.read_bytes(), as_it_was)

    def test_a_kept_key_file_is_said_to_be_where_it_was(self):
        key = self._key_file()
        self._wipe("y", "")
        prose = self._prose()
        self.assertIn("Wiped 2 working file(s).", prose)
        self.assertIn(f"Left the .key file where it was: {key}", prose)
        self.assertNotIn("would not go", prose)

    def test_the_file_and_the_cost_of_deleting_the_only_copy_come_before_the_question(self):
        key = self._key_file()
        self._wipe("y", "")
        prose = self._prose()
        asked_at = prose.index("Delete this .key file too?")
        self.assertLess(prose.index(f"in the folder I am about to wipe: {key}"), asked_at)
        self.assertLess(prose.index("loses its coins for good"), asked_at)
        self.assertLess(prose.index("Wipe the working files now?"),
                        prose.index("in the folder I am about to wipe"))

    def test_a_yes_deletes_the_key_file_and_says_so(self):
        self._key_file()
        self._wipe("y", "y")
        self.assertFalse(self.work.exists())
        self.assertIn("Wiped 2 working file(s).", self._prose())
        self.assertIn("Deleted the .key file too, as you asked.", self._prose())

    def test_a_wipe_that_enter_starts_keeps_the_key_file_on_enter_as_well(self):
        key = self._key_file()
        self._wipe("", "", default_yes=True)
        self.assertTrue(key.exists())
        self.assertFalse((self.work / "hash.txt").exists())

    def test_a_folder_with_no_key_file_is_wiped_on_the_one_question(self):
        self._wipe("y")
        self.assertEqual(len(self.asked), 1)
        self.assertFalse(self.work.exists())
        self.assertNotIn(".key", self._prose())

    def test_a_wipe_that_is_declined_asks_nothing_about_the_key_file(self):
        self._key_file()
        self.assertFalse(self._wipe("n", default_yes=True))
        self.assertEqual(len(self.asked), 1)
        self.assertEqual(sorted(os.listdir(self.work)),
                         ["frags.txt", "hash.txt", "mywallet.key"])

    def test_several_are_each_named_and_asked_about_together(self):
        first, second = self._key_file("a.key"), self._key_file(os.path.join("old", "b.key"))
        self._wipe("y", "")
        prose = self._prose()
        self.assertIn(f"2 .key files are in the folder I am about to wipe: {first} {second}",
                      prose)
        self.assertIn("Delete these .key files too? [y/N]", self.asked[1])
        self.assertIn("Left the 2 .key files where they were:", prose)
        self.assertTrue(first.exists() and second.exists())

    def test_more_than_a_few_are_counted_and_the_first_of_them_named(self):
        for n in range(8):
            self._key_file(f"wallet-{n}.key")
        self._wipe("y", "y")
        prose = self._prose()
        self.assertIn(str(self.work / "wallet-4.key"), prose)
        self.assertNotIn(str(self.work / "wallet-5.key"), prose)
        self.assertIn("and 3 more", prose)
        self.assertIn("Deleted the 8 .key files too, as you asked.", prose)

    def test_a_name_that_would_steer_the_terminal_is_shown_without_its_control_characters(self):
        if os.name == "nt":
            self.skipTest("Windows file names hold no control characters")
        self._key_file("evil\x1b[2J.key")
        self._wipe("y", "")
        self.assertNotIn("\x1b[2J", " ".join(self.said))

    def _offers(self):
        return (lambda: recover_ui._offer_wipe(False, "  Stopping for now."),
                lambda: recover_ui._offer_wipe_of_the_way_back("  Stopping for now.", "  !"),
                lambda: recover_ui._offer_wipe_now_it_is_found(True, "  Found."))

    def test_no_offer_promises_to_leave_a_key_file_that_is_in_the_folder(self):
        self._key_file()
        for offer in self._offers():
            self.said.clear()
            self.answers = ["n"]
            offer()
            prose = self._prose()
            self.assertNotIn("are not touched", prose)
            self.assertIn("into this folder. A word list you keep elsewhere is not touched.",
                          prose)
            self.assertIn("A .key file is in this folder too. I ask about it separately.",
                          prose)

    def test_each_offer_says_how_many_key_files_get_their_own_question(self):
        self._key_file("a.key")
        self._key_file("b.key")
        for offer in self._offers():
            self.said.clear()
            self.answers = ["n"]
            offer()
            self.assertIn("2 .key files are in this folder too. I ask about them separately.",
                          self._prose())

    def test_each_offer_keeps_its_promise_with_the_key_file_kept_elsewhere(self):
        for offer in self._offers():
            self.said.clear()
            self.answers = ["n"]
            offer()
            self.assertIn("into this folder. Your .key file, and a word list you keep "
                          "elsewhere, are not touched.", self._prose())

    def test_every_line_about_a_key_file_fits_an_80_column_terminal(self):
        for n in range(8):
            self._key_file(f"wallet-{n}.key")
        for offer in self._offers():
            self.answers = ["n"]
            offer()
        self._wipe("y", "")
        self._key_file()
        (self.work / "hash.txt").write_text("x")
        self._wipe("y", "y")
        for line in self.said:
            plain = re.sub(r"\x1b\[[0-9;]*m", "", line)
            if str(self.work) not in plain:
                self.assertLessEqual(len(plain), 80, plain)


class SafeSecretTests(unittest.TestCase):
    def test_an_ordinary_password_is_unchanged(self):
        shown, had_control = recover_ui._safe_secret("Sunshine2013!")
        self.assertEqual(shown, "Sunshine2013!")
        self.assertFalse(had_control)

    def test_a_space_at_either_end_is_written_so_it_shows_and_can_be_typed_back(self):
        # after the indent a leading space cannot be seen, and what is typed
        # back on the clean machine has its ends trimmed
        self.assertEqual(recover_ui._safe_secret(" hunter2"), ("\\x20hunter2", True))
        self.assertEqual(recover_ui._safe_secret("hunter2  \t"),
                         ("hunter2\\x20\\x20\\x09", True))
        self.assertEqual(recover_ui._safe_secret("   "), ("\\x20\\x20\\x20", True))

    def test_a_space_in_the_middle_is_left_as_it_is(self):
        self.assertEqual(recover_ui._safe_secret("correct horse"), ("correct horse", False))

    def test_a_tab_is_kept_as_a_real_character(self):
        shown, had_control = recover_ui._safe_secret("word\tmore")
        self.assertEqual(shown, "word\tmore")
        self.assertFalse(had_control)

    def test_control_bytes_become_visible_escapes(self):
        shown, had_control = recover_ui._safe_secret("pw\x1b[31m\x07")
        self.assertTrue(had_control)
        self.assertNotIn("\x1b", shown)
        self.assertNotIn("\x07", shown)
        self.assertIn("\\x1b", shown)
        self.assertIn("\\x07", shown)

    def test_what_is_shown_reads_back_as_the_exact_bytes(self):
        for raw in (b"caf\xe9", b"pw\x1b[31m\x07", b"zero\xe2\x80\x8bwidth", b"\x00\xff", b"plain"):
            shown, _ = recover_ui._safe_secret(raw.decode("utf-8", "surrogateescape"))
            self.assertEqual(recover_core.bytes_from_shown(shown), raw, shown)

    def test_bytes_that_are_no_text_come_with_text_multibit_stored_the_same(self):
        printed = self._capture(lambda: recover_ui._print_password("caf\udce907"))
        self.assertIn("caf\\xe907", printed)
        self.assertIn("caf\u00e907", printed)
        self.assertIn("that line is the one to write", printed)
        self.assertTrue(recover_ui._reads_back_as("caf\u00e907", "caf\udce907"))
        self.assertTrue(recover_ui._reads_back_as("caf\\xe907", "caf\udce907"))

    def test_a_password_that_is_text_comes_with_no_second_line(self):
        printed = self._capture(lambda: recover_ui._print_password("hunter2"))
        self.assertNotIn("stored as the same bytes", printed)

    def test_the_note_on_unprintable_bytes_says_how_to_carry_them(self):
        printed = self._capture(lambda: recover_ui._print_password("caf\udce9"))
        self.assertIn("caf\\xe9", printed)
        self.assertIn("exactly as shown", printed)

    def _capture(self, fn):
        out = io.StringIO()
        old = sys.stdout
        sys.stdout = out
        try:
            fn()
        finally:
            sys.stdout = old
        return out.getvalue()

    def test_print_password_never_emits_a_raw_escape(self):
        printed = self._capture(
            lambda: recover_ui._print_password("secret\x1b]0;x\x07pw"))
        self.assertNotIn("\x1b", printed)
        self.assertNotIn("\x07", printed)
        self.assertIn("\\x1b", printed)

    def test_print_wif_never_emits_a_raw_escape(self):
        printed = self._capture(
            lambda: recover_ui._print_wif("L1\x1b[2Jkey 2020-01-01"))
        self.assertNotIn("\x1b", printed)

    REAL_KEY = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
    SHAPED_BUT_INVALID = "L4mXp2qR7sT9vWcZ3bN6dF8gH1jK5nQ4rS7tU2wX9yZ3aB6cD8eF"

    def test_only_a_line_that_passes_the_key_check_is_shown_as_a_key(self):
        printed = self._capture(lambda: recover_ui._print_wif(
            f"{self.REAL_KEY} 2014-03-01T10:00:00Z\n"
            f"{self.SHAPED_BUT_INVALID} 2014-03-02T10:00:00Z\n"))
        self.assertIn(self.REAL_KEY, printed)
        self.assertNotIn(self.SHAPED_BUT_INVALID, printed)
        self.assertIn("1 other line in the file is not a valid key", printed)

    def test_an_export_of_nothing_but_keys_gets_no_remark(self):
        printed = self._capture(lambda: recover_ui._print_wif(f"{self.REAL_KEY} 2014-03-01\n"))
        self.assertNotIn("not a valid key", printed)

    def test_the_comment_header_is_not_printed_as_if_it_were_keys(self):
        printed = self._capture(lambda: recover_ui._print_wif(
            "# KEEP YOUR PRIVATE KEYS SAFE !\n"
            f"{self.REAL_KEY} 2014-03-01T10:00:00Z\n"
            "# End of private keys\n"))
        key_lines = [line.strip() for line in printed.splitlines() if line.startswith("    ")]
        self.assertEqual(key_lines, [self.REAL_KEY])
        self.assertNotIn("not a valid key", printed)


class FindHashcatGuardTests(unittest.TestCase):
    def setUp(self):
        self._wd = recover_core._WORKDIR_PATH
        self.addCleanup(setattr, recover_core, "_WORKDIR_PATH", self._wd)
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        recover_core._WORKDIR_PATH = self.d / "work"
        (self.d / "work").mkdir()

    def test_a_hashcat_outside_the_workdir_is_accepted(self):
        good = self.d / "bin" / "hashcat"
        good.parent.mkdir()
        good.write_text("#!/bin/sh\n")
        self.assertEqual(recover_ui._accept_hashcat_path(good), str(good))

    def test_a_hashcat_inside_the_workdir_is_refused(self):
        planted = self.d / "work" / "hashcat"
        planted.write_text("#!/bin/sh\n")
        with self.assertRaises(SystemExit):
            recover_ui._accept_hashcat_path(planted)


class PrintableSampleTests(unittest.TestCase):
    def test_control_sequences_from_a_wordlist_are_neutralised(self):
        import tempfile, os
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        wl = Path(d) / "list.txt"
        wl.write_text("safeword\n\x1b[31mevil\x07\n", encoding="utf-8")
        pool = recover_ui._sample_pool(str(wl))
        self.assertIn("safeword", pool)
        self.assertFalse(any("\x1b" in w or "\x07" in w for w in pool))

    def test_tab_is_kept_but_escape_is_not(self):
        self.assertEqual(recover_ui._printable("a\tb"), "a\tb")
        self.assertNotIn("\x1b", recover_ui._printable("a\x1bb"))


class ScreenSafeTests(unittest.TestCase):
    """Text from the working folder (the run log, chunk files, saved paths) and
    from word lists is printed back to the person. The folder may have arrived
    with the wallet, so nothing in it gets to drive the terminal."""

    def _printed(self, call, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            call(*args)
        return out.getvalue()

    def test_ordinary_text_passes_untouched(self):
        for text in ("  number, or Enter to search: ", "café ▸ 日本語 ⚠ ✓", "a\tb\nc", ""):
            self.assertEqual(recover_ui._screen_safe(text), text)

    def test_the_tools_own_colours_pass(self):
        for painted in ("\033[1m" "bold" "\033[0m",
                        "\033[1;31m" "bold red" "\033[0m",
                        "\033[2m" "dim" "\033[0m",
                        "\033[36m" "cyan" "\033[0m"):
            self.assertEqual(recover_ui._screen_safe(painted), painted)

    def test_an_escape_that_writes_the_clipboard_is_defused(self):
        shown = recover_ui._screen_safe("chunk\033]52;c;YmMxcWV2aWw=\a")
        self.assertNotIn("\033", shown)
        self.assertNotIn("\a", shown)
        self.assertIn("chunk", shown)

    def test_sequences_that_move_the_cursor_or_clear_the_screen_are_defused(self):
        for hostile in ("\033[2J", "\033[H", "\033[1A\033[2K", "\033[8m",
                        "\033[41m", "\033[?1049h", "\033P+q\033\\", "\x9b2J"):
            self.assertNotIn("\033", recover_ui._screen_safe("x" + hostile + "y"), hostile)
            self.assertNotIn("\x9b", recover_ui._screen_safe("x" + hostile + "y"), hostile)

    def test_characters_that_rewrite_what_was_already_shown_are_defused(self):
        shown = recover_ui._screen_safe("send to bc1qmine\rsend to bc1qevil\x08\x08")
        self.assertNotIn("\r", shown)
        self.assertNotIn("\x08", shown)

    def test_a_text_direction_override_is_defused(self):
        self.assertNotIn("\u202e", recover_ui._screen_safe("abc\u202edef"))

    def test_something_that_is_not_text_is_shown_as_text(self):
        self.assertEqual(recover_ui._screen_safe(Path("a") / "b"), str(Path("a") / "b"))

    def test_say_prints_through_the_filter(self):
        self.assertEqual(self._printed(recover_ui.say, "run \033[2Jlog"), "run \ufffd[2Jlog\n")

    def test_a_banner_prints_through_the_filter(self):
        self.assertNotIn("\033]", self._printed(recover_ui.banner, "title\033]52;c;eA==\a"))

    def test_a_progress_line_prints_through_the_filter(self):
        self.assertNotIn("\033]", self._printed(recover_ui._show_progress, "5%\033]52;c;eA==\a"))

    def test_a_question_is_asked_through_the_filter(self):
        asked = []
        old = builtins.input
        builtins.input = lambda prompt="": asked.append(prompt) or "y"
        self.addCleanup(setattr, builtins, "input", old)
        recover_ui.ask("  Use \033[2Jthis.txt? ")
        self.assertEqual(asked, ["  Use \ufffd[2Jthis.txt? "])

    def test_a_hidden_question_is_asked_through_the_filter(self):
        asked = []
        old = recover_ui.getpass.getpass
        recover_ui.getpass.getpass = lambda prompt="": asked.append(prompt) or "pw"
        self.addCleanup(setattr, recover_ui.getpass, "getpass", old)
        recover_ui.ask_secret("  Password for \033[2Jw.key: ")
        self.assertEqual(asked, ["  Password for \ufffd[2Jw.key: "])


class ClearScreenTests(unittest.TestCase):
    class Terminal(io.StringIO):
        def isatty(self):
            return True

    @unittest.skipIf(os.name == "nt", "Windows clears with cls")
    def test_the_history_is_emptied_after_the_screen_is_cleared(self):
        terminal = self.Terminal()
        with contextlib.redirect_stdout(terminal):
            recover_ui.clear_screen()
        written = terminal.getvalue()
        self.assertIn("\033[2J", written)
        self.assertLess(written.index("\033[2J"), written.index("\033[3J"))

    def test_output_that_is_not_a_terminal_gets_nothing(self):
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            recover_ui.clear_screen()
        self.assertEqual(captured.getvalue(), "")


class WordlistMemoryTests(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        self.d = Path(tempfile.mkdtemp())
        os.chdir(self.d)
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def test_prefers_rockyou_in_the_working_folder(self):
        Path("rockyou.txt").write_text("x")
        self.assertEqual(recover_ui._current_wordlist(), "rockyou.txt")

    def test_falls_back_to_a_remembered_custom_list(self):
        custom = self.d / "mylist.txt"
        custom.write_text("words")
        recover_ui._remember_wordlist(str(custom))
        self.assertEqual(recover_ui._current_wordlist(), str(custom))

    def test_forgets_a_custom_list_that_is_gone(self):
        recover_ui._remember_wordlist(str(self.d / "deleted.txt"))
        self.assertIsNone(recover_ui._current_wordlist())

    def test_a_remembered_list_that_is_not_a_full_path_is_ignored(self):
        Path("--outfile=leak.txt").write_text("words")
        recover_ui._remember_wordlist("--outfile=leak.txt")
        self.assertIsNone(recover_ui._current_wordlist())

class LaunchHintTests(unittest.TestCase):
    def test_the_hint_names_the_launcher_for_this_system(self):
        self.assertEqual(recover_ui._launch(windows=False), "sh run.sh")
        self.assertEqual(recover_ui._launch(windows=True), "run.bat")

    def test_arguments_follow_the_launcher(self):
        self.assertEqual(recover_ui._launch("--run -- -a 3 ?d", windows=False),
                         "sh run.sh --run -- -a 3 ?d")

    def test_the_attack_kit_points_at_each_systems_own_launcher(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        here = os.getcwd()
        os.chdir(folder)
        self.addCleanup(os.chdir, here)
        recover_ui.write_attack_kit()
        self.assertIn("sh run.sh --run -- ", Path("my-attacks.sh").read_text(encoding="utf-8"))
        self.assertIn("run.bat --run -- ", Path("my-attacks.bat").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()


class AcceptWordlistTests(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        self.d = Path(tempfile.mkdtemp())
        os.chdir(self.d)
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        for n in ("say", "rule", "yesno", "read_pinned_checksum"):
            self.addCleanup(setattr, recover_ui, n, getattr(recover_ui, n))
        recover_ui.say = lambda *a, **k: None
        recover_ui.rule = lambda *a, **k: None

    def test_a_matching_rockyou_is_accepted(self):
        Path("rockyou.txt").write_text("words\n")
        recover_ui.read_pinned_checksum = lambda *a, **k: recover_ui.sha256_of("rockyou.txt")
        recover_ui.yesno = lambda *a, **k: self.fail("should not ask on a match")
        self.assertEqual(recover_ui._accept_wordlist("rockyou.txt"), "rockyou.txt")

    def test_a_mismatching_rockyou_is_refused_when_declined(self):
        Path("rockyou.txt").write_text("tampered\n")
        recover_ui.read_pinned_checksum = lambda *a, **k: "0" * 64
        recover_ui.yesno = lambda *a, **k: False
        self.assertIsNone(recover_ui._accept_wordlist("rockyou.txt"))

    def test_a_mismatching_rockyou_is_used_when_confirmed(self):
        Path("rockyou.txt").write_text("different list\n")
        recover_ui.read_pinned_checksum = lambda *a, **k: "0" * 64
        recover_ui.yesno = lambda *a, **k: True
        self.assertEqual(recover_ui._accept_wordlist("rockyou.txt"), "rockyou.txt")

    def test_a_differently_named_list_is_used_without_a_check(self):
        Path("mylist.txt").write_text("anything\n")
        recover_ui.read_pinned_checksum = lambda *a, **k: self.fail("should not check a non-rockyou name")
        recover_ui.yesno = lambda *a, **k: self.fail("should not ask")
        self.assertEqual(recover_ui._accept_wordlist("mylist.txt"), "mylist.txt")
