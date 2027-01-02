"""Tests for the trust-critical core in recover.py. Run: python3 -m unittest -v"""

import base64
import itertools
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path

import recover_core as recover


TEST_WIF = "KwFfpDsaF7yxCELuyrH9gP5XL7TAt5b9HPWC1xCQbmrxvhJgMQHb"


class ExtractHashTests(unittest.TestCase):
    def _make_key(self, salt: bytes, ciphertext: bytes) -> str:
        blob = b"Salted__" + salt + ciphertext
        path = tempfile.mktemp(suffix=".key")
        with open(path, "wb") as f:
            f.write(base64.b64encode(blob))
        self.addCleanup(os.remove, path)
        return path

    def test_reads_salt_and_first_32_ciphertext_bytes(self):
        salt = bytes(range(8))               # 00..07
        ct = bytes(range(32, 32 + 48))       # 48 bytes, only first 32 used
        key = self._make_key(salt, ct)
        got = recover.extract_hash(key)
        self.assertEqual(
            got,
            "$multibit$1*" + salt.hex() + "*" + ct[:32].hex(),
        )

    def _saved_as(self, content: bytes) -> str:
        path = tempfile.mktemp(suffix=".key")
        with open(path, "wb") as f:
            f.write(content)
        self.addCleanup(os.remove, path)
        return path

    def test_a_file_an_editor_saved_again_reads_the_same(self):
        export = base64.b64encode(b"Salted__" + bytes(range(8)) + bytes(range(32, 80)))
        plain = recover.extract_hash(self._saved_as(export))
        text = export.decode("ascii") + "\r\n"
        for saved in (b"\xef\xbb\xbf" + export,
                      text.encode("utf-16"),
                      text.encode("utf-16-le"),
                      text.encode("utf-16-be")):
            self.assertEqual(recover.extract_hash(self._saved_as(saved)), plain, saved[:6])

    def test_a_file_an_editor_saved_again_still_decrypts(self):
        from test_aes_cbc import encrypt_salted
        blob = base64.b64encode(encrypt_salted((TEST_WIF + "\n").encode(), b"hunter2"))
        text = blob.decode("ascii")
        for saved in (blob, b"\xef\xbb\xbf" + blob, text.encode("utf-16")):
            wif, _used = recover.decrypt_best(self._saved_as(saved), "hunter2")
            self.assertEqual(wif.split()[0], TEST_WIF, saved[:6])

    def test_keys_in_the_clear_are_told_from_an_encrypted_export(self):
        clear = ("# KEEP YOUR PRIVATE KEYS SAFE !\n" + TEST_WIF + " 2014-01-01T00:00:00Z\n")
        self.assertTrue(recover.holds_keys_in_the_clear(self._saved_as(clear.encode())))
        self.assertTrue(recover.holds_keys_in_the_clear(self._saved_as(clear.encode("utf-16"))))
        encrypted = base64.b64encode(b"Salted__" + bytes(56))
        self.assertFalse(recover.holds_keys_in_the_clear(self._saved_as(encrypted)))
        self.assertFalse(recover.holds_keys_in_the_clear(self._saved_as(b"hello")))

    def test_rejects_non_multibit_file(self):
        path = tempfile.mktemp(suffix=".key")
        with open(path, "wb") as f:
            f.write(base64.b64encode(b"NOTSALTED" + bytes(40)))
        self.addCleanup(os.remove, path)
        self.assertIsNone(recover.extract_hash(path))

    def test_rejects_garbage(self):
        path = tempfile.mktemp(suffix=".key")
        with open(path, "wb") as f:
            f.write(b"this is not base64 at all !!!")
        self.addCleanup(os.remove, path)
        self.assertIsNone(recover.extract_hash(path))

    def test_rejects_a_truncated_salted_header(self):
        # 'Salted__' plus only a few bytes: not enough for a salt and 32 bytes of
        # ciphertext, so it must not produce a short, invalid hash line
        path = tempfile.mktemp(suffix=".key")
        with open(path, "wb") as f:
            f.write(base64.b64encode(b"Salted__" + bytes(8) + b"short"))
        self.addCleanup(os.remove, path)
        self.assertIsNone(recover.extract_hash(path))


class ZeroSwapTests(unittest.TestCase):
    def test_swaps_each_o_for_zero(self):
        self.assertEqual(recover.zero_swaps("mydog"), {"mydog", "myd0g"})

    def test_all_combinations_of_two_os(self):
        self.assertEqual(
            recover.zero_swaps("foo"),
            {"foo", "f0o", "fo0", "f00"},
        )

    def test_word_without_o_is_unchanged(self):
        self.assertEqual(recover.zero_swaps("cat"), {"cat"})


class ExpandFragmentTests(unittest.TestCase):
    def test_includes_case_zero_swap_and_suffix_variants(self):
        out = set(recover.expand_fragments(["mydog"], ["", "!@"]))
        for expected in ("mydog", "Mydog", "MYDOG", "myd0g", "mydog!@", "myd0g!@"):
            self.assertIn(expected, out)

    def test_empty_suffix_keeps_the_bare_word(self):
        out = set(recover.expand_fragments(["abc"], [""]))
        self.assertIn("abc", out)


class ProgressFormatTests(unittest.TestCase):
    def test_human_scales_thousands(self):
        self.assertEqual(recover._human(4), "4")
        self.assertEqual(recover._human(66453504), "66.5M")
        self.assertEqual(recover._human(2_500_000_000), "2.5B")

    def test_eta_picks_a_sensible_unit(self):
        self.assertEqual(recover._eta(5), "~5s left")
        self.assertEqual(recover._eta(120), "~2m left")
        self.assertEqual(recover._eta(7200), "~2h left")

    def test_progress_line_reports_percent_speed_and_eta_for_a_big_batch(self):
        obj = {"progress": [5_000_000, 10_000_000],
               "devices": [{"speed": 10_000_000}, {"speed": 10_000_000}]}
        line = recover._progress_line(obj)
        self.assertIn("50.0%", line)
        self.assertIn("20.0M passwords/sec", line)   # speeds summed across devices
        self.assertIn("left", line)

    def test_progress_line_hides_rate_for_a_tiny_batch(self):
        # a tiny batch's "speed" is startup overhead, not throughput
        line = recover._progress_line({"progress": [50, 100], "devices": [{"speed": 10}]})
        self.assertIn("50.0%", line)
        self.assertNotIn("passwords/sec", line)

    def test_progress_line_survives_zero_total(self):
        self.assertIn("0.0%", recover._progress_line({"progress": [0, 0]}))

    def test_progress_line_is_overall_across_a_multi_mask_batch(self):
        # 4 masks; on mask 3, half through it -> overall (2 + 0.5) / 4 = 62.5%
        obj = {"progress": [40_000_000, 80_000_000],
               "guess": {"guess_base_count": 4, "guess_base_offset": 3},
               "devices": [{"speed": 100_000_000}]}
        line = recover._progress_line(obj, batch_total=320_000_000)
        self.assertIn("62.5%", line)
        self.assertIn("/ 320.0M guesses", line)          # the whole batch, not one mask

    def test_progress_line_does_not_jump_back_between_masks(self):
        end_of_1 = {"progress": [80_000_000, 80_000_000],
                    "guess": {"guess_base_count": 4, "guess_base_offset": 1}, "devices": []}
        start_of_2 = {"progress": [0, 80_000_000],
                      "guess": {"guess_base_count": 4, "guess_base_offset": 2}, "devices": []}
        self.assertIn("25.0%", recover._progress_line(end_of_1, 320_000_000))
        self.assertIn("25.0%", recover._progress_line(start_of_2, 320_000_000))

    def test_progress_line_folds_a_skip_offset_back_into_the_whole_keyspace(self):
        # hashcat after --skip counts from the skip and reports only the keyspace
        # past it: done=20 of a 30-past-skip total looks like 66% of a tiny batch.
        # With 70 candidates already skipped, the true place is 90 / 100 = 90%.
        obj = {"progress": [20, 30], "devices": [{"speed": 10}]}
        line = recover._progress_line(obj, batch_total=100, offset=70)
        self.assertIn("90.0%", line)
        self.assertIn("/ 100", line)
        self.assertNotIn("66", line)


class MaskKeyspaceTests(unittest.TestCase):
    def test_digit_and_mixed_masks(self):
        self.assertEqual(recover.mask_keyspace("?d?d?d?d"), 10000)
        self.assertEqual(recover.mask_keyspace("?s?s"), 33 * 33)
        self.assertEqual(recover.mask_keyspace("?a?a?a"), 95 ** 3)

    def test_literal_characters_are_fixed(self):
        self.assertEqual(recover.mask_keyspace("ab?d"), 10)
        self.assertEqual(recover.mask_keyspace("abc"), 1)


class DurationTests(unittest.TestCase):
    def test_scales_to_a_sensible_unit(self):
        self.assertIn("seconds", recover.human_duration(10))
        self.assertIn("minutes", recover.human_duration(600))
        self.assertIn("hours", recover.human_duration(7200))
        self.assertIn("days", recover.human_duration(5 * 86400))
        self.assertIn("years", recover.human_duration(10 ** 12))


class PlatformLabelTests(unittest.TestCase):
    def test_maps_known_platforms(self):
        import sys
        cases = {"darwin": "macOS", "linux": "Linux", "linux2": "Linux",
                 "win32": "Windows", "freebsd": "your system"}
        original = sys.platform
        try:
            for value, label in cases.items():
                sys.platform = value
                self.assertEqual(recover.platform_label(), label)
        finally:
            sys.platform = original


WF = "words.txt"       # a stand-in wordlist path; compile_shape never reads it


class DescribeShapeTests(unittest.TestCase):
    def test_reads_left_to_right(self):
        shape = [("set", "d", 4, 4), ("word",), ("set", "a", 1, 1)]
        self.assertEqual(recover.describe_shape(shape),
                         "4 digits then a word you remember then 1 any characters")

    def test_shows_a_range(self):
        self.assertEqual(recover.describe_shape([("set", "l", 2, 4)]),
                         "2-4 lowercase letters")


class CompileShapeTests(unittest.TestCase):
    def _only(self, segments, n_words=300):
        plans, reason = recover.compile_shape(segments, WF, n_words)
        self.assertIsNone(reason, reason)
        self.assertEqual(len(plans), 1)
        return plans[0]

    def test_digits_before_a_word_is_mask_then_word(self):
        plan = self._only([("set", "d", 2, 2), ("word",)])
        self.assertEqual(plan["args"], ["-a", "7", "?d?d", WF])
        self.assertEqual(plan["count"], 300 * 100)

    def test_word_then_any_two_is_word_then_mask(self):
        plan = self._only([("word",), ("set", "a", 2, 2)])
        self.assertEqual(plan["args"], ["-a", "6", WF, "?a?a"])
        self.assertEqual(plan["count"], 300 * 95 * 95)

    def test_pure_mask_with_a_literal(self):
        plan = self._only([("lit", "2013"), ("set", "d", 2, 2)])
        self.assertEqual(plan["args"], ["-a", "3", "2013?d?d"])
        self.assertEqual(plan["count"], 100)

    def test_a_lone_word_is_a_straight_wordlist_run(self):
        plan = self._only([("word",)])
        self.assertEqual(plan["args"], ["-a", "0", WF])

    def test_a_word_then_an_ending_that_grows_from_one_is_one_batch(self):
        plan = self._only([("word",), ("set", "d", 1, 4)])
        self.assertEqual(plan["args"], ["--increment", "-a", "6", WF, "?d?d?d?d"])
        self.assertEqual(plan["count"], 300 * (10 + 100 + 1000 + 10000))

    def test_a_growing_ending_of_letters_carries_its_set(self):
        plan = self._only([("word",), ("set", "L", 1, 2)])
        self.assertEqual(plan["args"], ["-1", "?l?u", "--increment", "-a", "6", WF, "?1?1"])
        self.assertEqual(plan["count"], 300 * (52 + 52 * 52))

    def test_a_growing_ending_is_the_batch_the_first_run_searched(self):
        plan = self._only([("word",), ("set", "s", 1, 2)], n_words=36)
        self.assertEqual(plan["args"], ["--increment", "-a", "6", WF, "?s?s"])
        self.assertEqual(plan["count"], 36 * recover.growing_mask_keyspace("?s?s"))

    def test_an_ending_that_starts_longer_than_one_is_a_batch_for_each_length(self):
        plans, _reason = recover.compile_shape([("word",), ("set", "d", 2, 4)], WF, 300)
        self.assertEqual([plan["args"] for plan in plans],
                         [["-a", "6", WF, "?d?d"], ["-a", "6", WF, "?d?d?d"],
                          ["-a", "6", WF, "?d?d?d?d"]])

    def test_an_ending_of_one_length_is_not_made_to_grow(self):
        plan = self._only([("word",), ("set", "d", 1, 1)])
        self.assertEqual(plan["args"], ["-a", "6", WF, "?d"])

    def test_a_list_too_big_for_a_mask_file_gets_a_batch_for_each_length(self):
        plans, _reason = recover.compile_shape([("word",), ("set", "d", 1, 2)], WF,
                                               recover.SMALL_BASE + 1)
        self.assertEqual([plan["args"] for plan in plans],
                         [["-a", "6", WF, "?d"], ["-a", "6", WF, "?d?d"]])

    def test_only_a_lone_ending_after_the_word_grows(self):
        for segments in ([("set", "d", 1, 2), ("word",)],
                         [("word",), ("set", "d", 1, 2), ("lit", "!")],
                         [("word",), ("set", "d", 1, 2), ("set", "s", 1, 1)],
                         [("lit", "x"), ("set", "d", 1, 2)]):
            plans, reason = recover.compile_shape(segments, WF, 300)
            self.assertIsNone(reason, segments)
            self.assertEqual(len(plans), 2, segments)
            for plan in plans:
                self.assertNotIn("--increment", plan.get("args", []), segments)

    def test_two_adjacent_words_becomes_a_prepend_combo(self):
        plan = self._only([("word",), ("word",)])
        self.assertEqual(plan["combo"], WF)          # not the slow -a 1
        self.assertEqual(plan["count"], 300 * 300)

    def test_letters_either_case_declares_a_custom_charset(self):
        plan = self._only([("word",), ("set", "L", 2, 2)])
        self.assertEqual(plan["args"], ["-1", "?l?u", "-a", "6", WF, "?1?1"])
        self.assertEqual(plan["count"], 300 * 52 * 52)

    def test_a_range_becomes_one_run_per_length(self):
        plans, reason = recover.compile_shape([("word",), ("set", "d", 2, 4)], WF, 300)
        self.assertIsNone(reason)
        masks = [p["args"][-1] for p in plans]
        self.assertEqual(masks, ["?d?d", "?d?d?d", "?d?d?d?d"])

    def test_literal_on_both_sides_bakes_the_small_side(self):
        plan = self._only([("lit", "a"), ("word",), ("lit", "b")])
        self.assertIn("bake", plan)
        self.assertEqual(plan["bake"]["affixes"], ["b"])
        self.assertEqual(plan["bake"]["where"], "suffix")

    def test_a_question_mark_literal_is_escaped(self):
        plan = self._only([("lit", "a?b")])
        self.assertEqual(plan["args"], ["-a", "3", "a??b"])

    def test_huge_two_sided_search_is_refused_with_a_reason(self):
        shape = [("set", "d", 4, 4), ("word",), ("set", "a", 3, 3)]
        plans, reason = recover.compile_shape(shape, WF, 300)
        self.assertIsNone(plans)
        self.assertIn("both", reason.lower())

    def test_three_words_is_refused(self):
        plans, reason = recover.compile_shape(
            [("word",), ("word",), ("word",)], WF, 300)
        self.assertIsNone(plans)
        self.assertIn("two", reason.lower())


class MaskEscapeTests(unittest.TestCase):
    def test_question_mark_is_doubled(self):
        self.assertEqual(recover._mask_escape("a?b"), "a??b")

    def test_comma_and_backslash_are_escaped(self):
        self.assertEqual(recover._mask_escape("a,b"), "a\\,b")
        self.assertEqual(recover._mask_escape("a\\b"), "a\\\\b")

    def test_plain_text_is_unchanged(self):
        self.assertEqual(recover._mask_escape("cat99!"), "cat99!")


class FastWordmaskTests(unittest.TestCase):
    def _dir(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        return d

    def test_small_base_a6_becomes_an_a3_mask_file(self):
        self._dir()
        with open("frags.txt", "w") as f:
            f.write("cat\ndog\n")
        out = recover._fast_wordmask(["-a", "6", "frags.txt", "?a?a?a"])
        self.assertEqual(out, ["-a", "3", recover.MASK_FILE])
        self.assertEqual(Path(recover.MASK_FILE).read_text().split(),
                         ["cat?a?a?a", "dog?a?a?a"])

    def test_a_mask_that_grows_is_written_out_one_length_to_a_line(self):
        self._dir()
        Path("frags.txt").write_text("cat\ndog\n")
        out = recover._fast_wordmask(["--increment", "-a", "6", "frags.txt", "?d?d?d"])
        self.assertEqual(out, ["-a", "3", recover.MASK_FILE])
        self.assertEqual(Path(recover.MASK_FILE).read_text().split(),
                         ["cat?d", "cat?d?d", "cat?d?d?d", "dog?d", "dog?d?d", "dog?d?d?d"])

    def test_a_growing_mask_with_limits_of_its_own_is_left_to_hashcat(self):
        self._dir()
        Path("frags.txt").write_text("cat\n")
        args = ["--increment", "--increment-min", "2", "-a", "6", "frags.txt", "?d?d?d"]
        self.assertEqual(recover._fast_wordmask(args), args)

    def test_a_growing_mask_counts_every_length(self):
        self.assertEqual(recover.growing_mask_keyspace("?d?d?d?d"), 10 + 100 + 1000 + 10000)
        self.assertEqual(recover.growing_mask_keyspace("?s?s"), 33 + 33 * 33)
        self.assertEqual(recover.growing_mask_keyspace("x??"), 1 + 1)

    def test_a_comma_or_backslash_in_the_mask_is_escaped_for_the_file(self):
        # on the command line both are plain characters; in a mask file a comma
        # ends a character-set column and a backslash escapes what follows
        self._dir()
        Path("frags.txt").write_text("tiger\n")
        recover._fast_wordmask(["-a", "6", "frags.txt", ",?d\\?d"])
        self.assertEqual(Path(recover.MASK_FILE).read_text().split(), ["tiger\\,?d\\\\?d"])

    def test_a_comma_or_backslash_in_a_character_set_is_escaped_for_the_file(self):
        self._dir()
        Path("frags.txt").write_text("tiger\n")
        recover._fast_wordmask(["-1", "!,\\", "-a", "6", "frags.txt", "?1"])
        self.assertEqual(Path(recover.MASK_FILE).read_text().split(), ["!\\,\\\\,tiger?1"])

    def test_custom_charset_moves_into_the_mask_file(self):
        # hashcat rejects --custom-charsetX with a mask FILE, so the charset has
        # to be inlined as a leading column, not left on the command line.
        self._dir()
        with open("frags.txt", "w") as f:
            f.write("cat\n")
        out = recover._fast_wordmask(["-1", "?l?u", "-a", "6", "frags.txt", "?1?1"])
        self.assertEqual(out, ["-a", "3", recover.MASK_FILE])        # no -1 on the CLI
        self.assertEqual(Path(recover.MASK_FILE).read_text().split(), ["?l?u,cat?1?1"])

    def test_two_custom_charsets_inline_in_slot_order(self):
        self._dir()
        with open("frags.txt", "w") as f:
            f.write("cat\n")
        out = recover._fast_wordmask(
            ["-1", "?l?u", "-2", "?d?s", "-a", "6", "frags.txt", "?1?2"])
        self.assertEqual(out, ["-a", "3", recover.MASK_FILE])
        self.assertEqual(Path(recover.MASK_FILE).read_text().split(), ["?l?u,?d?s,cat?1?2"])

    def test_big_base_is_left_as_a6(self):
        self._dir()
        orig = recover.SMALL_BASE
        recover.SMALL_BASE = 1
        self.addCleanup(setattr, recover, "SMALL_BASE", orig)
        with open("frags.txt", "w") as f:
            f.write("cat\ndog\nfish\n")
        args = ["-a", "6", "frags.txt", "?d?d"]
        self.assertEqual(recover._fast_wordmask(args), args)

    def test_non_a6_is_unchanged(self):
        self.assertEqual(recover._fast_wordmask(["-a", "0", "rockyou.txt"]),
                         ["-a", "0", "rockyou.txt"])

    def test_a_hash_leading_chunk_is_left_as_a6(self):
        # a .hcmask line starting with '#' is read as a comment, so folding a
        # chunk like '#pin' into one would silently drop it. Run it as -a 6,
        # where a wordlist entry starting with '#' is tested normally.
        self._dir()
        with open("frags.txt", "w") as f:
            f.write("cat\n#pin\n")
        args = ["-a", "6", "frags.txt", "?d?d"]
        self.assertEqual(recover._fast_wordmask(args), args)

    def test_a_hash_leading_chunk_with_a_custom_charset_still_folds(self):
        # with a custom charset the line starts with the charset column, not '#',
        # so folding is safe and still happens
        self._dir()
        with open("frags.txt", "w") as f:
            f.write("#pin\n")
        out = recover._fast_wordmask(["-1", "?d", "-a", "6", "frags.txt", "?1"])
        self.assertEqual(out, ["-a", "3", recover.MASK_FILE])
        self.assertEqual(Path(recover.MASK_FILE).read_text().split(), ["?d,#pin?1"])


class BackendDetectTests(unittest.TestCase):
    METAL_AND_OPENCL = "Metal Info:\n  Device #01\nOpenCL Info:\n  Device #02\n"
    CUDA_AND_OPENCL = "CUDA Info:\n  Device #01\nOpenCL Info:\n  Device #02\n"
    OPENCL_ONLY = "OpenCL Info:\n  Platform #1\n  Device #01\n"

    def test_skip_opencl_when_a_native_backend_also_exists(self):
        self.assertTrue(recover._wants_ignore_opencl(self.METAL_AND_OPENCL))
        self.assertTrue(recover._wants_ignore_opencl(self.CUDA_AND_OPENCL))

    def test_keep_opencl_when_it_is_the_only_backend(self):
        self.assertFalse(recover._wants_ignore_opencl(self.OPENCL_ONLY))


class PrependRuleTests(unittest.TestCase):
    def test_rule_prepends_in_the_right_order(self):
        # ^t^a^c inserts c, then a, then t at the front -> "cat" + candidate
        self.assertEqual(recover._prepend_rule("cat"), "^t^a^c")

    def test_single_character(self):
        self.assertEqual(recover._prepend_rule("x"), "^x")


class SeenBatchTests(unittest.TestCase):
    def test_signature_changes_when_fragment_contents_change(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        f = os.path.join(d, "frags.txt")
        with open(f, "w") as fh:
            fh.write("alpha\nbeta\n")
        sig_a = recover._signature(["-a", "1", f, f])
        with open(f, "w") as fh:
            fh.write("gamma\n")
        sig_b = recover._signature(["-a", "1", f, f])
        self.assertNotEqual(sig_a, sig_b)

    def test_a_run_stops_being_seen_once_fragments_change(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        with open("frags.txt", "w") as fh:
            fh.write("alpha\n")
        args = ["-a", "1", "frags.txt", "frags.txt"]
        recover.log(f"[2026-01-01 00:00] RUN {recover._batch_signature(args)}")
        self.assertTrue(recover._args_seen(args))
        with open("frags.txt", "w") as fh:
            fh.write("something else\n")
        self.assertFalse(recover._args_seen(args))

    def test_only_a_finished_batch_counts_as_completed(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        Path("frags.txt").write_text("alpha\n")
        args = ["-a", "0", "frags.txt"]
        sig = recover._batch_signature(args)
        recover.log(f"[t] RUN {sig}")
        recover.log("    stopped by you")
        self.assertTrue(recover._args_seen(args))          # it was started
        self.assertFalse(recover._batch_completed(args))   # but interrupted: retry it
        recover.log(f"[t] RUN {sig}")
        recover.log("    no match tried=1")
        self.assertTrue(recover._batch_completed(args))     # finished now

    def test_a_crack_is_distinguished_from_a_no_match(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        Path("frags.txt").write_text("alpha\n")
        dud = ["-a", "0", "frags.txt"]
        win = ["-a", "0", "frags.txt", "-r", "x.rule"]
        Path("x.rule").write_text(":\n")
        recover.log(f"[t] RUN {recover._batch_signature(dud)}")
        recover.log("    no match tried=1")
        recover.log(f"[t] RUN {recover._batch_signature(win)}")
        recover.log("    CRACKED (password kept in memory only) tried=99")
        self.assertFalse(recover._batch_cracked(dud))   # exhausted dead end
        self.assertTrue(recover._batch_cracked(win))    # this one found it
        self.assertTrue(recover._batch_completed(dud))  # both count as finished
        self.assertTrue(recover._batch_completed(win))

    def test_crack_position_prefers_pos_and_converts_a_legacy_tried(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        Path("frags.txt").write_text("alpha\n")
        Path("four.rule").write_text(":\n$0\n$1\n$2\n")       # 4 rules
        exact = ["-a", "0", "frags.txt"]
        legacy = ["-a", "0", "frags.txt", "-r", "four.rule"]
        recover.log(f"[t] RUN {recover._batch_signature(exact)}")
        recover.log("    CRACKED (x) tried=12000000 pos=3000000")
        recover.log(f"[t] RUN {recover._batch_signature(legacy)}")
        recover.log("    CRACKED (x) tried=12000000")        # legacy: candidate count only
        self.assertEqual(recover._batch_crack_position(exact), 3000000)   # pos= wins
        self.assertEqual(recover._batch_crack_position(legacy), 3000000)  # 12M / 4 rules

    def _in_a_folder_with_chunks(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        Path("frags.txt").write_text("alpha\n")

    def _logged(self, args, *lines_under_it):
        recover.log(f"[t] RUN {recover._batch_signature(args)}")
        for line in lines_under_it:
            recover.log(line)

    def test_typed_text_that_reads_like_a_batch_starting_leaves_the_batch_finished(self):
        self._in_a_folder_with_chunks()
        ran_as = ["-a", "3", "chunk-masks.hcmask"]
        self._logged(ran_as, "    asked -a 6 frags.txt#abc x RUN y", "    no match tried=18")
        self.assertTrue(recover._batch_completed(ran_as))

    def test_typed_text_that_reads_like_a_batch_starting_leaves_the_find_on_record(self):
        self._in_a_folder_with_chunks()
        ran_as = ["-a", "3", "chunk-masks.hcmask"]
        self._logged(ran_as, "    asked -a 6 frags.txt#abc x RUN y",
                     "    CRACKED (x) tried=18 pos=7")
        self.assertTrue(recover._batch_cracked(ran_as))
        self.assertEqual(recover._batch_crack_position(ran_as), 7)

    def test_text_typed_under_one_batch_does_not_put_another_on_record(self):
        self._in_a_folder_with_chunks()
        never_ran = ["-a", "0", "frags.txt"]
        self._logged(["-a", "3", "chunk-masks.hcmask"],
                     f"    asked -a 6 frags.txt#abc x RUN {recover._batch_signature(never_ran)}",
                     "    no match tried=18")
        self.assertFalse(recover._args_seen(never_ran))
        self.assertFalse(recover._batch_completed(never_ran))

    def test_a_batch_whose_typed_text_holds_a_line_separator_still_reads_as_finished(self):
        self._in_a_folder_with_chunks()
        for separator in ("\u2028", "\x0c", "\x85"):
            typed = ["-a", "3", f"a{separator}b?d"]
            with self.subTest(separator=separator):
                self._logged(typed, "    no match tried=10")
                self.assertTrue(recover._args_seen(typed))
                self.assertTrue(recover._batch_completed(typed))

    def test_a_word_too_long_to_be_a_file_name_is_a_word_of_the_batch(self):
        # Python 3.9 raises for a name over 255 bytes where later ones say no
        self._in_a_folder_with_chunks()
        long_mask = ["-a", "3", "?d" * 150]
        self.assertTrue(recover._batch_signature(long_mask).startswith("-a 3 ?d?d"))
        self._logged(long_mask, "    no match tried=10")
        self.assertTrue(recover._batch_completed(long_mask))

    def test_a_batch_is_one_line_of_the_log_whatever_its_words_hold(self):
        self._in_a_folder_with_chunks()
        broken = ["-a", "3", "a\nb\rc?d"]
        self._logged(broken, "    no match tried=10")
        self.assertEqual(len(Path("runlog.txt").read_text(encoding="utf-8").split("\n")), 3)
        self.assertTrue(recover._batch_completed(broken))

    def test_a_find_whose_position_was_cut_short_goes_by_what_is_left_of_the_line(self):
        self._in_a_folder_with_chunks()
        args = ["-a", "0", "frags.txt"]
        for cut_short, position in (("    CRACKED (x) tried=12 pos=", 12),
                                    ("    CRACKED (x) tried=", None),
                                    ("    CRACKED (x) pos= tried=x", None)):
            with self.subTest(cut_short=cut_short):
                Path("runlog.txt").unlink(missing_ok=True)
                self._logged(args, cut_short)
                self.assertTrue(recover._batch_cracked(args))
                self.assertEqual(recover._batch_crack_position(args), position)

    def test_a_mask_batch_has_no_amplifier_conversion(self):
        self.assertIsNone(recover._amplifier(["-a", "3", "?d?d?d"]))
        self.assertEqual(recover._amplifier(["-a", "0", "w.txt"]), 1)

    def test_the_same_batch_against_a_different_wallet_is_not_seen(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        with open("frags.txt", "w") as fh:
            fh.write("alpha\n")
        Path("hash.txt").write_text("$multibit$1*aaaa*bbbb")
        args = ["-a", "0", "frags.txt"]
        recover.log(f"[2026-01-01 00:00] RUN {recover._batch_signature(args)}")
        self.assertTrue(recover._args_seen(args))
        Path("hash.txt").write_text("$multibit$1*cccc*dddd")   # a different wallet
        self.assertFalse(recover._args_seen(args))


def restore_file_recording(folder):
    """A file laid out as hashcat lays out a restore file: a version number in
    four bytes, the folder the batch ran in, in the next 256, and after them
    the position reached."""
    return (7).to_bytes(4, "little") + os.fsencode(folder).ljust(256, b"\0") + bytes(32)


class ResumeFlagsTests(unittest.TestCase):
    BATCH = ["-a", "3", "?d?d?d"]

    def _progress_saved_in(self, folder):
        kept = recover.restore_path(self.BATCH)
        kept.write_bytes(restore_file_recording(folder))
        return kept

    def _another_folder(self):
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other)
        return other

    def test_progress_saved_in_this_folder_is_picked_up(self):
        kept = self._progress_saved_in(os.getcwd())
        self.assertTrue(recover.recorded_in_this_folder(kept))
        self.assertIn("--restore-position", recover.resume_flags(self.BATCH, True))

    def test_progress_saved_in_another_folder_is_not_picked_up(self):
        # on a resume hashcat changes into the folder the file records, and
        # reads the wallet's hash, the lists and its own cache from there
        kept = self._progress_saved_in(self._another_folder())
        self.assertFalse(recover.recorded_in_this_folder(kept))
        self.assertNotIn("--restore-position", recover.resume_flags(self.BATCH, True))
        self.assertIn("--restore-file-path", recover.resume_flags(self.BATCH, True))

    def test_a_folder_inside_this_one_is_another_folder_however_it_is_named(self):
        os.mkdir("inside")
        for named in ("inside", os.path.join(os.getcwd(), "inside")):
            with self.subTest(named=named):
                self.assertFalse(recover.recorded_in_this_folder(self._progress_saved_in(named)))

    def test_progress_saved_in_a_folder_that_is_gone_is_not_picked_up(self):
        kept = self._progress_saved_in(os.path.join(os.getcwd(), "gone"))
        self.assertFalse(recover.recorded_in_this_folder(kept))

    def test_a_file_too_short_to_record_a_folder_is_not_picked_up(self):
        whole = restore_file_recording(os.getcwd())
        kept = recover.restore_path(self.BATCH)
        for held in (b"", b"x", whole[:259]):
            with self.subTest(length=len(held)):
                kept.write_bytes(held)
                self.assertFalse(recover.recorded_in_this_folder(kept))

    def test_no_file_and_a_folder_under_the_name_are_not_picked_up(self):
        kept = recover.restore_path(self.BATCH)
        self.assertFalse(recover.recorded_in_this_folder(kept))
        kept.mkdir()
        self.assertFalse(recover.recorded_in_this_folder(kept))

    @unittest.skipIf(os.name == "nt", "needs a symlink to a folder")
    def test_this_folder_by_another_of_its_names_is_this_folder(self):
        # hashcat changes folder for any name that is not letter for letter
        # its own, and for this one it arrives where it started
        link = os.path.join(self._another_folder(), "link")
        os.symlink(os.getcwd(), link)
        self.assertTrue(recover.recorded_in_this_folder(self._progress_saved_in(link)))

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        Path("hash.txt").write_text("$multibit$1*aaaa*bbbb")
        os.makedirs(recover.RUNS_DIR, exist_ok=True)

    def test_same_batch_same_restore_file_different_batch_differs(self):
        a = ["-a", "3", "?d?d?d"]
        self.assertEqual(recover.restore_path(a), recover.restore_path(list(a)))
        self.assertNotEqual(recover.restore_path(a), recover.restore_path(["-a", "3", "?d?d"]))

    def test_restore_file_is_tied_to_the_wallet(self):
        a = ["-a", "3", "?d?d?d"]
        first = recover.restore_path(a)
        Path("hash.txt").write_text("$multibit$1*cccc*dddd")
        self.assertNotEqual(first, recover.restore_path(a))

    def test_position_flag_appears_only_once_a_restore_file_exists(self):
        a = ["-a", "3", "?d?d?d"]
        self.assertNotIn("--restore-position", recover.resume_flags(a, True))
        self.assertIn("--session", recover.resume_flags(a, True))
        self._progress_saved_in(os.getcwd())          # as if a run was interrupted
        self.assertIn("--restore-position", recover.resume_flags(a, True))

    def test_a_hashcat_that_cannot_resume_is_told_to_keep_no_restore_file(self):
        a = ["-a", "3", "?d?d?d"]
        self.assertEqual(recover.resume_flags(a, False), ["--restore-disable"])
        recover.restore_path(a).write_text("x")       # left by a newer hashcat, say
        self.assertEqual(recover.resume_flags(a, False), ["--restore-disable"])

    def test_the_stored_command_is_never_run(self):
        a = ["-a", "3", "?d?d?d"]
        self._progress_saved_in(os.getcwd())
        for resumable in (True, False):
            self.assertNotIn("--restore", recover.resume_flags(a, resumable))


class HashcatAsked:
    """Stands in for hashcat when the tool starts it to ask a question."""

    OLD_HELP = (
        "     --session                  | Str  | Define specific session name\n"
        "     --restore                  |      | Restore session from --session\n"
        "     --restore-disable          |      | Do not write restore file\n"
        "     --restore-file-path        | File | Specific path to restore file\n")
    NEW_HELP = OLD_HELP + (
        "     --restore-position         |      | Take only the position from the restore file\n")

    def setUp(self):
        recover._HELP_LISTING = None
        self.addCleanup(setattr, recover, "_HELP_LISTING", None)
        self.asked = []

    def hashcat_answers(self, text):
        class Done:
            stdout = text

        old = recover.subprocess.run
        recover.subprocess.run = lambda cmd, **kw: self.asked.append(list(cmd)) or Done()
        self.addCleanup(setattr, recover.subprocess, "run", old)


class CanResumeTests(HashcatAsked, unittest.TestCase):
    def test_a_hashcat_that_offers_restore_position_can_resume(self):
        self.hashcat_answers(self.NEW_HELP)
        self.assertTrue(recover.can_resume("hashcat"))

    def test_an_older_hashcat_cannot(self):
        self.hashcat_answers(self.OLD_HELP)
        self.assertFalse(recover.can_resume("hashcat"))

    def test_a_hashcat_that_will_not_start_cannot(self):
        def refuse(cmd, **kw):
            raise OSError("no such program")

        old = recover.subprocess.run
        recover.subprocess.run = refuse
        self.addCleanup(setattr, recover.subprocess, "run", old)
        self.assertFalse(recover.can_resume("hashcat"))

    def test_hashcat_is_asked_once(self):
        self.hashcat_answers(self.NEW_HELP)
        recover.can_resume("hashcat")
        recover.can_resume("hashcat")
        self.assertEqual(self.asked, [["hashcat", "--help"]])


class WouldNotStartTests(HashcatAsked, unittest.TestCase):
    """A hashcat that will not start lists no options, so it fails every test
    of what it can do, as an old one does. It has to be told apart from one."""

    def test_a_hashcat_that_listed_its_options_started(self):
        self.hashcat_answers("  -m, --hash-type | Num | Hash-type\n" + self.NEW_HELP)
        self.assertIsNone(recover.why_hashcat_would_not_start("hashcat"))

    def test_an_older_hashcat_started_too(self):
        self.hashcat_answers("  -m, --hash-type | Num | Hash-type\n" + self.OLD_HELP)
        self.assertIsNone(recover.why_hashcat_would_not_start("hashcat"))

    def test_what_it_printed_in_place_of_its_options_is_the_reason(self):
        self.hashcat_answers("hashcat.bin: version `GLIBC_2.99' not found\n")
        self.assertIn("GLIBC_2.99", recover.why_hashcat_would_not_start("hashcat"))

    def test_a_program_that_cannot_be_run_at_all_gives_the_systems_reason(self):
        def refuse(cmd, **kw):
            raise OSError(8, "Exec format error")

        old = recover.subprocess.run
        recover.subprocess.run = refuse
        self.addCleanup(setattr, recover.subprocess, "run", old)
        self.assertIn("Exec format error", recover.why_hashcat_would_not_start("hashcat"))
        self.assertFalse(recover.can_resume("hashcat"))

    def test_a_program_that_printed_nothing_still_has_a_reason(self):
        self.hashcat_answers("")
        self.assertTrue(recover.why_hashcat_would_not_start("hashcat"))

    def test_asking_why_does_not_start_hashcat_a_second_time(self):
        self.hashcat_answers(self.NEW_HELP)
        recover.can_resume("hashcat")
        recover.why_hashcat_would_not_start("hashcat")
        self.assertEqual(self.asked, [["hashcat", "--help"]])


class HashcatFilesHereTests(HashcatAsked, unittest.TestCase):
    """hashcat keeps a cache and session folders of its own, which name the
    word lists it read. From version 8 it can be told where to keep them, and
    the tool gives it two folders inside the working folder."""

    HELP_8 = HashcatAsked.NEW_HELP + (
        "     --cache-path               | Dir  | Specify the directory hashcat caches in\n"
        "     --profile-dir              | Dir  | Installed layout with potfiles and sessions here\n")
    NAMED = ["--cache-path", "hashcat-cache", "--profile-dir", "hashcat-profile"]

    def setUp(self):
        super().setUp()
        self.addCleanup(os.chdir, os.getcwd())
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        os.chdir(self.folder)
        self.addCleanup(setattr, recover, "_HASHCAT_FILES_HERE", False)
        recover._BACKEND_FLAGS = []
        self.addCleanup(setattr, recover, "_BACKEND_FLAGS", None)

    def _names_both_folders(self, cmd):
        return any(cmd[at:at + 4] == self.NAMED for at in range(len(cmd)))

    def test_a_hashcat_that_lists_both_options_can_keep_its_files_here(self):
        self.hashcat_answers(self.HELP_8)
        self.assertTrue(recover.can_keep_its_files_here("hashcat"))

    def test_an_older_hashcat_cannot(self):
        self.hashcat_answers(self.NEW_HELP)
        self.assertFalse(recover.can_keep_its_files_here("hashcat"))

    def test_one_of_the_two_options_is_not_enough(self):
        self.hashcat_answers(self.NEW_HELP + "     --cache-path               | Dir  |\n")
        self.assertFalse(recover.can_keep_its_files_here("hashcat"))

    def test_both_questions_are_answered_from_one_start_of_hashcat(self):
        self.hashcat_answers(self.HELP_8)
        recover.can_resume("hashcat")
        recover.can_keep_its_files_here("hashcat")
        self.assertEqual(self.asked, [["hashcat", "--help"]])

    def test_no_command_names_the_folders_until_the_tool_is_told_to(self):
        self.assertFalse(recover.hashcat_files_are_here())
        self.assertFalse(self._names_both_folders(recover.build_cmd("hashcat", ["-a", "3", "?d"])))
        self.assertFalse(Path("hashcat-cache").exists())

    def test_every_batch_then_names_the_two_folders(self):
        recover.keep_hashcat_files_here()
        self.assertTrue(recover.hashcat_files_are_here())
        self.assertTrue(self._names_both_folders(recover.build_cmd("hashcat", ["-a", "3", "?d"])))

    def test_the_speed_probe_names_them_too(self):
        # it reads the real word lists, and hashcat records each list it reads
        recover.keep_hashcat_files_here()
        self.hashcat_answers("Speed.#01........:   718.6 kH/s (0.08ms)")
        recover.probe_speed("hashcat", ["-a", "0", "words.txt"])
        self.assertTrue(self._names_both_folders(self.asked[0]))

    def test_the_question_about_the_graphics_card_names_them_too(self):
        recover._BACKEND_FLAGS = None
        recover.keep_hashcat_files_here()
        self.hashcat_answers("Backend Device ID #01\n")
        recover.backend_flags("hashcat")
        self.assertEqual(self.asked[0][:2], ["hashcat", "-I"])
        self.assertTrue(self._names_both_folders(self.asked[0]))

    def test_the_folders_are_named_without_the_path_to_them(self):
        # hashcat starts in the working folder, and the command is shown on screen
        recover.keep_hashcat_files_here()
        cmd = recover.build_cmd("hashcat", ["-a", "3", "?d"])
        self.assertFalse([word for word in cmd if self.folder in word])

    def test_hashcat_needs_them_to_exist_so_they_are_made_empty(self):
        recover.keep_hashcat_files_here()
        for name in ("hashcat-cache", "hashcat-profile"):
            self.assertTrue(Path(name).is_dir())
            self.assertEqual(list(Path(name).iterdir()), [])

    @unittest.skipIf(os.name == "nt", "Windows keeps no such permission bits")
    def test_the_folders_are_for_this_user_only(self):
        self.addCleanup(os.umask, os.umask(0o022))
        recover.keep_hashcat_files_here()
        for name in ("hashcat-cache", "hashcat-profile"):
            self.assertEqual(stat.S_IMODE(Path(name).stat().st_mode), 0o700)

    def test_what_was_in_them_before_is_removed(self):
        # hashcat loads the compiled kernels it finds in its cache, and a
        # working folder can arrive holding files this tool never wrote
        planted = Path("hashcat-cache/kernels/m22500_a0-pure.0123.kernel")
        planted.parent.mkdir(parents=True)
        planted.write_bytes(b"not built by this hashcat")
        Path("hashcat-profile/sessions/old.induct").mkdir(parents=True)
        Path("hashcat-profile/sessions/old.induct/words").write_text("x")
        recover.keep_hashcat_files_here()
        for name in ("hashcat-cache", "hashcat-profile"):
            self.assertEqual(list(Path(name).iterdir()), [])

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_a_link_under_one_of_the_names_is_removed_and_not_followed(self):
        elsewhere = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, elsewhere, ignore_errors=True)
        (elsewhere / "keep.txt").write_text("keep me")
        Path("hashcat-cache").symlink_to(elsewhere, target_is_directory=True)
        recover.keep_hashcat_files_here()
        self.assertFalse(Path("hashcat-cache").is_symlink())
        self.assertTrue(Path("hashcat-cache").is_dir())
        self.assertEqual((elsewhere / "keep.txt").read_text(), "keep me")

    def test_a_file_under_one_of_the_names_makes_way_for_the_folder(self):
        Path("hashcat-profile").write_text("in the way")
        recover.keep_hashcat_files_here()
        self.assertTrue(Path("hashcat-profile").is_dir())

    def test_a_folder_that_cannot_be_emptied_is_refused(self):
        Path("hashcat-cache/kernels").mkdir(parents=True)
        old = recover._shred_tree
        recover._shred_tree = lambda root: 0
        self.addCleanup(setattr, recover, "_shred_tree", old)
        with self.assertRaises(recover.UnsafeWorkdir):
            recover.keep_hashcat_files_here()
        self.assertFalse(recover.hashcat_files_are_here())
        self.assertFalse(self._names_both_folders(recover.build_cmd("hashcat", ["-a", "3", "?d"])))


class Sha256Tests(unittest.TestCase):
    def test_matches_known_value(self):
        path = tempfile.mktemp()
        with open(path, "wb") as f:
            f.write(b"hello")
        self.addCleanup(os.remove, path)
        # sha256("hello")
        self.assertEqual(
            recover.sha256_of(path),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        )


class AppendRuleTests(unittest.TestCase):
    def test_appends_each_character_in_order(self):
        self.assertEqual(recover._append_rule("12"), "$1$2")

    def test_prepend_and_append_are_mirror_images(self):
        self.assertEqual(recover._prepend_rule("ab"), "^b^a")
        self.assertEqual(recover._append_rule("ab"), "$a$b")


class AffixStatsTests(unittest.TestCase):
    def _list(self, words):
        import tempfile
        p = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
        p.write("\n".join(words) + "\n")
        p.close()
        self.addCleanup(os.unlink, p.name)
        return p.name

    def test_ranks_trailing_non_letter_runs_by_frequency(self):
        words = ["love1", "love1", "love1", "cat12", "cat12", "dog!"]
        got = recover.affix_stats(self._list(words), side="suffix", top_n=3)
        tokens = [t for t, _c, _p in got]
        self.assertEqual(tokens[:2], ["1", "12"])        # 3 then 2 occurrences
        self.assertIn("!", tokens)

    def test_reports_a_percentage_of_lines_scanned(self):
        words = ["a1", "a1", "bb", "cc"]                  # 2 of 4 end in a digit run
        got = dict((t, p) for t, _c, p in
                   recover.affix_stats(self._list(words), side="suffix", top_n=5))
        self.assertAlmostEqual(got["1"], 50.0, places=1)

    def test_prefix_side_reads_leading_runs(self):
        words = ["1cat", "1dog", "catx"]
        got = recover.affix_stats(self._list(words), side="prefix", top_n=2)
        self.assertEqual(got[0][0], "1")


class PrefsFileTests(unittest.TestCase):
    """The prefs file sits in the working folder, which can arrive from
    somewhere else, so what it holds is not taken on trust."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(d)

    def test_a_file_that_holds_something_other_than_settings_reads_as_none_set(self):
        for held in ("[1, 2]", "7", "null", '"x"', "true"):
            with self.subTest(held=held):
                Path(recover.PREFS_FILE).write_text(held)
                self.assertEqual(recover.load_prefs(), {})

    def test_only_a_rate_is_read_as_a_measured_rate(self):
        held = {"rates": {"rules": 5e6, "mask": "fast", "hybrid": True, "wordlist": -1,
                          "combinator": float("inf")}}
        self.assertEqual(recover.measured_rates(held), {"rules": 5e6})

    def test_rates_of_the_wrong_kind_read_as_none_measured(self):
        for held in ("x", 7, [1], None, True):
            with self.subTest(held=held):
                self.assertEqual(recover.measured_rates({"rates": held}), {})
                self.assertEqual(recover.remember_rate({"rates": held}, ["-a", "3", "?d"], 9.0),
                                 {"rates": {"mask": 9.0}})

    def test_settings_are_read_as_they_were_saved(self):
        recover.save_prefs({"nonlatin": True})
        self.assertEqual(recover.load_prefs(), {"nonlatin": True})


class CumulativeTriedTests(unittest.TestCase):
    def test_sums_every_tried_count_in_the_log(self):
        log = ("[t] RUN -a 0 rockyou.txt\n    no match tried=14000000\n"
               "[t] RUN -a 6 frags.txt ?d\n    no match tried=360000\n")
        self.assertEqual(recover.cumulative_tried(log), 14_360_000)

    def test_ignores_old_lines_without_a_count(self):
        log = "[t] RUN -a 0 rockyou.txt\n    no match\n"
        self.assertEqual(recover.cumulative_tried(log), 0)

    def test_counts_the_guesses_up_to_a_find(self):
        log = "[t] RUN -a 0 rockyou.txt\n    CRACKED (kept in memory) tried=1200 pos=40\n"
        self.assertEqual(recover.cumulative_tried(log), 1200)

    def test_a_count_that_was_cut_short_counts_as_nothing(self):
        for cut_short in ("    no match tried=", "    no match tried= ", "    CRACKED (x) tried="):
            with self.subTest(cut_short=cut_short):
                log = f"[t] RUN -a 0 w.txt\n    no match tried=5\n[t] RUN -a 0 v.txt\n{cut_short}\n"
                self.assertEqual(recover.cumulative_tried(log), 5)

    def test_a_count_too_long_to_be_one_counts_as_nothing(self):
        log = "[t] RUN -a 0 w.txt\n    no match tried=" + "9" * 400 + "\n"
        self.assertEqual(recover.cumulative_tried(log), 0)

    def test_text_after_a_line_separator_in_a_batch_is_not_an_outcome(self):
        log = "[t] RUN -a 3 a\u2028no match tried=999 ##wallet\n    no match tried=10\n"
        self.assertEqual(recover.cumulative_tried(log), 10)

    def test_a_batch_that_reads_like_a_count_is_not_one(self):
        log = ("[t] RUN -a 3 tried=5?d ##wallet\n"
               "    asked -a 6 frags.txt#abc tried=7?d\n"
               "    no match tried=10\n")
        self.assertEqual(recover.cumulative_tried(log), 10)


class DashLeadingMaskTests(unittest.TestCase):
    """hashcat reads any command-line word that starts with a dash as options.
    A mask built from the chunk '-office' and two digits would be taken as
    '-o ffice?d?d': save what you find to a file of that name."""

    def _plans(self, segments, n_words=300):
        plans, reason = recover.compile_shape(segments, WF, n_words)
        self.assertIsNone(reason, reason)
        return plans

    def _words_after_the_attack_mode(self, args):
        return args[args.index("-a") + 2:]

    def test_a_leading_dash_is_spelled_as_a_one_character_charset(self):
        (plan,) = self._plans([("lit", "-office"), ("set", "d", 2, 2)])
        self.assertEqual(plan["args"], ["-1", "-", "-a", "3", "?1office?d?d"])
        self.assertEqual(plan["count"], 100)

    def test_the_dash_takes_the_next_charset_when_letters_hold_the_first(self):
        (plan,) = self._plans([("lit", "--out"), ("set", "L", 1, 1)])
        self.assertEqual(plan["args"], ["-1", "?l?u", "-2", "-", "-a", "3", "?2-out?1"])

    def test_a_word_then_a_dash_then_digits(self):
        (plan,) = self._plans([("word",), ("lit", "-"), ("set", "d", 2, 2)])
        self.assertEqual(plan["args"], ["-1", "-", "-a", "6", WF, "?1?d?d"])
        self.assertEqual(plan["count"], 300 * 100)

    def test_dashed_text_then_a_word(self):
        (plan,) = self._plans([("lit", "-x"), ("word",)])
        self.assertEqual(plan["args"], ["-1", "-", "-a", "7", "?1x", WF])

    def test_a_dash_anywhere_but_the_front_is_left_alone(self):
        (plan,) = self._plans([("lit", "of-fice"), ("set", "d", 1, 1)])
        self.assertEqual(plan["args"], ["-a", "3", "of-fice?d"])

    def test_a_word_with_parts_on_both_sides_keeps_its_mask_off_the_option_parser(self):
        (plan,) = self._plans([("lit", "-"), ("set", "d", 3, 3), ("word",),
                               ("lit", "x")], n_words=5)
        self.assertIn("bake", plan)
        self.assertFalse(plan["othermask"].startswith("-"), plan["othermask"])
        self.assertEqual(plan["charset"], ["-1", "-"])

    def test_no_shape_hands_hashcat_a_dash_leading_word_to_misread(self):
        shapes = ([("lit", "-o"), ("set", "d", 1, 2)],
                  [("lit", "-z"), ("set", "L", 1, 1)],
                  [("word",), ("lit", "-end")],
                  [("lit", "--json"), ("word",)],
                  [("lit", "-")])
        for segments in shapes:
            for plan in self._plans(segments):
                words = self._words_after_the_attack_mode(plan["args"])
                self.assertEqual([w for w in words if w.startswith("-")], [], plan["args"])
                self.assertEqual(recover.unsafe_hashcat_args(plan["args"]), [], plan["args"])

    def test_a_typed_mask_part_gets_the_same_treatment(self):
        args, size, _ = recover.compile_attempt(recover.mask_part("-ab?d"), recover.NO_PART)
        self.assertEqual(args, ["-1", "-", "-a", "3", "?1ab?d"])
        self.assertEqual(size, 10)

    def test_the_word_to_mask_rewrite_carries_the_dash_charset_into_the_file(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        Path("frags.txt").write_text("alpha\nbravo\n")
        args = recover._fast_wordmask(["-1", "-", "-a", "6", "frags.txt", "?1?d"])
        self.assertEqual(args, ["-a", "3", recover.MASK_FILE])
        self.assertEqual(Path(recover.MASK_FILE).read_text().splitlines(),
                         ["-,alpha?1?d", "-,bravo?1?d"])


class TypedTextInAFileTests(unittest.TestCase):
    """Text typed into a shape reaches hashcat in a file. A command line can be
    read from the process list by every account on the machine."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)

    def _file(self):
        return Path(recover.TYPED_MASK_FILE).read_text(encoding="utf-8").splitlines()

    def test_a_set_flag_with_no_value_after_it_is_left_for_hashcat_to_refuse(self):
        # typed after --run, where the words are whatever the person gave
        for args in (["-1"], ["-1", "?l", "-2"]):
            self.assertEqual(recover.typed_text_in_a_file(args), args)

    def test_a_mask_holding_typed_text_is_read_from_a_file(self):
        given = recover.typed_text_in_a_file(["-a", "3", "sesame?d?d"])
        self.assertEqual(given, ["-a", "3", recover.TYPED_MASK_FILE])
        self.assertEqual(self._file(), ["sesame?d?d"])

    def test_the_file_takes_the_place_of_the_mask_after_a_word_list(self):
        given = recover.typed_text_in_a_file(["-a", "6", "rockyou.txt", "sesame?d"])
        self.assertEqual(given, ["-a", "6", "rockyou.txt", recover.TYPED_MASK_FILE])
        self.assertEqual(self._file(), ["sesame?d"])

    def test_the_file_takes_the_place_of_the_mask_before_a_word_list(self):
        given = recover.typed_text_in_a_file(["-a", "7", "?dsesame", "rockyou.txt"])
        self.assertEqual(given, ["-a", "7", recover.TYPED_MASK_FILE, "rockyou.txt"])
        self.assertEqual(self._file(), ["?dsesame"])

    def test_no_typed_text_is_left_among_the_words_hashcat_is_given(self):
        for args in (["-a", "3", "sesame?d?d"],
                     ["-a", "6", "rockyou.txt", "sesame?d"],
                     ["-a", "7", "?dsesame", "rockyou.txt"],
                     ["-1", "?l?u", "-a", "3", "sesame?1?1"],
                     ["-1", "-", "-a", "3", "?1sesame"]):
            given = recover.typed_text_in_a_file(args)
            self.assertFalse([word for word in given if "sesame" in word], args)

    def test_a_mask_of_sets_alone_stays_where_it_is(self):
        for args in (["-a", "3", "?d?d?d?d"],
                     ["-a", "6", "rockyou.txt", "?s?s"],
                     ["-a", "7", "?a?a", "rockyou.txt"],
                     ["-1", "?l?u", "-a", "3", "?1?1?d"]):
            self.assertEqual(recover.typed_text_in_a_file(args), args)
        self.assertFalse(Path(recover.TYPED_MASK_FILE).exists())

    def test_a_typed_question_mark_counts_as_typed_text(self):
        given = recover.typed_text_in_a_file(["-a", "3", "???d"])
        self.assertEqual(given, ["-a", "3", recover.TYPED_MASK_FILE])
        self.assertEqual(self._file(), ["???d"])

    def test_custom_sets_move_into_the_file_as_columns(self):
        given = recover.typed_text_in_a_file(["-1", "?l?u", "-a", "3", "ab?1?1"])
        self.assertEqual(given, ["-a", "3", recover.TYPED_MASK_FILE])
        self.assertEqual(self._file(), ["?l?u,ab?1?1"])

    def test_a_set_that_holds_a_typed_character_goes_into_the_file_too(self):
        given = recover.typed_text_in_a_file(["-1", "-", "-a", "6", "rockyou.txt", "?1?d"])
        self.assertEqual(given, ["-a", "6", "rockyou.txt", recover.TYPED_MASK_FILE])
        self.assertEqual(self._file(), ["-,?1?d"])

    def test_a_comma_and_a_backslash_are_written_as_a_mask_file_reads_them(self):
        recover.typed_text_in_a_file(["-1", "!,", "-a", "3", "a,b\\c?1"])
        self.assertEqual(self._file(), ["!\\,,a\\,b\\\\c?1"])

    def test_a_mask_that_starts_with_a_hash_is_not_written_as_a_comment(self):
        recover.typed_text_in_a_file(["-a", "3", "#tag?d"])
        self.assertEqual(self._file(), ["\\#tag?d"])

    def test_a_mask_that_is_already_a_file_is_left_alone(self):
        Path(recover.MASK_FILE).write_text("cat?d\n")
        args = ["-a", "3", recover.MASK_FILE]
        self.assertEqual(recover.typed_text_in_a_file(args), args)
        self.assertFalse(Path(recover.TYPED_MASK_FILE).exists())

    def test_anything_but_the_layout_this_tool_builds_is_left_alone(self):
        for args in (["-a", "0", "rockyou.txt"],
                     ["-a", "1", "left.txt", "right.txt"],
                     ["-a", "0", "rockyou.txt", "-r", "rules/mutations.rule"],
                     ["--increment", "-a", "3", "sesame?d?d"],
                     ["-a", "3", "sesame?d?d", "--increment"],
                     ["-a", "3", "-w", "3"],
                     ["-w", "3", "-a", "3", "sesame?d"],
                     ["-a", "3", "sesame?d", "extra"],
                     ["-a", "6", "rockyou.txt"],
                     ["--custom-charset1=ab", "-a", "3", "sesame?1"],
                     ["-1ab", "-a", "3", "sesame?1"],
                     ["-5", "ab", "-a", "3", "sesame?5"],
                     ["-1", "20", "--hex-charset", "-a", "3", "sesame?1"],
                     ["-a", "3"],
                     []):
            self.assertEqual(recover.typed_text_in_a_file(args), args, args)
        self.assertFalse(Path(recover.TYPED_MASK_FILE).exists())

    def test_a_line_break_cannot_be_carried_by_a_line_of_a_file(self):
        for args in (["-a", "3", "ses\name?d"], ["-a", "3", "ses\rame?d"],
                     ["-1", "a\nb", "-a", "3", "sesame?1"]):
            self.assertEqual(recover.typed_text_in_a_file(args), args)

    def test_the_arguments_passed_in_are_not_changed(self):
        args = ["-1", "?l?u", "-a", "3", "ab?1?1"]
        recover.typed_text_in_a_file(args)
        self.assertEqual(args, ["-1", "?l?u", "-a", "3", "ab?1?1"])

    def test_every_shape_with_typed_text_compiles_to_a_batch_with_none_on_its_command_line(self):
        shapes = [
            [("lit", "sesame"), ("set", "d", 1, 2)],
            [("set", "d", 2, 2), ("lit", "sesame")],
            [("word",), ("lit", "sesame"), ("set", "d", 1, 1)],
            [("lit", "sesame"), ("word",)],
            [("lit", "-sesame"), ("set", "L", 2, 2)],
            [("lit", "sesame")],
        ]
        for segments in shapes:
            plans, reason = recover.compile_shape(segments, "rockyou.txt", 1000)
            self.assertIsNone(reason, segments)
            for plan in plans:
                given = recover.typed_text_in_a_file(plan["args"])
                self.assertFalse([word for word in given if "sesame" in word], plan["args"])
                self.assertIn(recover.TYPED_MASK_FILE, given, plan["args"])


class CompileAttemptTests(unittest.TestCase):
    def _list(self, words):
        import tempfile
        p = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
        p.write("\n".join(words) + "\n")
        p.close()
        self.addCleanup(os.unlink, p.name)
        return p.name

    def test_single_list_is_a_straight_wordlist_run(self):
        lst = recover.list_part(self._list(["a", "b", "c"]))
        args, size, _label = recover.compile_attempt(lst, recover.NO_PART)
        self.assertEqual(args[:2], ["-a", "0"])
        self.assertEqual(size, 3)

    def test_single_mask_is_mode_three(self):
        args, size, _ = recover.compile_attempt(recover.mask_part("?d?d"), recover.NO_PART)
        self.assertEqual(args, ["-a", "3", "?d?d"])
        self.assertEqual(size, 100)

    def test_list_then_mask_is_mode_six(self):
        lst = recover.list_part(self._list(["x", "y"]))
        args, size, _ = recover.compile_attempt(lst, recover.mask_part("?d?d"))
        self.assertEqual(args[:2], ["-a", "6"])
        self.assertEqual(args[-1], "?d?d")
        self.assertEqual(size, 2 * 100)

    def test_mask_then_list_is_mode_seven(self):
        lst = recover.list_part(self._list(["x", "y"]))
        args, _size, _ = recover.compile_attempt(recover.mask_part("?d"), lst)
        self.assertEqual(args[:2], ["-a", "7"])
        self.assertEqual(args[2], "?d")

    def test_mask_then_mask_concatenates_into_one_mask(self):
        args, size, _ = recover.compile_attempt(recover.mask_part("?d?d"),
                                                 recover.mask_part("?s"))
        self.assertEqual(args, ["-a", "3", "?d?d?s"])
        self.assertEqual(size, 100 * recover.mask_keyspace("?s"))

    def test_small_list_then_big_list_prepends_small_via_rules(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        old = os.getcwd(); os.chdir(d); self.addCleanup(os.chdir, old)
        small = recover.list_part(self._list(["pre"]))
        big = recover.list_part(self._list(["aa", "bb", "cc"]))
        args, size, _ = recover.compile_attempt(small, big)
        self.assertEqual(args[:3], ["-a", "0", big[1]])      # run over the big list
        self.assertIn("-r", args)
        rule_file = args[args.index("-r") + 1]
        self.assertEqual(Path(rule_file).read_text().strip(),
                         recover._prepend_rule("pre"))        # the small one, prepended
        self.assertEqual(size, 1 * 3)

    def _in_a_folder_of_its_own(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(d)

    def test_a_line_no_rule_can_carry_is_left_out_of_the_rules_and_of_the_size(self):
        self._in_a_folder_of_its_own()
        chunks = ["pre", "x" * 32, "y" * 31]
        big = ["aa", "bb", "cc", "dd"]
        for small_first in (True, False):
            small, large = recover.list_part(self._list(chunks)), recover.list_part(self._list(big))
            parts = (small, large) if small_first else (large, small)
            args, size, _ = recover.compile_attempt(*parts)
            rules = Path(args[args.index("-r") + 1]).read_text().splitlines()
            self.assertEqual([len(rule) // 2 for rule in rules], [3, 31], small_first)
            self.assertEqual(rules[0], "^e^r^p" if small_first else "$p$r$e")
            self.assertEqual(size, 2 * 4, small_first)

    def test_two_lists_with_nothing_a_rule_can_carry_are_refused(self):
        self._in_a_folder_of_its_own()
        small = recover.list_part(self._list(["x" * 40]))
        big = recover.list_part(self._list(["aa", "bb"]))
        for parts in ((small, big), (big, small)):
            with self.assertRaises(ValueError) as refused:
                recover.compile_attempt(*parts)
            self.assertIn("31 characters", str(refused.exception))

    def test_how_many_lines_a_rule_can_carry_is_counted_afresh_when_the_list_changes(self):
        self._in_a_folder_of_its_own()
        Path("chunks.txt").write_text("pre\n" + "x" * 32 + "\n")
        self.assertEqual(recover.count_a_rule_can_carry("chunks.txt"), 1)
        Path("chunks.txt").write_text("pre\npost\n\n" + "x" * 32 + "\n")
        self.assertEqual(recover.count_a_rule_can_carry("chunks.txt"), 2)
        self.assertEqual(recover.count_a_rule_can_carry("no-such-list.txt"), 0)

    def test_two_big_lists_use_the_combinator(self):
        a = recover.list_part(self._list([str(i) for i in range(5)]))
        b = recover.list_part(self._list([str(i) for i in range(5)]))
        # force both "big" by lowering the cap
        old = recover.WORKSHOP_RULE_CAP
        recover.WORKSHOP_RULE_CAP = 3
        self.addCleanup(setattr, recover, "WORKSHOP_RULE_CAP", old)
        args, size, _label = recover.compile_attempt(a, b)
        self.assertEqual(args[:2], ["-a", "1"])
        self.assertEqual(size, 25)


class AChunkListAsMultiBitStoredItTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(d)

    def _chunks(self, text, name="frags.txt"):
        Path(name).write_text(text, encoding="utf-8")

    def test_hashcat_is_given_the_chunk_list_in_the_bytes_multibit_stored(self):
        self._chunks("caf\u00e9\nhunter\n\u010dab\n")
        given = recover.chunk_lists_as_multibit_stored(["-a", "6", "frags.txt", "?d"])
        self.assertEqual(given, ["-a", "6", recover.STORED_CHUNK_LISTS["frags.txt"], "?d"])
        self.assertEqual(Path(given[2]).read_bytes(), b"caf\xe9\nhunter\n$HEX[0d6162]\n")

    def test_a_chunk_list_of_plain_text_is_given_as_it_is(self):
        self._chunks("hunter\n")
        args = ["-a", "0", "frags.txt"]
        self.assertEqual(recover.chunk_lists_as_multibit_stored(args), args)
        self.assertFalse(Path(recover.STORED_CHUNK_LISTS["frags.txt"]).exists())

    def test_any_other_list_is_given_as_the_bytes_in_the_file(self):
        self._chunks("caf\u00e9\n", name="words.txt")
        args = ["-a", "0", "words.txt"]
        self.assertEqual(recover.chunk_lists_as_multibit_stored(args), args)

    def test_the_list_baked_for_a_shape_is_given_in_stored_bytes_too(self):
        self._chunks("caf\u00e9!\n", name="shape-baked.txt")
        given = recover.chunk_lists_as_multibit_stored(["-a", "7", "?d", "shape-baked.txt"])
        self.assertEqual(Path(given[3]).read_bytes(), b"caf\xe9!\n")

    def test_a_batch_once_searched_as_typed_text_does_not_count_as_searched(self):
        self._chunks("caf\u00e9\n")
        as_it_was_logged = "frags.txt#" + recover._file_fingerprint("frags.txt")
        self.assertNotEqual(recover._signature(["frags.txt"]), as_it_was_logged)

    def test_a_plain_chunk_list_keeps_the_identity_it_was_logged_under(self):
        self._chunks("hunter\n")
        self.assertEqual(recover._signature(["frags.txt"]),
                         "frags.txt#" + recover._file_fingerprint("frags.txt"))

    def test_a_list_with_text_outside_ascii_is_not_folded_into_a_mask_file(self):
        self._chunks("caf\u00e9\n")
        args = ["-a", "6", "frags.txt", "?d"]
        self.assertEqual(recover._fast_wordmask(args), args)


class TypedTextAsMultiBitStoredItTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(d)

    def _line(self):
        return Path(recover.TYPED_MASK_FILE).read_text(encoding="ascii")

    def test_typed_text_outside_ascii_goes_to_hashcat_as_the_bytes_multibit_stored(self):
        given = recover.typed_text_in_a_file(["-a", "3", "caf\u00e9?d??"])
        self.assertEqual(given, ["--hex-charset", "-a", "3", recover.TYPED_MASK_FILE])
        self.assertEqual(self._line(), "636166e9?d3f\n")

    def test_the_custom_sets_are_written_in_the_same_bytes(self):
        given = recover.typed_text_in_a_file(["-1", "?l\u00e9", "-a", "6", "words.txt", "\u010d?1"])
        self.assertEqual(given, ["--hex-charset", "-a", "6", "words.txt", recover.TYPED_MASK_FILE])
        self.assertEqual(self._line(), "?le9,0d?1\n")

    def test_plain_typed_text_is_written_as_it_always_was(self):
        given = recover.typed_text_in_a_file(["-a", "3", "cafe?d"])
        self.assertEqual(given, ["-a", "3", recover.TYPED_MASK_FILE])
        self.assertEqual(self._line(), "cafe?d\n")

    def test_a_short_list_is_not_folded_into_a_mask_file_with_such_text(self):
        Path("words.txt").write_text("hunter\n")
        args = ["-a", "6", "words.txt", "\u00e9?d"]
        self.assertEqual(recover._fast_wordmask(args), args)

    def test_a_mask_once_searched_as_typed_text_does_not_count_as_searched(self):
        plain = recover._batch_signature(["-a", "3", "cafe?d"])
        accented = recover._batch_signature(["-a", "3", "caf\u00e9?d"])
        self.assertFalse(plain.endswith(recover._AS_STORED))
        self.assertTrue(accented.endswith(recover._AS_STORED))
        self.assertEqual(recover.explain_run(accented), recover.explain_run(
            accented[:-len(recover._AS_STORED)]))


class AFindAsItWasTypedTests(unittest.TestCase):
    def test_plain_text_reads_as_it_is(self):
        self.assertEqual(recover.as_it_was_typed(b"hunter2", ["caf\u00e9"]), "hunter2")

    def test_a_remembered_chunk_is_put_back_where_its_stored_bytes_are(self):
        # U+043F U+0440 were stored as their low bytes, which read as "?@"
        self.assertEqual(recover.as_it_was_typed(b"x?@07", ["\u043f\u0440"]), "x\u043f\u044007")
        self.assertEqual(recover.as_it_was_typed(b"\rab!", ["\u010dab"]), "\u010dab!")

    def test_bytes_no_chunk_accounts_for_read_as_the_characters_of_those_bytes(self):
        self.assertEqual(recover.as_it_was_typed(b"caf\xe907", []), "caf\u00e907")

    def test_what_comes_back_is_stored_as_the_bytes_found(self):
        for stored, chunks in ((b"a\xe9?@\xff", ["\u043f\u0440", "\u00e9"]), (b"\x00\x80", [])):
            typed = recover.as_it_was_typed(stored, chunks)
            self.assertEqual(recover.multibit_truncate(typed), stored)

    def test_text_that_is_utf8_reads_as_utf8(self):
        self.assertEqual(recover.as_it_was_typed("caf\u00e9".encode(), []), "caf\u00e9")


class CleanPathTests(unittest.TestCase):
    def test_plain_path_is_unchanged(self):
        self.assertEqual(recover.clean_path("/a/b/wallet.key"), "/a/b/wallet.key")

    def test_surrounding_whitespace_is_trimmed(self):
        self.assertEqual(recover.clean_path("  /a/b.key  "), "/a/b.key")

    def test_double_quotes_are_stripped(self):
        # what Windows "Copy as path" and a paste of a spaced path look like
        self.assertEqual(recover.clean_path('"/a/b c.key"'), "/a/b c.key")

    def test_single_quotes_are_stripped(self):
        self.assertEqual(recover.clean_path("'/a/b.key'"), "/a/b.key")

    def test_leading_tilde_is_expanded(self):
        got = recover.clean_path("~/wallet.key")
        self.assertFalse(got.startswith("~"))
        self.assertTrue(got.endswith("wallet.key"))

    def test_empty_stays_empty(self):
        self.assertEqual(recover.clean_path("   "), "")

    @unittest.skipIf(os.name == "nt", "backslash is a path separator on Windows")
    def test_dragged_path_with_escaped_spaces_is_unescaped(self):
        # macOS/Linux terminals escape spaces with a backslash on drag-and-drop
        self.assertEqual(recover.clean_path(r"/a/My\ Wallet/w.key"), "/a/My Wallet/w.key")


class ExplainRunTests(unittest.TestCase):
    def test_wordlist_with_prepend_rule_mentions_front(self):
        english, _eg = recover.explain_run("-a 0 rockyou.txt#abc -r frags-prepend.rule#def")
        self.assertIn("every word in rockyou.txt", english)
        self.assertIn("front", english)

    def test_wordlist_with_mutations_rule_says_tweaked(self):
        english, _eg = recover.explain_run("-a 0 rockyou.txt -r rules/mutations.rule#x")
        self.assertIn("tweak", english.lower())

    def test_plain_digit_then_symbol_mask_with_example(self):
        english, example = recover.explain_run("-a 3 ?d?d?d?d?d?d?d?d?s?s")
        self.assertIn("8 digits", english)
        self.assertIn("2 symbols", english)
        self.assertEqual(example, "00000000!!")

    def test_single_class_is_singular(self):
        english, _eg = recover.explain_run("-a 3 ?d")
        self.assertIn("1 digit", english)
        self.assertNotIn("1 digits", english)

    def test_chunk_hcmask_names_chunks(self):
        english, _eg = recover.explain_run("-a 3 chunk-masks.hcmask#abc")
        self.assertIn("chunk", english.lower())

    def test_wordlist_then_digits_mode6(self):
        english, example = recover.explain_run("-a 6 rockyou.txt ?d?d")
        self.assertIn("every word in rockyou.txt", english)
        self.assertIn("2 digits", english)
        self.assertTrue(example.endswith("00"))

    def test_digits_then_wordlist_mode7(self):
        english, _eg = recover.explain_run("-a 7 ?d?d rockyou.txt")
        self.assertIn("2 digits", english)
        self.assertIn("every word in rockyou.txt", english)
        self.assertLess(english.index("2 digits"), english.index("every word"))

    def test_the_stray_space_batch_reads_as_what_it_tried(self):
        english, example = recover.explain_run(
            "-1 20090d0a --hex-charset --increment -a 6 frags.txt#abc ?1?1 ##wallet")
        self.assertEqual(
            english, "each of your chunks, then up to 2 spaces, tabs or line breaks")
        self.assertEqual(example, "")

    def test_a_growing_mask_of_one_kind_says_up_to(self):
        english, example = recover.explain_run("--increment -a 6 frags.txt ?d?d?d?d")
        self.assertEqual(english, "each of your chunks, then up to 4 digits")
        self.assertEqual(example, "<chunk>0000")

    def test_the_same_mask_not_growing_names_its_one_length(self):
        english, _eg = recover.explain_run("-a 6 frags.txt ?d?d?d?d")
        self.assertEqual(english, "each of your chunks, then 4 digits")

    def test_a_growing_mask_of_several_kinds_says_its_shorter_starts_are_tried(self):
        english, _eg = recover.explain_run("-i -a 3 ?d?d?s")
        self.assertEqual(english, "2 digits, then 1 symbol, or any shorter start of that")

    def test_a_mask_of_one_position_reads_the_same_growing_or_not(self):
        self.assertEqual(recover.explain_run("--increment -a 3 ?d"),
                         recover.explain_run("-a 3 ?d"))
        self.assertEqual(recover.explain_run("--increment -a 3 x"),
                         recover.explain_run("-a 3 x"))

    def test_a_character_set_given_with_the_batch_is_not_read_as_its_mask(self):
        english, example = recover.explain_run("-1 ?l?u -a 3 ?1?1?d")
        self.assertEqual(english, "2 characters, then 1 digit")
        self.assertEqual(example, "xx0")

    def test_a_batch_of_the_keyboard_pass_reads_as_what_it_tried(self):
        english, _eg = recover.explain_run(f"-a 0 {recover.LAYOUT_CHUNKS}#abc")
        self.assertEqual(english, "each of your chunks as another keyboard layout types it")
        english, _eg = recover.explain_run(
            f"-a 1 {recover.LAYOUT_CHUNKS}#abc {recover.LAYOUT_WORDS}#def")
        self.assertEqual(english, "each of your chunks as another keyboard layout types it "
                                  "joined to each common word as another keyboard layout types it")

    def test_the_number_row_and_symbol_sets_of_the_keyboard_pass_are_known_by_sight(self):
        digits = recover.keys_as_stored_hex(recover.number_row_keys([("us", "fr")], None))
        english, example = recover.explain_run(
            f"-1 {digits} --hex-charset --increment -a 6 {recover.LAYOUT_CHUNKS}#abc ?1?1?1?1")
        self.assertEqual(english, "each of your chunks as another keyboard layout types it, "
                                  "then up to 4 keys of the number row")
        self.assertEqual(example, "<chunk>1111")
        symbols = recover.keys_as_stored_hex(recover.symbol_keys([("us", "fr")], None))
        english, _eg = recover.explain_run(
            f"-1 {symbols} --hex-charset --increment -a 6 {recover.LAYOUT_CHUNKS}#abc ?1?1")
        self.assertIn("then up to 2 symbol keys", english)

    def test_the_stray_space_set_is_only_known_when_given_as_hex(self):
        english, _eg = recover.explain_run("-1 20090d0a -a 6 frags.txt ?1?1")
        self.assertEqual(english, "each of your chunks, then 2 characters")

    def test_typed_text_in_a_mask_reads_as_one_piece(self):
        english, example = recover.explain_run("-a 3 zorblat?d?d")
        self.assertEqual(english, "the text 'zorblat', then 2 digits")
        self.assertEqual(example, "zorblat00")

    def test_one_typed_character_is_called_a_character(self):
        english, example = recover.explain_run("-a 7 ?d- rockyou.txt")
        self.assertEqual(english, "1 digit, then the character '-', then every word in rockyou.txt")
        self.assertEqual(example, "0-<word>")

    def test_a_typed_question_mark_reads_as_itself(self):
        english, example = recover.explain_run("-a 3 why???d")
        self.assertEqual(english, "the text 'why?', then 1 digit")
        self.assertEqual(example, "why?0")

    def test_growing_typed_text_says_its_shorter_starts_are_tried(self):
        english, _eg = recover.explain_run("--increment -a 3 abc")
        self.assertEqual(english, "the text 'abc', or any shorter start of that")

    def test_chunks_before_and_after_a_mask_are_called_chunks(self):
        english, example = recover.explain_run("-a 7 ?d?d frags.txt#abc")
        self.assertEqual(english, "2 digits, then each of your chunks")
        self.assertEqual(example, "00<chunk>")

    def test_chunks_on_their_own_are_called_chunks(self):
        english, _eg = recover.explain_run("-a 0 frags.txt#abc")
        self.assertEqual(english, "each of your chunks")

    def test_a_list_of_another_name_is_still_named(self):
        english, example = recover.explain_run("-a 6 /lists/rockyou.txt#abc ?d")
        self.assertEqual(english, "every word in rockyou.txt, then 1 digit")
        self.assertEqual(example, "<word>0")


class AffixRulesTests(unittest.TestCase):
    def _tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        return d

    def test_a_baked_symbol_is_any_of_the_33_a_mask_tries_the_space_among_them(self):
        self.assertEqual(recover._side_count([("set", "s", 2, 2)], []), 33 * 33)
        self.assertEqual(set(recover._CHARSETS["s"]), set(recover._SYMBOLS))

    def test_a_space_is_baked_beside_the_word(self):
        out = Path(self._tmp()) / "r.rule"
        recover.write_affix_rules([("chunks",), ("set", "s", 1, 1)], [], ["hunter"], str(out), 100)
        self.assertIn("^ ^r^e^t^n^u^h", out.read_text().split("\n"))

    def test_chunk_then_symbol_counts_multiply(self):
        self.assertEqual(recover._side_count([("chunks",), ("set", "s", 1, 1)],
                                             ["a", "b", "c"]), 3 * 33)

    def test_suffix_only_writes_append_rules(self):
        out = Path(self._tmp()) / "r.rule"
        n = recover.write_affix_rules([], [("lit", "xy")], [], str(out), 100)
        self.assertEqual(n, 1)
        self.assertEqual(out.read_text().strip(), "$x$y")

    def test_prefix_chunk_bakes_a_reversed_prepend_rule(self):
        out = Path(self._tmp()) / "r.rule"
        recover.write_affix_rules([("chunks",), ("lit", "!@")], [], ["ab"], str(out), 100)
        # prepend "ab!@" -> insert last char first: ^@ ^! ^b ^a
        self.assertEqual(out.read_text().strip(), "^@^!^b^a")

    def test_prefix_and_suffix_share_one_rule_line(self):
        out = Path(self._tmp()) / "r.rule"
        recover.write_affix_rules([("lit", "ab")], [("lit", "xy")], [], str(out), 100)
        line = out.read_text().strip()
        self.assertEqual(line, "^b^a $x$y")

    def test_unbakeable_part_raises(self):
        with self.assertRaises(ValueError):
            recover.write_affix_rules([("list",)], [], [], "x.rule", 100)

    def test_over_cap_raises(self):
        with self.assertRaises(ValueError):
            recover.write_affix_rules([("set", "a", 3, 3)], [], [], "x.rule", 1000)

    def test_a_rule_adds_the_bytes_multibit_stored_and_not_the_text_typed(self):
        # MultiBit kept the low byte of each character: U+00E9 as e9, U+010D as 0d
        self.assertEqual(recover._append_rule("caf\u00e9"), "$c$a$f$\\xe9")
        self.assertEqual(recover._prepend_rule("\u010da"), "^a^\\x0d")
        self.assertEqual(recover._append_rule("a b~"), "$a$ $b$~")

    def test_a_rule_is_as_long_as_the_bytes_it_adds(self):
        self.assertEqual(recover.rule_functions("caf\u00e9"), 4)
        self.assertEqual(recover.rule_functions("\U0001f600"), 2)

    LONG, SHORT = "a" * 19, "b" * 12
    BOTH_SIDES = ([("chunks",)], [("chunks",)])

    def _functions(self, rule):
        return rule.count("^") + rule.count("$")

    def test_a_way_hashcat_would_drop_is_left_out_of_the_file_and_of_the_count(self):
        out = Path(self._tmp()) / "r.rule"
        written = recover.write_affix_rules(*self.BOTH_SIDES, [self.LONG, self.SHORT],
                                            str(out), 100)
        rules = out.read_text().splitlines()
        self.assertEqual(sorted(map(self._functions, rules)), [24, 31, 31])
        self.assertEqual(written, 3)
        self.assertEqual(recover.ways_to_wrap(*self.BOTH_SIDES, [self.LONG, self.SHORT], 100), 3)

    def test_the_ways_left_out_are_counted_too(self):
        chunks = [self.LONG, self.SHORT]
        self.assertEqual(recover.ways_too_long_to_wrap(*self.BOTH_SIDES, chunks), 1)
        self.assertEqual(recover.ways_too_long_to_wrap(*self.BOTH_SIDES, [self.SHORT]), 0)

    def test_a_shape_with_no_way_short_enough_is_refused_and_writes_nothing(self):
        out = Path(self._tmp()) / "r.rule"
        for ask in (lambda: recover.ways_to_wrap(*self.BOTH_SIDES, [self.LONG], 100),
                    lambda: recover.write_affix_rules(*self.BOTH_SIDES, [self.LONG],
                                                      str(out), 100)):
            with self.assertRaises(ValueError) as refused:
                ask()
            self.assertIn("31 characters", str(refused.exception))
        self.assertFalse(out.exists())

    def test_the_ways_are_counted_without_being_listed(self):
        twelve_digits = [("lit", "x" * 20), ("set", "d", 1, 12)]
        self.assertEqual(recover.ways_to_wrap(twelve_digits, [], [], 10 ** 13),
                         sum(10 ** digits for digits in range(1, 12)))
        self.assertEqual(recover.ways_too_long_to_wrap(twelve_digits, [], []), 10 ** 12)

    def test_the_count_promised_is_the_count_written(self):
        chunks = ["correcthorsebattery", "staple2013xyz", "hunter"]
        shapes = (([("chunks",), ("set", "s", 0, 1)], [("chunks",)]),
                  ([("chunks",), ("lit", "--")], [("set", "d", 1, 2), ("chunks",)]),
                  ([], [("chunks",), ("chunks",)]))
        for prefix, suffix in shapes:
            out = Path(self._tmp()) / "r.rule"
            promised = recover.ways_to_wrap(prefix, suffix, chunks, 10 ** 6)
            written = recover.write_affix_rules(prefix, suffix, chunks, str(out), 10 ** 6)
            rules = out.read_text().splitlines()
            self.assertEqual((promised, written), (len(rules), len(rules)), (prefix, suffix))
            self.assertLessEqual(max(map(self._functions, rules)), 31)
            self.assertEqual(promised + recover.ways_too_long_to_wrap(prefix, suffix, chunks),
                             recover._side_count(prefix, chunks)
                             * recover._side_count(suffix, chunks))


class IncrementalRunTests(unittest.TestCase):
    """Part B: run only the lines not already searched when a list/rule file grows."""

    def _dir(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        old = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, old)
        Path("hash.txt").write_text("$multibit$1*aaaa*bbbb")
        return d

    def _write(self, name, lines):
        Path(name).write_text("\n".join(lines) + "\n")
        return name

    def test_a_fresh_list_runs_in_full(self):
        self._dir()
        self._write("w.txt", ["a", "b", "c"])
        kind, run_args, _key, _h = recover.plan_incremental(["-a", "0", "w.txt"])
        self.assertEqual(kind, "full")
        self.assertEqual(run_args, ["-a", "0", "w.txt"])

    def test_after_completion_the_same_list_is_skipped(self):
        self._dir()
        self._write("w.txt", ["a", "b", "c"])
        _kind, _ra, key, hashes = recover.plan_incremental(["-a", "0", "w.txt"])
        recover.mark_completed(key, hashes)
        kind2, run_args2, _k2, _h2 = recover.plan_incremental(["-a", "0", "w.txt"])
        self.assertEqual(kind2, "skip")
        self.assertIsNone(run_args2)

    def test_appending_a_word_runs_only_the_new_word(self):
        self._dir()
        self._write("w.txt", ["a", "b", "c"])
        _k, _ra, key, hashes = recover.plan_incremental(["-a", "0", "w.txt"])
        recover.mark_completed(key, hashes)
        self._write("w.txt", ["a", "b", "c", "d"])
        kind2, run_args2, _k2, _h2 = recover.plan_incremental(["-a", "0", "w.txt"])
        self.assertEqual(kind2, "delta")
        self.assertEqual(run_args2, ["-a", "0", recover.DELTA_FILE])
        self.assertEqual(Path(recover.DELTA_FILE).read_text().split(), ["d"])

    def test_reordering_the_same_words_is_still_skipped(self):
        self._dir()
        self._write("w.txt", ["a", "b", "c"])
        _k, _ra, key, hashes = recover.plan_incremental(["-a", "0", "w.txt"])
        recover.mark_completed(key, hashes)
        self._write("w.txt", ["c", "a", "b"])
        kind2, _ra2, _k2, _h2 = recover.plan_incremental(["-a", "0", "w.txt"])
        self.assertEqual(kind2, "skip")

    def test_removing_a_word_leaves_nothing_new_to_run(self):
        self._dir()
        self._write("w.txt", ["a", "b", "c"])
        _k, _ra, key, hashes = recover.plan_incremental(["-a", "0", "w.txt"])
        recover.mark_completed(key, hashes)
        self._write("w.txt", ["a", "c"])
        kind2, _ra2, _k2, _h2 = recover.plan_incremental(["-a", "0", "w.txt"])
        self.assertEqual(kind2, "skip")

    def test_new_rule_lines_run_over_the_full_list(self):
        self._dir()
        self._write("big.txt", ["aa", "bb"])
        self._write("r.rule", [":", "$1"])
        _k, _ra, key, h = recover.plan_incremental(["-a", "0", "big.txt", "-r", "r.rule"])
        recover.mark_completed(key, h)
        self._write("r.rule", [":", "$1", "$2"])
        kind2, run_args2, _k2, _h2 = recover.plan_incremental(
            ["-a", "0", "big.txt", "-r", "r.rule"])
        self.assertEqual(kind2, "delta")
        self.assertEqual(run_args2[run_args2.index("-r") + 1], recover.DELTA_FILE)
        self.assertIn("big.txt", run_args2)                 # the static list is untouched
        self.assertEqual(Path(recover.DELTA_FILE).read_text().split(), ["$2"])

    def test_changing_the_static_list_reruns_everything(self):
        self._dir()
        self._write("big.txt", ["aa", "bb"])
        self._write("r.rule", [":", "$1"])
        _k, _ra, key, h = recover.plan_incremental(["-a", "0", "big.txt", "-r", "r.rule"])
        recover.mark_completed(key, h)
        self._write("big.txt", ["aa", "bb", "cc"])          # the tracked file is the rule
        kind2, _ra2, _k2, _h2 = recover.plan_incremental(
            ["-a", "0", "big.txt", "-r", "r.rule"])
        self.assertEqual(kind2, "full")

    def test_a_pure_mask_is_not_tracked_incrementally(self):
        self._dir()
        kind, run_args, key, _h = recover.plan_incremental(["-a", "3", "?d?d"])
        self.assertEqual(kind, "full")
        self.assertIsNone(key)
        self.assertEqual(run_args, ["-a", "3", "?d?d"])

    def test_completion_is_scoped_to_the_wallet(self):
        self._dir()
        self._write("w.txt", ["a", "b"])
        _k, _ra, key, hashes = recover.plan_incremental(["-a", "0", "w.txt"])
        recover.mark_completed(key, hashes)
        Path("hash.txt").write_text("$multibit$1*cccc*dddd")     # a different wallet
        kind2, _ra2, _k2, _h2 = recover.plan_incremental(["-a", "0", "w.txt"])
        self.assertEqual(kind2, "full")

    def test_a_big_static_list_is_not_tracked_line_by_line(self):
        # tracking every line of a 14M-line list would store millions of hashes
        self._dir()
        old = recover.SMALL_BASE
        recover.SMALL_BASE = 2
        self.addCleanup(setattr, recover, "SMALL_BASE", old)
        self._write("big.txt", ["a", "b", "c"])          # 3 lines > the cap of 2
        kind, run_args, key, _h = recover.plan_incremental(["-a", "0", "big.txt"])
        self.assertEqual(kind, "full")
        self.assertIsNone(key)                            # no per-line state is kept
        self.assertFalse(Path(recover.RUNS_DIR).exists())

    def test_an_interrupted_run_marks_nothing(self):
        self._dir()
        self._write("w.txt", ["a", "b", "c"])
        kind, _ra, _key, _hashes = recover.plan_incremental(["-a", "0", "w.txt"])
        self.assertEqual(kind, "full")
        # no mark_completed: the run was interrupted
        kind2, _ra2, _k2, _h2 = recover.plan_incremental(["-a", "0", "w.txt"])
        self.assertEqual(kind2, "full")


class AttackClassTests(unittest.TestCase):
    def test_maps_each_mode_to_a_speed_class(self):
        self.assertEqual(recover.attack_class(["-a", "3", "?d?d"]), "mask")
        self.assertEqual(recover.attack_class(["-a", "1", "a.txt", "b.txt"]), "combinator")
        self.assertEqual(recover.attack_class(["-a", "6", "w.txt", "?d"]), "hybrid")
        self.assertEqual(recover.attack_class(["-a", "7", "?d", "w.txt"]), "hybrid")
        self.assertEqual(recover.attack_class(["-a", "0", "w.txt"]), "wordlist")
        self.assertEqual(recover.attack_class(["-a", "0", "w.txt", "-r", "x.rule"]), "rules")


class RateEstimateTests(unittest.TestCase):
    def test_time_is_size_over_rate(self):
        self.assertAlmostEqual(recover.estimate_seconds(1_000_000_000, 100_000_000), 10.0)

    def test_a_zero_rate_is_effectively_forever(self):
        self.assertEqual(recover.estimate_seconds(1000, 0), float("inf"))

    def test_every_class_has_a_default_rate(self):
        for cls in ("mask", "combinator", "hybrid", "rules", "wordlist"):
            self.assertGreater(recover.DEFAULT_RATES[cls], 0)

    def test_a_learned_rate_overrides_the_default(self):
        args = ["-a", "0", "w.txt"]                 # wordlist class
        learned = {"wordlist": 12_345_678}
        self.assertEqual(recover.class_rate(args, learned), 12_345_678)

    def test_falls_back_to_the_default_when_unlearned(self):
        args = ["-a", "3", "?d?d"]
        self.assertEqual(recover.class_rate(args, {}), recover.DEFAULT_RATES["mask"])


class SpeedParseTests(unittest.TestCase):
    def test_reads_a_total_line_in_megahashes(self):
        text = "Speed.#01.........:   340.2 MH/s (49.00ms)\n"
        self.assertAlmostEqual(recover.parse_speed(text), 340_200_000, delta=1)

    def test_prefers_the_combined_star_line_over_per_device(self):
        text = ("Speed.#01.........:   100.0 MH/s\n"
                "Speed.#02.........:   120.0 MH/s\n"
                "Speed.#*..........:   220.0 MH/s\n")
        self.assertAlmostEqual(recover.parse_speed(text), 220_000_000, delta=1)

    def test_sums_devices_when_there_is_no_star_line(self):
        text = ("Speed.#01.........:   100.0 MH/s\n"
                "Speed.#02.........:   120.0 MH/s\n")
        self.assertAlmostEqual(recover.parse_speed(text), 220_000_000, delta=1)

    def test_understands_kilo_and_giga_units(self):
        self.assertAlmostEqual(recover.parse_speed("Speed.#1...: 49888.8 kH/s\n"),
                               49_888_800, delta=1)
        self.assertAlmostEqual(recover.parse_speed("Speed.#1...: 1.5 GH/s\n"),
                               1_500_000_000, delta=1)

    def test_returns_none_without_a_speed_line(self):
        self.assertIsNone(recover.parse_speed("Started: now\nStopped: later\n"))


class ParkTests(unittest.TestCase):
    def test_over_the_ceiling_is_parked(self):
        self.assertTrue(recover.is_parked(7200, ceiling=3600))

    def test_under_the_ceiling_is_not(self):
        self.assertFalse(recover.is_parked(60, ceiling=3600))


class RememberRateTests(unittest.TestCase):
    def test_keeps_the_fastest_rate_seen_per_class(self):
        prefs = {}
        prefs = recover.remember_rate(prefs, ["-a", "0", "w.txt"], 40_000_000)
        prefs = recover.remember_rate(prefs, ["-a", "0", "w.txt"], 55_000_000)
        prefs = recover.remember_rate(prefs, ["-a", "0", "w.txt"], 50_000_000)
        self.assertEqual(prefs["rates"]["wordlist"], 55_000_000)

    def test_ignores_a_zero_or_missing_rate(self):
        self.assertEqual(recover.remember_rate({}, ["-a", "3", "?d"], 0), {})


class FrontierTests(unittest.TestCase):
    """The best-first search mechanics, independent of the real shape operators."""

    def _drain(self, f):
        order = []
        while True:
            node = f.next()
            if node is None:
                return order
            order.append(node)
            f.ran(node)

    def test_runs_the_seed_then_cheapest_neighbour_first(self):
        est = {"": 0, "a": 5, "b": 1}
        f = recover.Frontier(
            [""], neighbours=lambda n: ["a", "b"] if n == "" else [],
            est_seconds=lambda n: est[n], max_ring=1, ceiling=100)
        self.assertEqual(f.next(), "")           # the seed (ring 0) runs first
        f.ran("")
        self.assertEqual(f.next(), "b")          # within ring 1, cheapest first
        self.assertEqual(f.next(), "a")
        self.assertIsNone(f.next())

    def test_it_says_which_shapes_it_is_set_to_run(self):
        est = {"quick": 1, "long": 500, "never": float("inf")}
        f = recover.Frontier(["quick", "long", "never"], neighbours=lambda n: [],
                             est_seconds=lambda n: est[n], ceiling=100)
        self.assertTrue(f.set_to_run("quick"))
        self.assertFalse(f.set_to_run("long"), "parked: over the ceiling")
        self.assertFalse(f.set_to_run("never"), "dropped: it cannot be run")
        self.assertFalse(f.set_to_run("unheard of"))

    def test_a_parked_shape_started_anyway_is_set_to_run(self):
        f = recover.Frontier(["long"], neighbours=lambda n: [],
                             est_seconds=lambda n: 500, ceiling=100)
        (key, _node, _seconds), = f.parked()
        f.unpark(key)
        self.assertTrue(f.set_to_run("long"))

    def test_requeue_reruns_an_interrupted_shape_without_spawning_neighbours(self):
        f = recover.Frontier(
            [""], neighbours=lambda n: ["child"] if n == "" else [],
            est_seconds=lambda n: 1, max_ring=5, ceiling=100)
        node = f.next()                              # hand out the seed
        self.assertEqual(node, "")
        self.assertTrue(f.requeue(node))             # interrupted, not finished
        self.assertEqual(f.next(), "")               # so it comes back to run again
        statuses = {e["node"]: e["status"] for e in f.snapshot()}
        self.assertEqual(statuses[""], "pending")    # not marked done
        self.assertNotIn("child", statuses)          # neighbours not spawned yet

    def test_requeue_refuses_a_finished_shape(self):
        f = recover.Frontier([""], neighbours=lambda n: [],
                             est_seconds=lambda n: 1, ceiling=100)
        f.ran(f.next())
        self.assertFalse(f.requeue(""))

    def test_a_shape_reached_two_ways_runs_once(self):
        nb = lambda n: ["x"] if n in ("a", "b") else (["a", "b"] if n == "" else [])
        f = recover.Frontier([""], nb, lambda n: 1, max_ring=3, ceiling=100)
        order = self._drain(f)
        self.assertEqual(order.count("x"), 1)

    def test_stops_expanding_past_the_maximum_ring(self):
        f = recover.Frontier([""], lambda n: [n + "a"], lambda n: 1,
                             max_ring=2, ceiling=100)
        self.assertEqual(self._drain(f), ["", "a", "aa"])    # rings 0,1,2 then stop

    def test_shallower_shapes_run_before_deeper_cheaper_ones(self):
        # a ring-1 node that is slow should still precede a ring-2 node that is fast
        est = {"": 0, "slow": 50, "slow-fast": 1}
        nb = lambda n: ["slow"] if n == "" else (["slow-fast"] if n == "slow" else [])
        f = recover.Frontier([""], nb, lambda n: est[n], max_ring=2, ceiling=100)
        self.assertEqual(self._drain(f), ["", "slow", "slow-fast"])

    def test_parks_shapes_over_the_ceiling_and_can_unpark_them(self):
        est = {"": 1, "big": 1000, "small": 1}
        nb = lambda n: ["big", "small"] if n == "" else []
        f = recover.Frontier([""], nb, lambda n: est[n], max_ring=1, ceiling=100)
        f.next()                                 # pop the seed
        f.ran("")                                # expand: big is parked, small is not
        self.assertEqual(f.next(), "small")
        self.assertIsNone(f.next())
        parked_keys = [k for k, _n, _s in f.parked()]
        self.assertEqual(parked_keys, ["big"])
        self.assertTrue(f.unpark("big"))
        self.assertEqual(f.next(), "big")        # now it runs despite the ceiling

    def test_an_unrunnable_shape_is_dropped_not_parked(self):
        # infinity means "can't run at all" - neither queued nor parked
        est = {"": 1, "ok": 1, "nope": float("inf")}
        nb = lambda n: ["ok", "nope"] if n == "" else []
        f = recover.Frontier([""], nb, lambda n: est[n], ceiling=100)
        f.next(); f.ran("")
        self.assertEqual(f.next(), "ok")
        self.assertIsNone(f.next())
        self.assertEqual(f.parked(), [])

    def test_depth_is_unbounded_and_the_ceiling_is_what_stops_it(self):
        # no ring cap: each step costs more, and the ceiling (not a depth limit)
        # is what ends the run - the deeper shapes park themselves
        f = recover.Frontier(["x"], neighbours=lambda n: [n + "x"],
                             est_seconds=lambda n: 2 ** len(n), ceiling=100)
        order = self._drain(f)
        self.assertEqual(order, ["x", "xx", "xxx", "xxxx", "xxxxx", "xxxxxx"])
        self.assertEqual([k for k, _n, _s in f.parked()], ["xxxxxxx"])

    def test_snapshot_reports_status_parent_and_ring(self):
        est = {"": 1, "a": 1, "big": 10000}
        nb = lambda n: ["a", "big"] if n == "" else []
        f = recover.Frontier([""], nb, lambda n: est[n], ceiling=100)
        f.next(); f.ran("")          # run the seed: spawns a (open) and big (parked)
        f.next(); f.ran("a")         # run a
        snap = {e["node"]: e for e in f.snapshot()}
        self.assertEqual(snap[""]["status"], "done")
        self.assertEqual(snap[""]["ring"], 0)
        self.assertEqual(snap["a"]["status"], "done")
        self.assertEqual(snap["a"]["parent"], "")
        self.assertEqual(snap["a"]["ring"], 1)
        self.assertEqual(snap["big"]["status"], "parked")
        self.assertEqual(snap["big"]["parent"], "")

    def test_a_canonical_key_collapses_equivalent_shapes(self):
        # two distinct nodes that mean the same shape share a key -> run once
        nb = lambda n: ["A", "a"] if n == "seed" else []
        f = recover.Frontier(["seed"], nb, lambda n: 1, max_ring=1, ceiling=100,
                             key=lambda n: n.lower())
        f.next(); f.ran("seed")
        drained = []
        while (node := f.next()) is not None:
            drained.append(node)
        self.assertEqual(len(drained), 1)        # "A" and "a" collapse to one


class Edits1Tests(unittest.TestCase):
    def test_covers_delete_substitute_transpose_and_insert(self):
        out = recover._edits1("ab", alphabet="abc")
        self.assertIn("b", out)        # delete a
        self.assertIn("a", out)        # delete b
        self.assertIn("cb", out)       # substitute a -> c
        self.assertIn("ba", out)       # transpose
        self.assertIn("cab", out)      # insert c at the front
        self.assertNotIn("ab", out)    # the word itself is never a neighbour

    def test_distance_two_is_the_operator_applied_twice(self):
        once = recover._edits1("cat")
        twice = set()
        for w in once:
            twice |= recover._edits1(w)
        self.assertIn("card", twice)   # cat -> car -> card, two edits


class ChunkPoolTests(unittest.TestCase):
    def test_radius_zero_is_just_the_bases(self):
        self.assertEqual(recover.chunk_pool(["cat", "dog"], 0), {"cat", "dog"})

    def test_radius_one_adds_single_edits(self):
        pool = recover.chunk_pool(["cat"], 1)
        self.assertIn("cat", pool)
        self.assertIn("car", pool)       # substitution
        self.assertIn("at", pool)        # deletion

    def test_radius_two_reaches_two_edits(self):
        self.assertIn("cars", recover.chunk_pool(["cat"], 2))   # cat->car->cars

    def test_the_cap_stops_runaway_growth(self):
        capped = recover.chunk_pool(["password"], 3, cap=100)
        # one edit of an 8-char word already passes 100, so it stops there
        self.assertGreater(len(capped), 100)
        self.assertLess(len(capped), 5000)

    def test_the_pool_stops_being_built_as_soon_as_it_passes_its_cap(self):
        # one more ring around two letters is tens of millions of strings
        real, asked = recover._edits1, []

        def counted(word):
            asked.append(word)
            if len(asked) > 5000:
                raise AssertionError("still expanding long after the cap was passed")
            return real(word)

        recover._edits1 = counted
        self.addCleanup(setattr, recover, "_edits1", real)
        pool = recover.chunk_pool(["ab"], 3, cap=100_000)
        self.assertGreaterEqual(len(pool), 100_000)
        self.assertLess(len(pool), 101_000)


class ShapeWithinTests(unittest.TestCase):
    """A shape that only repeats part of one already searched is not queued."""

    CHUNK = ("chunks",)
    DIGITS = ((CHUNK, ("set", "d", 1, 4)), 0)

    def test_a_shorter_run_of_the_same_kind_is_within(self):
        for lo, hi in ((1, 2), (4, 4), (1, 4), (3, 3)):
            self.assertTrue(recover.shape_within(((self.CHUNK, ("set", "d", lo, hi)), 0),
                                                 self.DIGITS), (lo, hi))

    def test_a_longer_run_is_not(self):
        self.assertFalse(recover.shape_within(((self.CHUNK, ("set", "d", 1, 5)), 0), self.DIGITS))
        self.assertFalse(recover.shape_within(((self.CHUNK, ("set", "d", 5, 5)), 0), self.DIGITS))

    def test_another_kind_of_character_is_not(self):
        self.assertFalse(recover.shape_within(((self.CHUNK, ("set", "s", 1, 2)), 0), self.DIGITS))
        self.assertFalse(recover.shape_within(((self.CHUNK, ("set", "a", 1, 2)), 0), self.DIGITS))

    def test_other_parts_or_another_order_are_not(self):
        for segments in ((self.CHUNK,),
                         (("set", "d", 1, 2), self.CHUNK),
                         (("list",), ("set", "d", 1, 2)),
                         (self.CHUNK, ("set", "d", 1, 2), ("set", "d", 1, 2))):
            self.assertFalse(recover.shape_within((segments, 0), self.DIGITS), segments)

    def test_a_chunk_with_more_typos_allowed_is_not(self):
        self.assertFalse(recover.shape_within(((self.CHUNK, ("set", "d", 1, 2)), 1), self.DIGITS))

    def test_a_shape_is_within_itself(self):
        self.assertTrue(recover.shape_within(self.DIGITS, self.DIGITS))


class ShapeNeighboursTests(unittest.TestCase):
    CHUNK = ("chunks",)
    COMMON = ("common",)
    LIST = ("list",)

    def _nodes(self, node):
        return recover.shape_neighbours(node)

    def test_widens_a_common_word_to_the_big_list(self):
        node = ((self.CHUNK, ("lit", "!@"), self.COMMON), 0)
        widened = ((self.CHUNK, ("lit", "!@"), self.LIST), 0)
        self.assertIn(widened, self._nodes(node))

    def test_bumps_a_symbol_run_by_one(self):
        node = ((self.CHUNK, ("set", "s", 2, 2), self.COMMON), 0)
        bigger = ((self.CHUNK, ("set", "s", 3, 3), self.COMMON), 0)
        self.assertIn(bigger, self._nodes(node))

    def test_generalises_a_fixed_symbol_glue_to_any_symbols(self):
        node = ((self.CHUNK, ("lit", "!@"), self.COMMON), 0)
        anysym = ((self.CHUNK, ("set", "s", 2, 2), self.COMMON), 0)
        self.assertIn(anysym, self._nodes(node))

    def test_adds_a_trailing_number_and_year(self):
        node = ((self.CHUNK, self.COMMON), 0)
        nodes = self._nodes(node)
        self.assertIn(((self.CHUNK, self.COMMON, ("set", "d", 1, 2)), 0), nodes)
        self.assertIn(((self.CHUNK, self.COMMON, ("set", "d", 4, 4)), 0), nodes)

    def test_does_not_stack_a_second_trailing_fill(self):
        node = ((self.CHUNK, self.COMMON, ("set", "d", 1, 2)), 0)
        for nd in self._nodes(node):
            segs = nd[0]
            self.assertFalse(len(segs) >= 2 and recover._is_trailing_fill(segs[-1])
                             and recover._is_trailing_fill(segs[-2]))

    def test_reverses_the_part_order(self):
        node = ((self.CHUNK, self.COMMON), 0)
        self.assertIn(((self.COMMON, self.CHUNK), 0), self._nodes(node))

    SYMBOLS = ("set", "s", 1, 2)

    def test_swaps_each_pair_of_parts_that_sit_side_by_side(self):
        nodes = self._nodes(((self.CHUNK, self.SYMBOLS, self.LIST), 0))
        self.assertIn(((self.SYMBOLS, self.CHUNK, self.LIST), 0), nodes)
        self.assertIn(((self.CHUNK, self.LIST, self.SYMBOLS), 0), nodes)

    def test_every_order_of_three_parts_is_within_three_steps(self):
        parts = (self.CHUNK, self.SYMBOLS, self.LIST)
        reached = {(parts, 0)}
        for _step in range(3):
            reached |= {nb for node in reached for nb in self._nodes(node)}
        orders = {segs for segs, radius in reached
                  if radius == 0 and sorted(segs) == sorted(parts)}
        self.assertEqual(orders, set(itertools.permutations(parts)))

    def test_two_equal_parts_side_by_side_are_not_swapped(self):
        node = ((self.CHUNK, self.CHUNK), 0)
        self.assertNotIn(node, self._nodes(node))

    def test_allows_one_more_typo_when_there_is_a_chunk(self):
        node = ((self.CHUNK, self.COMMON), 0)
        self.assertIn(((self.CHUNK, self.COMMON), 1), self._nodes(node))

    def test_no_typo_step_without_a_chunk(self):
        node = ((self.COMMON, self.LIST), 0)
        self.assertFalse(any(r == 1 for _segs, r in self._nodes(node)))

    def test_neighbours_are_unique_and_exclude_the_node(self):
        node = ((self.CHUNK, ("set", "s", 2, 2), self.COMMON), 0)
        nodes = self._nodes(node)
        self.assertEqual(len(nodes), len(set(nodes)))
        self.assertNotIn(node, nodes)


class NetworkProbeTests(unittest.TestCase):
    def setUp(self):
        self._orig = recover.socket.create_connection
        self.addCleanup(setattr, recover.socket, "create_connection", self._orig)
        self._route = recover._route_off_this_machine
        self.addCleanup(setattr, recover, "_route_off_this_machine", self._route)
        recover._route_off_this_machine = lambda: False

    def test_a_route_off_this_machine_counts_as_online_though_nothing_answers(self):
        # Tails lets nothing out except through Tor, and some networks block the
        # probe addresses: the handshakes all fail on a machine that is online.
        def boom(*a, **k):
            raise OSError("blocked")
        recover.socket.create_connection = boom
        recover._route_off_this_machine = lambda: True
        self.assertTrue(recover.network_reachable())

    def test_with_a_route_no_handshake_is_even_attempted(self):
        tried = []
        recover.socket.create_connection = lambda *a, **k: tried.append(a)
        recover._route_off_this_machine = lambda: True
        self.assertTrue(recover.network_reachable())
        self.assertEqual(tried, [])

    def test_reachable_when_the_connection_opens(self):
        import contextlib

        @contextlib.contextmanager
        def fake(*a, **k):
            yield object()
        recover.socket.create_connection = fake
        self.assertTrue(recover.network_reachable())

    def test_offline_when_the_connection_fails(self):
        def boom(*a, **k):
            raise OSError("no route")
        recover.socket.create_connection = boom
        self.assertFalse(recover.network_reachable())

    def test_offline_on_timeout(self):
        def slow(*a, **k):
            raise socket.timeout("timed out")
        recover.socket.create_connection = slow
        self.assertFalse(recover.network_reachable())

    def test_a_later_host_still_counts_as_online(self):
        # The point of probing several IPs: one blocked route must not read as
        # offline, which would let a secret show on a machine that is online.
        import contextlib
        tried = []

        @contextlib.contextmanager
        def flaky(addr, *a, **k):
            tried.append(addr[0])
            if addr[0] == "1.1.1.1":
                raise OSError("that one route is blocked")
            yield object()
        recover.socket.create_connection = flaky
        self.assertTrue(recover.network_reachable())
        self.assertEqual(tried[0], "1.1.1.1")              # tried the blocked one first
        self.assertGreater(len(tried), 1)                  # ...then fell through to another

    def test_offline_only_when_every_host_fails(self):
        seen = []

        def boom(addr, *a, **k):
            seen.append(addr[0])
            raise OSError("no route")
        recover.socket.create_connection = boom
        self.assertFalse(recover.network_reachable())
        self.assertEqual(seen, list(recover.PROBE_HOSTS))  # exhausted all of them


class RouteCheckTests(unittest.TestCase):
    def _with_sockets(self, connect):
        made = []

        class FakeSocket:
            def __init__(self, family, kind):
                self.family, self.kind, self.calls = family, kind, []
                made.append(self)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def connect(self, address):
                self.calls.append("connect")
                connect(self.family, address)

            def __getattr__(self, name):
                def method(*a, **k):
                    self.calls.append(name)
                return method

        old = recover.socket.socket
        recover.socket.socket = FakeSocket
        self.addCleanup(setattr, recover.socket, "socket", old)
        return made

    def _unreachable(self, family, address):
        raise OSError(51, "Network is unreachable")

    def test_no_route_in_either_address_family_is_no_route(self):
        made = self._with_sockets(self._unreachable)
        self.assertFalse(recover._route_off_this_machine())
        self.assertEqual({s.family for s in made}, {socket.AF_INET, socket.AF_INET6})

    def test_a_route_in_one_address_family_is_enough(self):
        def only_v6(family, address):
            if family == socket.AF_INET:
                raise OSError(51, "Network is unreachable")
        self._with_sockets(only_v6)
        self.assertTrue(recover._route_off_this_machine())

    def test_it_asks_the_routing_table_and_sends_nothing(self):
        made = self._with_sockets(lambda family, address: None)
        self.assertTrue(recover._route_off_this_machine())
        for sock in made:
            self.assertEqual(sock.kind, socket.SOCK_DGRAM)   # no handshake goes out
            self.assertEqual(sock.calls, ["connect"])

    def test_it_asks_about_addresses_nothing_can_answer_from(self):
        asked = []
        self._with_sockets(lambda family, address: asked.append(address[0])
                           or self._unreachable(family, address))
        recover._route_off_this_machine()
        self.assertEqual(asked, ["192.0.2.1", "2001:db8::1"])   # reserved for documentation

    def test_a_system_without_one_address_family_is_not_an_error(self):
        old = recover.socket.socket

        def no_sockets(family, kind):
            raise OSError(97, "Address family not supported by protocol")
        recover.socket.socket = no_sockets
        self.addCleanup(setattr, recover.socket, "socket", old)
        self.assertFalse(recover._route_off_this_machine())


class WorkdirTests(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        self._in = recover._IN_WORKDIR
        self._launch = recover.LAUNCH_DIR
        self._wd = recover._WORKDIR_PATH
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(setattr, recover, "_IN_WORKDIR", self._in)
        self.addCleanup(setattr, recover, "LAUNCH_DIR", self._launch)
        self.addCleanup(setattr, recover, "_WORKDIR_PATH", self._wd)

    def test_enter_workdir_creates_and_enters_tmp_under_launch_dir(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.chdir(d)
        self.addCleanup(os.chdir, self._cwd)   # Windows won't delete the cwd
        recover.LAUNCH_DIR = Path(d)
        recover.enter_workdir()
        self.assertEqual(Path(os.getcwd()).resolve(), (Path(d) / "tmp").resolve())
        self.assertTrue((Path(d) / "tmp").is_dir())

    def test_current_workdir_is_none_until_entered_then_the_tmp_dir(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.chdir(d)
        self.addCleanup(os.chdir, self._cwd)
        recover.LAUNCH_DIR = Path(d)
        recover._WORKDIR_PATH = None
        self.assertIsNone(recover.current_workdir())
        recover.enter_workdir()
        self.assertEqual(recover.current_workdir().resolve(), (Path(d) / "tmp").resolve())

    def test_typed_relative_path_resolves_against_the_launch_dir(self):
        recover.LAUNCH_DIR = Path("/home/someone")
        recover._IN_WORKDIR = True
        self.assertEqual(recover.resolve_input("wallet.key"),
                         os.path.join(str(recover.LAUNCH_DIR), "wallet.key"))

    def test_absolute_paths_are_left_alone(self):
        recover.LAUNCH_DIR = Path("/home/someone")
        recover._IN_WORKDIR = True
        self.assertEqual(recover.resolve_input("/a/b/wallet.key"), "/a/b/wallet.key")

    def test_no_rewrite_before_entering_the_workdir(self):
        recover._IN_WORKDIR = False
        self.assertEqual(recover.resolve_input("wallet.key"), "wallet.key")


class MultibitTruncateTests(unittest.TestCase):
    def test_ascii_is_unchanged(self):
        self.assertEqual(recover.multibit_truncate("monkey123"), b"monkey123")

    def test_bergeron_examples(self):
        # from pascal-bergeron.com: 't' -> 0x74, the euro sign -> 0xAC
        self.assertEqual(recover.multibit_truncate("t"), b"\x74")
        self.assertEqual(recover.multibit_truncate("\u20ac"), b"\xac")

    def test_latin1_accent_keeps_its_code_point_byte(self):
        self.assertEqual(recover.multibit_truncate("caf\u00e9"), b"caf\xe9")

    def test_each_bmp_char_becomes_one_low_byte(self):
        # Cyrillic 'пароль' -> one byte per letter, the low byte of each
        word = "\u043f\u0430\u0440\u043e\u043b\u044c"
        self.assertEqual(recover.multibit_truncate(word),
                         bytes(ord(c) & 0xFF for c in word))
        self.assertEqual(len(recover.multibit_truncate(word)), len(word))

    def test_astral_char_truncates_each_surrogate(self):
        # U+10437 is a surrogate pair D801 DC37 in UTF-16; each unit's low byte
        self.assertEqual(recover.multibit_truncate("\U00010437"), b"\x01\x37")


class HasNonAsciiTests(unittest.TestCase):
    def test_plain_ascii_is_false(self):
        self.assertFalse(recover.has_non_ascii("hunter2!"))

    def test_accent_is_true(self):
        self.assertTrue(recover.has_non_ascii("caf\u00e9"))


class WriteTruncatedWordlistTests(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        d = tempfile.mkdtemp()
        os.chdir(d)
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)

    def test_writes_raw_bytes_one_per_line(self):
        self.assertEqual(recover.write_truncated_wordlist(["t", "\u20ac"], "out.txt"), 2)
        self.assertEqual(Path("out.txt").read_bytes(), b"t\n\xac\n")

    def test_dedupes_identical_byte_forms(self):
        # two different strings whose truncation collides keep only the first
        written = recover.write_truncated_wordlist(["\u0141", "A"], "out.txt")  # both -> 0x41
        self.assertEqual(written, 1)
        self.assertEqual(Path("out.txt").read_bytes(), b"A\n")

    def test_bytes_a_line_cannot_hold_are_written_in_hex_for_hashcat_to_decode(self):
        # U+010A -> 0x0A, U+0100 -> 0x00, U+010D -> 0x0D
        written = recover.write_truncated_wordlist(
            ["a\u010ab", "\u0100", "\u010dx", "ok"], "out.txt")
        self.assertEqual(written, 4)
        self.assertEqual(Path("out.txt").read_bytes(),
                         b"$HEX[610a62]\n$HEX[00]\n$HEX[0d78]\nok\n")

    def test_a_line_hashcat_would_decode_or_trim_is_written_in_hex_too(self):
        recover.write_truncated_wordlist(["$HEX[41]", "\u00e9 "], "out.txt")
        self.assertEqual(Path("out.txt").read_bytes(),
                         b"$HEX[244845585b34315d]\n$HEX[e920]\n")


class RetypedListTests(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        d = tempfile.mkdtemp()
        os.chdir(d)
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)

    def test_each_text_a_mix_up_changes_is_written_as_the_bytes_multibit_stored(self):
        written = recover.write_retyped_list(["2013", "crazy"], [("us", "fr")], None, "out.txt")
        self.assertEqual(written, 2)
        self.assertEqual(Path("out.txt").read_bytes(), b"crqwy\n\xe9\xe0&\"\n")

    def test_a_text_no_mix_up_changes_is_not_written(self):
        self.assertEqual(recover.write_retyped_list(["hello"], [("us", "de")], None, "out.txt"), 0)
        self.assertEqual(Path("out.txt").read_bytes(), b"")

    def test_the_same_texts_are_kept_as_text_for_showing_a_find(self):
        recover.write_retyped_list(["parol"], [("us", "ru")], None, "out.txt", "typed.txt")
        self.assertEqual(Path("typed.txt").read_text(encoding="utf-8"),
                         "\u0437\u0444\u043a\u0449\u0434\n")
        self.assertEqual(Path("out.txt").read_bytes(), b"\x37\x44\x3a\x49\x34\n")

    def test_a_reading_for_each_system_is_written_where_the_system_is_not_known(self):
        recover.write_retyped_list(["it's"], [("us", "us-intl")], None, "out.txt", "typed.txt")
        self.assertEqual(Path("typed.txt").read_text(encoding="utf-8"), "it\u015b\n")
        recover.write_retyped_list(["it's"], [("us", "us-intl")], "windows", "out.txt", "typed.txt")
        self.assertEqual(Path("typed.txt").read_text(encoding="utf-8"), "")

    def test_the_number_row_under_a_mix_up_is_the_digits_and_what_their_keys_type(self):
        self.assertEqual(recover.number_row_keys([("us", "de")], None), list("0123456789"))
        self.assertEqual(recover.number_row_keys([("us", "fr")], None),
                         list("0123456789") + sorted("&\u00e9\"'(-\u00e8_\u00e7\u00e0"))

    def test_the_symbol_keys_under_a_mix_up_are_the_symbols_and_what_their_keys_type(self):
        keys = recover.symbol_keys([("us", "gb")], None)
        self.assertEqual(keys[:32], list("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"))
        self.assertEqual(keys[32:], ["\u00a3", "\u00ac"])

    def test_a_set_of_keys_is_given_to_hashcat_as_the_bytes_multibit_stored(self):
        self.assertEqual(recover.keys_as_stored_hex(["1", "\u00e9", "\u0437", "7"]), "31e937")

    def test_a_key_stored_as_a_zero_byte_is_left_out_of_the_set(self):
        self.assertEqual(recover.keys_as_stored_hex(["a", "\u0100"]), "61")


class SafeExtractTests(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        d = tempfile.mkdtemp()
        os.chdir(d)
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)

    def _tar(self, add):
        import tarfile, io
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            add(t)
        buf.seek(0)
        return tarfile.open(fileobj=buf, mode="r")

    def test_extracts_a_regular_member_to_its_basename(self):
        import tarfile, io
        def add(t):
            data = b"the words\n"
            info = tarfile.TarInfo("rockyou.txt")
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        with self._tar(add) as t:
            recover._safe_extract(t, "rockyou.txt")
        self.assertEqual(Path("rockyou.txt").read_bytes(), b"the words\n")

    def test_refuses_a_symlink_member(self):
        import tarfile
        def add(t):
            info = tarfile.TarInfo("evil")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            t.addfile(info)
        with self._tar(add) as t:
            with self.assertRaises(ValueError):
                recover._safe_extract(t, "evil")


class ResolveToolTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, recover, "_WORKDIR_PATH", recover._WORKDIR_PATH)
        self.addCleanup(setattr, recover.shutil, "which", recover.shutil.which)

    def test_an_executable_in_the_working_folder_is_refused(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        recover._WORKDIR_PATH = d
        planted = d / "openssl"
        planted.write_text("#!/bin/sh\n")
        recover.shutil.which = lambda name: str(planted)
        self.assertIsNone(recover.resolve_tool("openssl"))

    def test_an_executable_elsewhere_is_returned(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        recover._WORKDIR_PATH = d / "work"
        (d / "work").mkdir()
        elsewhere = d / "bin" / "openssl"
        elsewhere.parent.mkdir()
        elsewhere.write_text("#!/bin/sh\n")
        recover.shutil.which = lambda name: str(elsewhere)
        self.assertEqual(recover.resolve_tool("openssl"), str(elsewhere))


class DownloadCapTests(unittest.TestCase):
    class _Resp:
        def __init__(self, body, final_url="https://x"):
            self._body = body
            self._final_url = final_url
        def read(self, n):
            chunk, self._body = self._body[:n], self._body[n:]
            return chunk
        def geturl(self):
            return self._final_url
        def __enter__(self): return self
        def __exit__(self, *a): return False

    class _Opener:
        def __init__(self, resp):
            self._resp = resp
        def open(self, url, timeout=None):
            return self._resp

    def setUp(self):
        self._cwd = os.getcwd()
        d = tempfile.mkdtemp()
        os.chdir(d)
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self.addCleanup(setattr, recover, "_https_only_opener",
                        recover._https_only_opener)

    def serve(self, body, final_url="https://x"):
        opener = self._Opener(self._Resp(body, final_url))
        recover._https_only_opener = lambda: opener

    def test_a_body_over_the_cap_is_refused_and_deleted(self):
        self.serve(b"x" * 50)
        with self.assertRaises(ValueError):
            recover.download_file("https://x", "out.bin", cap=10)
        self.assertFalse(Path("out.bin").exists())

    def test_a_body_within_the_cap_is_written(self):
        self.serve(b"small")
        recover.download_file("https://x", "out.bin", cap=1000)
        self.assertEqual(Path("out.bin").read_bytes(), b"small")

    def test_a_non_https_url_is_refused_before_any_connection(self):
        def boom():
            raise AssertionError("no opener may be built for a non-HTTPS URL")
        recover._https_only_opener = boom
        for bad in ("http://x", "ftp://x/rockyou.tgz", "file:///etc/passwd"):
            with self.assertRaises(ValueError):
                recover.download_file(bad, "out.bin")
            self.assertFalse(Path("out.bin").exists())

    def test_a_final_url_that_is_not_https_is_refused(self):
        self.serve(b"body", final_url="http://evil")
        with self.assertRaises(ValueError):
            recover.download_file("https://x", "out.bin")

    def test_the_pinned_rockyou_url_is_https(self):
        self.assertTrue(recover.ROCKYOU_URL.startswith("https://"))


class HttpsOnlyOpenerTests(unittest.TestCase):
    def redirect(self, target):
        handler = recover._HttpsOnlyRedirects()
        req = recover.urllib.request.Request("https://x/list.tgz")
        return handler.redirect_request(req, None, 302, "Found", {}, target)

    def test_a_redirect_to_plain_http_is_refused_before_it_is_requested(self):
        for bad in ("http://x/list.tgz", "ftp://x/list.tgz", "file:///etc/passwd"):
            with self.assertRaises(ValueError):
                self.redirect(bad)

    def test_a_redirect_that_stays_on_https_is_followed(self):
        self.assertEqual(self.redirect("https://y/list.tgz").full_url, "https://y/list.tgz")

    def test_the_opener_can_only_speak_https(self):
        opener = recover._https_only_opener()
        for scheme in ("http", "ftp", "file", "data"):
            self.assertNotIn(scheme, opener.handle_open, f"{scheme} can be opened")
        self.assertIn("https", opener.handle_open)

    def test_the_opener_ignores_proxy_environment_variables(self):
        old = os.environ.get("https_proxy")
        os.environ["https_proxy"] = "http://proxy.invalid:3128"
        self.addCleanup(lambda: os.environ.pop("https_proxy") if old is None
                        else os.environ.__setitem__("https_proxy", old))
        kinds = {type(h).__name__ for h in recover._https_only_opener().handlers}
        self.assertNotIn("ProxyHandler", kinds)


class UnsafeHashcatArgsTests(unittest.TestCase):
    def test_ordinary_attack_arguments_pass(self):
        for args in (["-a", "6", "frags.txt", "?d?d?d?d"],
                     ["-a", "0", "rockyou.txt", "-r", "rules/mutations.rule"],
                     ["-a", "3", "-1", "?l?d", "?1?1?1?1", "--increment"],
                     ["-O", "-w", "3", "-a", "0", "rockyou.txt", "--wordlist-autohex-disable"]):
            self.assertEqual(recover.unsafe_hashcat_args(args), [], args)

    def test_printing_a_found_password_raw_is_refused(self):
        # hashcat writes a password that is not plain text as $HEX[..], which is
        # how every byte of it gets here. Raw, it is read as text and mangled.
        args = ["-a", "0", "w.txt", "--outfile-autohex-disable"]
        self.assertEqual(recover.unsafe_hashcat_args(args), ["--outfile-autohex-disable"])

    def test_writing_the_cracked_password_to_a_file_is_refused(self):
        for args in (["-a", "0", "w.txt", "-o", "found.txt"],
                     ["-a", "0", "w.txt", "-ofound.txt"],
                     ["-a", "0", "w.txt", "-Oo", "found.txt"],
                     ["-a", "0", "w.txt", "--outfile", "found.txt"],
                     ["-a", "0", "w.txt", "--outfile=found.txt"],
                     ["-a", "0", "w.txt", "--outf=found.txt"],
                     ["-a", "0", "w.txt", "--loopback"],
                     ["-a", "0", "w.txt", "--debug-mode=4"],
                     ["-a", "0", "w.txt", "--debug-file", "dbg.txt"],
                     ["-a", "0", "w.txt", "--potfile-path", "my.pot"]):
            self.assertTrue(recover.unsafe_hashcat_args(args), args)

    def test_the_networked_brain_is_refused(self):
        for args in (["-a", "0", "w.txt", "-z"],
                     ["-a", "0", "w.txt", "-Oz"],
                     ["-a", "0", "w.txt", "--brain-client"],
                     ["-a", "0", "w.txt", "--brain-host", "203.0.113.9"],
                     ["-a", "0", "w.txt", "--brain-server"]):
            self.assertTrue(recover.unsafe_hashcat_args(args), args)

    def test_it_names_the_offending_arguments(self):
        self.assertEqual(
            recover.unsafe_hashcat_args(["-a", "0", "w.txt", "-o", "f.txt", "--brain-client"]),
            ["-o", "--brain-client"])

    def test_any_argument_less_short_flag_can_not_hide_the_outfile_or_the_brain(self):
        for args in (["-a", "3", "?d?d", "-io", "found.txt"],
                     ["-a", "3", "?d?d", "-Bo", "found.txt"],
                     ["-a", "3", "?d?d", "-Ho", "found.txt"],
                     ["-a", "3", "?d?d", "-SiOo", "found.txt"],
                     ["-a", "3", "?d?d", "-iz"]):
            self.assertTrue(recover.unsafe_hashcat_args(args), args)

    def test_changing_how_the_cracked_line_prints_is_refused(self):
        for args in (["-a", "3", "?d?d", "-p", ","],
                     ["-a", "3", "?d?d", "-p,"],
                     ["-a", "3", "?d?d", "-ip", ","],
                     ["-a", "3", "?d?d", "--separator", ","],
                     ["-a", "3", "?d?d", "--sep=,"],
                     ["-a", "3", "?d?d", "--outfile-format", "2"],
                     ["-a", "3", "?d?d", "--outfile-format=2"],
                     ["-a", "3", "?d?d", "--stdout"]):
            self.assertTrue(recover.unsafe_hashcat_args(args), args)

    def test_rewriting_hash_txt_is_refused(self):
        for args in (["-a", "3", "?d?d", "--remove"],
                     ["-a", "3", "?d?d", "--remove-timer", "5"]):
            self.assertTrue(recover.unsafe_hashcat_args(args), args)

    def test_an_attack_mode_the_tool_never_builds_is_refused(self):
        # hashcat 8's mode 8 loads the library its first word names
        for args in (["-a", "8", "./feed.so"], ["-a8", "./feed.so"], ["-Oa8", "./feed.so"],
                     ["--attack-mode=8", "./feed.so"], ["--attack-mode", "8", "./feed.so"],
                     ["-O", "-a", "4", "rules"], ["-a", "5", "w.txt"], ["-a", "9", "w.txt"],
                     ["-a", "3", "?d?d", "-a", "8"], ["-a", "03", "?d"], ["?d?d", "-a"]):
            self.assertTrue(recover.unsafe_hashcat_args(args), args)

    def test_the_attack_modes_the_tool_builds_pass_however_they_are_spelled(self):
        for args in (["-a", "0", "w.txt"], ["-a1", "a.txt", "b.txt"], ["--attack-mode=3", "?d?d"],
                     ["--attack-mode", "6", "w.txt", "?d"], ["-Oa7", "?d", "w.txt"], ["w.txt"]):
            self.assertEqual(recover.unsafe_hashcat_args(args), [], args)

    def test_switching_the_hash_mode_or_loading_a_bridge_is_refused(self):
        for args in (["-a", "3", "?d?d", "-m", "73000"],
                     ["-a", "3", "?d?d", "-m73000"],
                     ["-a", "3", "?d?d", "-Om", "73000"],
                     ["-a", "3", "?d?d", "--hash-type", "73000"],
                     ["-a", "3", "?d?d", "--hash-type=73000"],
                     ["-a", "3", "?d?d", "--bridge-parameter1", "plugin.py"]):
            self.assertTrue(recover.unsafe_hashcat_args(args), args)

    def test_look_alike_safe_options_still_pass(self):
        for args in (["-a", "0", "w.txt", "--restore-disable"],
                     ["-a", "0", "w.txt", "--status", "--status-timer", "5"],
                     ["-a", "0", "w.txt", "--hex-charset", "--skip", "10"],
                     ["-a", "0", "w.txt", "--skip=10", "--limit=20"],
                     ["-M", "-S", "-i", "-a", "3", "?d?d"]):
            self.assertEqual(recover.unsafe_hashcat_args(args), [], args)

    def test_a_value_glued_to_its_short_flag_is_not_read_as_more_flags(self):
        for args in (["-a3", "?d?d"],
                     ["-w3", "-a", "3", "?d?d"],
                     ["-a", "3", "-1?l?d", "?1?1"],
                     ["-a", "0", "w.txt", "-rout.rule"],
                     ["-Oa3", "?d?d"]):
            self.assertEqual(recover.unsafe_hashcat_args(args), [], args)

    def test_every_batch_this_tool_builds_itself_passes(self):
        batches = [
            ["-a", "6", "frags.txt", "?d?d?d?d"],
            ["-1", recover.WS_CHARSET_HEX, "--hex-charset", "--increment",
             "-a", "6", "frags.txt", "?1?1"],
            ["-a", "0", "rockyou.txt", "-r", recover.FRAG_RULE_FILE],
            ["-a", "0", "rockyou.txt", "-r", str(recover.RULES)],
            ["-a", "0", "rockyou.txt", "-r", recover.AFFIX_RULE_FILE],
            ["-a", "3", recover.MASK_FILE],
            ["-a", "0", recover.MULTIBIT_WORDLIST],
            ["-a", "1", "left.txt", "right.txt"],
        ]
        for shape in ([("word",), ("set", "L", 1, 2)],
                      [("set", "d", 2, 2), ("word",)],
                      [("lit", "ab"), ("set", "L", 3, 3)]):
            plans, reason = recover.compile_shape(shape, "frags.txt", 3)
            self.assertIsNone(reason)
            batches += [plan["args"] for plan in plans]
        for args in batches:
            self.assertEqual(recover.unsafe_hashcat_args(args), [], args)

    def test_output_formats_that_would_hide_the_crack_are_refused(self):
        for args in (["-a", "3", "?d?d", "--json"],
                     ["-a", "3", "?d?d", "--outfile-json"],
                     ["-a", "3", "?d?d", "--encrypt-with-pubkey", "public.pem"],
                     ["-a", "3", "?d?d", "--encrypt-with-pubkey=public.pem"],
                     ["-a", "3", "?d?d", "--color-cracked"],
                     ["-a", "3", "?d?d", "--machine-readable"]):
            self.assertTrue(recover.unsafe_hashcat_args(args), args)

    def test_an_option_this_tool_does_not_know_is_refused(self):
        for args in (["-a", "3", "?d?d", "--an-option-from-a-later-hashcat"],
                     ["-a", "3", "?d?d", "-Q"],
                     ["-a", "3", "?d?d", "-iQ"]):
            self.assertTrue(recover.unsafe_hashcat_args(args), args)

    def test_a_shortened_option_name_is_refused_even_for_a_safe_option(self):
        self.assertEqual(recover.unsafe_hashcat_args(["-a", "3", "?d?d", "--incr"]), ["--incr"])
        self.assertEqual(recover.unsafe_hashcat_args(["-a", "3", "?d?d", "--increment"]), [])

    def test_ending_the_options_early_is_refused(self):
        self.assertEqual(recover.unsafe_hashcat_args(["-a", "0", "w.txt", "--"]), ["--"])

    def test_moving_hashcats_own_files_is_refused(self):
        for args in (["-a", "0", "w.txt", "--session", "mine"],
                     ["-a", "0", "w.txt", "--restore-file-path", "/elsewhere/x.restore"],
                     ["-a", "0", "w.txt", "--restore"],
                     ["-a", "0", "w.txt", "--profile-dir", "/elsewhere"],
                     ["-a", "0", "w.txt", "--cache-path", "/elsewhere"],
                     ["-a", "0", "w.txt", "--induction-dir", "/elsewhere"],
                     ["-a", "0", "w.txt", "--outfile-check-dir", "/elsewhere"]):
            self.assertTrue(recover.unsafe_hashcat_args(args), args)

    def test_modes_that_do_not_search_are_refused(self):
        for args in (["--show"], ["--left"], ["--keyspace"], ["--speed-only"],
                     ["-b"], ["-I"], ["--identify"], ["--lookup", "word"]):
            self.assertTrue(recover.unsafe_hashcat_args(["-a", "3", "?d?d"] + args), args)


class BuildCmdSafetyFlagTests(unittest.TestCase):
    def test_every_batch_disables_the_potfile_and_the_logfile(self):
        recover._BACKEND_FLAGS = []
        self.addCleanup(setattr, recover, "_BACKEND_FLAGS", None)
        cmd = recover.build_cmd("hashcat", ["-a", "0", "w.txt"])
        self.assertIn("--potfile-disable", cmd)
        self.assertIn("--logfile-disable", cmd)


class SpeedProbeTests(unittest.TestCase):
    def test_the_probe_carries_the_same_write_nothing_flags_as_a_real_batch(self):
        seen = []

        class Done:
            stdout = "Speed.#01........:   718.6 kH/s (0.08ms)"

        recover._BACKEND_FLAGS = []
        self.addCleanup(setattr, recover, "_BACKEND_FLAGS", None)
        old = recover.subprocess.run
        recover.subprocess.run = lambda cmd, **kw: seen.append(list(cmd)) or Done()
        self.addCleanup(setattr, recover.subprocess, "run", old)
        self.assertEqual(recover.probe_speed("hashcat", ["-a", "3", "?d?d"]), 718600.0)
        for flag in ("--potfile-disable", "--logfile-disable", "--restore-disable"):
            self.assertIn(flag, seen[0])


class LooksLikeWifTests(unittest.TestCase):
    def test_a_wif_is_recognised(self):
        self.assertTrue(recover.looks_like_wif(
            "L4mXp2qR7sT9vWcZ3bN6dF8gH1jK5nQ4rS7tU2wX9yZ3aB6cD8eF 2020-01-15"))

    def test_random_bytes_are_not(self):
        self.assertFalse(recover.looks_like_wif("\ufffd\ufffd\x07q\x00plain nonsense"))

    def test_empty_is_not(self):
        self.assertFalse(recover.looks_like_wif(""))


class DecodePlainTests(unittest.TestCase):
    def test_a_plain_token_is_its_utf8_bytes(self):
        self.assertEqual(recover.decode_plain("hunter2"), b"hunter2")

    def test_hex_wrapped_output_is_decoded_to_raw_bytes(self):
        # hashcat wraps a plain with awkward bytes: 'hunter2 ' (trailing space)
        self.assertEqual(recover.decode_plain("$HEX[68756e7465723220]"), b"hunter2 ")

    def test_hex_wrapped_non_ascii_round_trips(self):
        self.assertEqual(recover.decode_plain("$HEX[636166e9]"), b"caf\xe9")

    def test_a_trailing_space_plain_is_preserved(self):
        self.assertEqual(recover.decode_plain("secret "), b"secret ")


class ConfirmedWifTests(unittest.TestCase):
    REAL_UNCOMPRESSED = "5HpjKrb7dH5kKQQzmbjB87Mxova7mek5bXUTWfndcX6tBoqUwzm"
    REAL_COMPRESSED = "KwFfpDsaF7yxCELuyrH9gP5XL7TAt5b9HPWC1xCQbmrxvhJgMQHb"

    def test_a_real_wif_checksum_passes(self):
        self.assertTrue(recover.wif_checksum_ok(self.REAL_UNCOMPRESSED))
        self.assertTrue(recover.wif_checksum_ok(self.REAL_COMPRESSED))

    def test_a_wif_shaped_string_with_a_bad_checksum_fails(self):
        # right shape, right alphabet, but not a real Base58Check key
        self.assertTrue(recover.looks_like_wif(
            "L4mXp2qR7sT9vWcZ3bN6dF8gH1jK5nQ4rS7tU2wX9yZ3aB6cD8eF"))
        self.assertFalse(recover.wif_checksum_ok(
            "L4mXp2qR7sT9vWcZ3bN6dF8gH1jK5nQ4rS7tU2wX9yZ3aB6cD8eF"))

    def test_one_flipped_character_breaks_the_checksum(self):
        broken = "6" + self.REAL_UNCOMPRESSED[1:]
        self.assertFalse(recover.wif_checksum_ok(broken))

    def test_confirmed_wif_finds_a_real_key_in_multiline_output(self):
        self.assertTrue(recover.confirmed_wif(
            f"{self.REAL_COMPRESSED} 2020-01-15\nsome label\n"))

    def test_confirmed_wif_rejects_shaped_but_invalid_output(self):
        self.assertFalse(recover.confirmed_wif(
            "L4mXp2qR7sT9vWcZ3bN6dF8gH1jK5nQ4rS7tU2wX9yZ3aB6cD8eF label"))

    def test_confirmed_wif_rejects_garbage(self):
        self.assertFalse(recover.confirmed_wif("\ufffd\x07q\x00nonsense"))

    SHAPED_BUT_INVALID = "L4mXp2qR7sT9vWcZ3bN6dF8gH1jK5nQ4rS7tU2wX9yZ3aB6cD8eF"

    def test_the_keys_of_an_export_come_back_in_file_order(self):
        export = (f"{self.REAL_COMPRESSED} 2014-03-01T10:00:00Z\n"
                  f"{self.REAL_UNCOMPRESSED} 2014-03-02T10:00:00Z\n")
        self.assertEqual(recover.wif_keys(export),
                         ([self.REAL_COMPRESSED, self.REAL_UNCOMPRESSED], 0))

    def test_a_line_that_is_not_a_valid_key_is_counted_and_never_returned(self):
        export = (f"{self.REAL_COMPRESSED} 2014-03-01T10:00:00Z\n"
                  f"{self.SHAPED_BUT_INVALID} 2014-03-02T10:00:00Z\n"
                  "something else entirely\n")
        self.assertEqual(recover.wif_keys(export), ([self.REAL_COMPRESSED], 2))

    def test_the_comment_header_multibit_writes_is_not_counted(self):
        export = ("# KEEP YOUR PRIVATE KEYS SAFE !\n"
                  "#\n"
                  "\n"
                  f"{self.REAL_COMPRESSED} 2014-03-01T10:00:00Z\n"
                  "# End of private keys\n")
        self.assertEqual(recover.wif_keys(export), ([self.REAL_COMPRESSED], 0))

    def test_no_text_holds_no_keys(self):
        self.assertEqual(recover.wif_keys(None), ([], 0))
        self.assertEqual(recover.wif_keys(""), ([], 0))


class SecureDeleteTests(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        self.d = tempfile.mkdtemp()
        os.chdir(self.d)
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def test_overwrites_and_removes_a_file(self):
        p = Path("secret.txt")
        p.write_text("my remembered chunk")
        self.assertTrue(recover.secure_delete(p))
        self.assertFalse(p.exists())

    def test_missing_file_is_tolerated(self):
        self.assertTrue(recover.secure_delete(Path("nope.txt")))

    def test_empty_file_is_removed(self):
        p = Path("empty")
        p.touch()
        self.assertTrue(recover.secure_delete(p))
        self.assertFalse(p.exists())

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_a_symlink_is_removed_and_its_target_left_untouched(self):
        target = Path("real-wordlist.txt")
        target.write_text("the person's own list")
        link = Path("linked.txt")
        link.symlink_to(target)
        self.assertTrue(recover.secure_delete(link))
        self.assertFalse(link.is_symlink())
        self.assertEqual(target.read_text(), "the person's own list")

    def test_a_file_with_one_long_name_is_overwritten_before_it_goes(self):
        """Windows gives a long name a short DOS name beside it. That is no
        second name to leave a file whole for."""
        p = Path("recover-prefs-with-a-long-name.json")
        p.write_text("my remembered chunk")
        overwritten = []
        self.addCleanup(setattr, recover, "_overwrite_with_random", recover._overwrite_with_random)
        recover._overwrite_with_random = lambda path, size: overwritten.append(size)
        self.assertTrue(recover.secure_delete(p))
        self.assertEqual(overwritten, [len("my remembered chunk")])

    def test_a_large_file_is_overwritten_in_bounded_pieces(self):
        p = Path("big.bin")
        p.write_bytes(b"x" * (3 * recover.SHRED_BLOCK + 17))
        asked = []
        real = os.urandom
        self.addCleanup(setattr, recover.os, "urandom", real)
        recover.os.urandom = lambda n: asked.append(n) or real(n)
        self.assertTrue(recover.secure_delete(p))
        self.assertEqual(sum(asked), 3 * recover.SHRED_BLOCK + 17)
        self.assertLessEqual(max(asked), recover.SHRED_BLOCK)


class WipeWorkdirTests(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        self.outer = tempfile.mkdtemp()
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, self.outer, ignore_errors=True)
        os.chdir(self.outer)

    def test_shreds_every_file_and_removes_the_tree(self):
        wd = Path("tmp")
        (wd / "sub").mkdir(parents=True)
        for name in ("frags.txt", "frags-bases.txt", "hash.txt",
                     "recover-prefs.json", "sub/chunk-masks.hcmask"):
            (wd / name).write_text("x")
        removed = recover.wipe_workdir(wd)
        self.assertEqual(removed, 5)
        self.assertFalse(wd.exists())

    def test_missing_dir_is_zero(self):
        self.assertEqual(recover.wipe_workdir(Path("gone")), 0)

    def test_idempotent_on_empty_dir(self):
        Path("tmp").mkdir()
        self.assertEqual(recover.wipe_workdir(Path("tmp")), 0)
        self.assertFalse(Path("tmp").exists())

    def test_guarded_dir_returns_minus_one_and_keeps_its_contents(self):
        # stand the temp dir in as the launch folder: handing that same folder to
        # wipe_workdir (the --reveal mix-up) must refuse and keep every file.
        orig = recover.LAUNCH_DIR
        self.addCleanup(setattr, recover, "LAUNCH_DIR", orig)
        recover.LAUNCH_DIR = Path(self.outer)
        keep = Path(self.outer) / "keepme.txt"
        keep.write_text("not a working file")
        self.assertEqual(recover.wipe_workdir(Path(self.outer)), -1)
        self.assertTrue(keep.exists())

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_a_file_symlinked_into_the_workdir_survives_the_wipe(self):
        outside = Path(self.outer) / "my-wordlist.txt"
        outside.write_text("keep me")
        wd = Path("tmp")
        wd.mkdir()
        (wd / "rockyou.txt").symlink_to(outside)
        (wd / "hash.txt").write_text("x")
        recover.wipe_workdir(wd)
        self.assertFalse(wd.exists())
        self.assertEqual(outside.read_text(), "keep me")

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_a_folder_symlinked_into_the_workdir_keeps_its_contents(self):
        outside = Path(self.outer) / "lists"
        outside.mkdir()
        (outside / "big.txt").write_text("keep me")
        wd = Path("tmp")
        wd.mkdir()
        (wd / "lists").symlink_to(outside, target_is_directory=True)
        recover.wipe_workdir(wd)
        self.assertFalse(wd.exists())
        self.assertEqual((outside / "big.txt").read_text(), "keep me")


class UnsafeWipeTargetTests(unittest.TestCase):
    def test_launch_tool_home_and_root_are_all_refused(self):
        root = Path(Path.home().anchor or "/")
        for p in (recover.LAUNCH_DIR, recover.HERE, Path.home(), root):
            self.assertTrue(recover.unsafe_wipe_target(Path(p)), p)

    def test_a_parent_of_the_tool_is_refused(self):
        self.assertTrue(recover.unsafe_wipe_target(recover.HERE.parent))

    def test_a_dedicated_working_subfolder_is_allowed(self):
        self.assertFalse(recover.unsafe_wipe_target(recover.LAUNCH_DIR / "tmp"))
        self.assertFalse(recover.unsafe_wipe_target(Path("/dev/shm/multibit-recover-1000")))


class RamWorkdirTests(unittest.TestCase):
    def test_ram_base_is_a_dir_or_none(self):
        base = recover.ram_workdir_base()
        self.assertTrue(base is None or base.is_dir())

    def test_enter_workdir_falls_back_to_disk_without_tmpfs(self):
        self._cwd = os.getcwd()
        d = tempfile.mkdtemp()
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        # restore the module globals enter_workdir mutates, so nothing leaks
        self.addCleanup(setattr, recover, "LAUNCH_DIR", recover.LAUNCH_DIR)
        self.addCleanup(setattr, recover, "_IN_WORKDIR", recover._IN_WORKDIR)
        self.addCleanup(setattr, recover, "_RAM_MODE", recover._RAM_MODE)
        recover.LAUNCH_DIR = Path(d)
        old = recover.ram_workdir_base
        recover.ram_workdir_base = lambda: None     # pretend no tmpfs
        self.addCleanup(setattr, recover, "ram_workdir_base", old)
        used = recover.enter_workdir(ram=True)
        self.assertEqual(used.resolve(), (Path(d) / "tmp").resolve())
        self.assertFalse(recover.in_ram_mode())


@unittest.skipIf(os.name == "nt", "POSIX permissions and ownership")
class PrivateWorkdirTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.shm = self.d / "shm"
        self.shm.mkdir()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.addCleanup(os.chdir, os.getcwd())
        self.addCleanup(os.umask, os.umask(0o022))
        for name in ("LAUNCH_DIR", "_IN_WORKDIR", "_RAM_MODE", "_WORKDIR_PATH",
                     "ram_workdir_base"):
            self.addCleanup(setattr, recover, name, getattr(recover, name))
        recover.LAUNCH_DIR = self.d
        recover.ram_workdir_base = lambda: self.shm

    def mode(self, path):
        return stat.S_IMODE(os.lstat(path).st_mode)

    def test_the_ram_folder_is_named_per_user_and_private(self):
        used = recover.enter_workdir(ram=True)
        self.assertEqual(used, self.shm / f"multibit-recover-{os.getuid()}")
        self.assertEqual(self.mode(used), 0o700)

    def test_an_existing_ram_folder_of_ours_is_tightened_and_reused(self):
        mine = recover.ram_workdir(self.shm)
        mine.mkdir(mode=0o755)
        recover.enter_workdir(ram=True)
        self.assertEqual(self.mode(mine), 0o700)

    def test_a_symlink_where_the_ram_folder_should_be_is_refused(self):
        elsewhere = self.d / "elsewhere"
        elsewhere.mkdir()
        recover.ram_workdir(self.shm).symlink_to(elsewhere, target_is_directory=True)
        with self.assertRaises(recover.UnsafeWorkdir):
            recover.enter_workdir(ram=True)
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_a_folder_owned_by_someone_else_is_refused(self):
        d = self.shm / "someones-dir"
        d.mkdir()
        owner = os.lstat(d).st_uid
        self.addCleanup(setattr, recover.os, "getuid", os.getuid)
        recover.os.getuid = lambda: owner + 1
        with self.assertRaises(recover.UnsafeWorkdir):
            recover._own_private_dir(d)

    def test_the_disk_folder_and_the_files_in_it_are_private(self):
        used = recover.enter_workdir()
        self.assertEqual(self.mode(used), 0o700)
        Path("hash.txt").write_text("x")
        self.assertEqual(self.mode("hash.txt"), 0o600)

    def test_a_working_folder_holding_a_symlink_is_refused_before_anything_is_written(self):
        victim = self.d / "victim.txt"
        victim.write_text("precious")
        planted = self.d / "tmp"
        planted.mkdir()
        (planted / "hash.txt").symlink_to(victim)
        with self.assertRaises(recover.UnsafeWorkdir):
            recover.enter_workdir()
        self.assertEqual(victim.read_text(), "precious")
        self.assertNotEqual(Path.cwd().resolve(), planted.resolve())

    def test_a_symlink_deeper_in_the_working_folder_is_refused_too(self):
        planted = self.d / "tmp" / ".recover-runs"
        planted.mkdir(parents=True)
        (planted / "x.restore").symlink_to(self.d / "victim.txt")
        with self.assertRaises(recover.UnsafeWorkdir):
            recover.enter_workdir()


class WhatCountsAsALinkTests(unittest.TestCase):
    """A link is told by what lstat reports of it, since os.path.islink is
    False for a Windows junction. Windows marks an entry that stands for
    another path with one bit of its reparse tag."""

    JUNCTION, ONEDRIVE_FOLDER = 0xA0000003, 0x9000001A

    def _lstat_reports(self, mode=stat.S_IFDIR | 0o700, **windows_fields):
        self.addCleanup(setattr, recover.os, "lstat", os.lstat)
        recover.os.lstat = lambda path: types.SimpleNamespace(st_mode=mode, **windows_fields)

    def _a_marked_folder(self, tag):
        self._lstat_reports(
            st_file_attributes=stat.FILE_ATTRIBUTE_DIRECTORY | stat.FILE_ATTRIBUTE_REPARSE_POINT,
            st_reparse_tag=tag)

    def test_a_junction_is_a_link(self):
        self._a_marked_folder(self.JUNCTION)
        self.assertTrue(recover._is_a_link("x"))

    def test_a_folder_a_sync_service_has_marked_is_not(self):
        self._a_marked_folder(self.ONEDRIVE_FOLDER)
        self.assertFalse(recover._is_a_link("x"))

    def test_a_plain_folder_is_not_on_windows(self):
        self._lstat_reports(st_file_attributes=stat.FILE_ATTRIBUTE_DIRECTORY, st_reparse_tag=0)
        self.assertFalse(recover._is_a_link("x"))

    def test_a_plain_folder_is_not_elsewhere(self):
        self._lstat_reports()
        self.assertFalse(recover._is_a_link("x"))

    def test_a_symlink_is(self):
        self._lstat_reports(mode=stat.S_IFLNK | 0o777)
        self.assertTrue(recover._is_a_link("x"))

    def test_a_name_with_nothing_under_it_is_not(self):
        self.assertFalse(recover._is_a_link(os.path.join(tempfile.gettempdir(), "no-such-entry")))


class AFolderThatIsALinkTests(unittest.TestCase):
    """Whatever counts as a link is never gone into. A real folder stands in
    for the junction here, so that this runs on every system."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.addCleanup(os.chdir, os.getcwd())
        for name in ("_is_a_link", "_HASHCAT_FILES_HERE"):
            self.addCleanup(setattr, recover, name, getattr(recover, name))
        self.work = self.d / "work"
        self.work.mkdir()
        (self.work / "hash.txt").write_text("x")

    def _stands_for_another_folder(self, folder):
        folder.mkdir()
        (folder / "keep.txt").write_text("keep me")
        recover._is_a_link = lambda path: Path(path).name == folder.name
        return folder / "keep.txt"

    def test_the_shredder_does_not_go_into_one(self):
        theirs = self._stands_for_another_folder(self.work / "lists")
        self.assertEqual(recover._shred_tree(self.work), 1)
        self.assertEqual(theirs.read_text(), "keep me")
        self.assertFalse((self.work / "hash.txt").exists())

    def test_the_shredder_does_not_empty_one_it_is_handed(self):
        theirs = self._stands_for_another_folder(self.d / "handed")
        recover._shred_tree(self.d / "handed")
        self.assertEqual(theirs.read_text(), "keep me")

    def test_a_working_folder_that_holds_one_is_refused(self):
        self._stands_for_another_folder(self.work / "lists")
        with self.assertRaises(recover.UnsafeWorkdir):
            recover._refuse_links_inside(self.work)

    def test_a_working_folder_that_is_one_is_refused(self):
        self._stands_for_another_folder(self.d / "tmp")
        with self.assertRaises(recover.UnsafeWorkdir):
            recover._own_private_dir(self.d / "tmp")

    def test_one_under_the_name_of_hashcats_cache_is_not_emptied(self):
        os.chdir(self.work)
        theirs = self._stands_for_another_folder(self.work / recover.HASHCAT_CACHE)
        with self.assertRaises(recover.UnsafeWorkdir):
            recover.keep_hashcat_files_here()
        self.assertEqual(theirs.read_text(), "keep me")

    def test_one_a_wipe_left_counts_once_whatever_it_leads_to(self):
        theirs = self._stands_for_another_folder(self.work / "lists")
        theirs.with_name("another.txt").write_text("keep me too")
        self.assertEqual(recover.left_behind(self.work), 2)
        self.assertEqual(recover.left_behind(self.work / "lists"), 1)


class AFileWithASecondNameTests(unittest.TestCase):
    """A file can be reached under a second name somewhere else (a hard
    link). Both names are the one file, so overwriting it under this name
    destroys it under the other: a word list linked into the working folder
    to save a copy, or the wallet file itself."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.addCleanup(os.chdir, os.getcwd())
        self.addCleanup(setattr, recover, "_HASHCAT_FILES_HERE", recover._HASHCAT_FILES_HERE)
        self.work = self.d / "work"
        self.work.mkdir()
        self.elsewhere = self.d / "kept-elsewhere.txt"
        self.elsewhere.write_text("the only copy")

    def _also_named(self, name):
        here = self.work / name
        here.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.link(self.elsewhere, here)
        except (OSError, NotImplementedError) as e:
            self.skipTest(f"this folder takes no hard links: {e}")
        return here

    def test_removing_it_here_leaves_it_whole_under_its_other_name(self):
        here = self._also_named("rockyou.txt")
        self.assertTrue(recover.secure_delete(here))
        self.assertFalse(here.exists())
        self.assertEqual(self.elsewhere.read_text(), "the only copy")

    def test_a_wipe_leaves_it_whole_under_its_other_name(self):
        self._also_named("wallet.key")
        (self.work / "hash.txt").write_text("x")
        self.assertEqual(recover._shred_tree(self.work), 2)
        self.assertFalse(self.work.exists())
        self.assertEqual(self.elsewhere.read_text(), "the only copy")

    def test_emptying_hashcats_folders_leaves_it_whole_under_its_other_name(self):
        os.chdir(self.work)
        self._also_named(os.path.join(recover.HASHCAT_CACHE, "kernels", "planted.kernel"))
        recover.keep_hashcat_files_here()
        self.assertEqual(os.listdir(recover.HASHCAT_CACHE), [])
        self.assertEqual(self.elsewhere.read_text(), "the only copy")

    def test_a_working_folder_that_holds_one_is_still_used(self):
        """A count of two names is too little to refuse a folder over:
        ntfs-3g, which Linux opens a Windows disk with, counts a file's short
        DOS name as one, so a file Windows wrote under a long name has two."""
        self._also_named("wallet.key")
        recover._refuse_links_inside(self.work)

    def test_a_wipe_can_be_told_how_many_files_it_will_only_remove(self):
        self._also_named("rockyou.txt")
        self._also_named(os.path.join("lists", "deeper", "more.txt"))
        (self.work / "hash.txt").write_text("x")
        self.assertEqual(recover.files_a_wipe_only_removes(self.work), 2)

    def test_no_file_is_only_removed_where_each_has_one_name(self):
        (self.work / "hash.txt").write_text("x")
        self.assertEqual(recover.files_a_wipe_only_removes(self.work), 0)

    def test_a_folder_a_wipe_refuses_is_not_searched_for_them(self):
        self.addCleanup(setattr, recover, "LAUNCH_DIR", recover.LAUNCH_DIR)
        recover.LAUNCH_DIR = self.work
        self._also_named("rockyou.txt")
        self.assertEqual(recover.files_a_wipe_only_removes(self.work), 0)


class WhatAWipeLeftTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def test_nothing_is_left_of_a_folder_that_is_gone(self):
        self.assertEqual(recover.left_behind(self.d / "gone"), 0)

    def test_an_empty_folder_holds_nothing(self):
        self.assertEqual(recover.left_behind(self.d), 0)

    def test_every_file_still_there_is_counted_however_deep(self):
        (self.d / "runs" / "deeper").mkdir(parents=True)
        (self.d / "runlog.txt").write_text("x")
        (self.d / "runs" / "deeper" / "a.restore").write_text("x")
        self.assertEqual(recover.left_behind(self.d), 2)

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                     "needs a folder this user cannot list")
    def test_a_folder_that_cannot_be_listed_counts_for_what_it_holds(self):
        closed = self.d / "closed"
        closed.mkdir()
        (closed / "kept.txt").write_text("x")
        closed.chmod(0)
        self.addCleanup(closed.chmod, 0o700)
        self.assertEqual(recover.left_behind(self.d), 1)

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                     "needs a folder this user cannot list")
    def test_a_wipe_leaves_a_folder_it_cannot_list_and_that_is_counted(self):
        work = self.d / "tmp"
        closed = work / "closed"
        closed.mkdir(parents=True)
        (closed / "kept.txt").write_text("x")
        (work / "hash.txt").write_text("x")
        closed.chmod(0)
        self.addCleanup(closed.chmod, 0o700)
        self.assertEqual(recover._shred_tree(work), 1)
        self.assertEqual(recover.left_behind(work), 1)


class AKeyFileInTheWorkingFolderTests(unittest.TestCase):
    """A wipe destroys whatever the working folder holds. A wallet's key file
    is no working file, and the one in there may be the only copy."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.work = self.d / "tmp"
        self.work.mkdir()
        (self.work / "hash.txt").write_text("$multibit$1*aa*bb\n")
        (self.work / "frags.txt").write_text("hunter\n")

    def _export(self, name):
        path = self.work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(base64.encodebytes(b"Salted__" + bytes(8) + bytes(range(96))))
        return path

    def test_a_folder_of_working_files_holds_none(self):
        self.assertEqual(recover.key_files_under(self.work), [])

    def test_an_export_is_one_and_reads_as_the_wallet_it_is(self):
        key = self._export("mywallet.key")
        self.assertIsNotNone(recover.extract_hash(key))
        self.assertEqual(recover.key_files_under(self.work), [key])

    def test_a_file_named_as_one_is_one_whatever_it_holds(self):
        unencrypted = self.work / "exported.key"
        unencrypted.write_text("# KEEP YOUR PRIVATE KEYS SAFE !\nKwDi 2013-01-01T00:00:00Z\n")
        self.assertEqual(recover.key_files_under(self.work), [unencrypted])

    def test_the_name_counts_in_any_capitals_and_with_more_after_it(self):
        named = [self.work / name for name in ("WALLET.KEY", "wallet.key.bak", "wallet.key~")]
        for path in named:
            path.write_text("x")
        self.assertEqual(recover.key_files_under(self.work), sorted(named))

    def test_an_export_under_another_name_is_one_by_what_it_holds(self):
        renamed = self._export("backup-2013.txt")
        self.assertEqual(recover.key_files_under(self.work), [renamed])

    def test_an_export_that_opens_with_a_byte_order_mark_is_still_one(self):
        marked = self._export("backup-2013.txt")
        marked.write_bytes(b"\xef\xbb\xbf" + marked.read_bytes())
        self.assertEqual(recover.key_files_under(self.work), [marked])

    def test_one_further_down_is_found(self):
        deep = self._export(os.path.join("from-usb", "key-backup", "mywallet.key"))
        self.assertEqual(recover.key_files_under(self.work), [deep])

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                     "needs a file this user cannot read")
    def test_a_file_that_cannot_be_read_is_one_only_by_its_name(self):
        for name in ("locked.txt", "locked.key"):
            path = self._export(name)
            path.chmod(0)
            self.addCleanup(path.chmod, 0o600)
        self.assertEqual(recover.key_files_under(self.work), [self.work / "locked.key"])

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_a_link_to_one_kept_elsewhere_is_not_one(self):
        elsewhere = self.d / "mywallet.key"
        elsewhere.write_text("x")
        (self.work / "mywallet.key").symlink_to(elsewhere)
        self.assertEqual(recover.key_files_under(self.work), [])

    def test_a_folder_a_wipe_refuses_is_not_searched(self):
        self._export("mywallet.key")
        self.addCleanup(setattr, recover, "LAUNCH_DIR", recover.LAUNCH_DIR)
        recover.LAUNCH_DIR = self.work
        self.assertEqual(recover.key_files_under(self.work), [])

    def test_a_wipe_told_to_keep_one_leaves_it_as_it_was(self):
        key = self._export("mywallet.key")
        as_it_was = key.read_bytes()
        self.assertEqual(recover.wipe_workdir(self.work, keep=[key]), 2)
        self.assertEqual(os.listdir(self.work), ["mywallet.key"])
        self.assertEqual(key.read_bytes(), as_it_was)

    def test_one_kept_further_down_keeps_only_the_folders_above_it(self):
        key = self._export(os.path.join("from-usb", "mywallet.key"))
        (self.work / "from-usb" / "notes.txt").write_text("x")
        (self.work / "runs").mkdir()
        (self.work / "runs" / "a.restore").write_text("x")
        self.assertEqual(recover.wipe_workdir(self.work, keep=[key]), 4)
        self.assertEqual(os.listdir(self.work), ["from-usb"])
        self.assertEqual(os.listdir(self.work / "from-usb"), ["mywallet.key"])

    def test_a_wipe_told_to_keep_nothing_destroys_it_with_the_rest(self):
        self._export("mywallet.key")
        self.assertEqual(recover.wipe_workdir(self.work), 3)
        self.assertFalse(self.work.exists())

    def test_one_that_was_kept_is_not_counted_as_left_behind(self):
        key = self._export("mywallet.key")
        recover.wipe_workdir(self.work, keep=[key])
        self.assertEqual(recover.left_behind(self.work), 1)
        self.assertEqual(recover.left_behind(self.work, kept=[key]), 0)

    def test_one_that_is_kept_is_not_counted_as_only_removed(self):
        elsewhere = self.d / "kept-elsewhere.key"
        elsewhere.write_text("the only copy")
        key = self.work / "mywallet.key"
        try:
            os.link(elsewhere, key)
        except (OSError, NotImplementedError) as e:
            self.skipTest(f"this folder takes no hard links: {e}")
        self.assertEqual(recover.files_a_wipe_only_removes(self.work), 1)
        self.assertEqual(recover.files_a_wipe_only_removes(self.work, keep=[key]), 0)


@unittest.skipUnless(os.name == "nt", "a directory junction is a Windows thing")
class JunctionTests(unittest.TestCase):
    """On Windows a folder can be a junction: a link to another folder that
    takes no privilege to make. os.path.islink takes one for a plain folder,
    and os.walk goes into it."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.addCleanup(os.chdir, os.getcwd())
        for name in ("LAUNCH_DIR", "_IN_WORKDIR", "_RAM_MODE", "_WORKDIR_PATH",
                     "_HASHCAT_FILES_HERE"):
            self.addCleanup(setattr, recover, name, getattr(recover, name))
        recover.LAUNCH_DIR = self.d
        self.theirs = self.d / "theirs"
        self.theirs.mkdir()
        (self.theirs / "keep.txt").write_text("keep me")

    def _junction_to_theirs(self, at):
        import _winapi
        _winapi.CreateJunction(str(self.theirs), str(at))

    def _theirs_is_as_it_was(self):
        self.assertEqual([entry.name for entry in self.theirs.iterdir()], ["keep.txt"])
        self.assertEqual((self.theirs / "keep.txt").read_text(), "keep me")

    def test_a_junction_reads_as_a_link_and_the_folder_it_leads_to_does_not(self):
        self._junction_to_theirs(self.d / "link")
        self.assertTrue(recover._is_a_link(self.d / "link"))
        self.assertFalse(recover._is_a_link(self.theirs))

    def test_a_wipe_removes_a_junction_and_leaves_the_folder_it_leads_to(self):
        work = self.d / "tmp"
        work.mkdir()
        (work / "hash.txt").write_text("x")
        self._junction_to_theirs(work / "lists")
        recover.wipe_workdir(work)
        self._theirs_is_as_it_was()
        self.assertFalse(work.exists())

    def test_a_working_folder_holding_a_junction_is_refused(self):
        planted = self.d / "tmp"
        planted.mkdir()
        self._junction_to_theirs(planted / "hashcat-cache")
        with self.assertRaises(recover.UnsafeWorkdir):
            recover.enter_workdir()
        self._theirs_is_as_it_was()

    def test_a_junction_where_the_working_folder_should_be_is_refused(self):
        self._junction_to_theirs(self.d / "tmp")
        with self.assertRaises(recover.UnsafeWorkdir):
            recover.enter_workdir()
        self._theirs_is_as_it_was()

    def test_a_junction_under_the_name_of_hashcats_cache_is_removed_and_not_emptied(self):
        work = self.d / "work"
        work.mkdir()
        os.chdir(work)
        self._junction_to_theirs(work / recover.HASHCAT_CACHE)
        recover.keep_hashcat_files_here()
        self._theirs_is_as_it_was()
        self.assertEqual(os.listdir(recover.HASHCAT_CACHE), [])


class FolderOpenToOthersTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_a_folder_only_its_owner_can_open_is_private(self):
        mine = self.d / "tmp"
        mine.mkdir(mode=0o700)
        self.assertIsNone(recover.folder_open_to_others(mine, windows=False))

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_a_folder_whose_mode_did_not_take_is_reported(self):
        # A FAT or exFAT stick shows every folder as open to all and ignores chmod.
        loose = self.d / "tmp"
        loose.mkdir()
        os.chmod(loose, 0o755)
        self.assertEqual(recover.folder_open_to_others(loose, windows=False),
                         recover.FOLDER_IGNORES_PERMISSIONS)

    def test_on_windows_a_folder_under_your_user_folder_is_private(self):
        home = self.d / "Users" / "ada"
        inside = home / "recovery" / "tmp"
        inside.mkdir(parents=True)
        self.assertIsNone(recover.folder_open_to_others(inside, windows=True, home=home))

    def test_on_windows_a_folder_elsewhere_takes_the_drives_permissions(self):
        home = self.d / "Users" / "ada"
        home.mkdir(parents=True)
        outside = self.d / "tools" / "tmp"
        outside.mkdir(parents=True)
        self.assertEqual(recover.folder_open_to_others(outside, windows=True, home=home),
                         recover.FOLDER_OUTSIDE_HOME)

    def test_on_windows_a_folder_merely_named_like_the_user_folder_is_outside_it(self):
        home = self.d / "Users" / "ada"
        home.mkdir(parents=True)
        lookalike = self.d / "Users" / "ada-shared" / "tmp"
        lookalike.mkdir(parents=True)
        self.assertIsNotNone(recover.folder_open_to_others(lookalike, windows=True, home=home))


class SyncedFolderTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)

    def service(self, *parts, mac=False):
        folder = self.home.joinpath(*parts)
        folder.mkdir(parents=True, exist_ok=True)
        return recover.sync_service_for(folder, home=self.home, mac=mac)

    def test_a_plain_folder_in_your_home_is_not_synced(self):
        self.assertIsNone(self.service("recovery", "tmp"))

    def test_the_big_services_are_known_by_their_folder_names(self):
        for parts, name in [
            (("Dropbox", "recovery", "tmp"), "Dropbox"),
            (("Dropbox (Personal)", "tmp"), "Dropbox"),
            (("OneDrive", "Desktop", "recovery", "tmp"), "OneDrive"),
            (("OneDrive - Example Ltd", "tmp"), "OneDrive"),
            (("Google Drive", "tmp"), "Google Drive"),
            (("Library", "CloudStorage", "GoogleDrive-someone@example.com", "My Drive", "tmp"),
             "Google Drive"),
            (("Library", "CloudStorage", "Dropbox", "tmp"), "Dropbox"),
            (("Library", "Mobile Documents", "com~apple~CloudDocs", "recovery", "tmp"),
             "iCloud Drive"),
            (("iCloudDrive", "recovery", "tmp"), "iCloud Drive"),
            (("Nextcloud", "tmp"), "Nextcloud"),
            (("pCloud Drive", "tmp"), "pCloud"),
            (("Box Sync", "tmp"), "Box"),
            (("Proton Drive", "tmp"), "Proton Drive"),
        ]:
            self.assertEqual(self.service(*parts), name, parts)

    def test_a_name_that_only_contains_a_service_name_is_left_alone(self):
        for parts in [("toolbox", "tmp"), ("megaphone", "tmp"), ("dropboxes-of-old", "tmp"),
                      ("my-onedrive-notes", "tmp")]:
            self.assertIsNone(self.service(*parts), parts)

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_icloud_syncing_the_desktop_is_seen_by_the_link_it_leaves(self):
        cloud = self.home / "Library" / "Mobile Documents" / "com~apple~CloudDocs"
        cloud.mkdir(parents=True)
        (self.home / "Desktop").mkdir()
        (cloud / "Desktop").symlink_to(self.home / "Desktop", target_is_directory=True)
        self.assertEqual(self.service("Desktop", "recovery", "tmp", mac=True),
                         "iCloud Drive (it syncs your Desktop)")

    def test_a_desktop_that_icloud_does_not_sync_is_left_alone(self):
        self.assertIsNone(self.service("Desktop", "recovery", "tmp", mac=True))
        self.assertIsNone(self.service("Documents", "recovery", "tmp", mac=True))

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_the_real_location_counts_not_the_path_it_was_reached_by(self):
        real = self.home / "Dropbox" / "recovery"
        real.mkdir(parents=True)
        (self.home / "shortcut").symlink_to(real, target_is_directory=True)
        self.assertEqual(recover.sync_service_for(self.home / "shortcut", home=self.home, mac=False),
                         "Dropbox")


class WsTrailingsTests(unittest.TestCase):
    def test_counts_and_membership(self):
        tails = recover.ws_trailings(2)
        self.assertEqual(len(tails), 4 + 16)            # 4 one-byte + 16 two-byte
        self.assertIn(b"\r\n", tails)                   # the Excel-paste CR+LF
        self.assertIn(b" ", tails)
        self.assertIn(b"\t", tails)

    def test_length_one_only(self):
        self.assertEqual(sorted(recover.ws_trailings(1)),
                         sorted([b" ", b"\t", b"\r", b"\n"]))


class ExportFaultsTests(unittest.TestCase):
    def setUp(self):
        from test_aes_cbc import encrypt_salted
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        self.path = os.path.join(folder, "wallet.key")
        blob = encrypt_salted((TEST_WIF + " 2014-01-01T00:00:00Z\n").encode(), b"hunter2")
        self.text = base64.encodebytes(blob)

    def _faults(self, saved):
        Path(self.path).write_bytes(saved)
        return recover.export_faults(self.path)

    def test_an_export_as_multibit_wrote_it_has_none(self):
        self.assertEqual(self._faults(self.text), (0, 0))

    def test_one_saved_again_by_an_editor_has_none(self):
        flat = self.text.decode("ascii")
        for saved in (b"\xef\xbb\xbf" + self.text, flat.encode("utf-16"),
                      flat.replace("\n", "\r\n").encode()):
            self.assertEqual(self._faults(saved), (0, 0), saved[:6])

    def test_every_length_multibit_could_write_has_none(self):
        from test_aes_cbc import encrypt_salted
        for length in range(1, 50):
            blob = encrypt_salted(b"x" * length, b"hunter2")
            self.assertEqual(self._faults(base64.b64encode(blob)), (0, 0), length)

    def test_one_cut_short_ends_partway_through_a_block(self):
        flat = b"".join(self.text.split())
        stray, left_over = self._faults(flat[:-9])
        self.assertEqual(stray, 0)
        self.assertGreater(left_over, 0)

    def test_characters_base64_never_holds_are_counted(self):
        flat = b"".join(self.text.split())
        stray, _left_over = self._faults(flat[:70] + b"*?" + flat[72:])
        self.assertEqual(stray, 2)

    def test_padding_anywhere_but_the_end_is_stray(self):
        flat = b"".join(self.text.split())
        stray, _left_over = self._faults(flat[:70] + b"=" + flat[71:])
        self.assertEqual(stray, 1)


class WhatSurvivesOfADamagedExportTests(unittest.TestCase):
    FIRST = TEST_WIF
    SECOND = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
    PASSWORD = "hunter2"

    def setUp(self):
        from test_aes_cbc import encrypt_salted
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        self.path = os.path.join(folder, "wallet.key")
        export = (f"# KEEP YOUR PRIVATE KEYS SAFE !\n{self.FIRST} 2014-01-01T00:00:00Z\n"
                  f"{self.SECOND} 2014-01-02T00:00:00Z\n")
        self.blob = encrypt_salted(export.encode(), self.PASSWORD.encode())

    def _saved(self, blob_or_text):
        text = (base64.b64encode(blob_or_text).decode()
                if isinstance(blob_or_text, bytes) else blob_or_text)
        Path(self.path).write_text(text)
        return self.path

    def test_a_ruined_ending_keeps_the_key_before_it(self):
        path = self._saved(self.blob[:-48] + bytes(48))
        self.assertEqual(recover.decrypt_best(path, self.PASSWORD), (None, None))
        text, used = recover.decrypt_what_survives(path, self.PASSWORD)
        self.assertEqual(recover.wif_keys(text)[0], [self.FIRST])
        self.assertEqual(used, self.PASSWORD.encode())

    def test_a_file_cut_short_keeps_the_key_before_the_cut(self):
        whole = base64.b64encode(self.blob).decode()
        path = self._saved(whole[:-80])
        self.assertEqual(recover.decrypt_best(path, self.PASSWORD), (None, None))
        text, _used = recover.decrypt_what_survives(path, self.PASSWORD)
        self.assertEqual(recover.wif_keys(text)[0], [self.FIRST])

    def test_a_ruined_last_block_that_held_no_key_loses_none(self):
        text, _used = recover.decrypt_what_survives(
            self._saved(self.blob[:-16] + bytes(16)), self.PASSWORD)
        self.assertEqual(recover.wif_keys(text)[0], [self.FIRST, self.SECOND])

    def test_a_wrong_password_saves_nothing(self):
        path = self._saved(self.blob[:-48] + bytes(48))
        self.assertEqual(recover.decrypt_what_survives(path, "hunter3"), (None, None))

    def test_a_trailing_space_in_the_password_is_still_tried(self):
        from test_aes_cbc import encrypt_salted
        blob = encrypt_salted((self.FIRST + "\n" + self.SECOND + "\n").encode(), b"hunter2 ")
        path = self._saved(blob[:-16] + bytes(16))
        text, used = recover.decrypt_what_survives(path, self.PASSWORD)
        self.assertEqual(recover.wif_keys(text)[0], [self.FIRST])
        self.assertEqual(used, b"hunter2 ")

    def test_an_intact_export_gives_every_key(self):
        text, _used = recover.decrypt_what_survives(self._saved(self.blob), self.PASSWORD)
        self.assertEqual(recover.wif_keys(text)[0], [self.FIRST, self.SECOND])


class DecryptStrippedRoundTripTests(unittest.TestCase):
    """A password MultiBit stored with its high bytes stripped round-trips only
    when the exact stripped bytes reach the decryptor. The test .key is built in
    pure Python (no openssl), the same Salted__ / EVP_BytesToKey / AES-CBC shape
    the real wallet used, so this runs everywhere."""
    WIF = "KwFfpDsaF7yxCELuyrH9gP5XL7TAt5b9HPWC1xCQbmrxvhJgMQHb\n"

    def setUp(self):
        self._cwd = os.getcwd()
        d = tempfile.mkdtemp()
        os.chdir(d)
        self.addCleanup(os.chdir, self._cwd)
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)

    def _make_key(self, pw_bytes, plaintext):
        from test_aes_cbc import encrypt_salted
        blob = encrypt_salted(plaintext, pw_bytes)
        Path("wallet.key").write_text(base64.b64encode(blob).decode())
        return "wallet.key"

    def test_stripped_bytes_decrypt_and_utf8_does_not(self):
        pw = "caf\u00e9\u20ac"
        raw = recover.multibit_truncate(pw)
        key = self._make_key(raw, self.WIF.encode())
        # the raw stripped bytes reveal the WIF
        self.assertIn("KwFfpDsaF7yx", recover.decrypt_to_wif(key, pw, pw_bytes=raw))
        # feeding the UTF-8 form instead does not
        self.assertFalse(recover.looks_like_wif(recover.decrypt_to_wif(key, pw)))

    def test_decrypt_best_finds_the_stripped_form(self):
        pw = "\u043f\u0430\u0440\u043e\u043b\u044c"   # 'пароль'
        raw = recover.multibit_truncate(pw)
        key = self._make_key(raw, self.WIF.encode())
        wif, used = recover.decrypt_best(key, pw)
        self.assertTrue(recover.looks_like_wif(wif))
        self.assertEqual(used, raw)

    def test_decrypt_best_leaves_an_ascii_password_on_the_normal_path(self):
        pw = "hunter2"
        key = self._make_key(pw.encode("utf-8"), self.WIF.encode())
        wif, used = recover.decrypt_best(key, pw)
        self.assertTrue(recover.looks_like_wif(wif))
        self.assertEqual(used, b"hunter2")

    def test_decrypt_best_recovers_a_trailing_crlf(self):
        # the wallet was made with "secret\r\n"; the person types/finds "secret"
        key = self._make_key(b"secret\r\n", self.WIF.encode())
        wif, used = recover.decrypt_best(key, "secret")
        self.assertTrue(recover.looks_like_wif(wif))
        self.assertEqual(used, b"secret\r\n")

    def test_decrypt_best_recovers_a_trailing_space(self):
        key = self._make_key(b"hunter2 ", self.WIF.encode())
        wif, used = recover.decrypt_best(key, "hunter2")
        self.assertTrue(recover.looks_like_wif(wif))
        self.assertEqual(used, b"hunter2 ")

    def test_decrypt_best_reveals_from_exact_found_bytes(self):
        # a password whose bytes are not valid UTF-8, as a hex-wrapped crack gives
        raw = b"caf\xe9 "                       # 'café ' MultiBit-stored, trailing space
        key = self._make_key(raw, self.WIF.encode())
        pw = raw.decode("utf-8", "surrogateescape")
        wif, used = recover.decrypt_best(key, pw)
        self.assertTrue(recover.confirmed_wif(wif))
        self.assertEqual(used, raw)

    def test_the_notation_an_unprintable_byte_is_shown_in_reads_back_as_that_byte(self):
        # The search machine showed the password as caf\xe9, so that is what
        # is on the paper and what gets typed on the clean machine.
        key = self._make_key(b"caf\xe9", self.WIF.encode())
        wif, used = recover.decrypt_best(key, "caf\\xe9")
        self.assertTrue(recover.confirmed_wif(wif))
        self.assertEqual(used, b"caf\xe9")

    def test_the_notation_reads_back_whichever_case_it_was_copied_in(self):
        key = self._make_key(b"pw\x07\xe9", self.WIF.encode())
        wif, used = recover.decrypt_best(key, "pw\\x07\\xE9")
        self.assertTrue(recover.confirmed_wif(wif))
        self.assertEqual(used, b"pw\x07\xe9")

    def test_a_password_that_really_holds_backslash_x_is_taken_as_typed(self):
        key = self._make_key(b"a\\x41b", self.WIF.encode())
        wif, used = recover.decrypt_best(key, "a\\x41b")
        self.assertTrue(recover.confirmed_wif(wif))
        self.assertEqual(used, b"a\\x41b")

    def test_the_notation_still_gets_a_trailing_space_tried(self):
        key = self._make_key(b"caf\xe9 ", self.WIF.encode())
        wif, used = recover.decrypt_best(key, "caf\\xe9")
        self.assertTrue(recover.confirmed_wif(wif))
        self.assertEqual(used, b"caf\xe9 ")

    def test_a_character_written_out_as_its_bytes_opens_what_multibit_kept_of_it(self):
        # The search shows a zero-width non-joiner as \xe2\x80\x8c, the bytes
        # of the character, and MultiBit kept one byte of that character.
        remembered = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"
        stored = recover.multibit_truncate(remembered)
        key = self._make_key(stored, self.WIF.encode())
        on_paper = "\u0645\u06cc\\xe2\\x80\\x8c\u062e\u0648\u0627\u0647\u0645"
        wif, used = recover.decrypt_best(key, on_paper)
        self.assertTrue(recover.confirmed_wif(wif))
        self.assertEqual(used, stored)

    def test_a_space_written_out_after_non_latin_text_opens_what_multibit_kept(self):
        stored = recover.multibit_truncate("\u043f\u0430\u0440\u043e\u043b\u044c") + b" "
        key = self._make_key(stored, self.WIF.encode())
        wif, used = recover.decrypt_best(key, "\u043f\u0430\u0440\u043e\u043b\u044c\\x20")
        self.assertTrue(recover.confirmed_wif(wif))
        self.assertEqual(used, stored)

    def test_bytes_from_shown_leaves_ordinary_text_alone(self):
        self.assertEqual(recover.bytes_from_shown("hunter2"), b"hunter2")
        self.assertEqual(recover.bytes_from_shown("back\\slash"), b"back\\slash")
        self.assertEqual(recover.bytes_from_shown("not\\xZZhex"), b"not\\xZZhex")
        self.assertEqual(recover.bytes_from_shown("caf\u00e9"), "caf\u00e9".encode("utf-8"))

    def test_what_a_typed_password_may_stand_for_starts_with_it_as_typed(self):
        self.assertEqual(recover.password_bytes_to_try("hunter2")[0], b"hunter2")

    def test_a_typed_password_may_stand_for_itself_with_a_stray_ending(self):
        self.assertIn(b"hunter2 ", recover.password_bytes_to_try("hunter2"))
        self.assertIn(b"hunter2\r\n", recover.password_bytes_to_try("hunter2"))

    def test_a_typed_password_may_stand_for_the_bytes_it_writes_out(self):
        self.assertIn(b" hunter2", recover.password_bytes_to_try("\\x20hunter2"))
        self.assertIn(b"caf\xe9", recover.password_bytes_to_try("caf\\xe9"))

    def test_a_typed_password_may_stand_for_what_multibit_kept_of_it(self):
        self.assertIn(recover.multibit_truncate("caf\u00e9"),
                      recover.password_bytes_to_try("caf\u00e9"))

    def test_a_typed_password_does_not_stand_for_another_one(self):
        self.assertNotIn(b"hunter3", recover.password_bytes_to_try("hunter2"))
        self.assertNotIn(b"Hunter2", recover.password_bytes_to_try("hunter2"))

    def test_no_byte_string_is_listed_twice(self):
        tried = recover.password_bytes_to_try("caf\\xe9")
        self.assertEqual(len(tried), len(set(tried)))

    def test_raw_bytes_carried_through_text_are_tried_as_they_are(self):
        found = b"caf\xe9".decode("utf-8", "surrogateescape")
        self.assertEqual(recover.password_bytes_to_try(found)[0], b"caf\xe9")

    def test_a_found_password_in_raw_bytes_that_opens_nothing_yields_no_key(self):
        key = self._make_key(b"the-real-one", self.WIF.encode())
        found = b"caf\xe9".decode("utf-8", "surrogateescape")
        self.assertEqual(recover.decrypt_best(key, found), (None, None))

    def test_a_wrong_password_yields_no_key_not_garbage(self):
        key = self._make_key(b"the-real-one", self.WIF.encode())
        wif, used = recover.decrypt_best(key, "a-wrong-guess")
        self.assertIsNone(wif)
        self.assertIsNone(used)


class CoreDumpLimitTests(unittest.TestCase):
    def _with_limits(self, fake):
        old = recover.resource
        recover.resource = fake
        self.addCleanup(setattr, recover, "resource", old)

    def test_the_limit_on_crash_images_is_set_to_nothing(self):
        asked = []

        class Limits:
            RLIMIT_CORE = "core"
            setrlimit = staticmethod(lambda which, limits: asked.append((which, limits)))

        self._with_limits(Limits)
        self.assertTrue(recover.forbid_core_dumps())
        self.assertEqual(asked, [("core", (0, 0))])

    def test_a_system_without_resource_limits_is_left_alone(self):
        self._with_limits(None)            # Windows: the module does not exist
        self.assertFalse(recover.forbid_core_dumps())

    def test_a_refused_limit_does_not_stop_the_tool(self):
        class Limits:
            RLIMIT_CORE = "core"

            @staticmethod
            def setrlimit(which, limits):
                raise ValueError("not allowed to raise or set that limit")

        self._with_limits(Limits)
        self.assertFalse(recover.forbid_core_dumps())

    @unittest.skipIf(recover.resource is None, "no resource limits on this system")
    def test_the_limit_reaches_a_program_the_tool_starts(self):
        # hashcat is where a crash is likeliest, and it gets the limit only by
        # inheriting it. The check runs in a child so this process keeps its own.
        probe = ("import resource, subprocess, sys, recover_core;"
                 "recover_core.forbid_core_dumps();"
                 "print(subprocess.run([sys.executable, '-c',"
                 " 'import resource; print(resource.getrlimit(resource.RLIMIT_CORE))'],"
                 " capture_output=True, text=True).stdout.strip())")
        out = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True,
                             cwd=str(Path(recover.__file__).resolve().parent))
        self.assertEqual(out.stdout.strip(), "(0, 0)", out.stderr)


if __name__ == "__main__":
    unittest.main()


class KeyboardsOfThisComputerTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder)

    def test_the_layouts_a_mac_has_enabled_are_read_from_its_settings(self):
        import plistlib
        path = Path(self.folder) / "com.apple.HIToolbox.plist"
        path.write_bytes(plistlib.dumps({"AppleEnabledInputSources": [
            {"InputSourceKind": "Keyboard Layout", "KeyboardLayout Name": "Portuguese"},
            {"InputSourceKind": "Input Mode", "Input Mode": "com.apple.inputmethod.Japanese"},
            {"InputSourceKind": "Keyboard Layout", "KeyboardLayout Name": "ABC"}]}))
        self.assertEqual(recover.mac_keyboard_names(path), ["Portuguese", "ABC"])

    def test_mac_settings_that_are_missing_or_not_settings_give_none(self):
        path = Path(self.folder) / "com.apple.HIToolbox.plist"
        self.assertEqual(recover.mac_keyboard_names(path), [])
        for held in (b"not a plist", b"<plist><string>x</string></plist>"):
            path.write_bytes(held)
            self.assertEqual(recover.mac_keyboard_names(path), [])

    def test_the_layouts_linux_is_set_to_are_read_from_its_keyboard_file(self):
        path = Path(self.folder) / "keyboard"
        path.write_text('# KEYBOARD CONFIGURATION FILE\nXKBMODEL="pc105"\n'
                        'XKBLAYOUT="us,de"\nXKBVARIANT=",nodeadkeys"\n')
        self.assertEqual(recover.xkb_settings(path), ("us,de", ",nodeadkeys"))

    def test_a_keyboard_file_that_is_missing_gives_none(self):
        self.assertEqual(recover.xkb_settings(Path(self.folder) / "keyboard"), ("", ""))

    def test_the_keyboards_of_this_computer_are_layouts_the_tool_knows(self):
        found = recover.keyboards_of_this_computer()
        self.assertIsInstance(found, list)
        self.assertTrue(all(recover.keyboard_layouts.is_layout(ident) for ident in found))

    @unittest.skipUnless(sys.platform == "win32", "only Windows has a registry")
    def test_the_layouts_windows_has_loaded_are_read_from_its_registry(self):
        ids = recover.windows_keyboard_ids()
        self.assertTrue(ids)
        for number in ids:
            self.assertRegex(number, r"\A[0-9A-Fa-f]{8}\Z")
        self.assertTrue(recover.keyboard_layouts.layouts_for_windows_ids(ids))

    def test_a_system_whose_settings_cannot_be_read_gives_none(self):
        def broken(*args):
            raise OSError("no such settings")
        for name in ("mac_keyboard_names", "xkb_settings", "windows_keyboard_ids"):
            old = getattr(recover, name)
            self.addCleanup(setattr, recover, name, old)
            setattr(recover, name, broken)
        self.assertEqual(recover.keyboards_of_this_computer(), [])


class FilesTheToolDidNotWriteTests(unittest.TestCase):
    """A wipe destroys whatever the working folder holds. A file put there by
    its owner may be a wallet under a name no key file has, so a wipe has to
    know which files are its own."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.work = self.d / "tmp"
        self.work.mkdir()

    def _put(self, name, text="x"):
        path = self.work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def test_every_file_the_tool_writes_is_its_own(self):
        for name in ("hash.txt", "runlog.txt", "frags.txt", "rockyou.txt",
                     recover.DETAIL_LOG, recover.PREFS_FILE, recover.FRAG_RULE_FILE,
                     recover.FRAG_BASES_FILE, recover.FRAG_ENDINGS_FILE, recover.MASK_FILE,
                     recover.TYPED_MASK_FILE, recover.MULTIBIT_WORDLIST,
                     recover.LAYOUT_CHUNKS, recover.LAYOUT_CHUNKS_TYPED, recover.LAYOUT_WORDS,
                     recover.AFFIX_RULE_FILE, recover.WORKSHOP_RULE_FILE, recover.DELTA_FILE,
                     "frags-stored.txt", "shape-baked.txt", "shape-baked-stored.txt",
                     "rockyou.txt.tar.gz", "my-attacks.sh", "my-attacks.bat",
                     os.path.join(recover.RUNS_DIR, "mbr0123.restore"),
                     os.path.join("hashcat-cache", "kernels", "m22500.kernel"),
                     os.path.join("hashcat-profile", "sessions", "mbr0123.pid")):
            self._put(name)
        self.assertEqual(recover.files_the_tool_did_not_write(self.work), [])

    def test_a_wallet_file_under_a_name_no_key_file_has_is_not_its_own(self):
        wallet = self._put("multibit.wallet")
        self.assertEqual(recover.files_the_tool_did_not_write(self.work), [wallet])

    def test_an_export_with_no_password_under_another_name_is_not_its_own(self):
        export = self._put("keys.txt", "# KEEP YOUR PRIVATE KEYS SAFE !\n"
                           "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn 2013-01-01T00:00:00Z\n")
        self.assertEqual(recover.files_the_tool_did_not_write(self.work), [export])

    def test_one_of_its_names_inside_a_folder_of_the_owners_is_not_its_own(self):
        copy = self._put(os.path.join("my-backup", "hash.txt"))
        self.assertEqual(recover.files_the_tool_did_not_write(self.work), [copy])

    def test_a_key_file_is_left_to_the_question_about_key_files(self):
        self._put("mywallet.key")
        self.assertEqual(recover.files_the_tool_did_not_write(self.work), [])

    def test_what_a_file_manager_leaves_behind_is_not_asked_about(self):
        for name in (".DS_Store", "Thumbs.db", "desktop.ini"):
            self._put(name)
        self.assertEqual(recover.files_the_tool_did_not_write(self.work), [])

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_a_link_is_left_out_since_a_wipe_only_removes_the_link(self):
        elsewhere = self.d / "multibit.wallet"
        elsewhere.write_text("x")
        (self.work / "multibit.wallet").symlink_to(elsewhere)
        self.assertEqual(recover.files_the_tool_did_not_write(self.work), [])

    def test_a_folder_a_wipe_refuses_is_not_searched(self):
        self._put("multibit.wallet")
        self.addCleanup(setattr, recover, "LAUNCH_DIR", recover.LAUNCH_DIR)
        recover.LAUNCH_DIR = self.work
        self.assertEqual(recover.files_the_tool_did_not_write(self.work), [])
