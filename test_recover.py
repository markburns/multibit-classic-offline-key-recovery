"""Tests for the pure helpers in recover.py. Run: python3 -m unittest -v"""

import base64
import os
import tempfile
import unittest

import recover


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

    def test_progress_line_reports_percent_speed_and_eta(self):
        obj = {"progress": [50, 100], "devices": [{"speed": 10}, {"speed": 10}]}
        line = recover._progress_line(obj)
        self.assertIn("50.0%", line)
        self.assertIn("20H/s", line)        # speeds summed across devices
        self.assertIn("~2s left", line)     # 50 left / 20 per second

    def test_progress_line_survives_zero_total(self):
        self.assertIn("0.0%", recover._progress_line({"progress": [0, 0]}))


class MaskKeyspaceTests(unittest.TestCase):
    def test_digit_and_mixed_masks(self):
        self.assertEqual(recover.mask_keyspace("?d?d?d?d"), 10000)
        self.assertEqual(recover.mask_keyspace("?s?s"), 33 * 33)
        self.assertEqual(recover.mask_keyspace("?a?a?a"), 95 ** 3)

    def test_literal_characters_are_fixed(self):
        self.assertEqual(recover.mask_keyspace("ab?d"), 10)
        self.assertEqual(recover.mask_keyspace("abc"), 1)


class SpeedParseTests(unittest.TestCase):
    def test_parses_units(self):
        self.assertEqual(recover._parse_hs("Speed.#01...: 396.5 MH/s (84ms)"), 396_500_000)
        self.assertEqual(recover._parse_hs("Speed.#01...: 2.0 GH/s"), 2_000_000_000)
        self.assertEqual(recover._parse_hs("no speed here"), 0.0)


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


if __name__ == "__main__":
    unittest.main()
