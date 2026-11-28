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
