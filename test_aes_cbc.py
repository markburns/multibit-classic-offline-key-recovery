"""Tests for the pure-Python AES-CBC used by the reveal step. These pin it to
the published standard (FIPS-197 known-answer vectors) and, where openssl is
available, cross-check a full Salted__ decrypt against the real binary so the
in-repo crypto is proven equivalent to what the tool used to shell out to."""

import base64
import os
import shutil
import subprocess
import unittest

import aes_cbc


class SboxTests(unittest.TestCase):
    def test_sbox_matches_known_values(self):
        # FIPS-197 Figure 7: S-box[0x00]=0x63, S-box[0x53]=0xED, S-box[0xFF]=0x16
        self.assertEqual(aes_cbc._SBOX[0x00], 0x63)
        self.assertEqual(aes_cbc._SBOX[0x53], 0xED)
        self.assertEqual(aes_cbc._SBOX[0xFF], 0x16)

    def test_inverse_sbox_round_trips(self):
        for x in range(256):
            self.assertEqual(aes_cbc._INV_SBOX[aes_cbc._SBOX[x]], x)


class AesBlockTests(unittest.TestCase):
    def test_fips197_aes256_block_decrypt(self):
        # FIPS-197 Appendix C.3: the AES-256 example.
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f"
                            "101112131415161718191a1b1c1d1e1f")
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        ciphertext = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        round_keys, nr = aes_cbc._key_expansion(key)
        self.assertEqual(nr, 14)
        self.assertEqual(aes_cbc._decrypt_block(ciphertext, round_keys, nr), plaintext)

    def test_fips197_aes128_block_decrypt(self):
        # FIPS-197 Appendix C.1: the AES-128 example.
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        ciphertext = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        round_keys, nr = aes_cbc._key_expansion(key)
        self.assertEqual(nr, 10)
        self.assertEqual(aes_cbc._decrypt_block(ciphertext, round_keys, nr), plaintext)


class CbcTests(unittest.TestCase):
    def test_nist_cbc_aes256_vector(self):
        # NIST SP 800-38A F.2.6 (CBC-AES256.Decrypt), first two blocks.
        key = bytes.fromhex("603deb1015ca71be2b73aef0857d7781"
                            "1f352c073b6108d72d9810a30914dff4")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        ciphertext = bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"
                                   "9cfc4e967edb808d679f777bc6702c7d")
        expected = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"
                                 "ae2d8a571e03ac9c9eb76fac45af8e51")
        self.assertEqual(aes_cbc.aes_cbc_decrypt(ciphertext, key, iv), expected)

    def test_rejects_a_bad_length(self):
        with self.assertRaises(ValueError):
            aes_cbc.aes_cbc_decrypt(b"short", b"k" * 32, b"i" * 16)


class EvpBytesToKeyTests(unittest.TestCase):
    def test_matches_openssl_default_md5_derivation(self):
        # Hand-computed reference for MD5, count=1: key||iv = MD5(pw|salt) ||
        # MD5(prev|pw|salt) || MD5(prev|pw|salt), sliced.
        import hashlib
        pw, salt = b"secret", bytes(range(8))
        d0 = hashlib.md5(pw + salt).digest()
        d1 = hashlib.md5(d0 + pw + salt).digest()
        d2 = hashlib.md5(d1 + pw + salt).digest()
        want = (d0 + d1 + d2)
        key, iv = aes_cbc.evp_bytes_to_key(pw, salt, 32, 16)
        self.assertEqual(key, want[:32])
        self.assertEqual(iv, want[32:48])


class SaltedPaddingTests(unittest.TestCase):
    def test_wrong_password_fails_the_padding(self):
        # a blob decrypted with the wrong key almost never ends in valid PKCS#7
        key, iv = aes_cbc.evp_bytes_to_key(b"right", bytes(range(8)))
        padded = b"hello" + bytes([11]) * 11
        blob = b"Salted__" + bytes(range(8)) + _aes_cbc_encrypt(padded, key, iv)
        self.assertIsNone(aes_cbc.decrypt_salted(blob, b"wrong-password-entirely"))

    def test_not_a_salted_blob_is_none(self):
        self.assertIsNone(aes_cbc.decrypt_salted(b"NOTSALT" + bytes(16), b"pw"))

    def test_encrypt_salted_round_trips(self):
        for pt, pw in [(b"a wallet key\n", b"hunter2"),
                       (b"trailing space key\n", b"hunter2 "),
                       (b"sixteen bytes!!!", b"edge"),
                       (b"non latin low bytes\n", b"caf\xe9")]:
            # A fixed salt: under a random one the wrong-password decrypt
            # below ends in valid padding about once in 256 runs.
            blob = encrypt_salted(pt, pw, salt=bytes(range(8)))
            self.assertEqual(aes_cbc.decrypt_salted(blob, pw), pt)
            self.assertIsNone(aes_cbc.decrypt_salted(blob, b"wrong-" + pw))


class WholeBlocksOfADamagedBlobTests(unittest.TestCase):
    PASSWORD = b"hunter2"
    PLAINTEXT = b"first sixteen...second sixteen..third and a bit"

    def setUp(self):
        self.blob = encrypt_salted(self.PLAINTEXT, self.PASSWORD, salt=bytes(range(8)))

    def test_an_intact_blob_decrypts_as_it_always_did(self):
        self.assertEqual(aes_cbc.decrypt_salted_blocks(self.blob, self.PASSWORD),
                         aes_cbc.decrypt_salted(self.blob, self.PASSWORD))

    def test_a_ruined_last_block_leaves_the_blocks_before_it(self):
        ruined = self.blob[:-16] + bytes(16)
        self.assertIsNone(aes_cbc.decrypt_salted(ruined, self.PASSWORD))
        whole = aes_cbc.decrypt_salted_blocks(ruined, self.PASSWORD)
        self.assertEqual(len(whole), 48)
        self.assertEqual(whole[:32], self.PLAINTEXT[:32])

    def test_a_blob_cut_short_gives_the_blocks_that_are_whole(self):
        cut = self.blob[:-5]
        self.assertIsNone(aes_cbc.decrypt_salted(cut, self.PASSWORD))
        self.assertEqual(aes_cbc.decrypt_salted_blocks(cut, self.PASSWORD),
                         self.PLAINTEXT[:32])

    def test_a_ruined_block_in_the_middle_costs_that_block_and_the_next(self):
        four_blocks = b"A" * 16 + b"B" * 16 + b"C" * 16 + b"D" * 16
        blob = encrypt_salted(four_blocks, self.PASSWORD, salt=bytes(range(8)))
        ruined = blob[:32] + bytes(16) + blob[48:]
        whole = aes_cbc.decrypt_salted_blocks(ruined, self.PASSWORD)
        self.assertEqual(whole[:16], b"A" * 16)
        self.assertNotEqual(whole[16:48], b"B" * 16 + b"C" * 16)
        self.assertEqual(whole[48:], b"D" * 16)

    def test_less_than_one_block_is_none(self):
        self.assertIsNone(aes_cbc.decrypt_salted_blocks(self.blob[:20], self.PASSWORD))

    def test_not_a_salted_blob_is_none(self):
        self.assertIsNone(aes_cbc.decrypt_salted_blocks(b"NOTSALT_" + bytes(40), self.PASSWORD))


@unittest.skipIf(os.name == "nt", "feeding openssl exact bytes needs a POSIX bytes env")
@unittest.skipUnless(shutil.which("openssl"), "needs openssl for the cross-check")
class OpensslEquivalenceTests(unittest.TestCase):
    """Prove decrypt_salted reproduces `openssl enc -d -aes-256-cbc -md md5`.
    POSIX only: passing a password's exact bytes to openssl relies on a bytes
    env dict, which Windows' CreateProcess rejects. The FIPS-197 and NIST
    vectors above cover correctness on every platform; this is the extra
    cross-check where openssl is available."""

    def _encrypt_with_openssl(self, plaintext, password_bytes):
        env = {k.encode(): v.encode() for k, v in os.environ.items()
               if k.isascii() and v.isascii()}
        env[b"MB_PASS"] = password_bytes
        enc = subprocess.run(
            [b"openssl", b"enc", b"-e", b"-aes-256-cbc", b"-md", b"md5",
             b"-pass", b"env:MB_PASS"],
            input=plaintext, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return enc.stdout

    def _check(self, plaintext, password_bytes):
        blob = self._encrypt_with_openssl(plaintext, password_bytes)
        self.assertEqual(aes_cbc.decrypt_salted(blob, password_bytes), plaintext)

    def test_ascii_password(self):
        self._check(b"a wallet secret here\n", b"hunter2")

    def test_trailing_space_password(self):
        self._check(b"L4mXp2qR private key text\n", b"hunter2 ")

    def test_non_latin_stripped_password(self):
        # the MultiBit-stored low-byte form of a non-Latin password
        self._check(b"private key\n", b"caf\xe9")

    def test_exact_block_multiple_plaintext(self):
        self._check(b"sixteen bytes!!!", b"edge-case")


def _aes_cbc_encrypt(plaintext, key, iv):
    """A tiny CBC encrypt, for tests only (the library itself never encrypts).
    Builds a blob the decryptor can read back, without needing openssl."""
    round_keys, nr = aes_cbc._key_expansion(key)

    def enc_block(block):
        from aes_cbc import _SBOX, _add_round_key, _gmul

        def sub(s):
            return [_SBOX[b] for b in s]

        def shift(s):
            out = [0] * 16
            for r in range(4):
                for c in range(4):
                    out[c * 4 + r] = s[((c + r) % 4) * 4 + r]
            return out

        def mix(s):
            out = [0] * 16
            for c in range(4):
                col = s[c * 4:c * 4 + 4]
                out[c * 4 + 0] = _gmul(col[0], 2) ^ _gmul(col[1], 3) ^ col[2] ^ col[3]
                out[c * 4 + 1] = col[0] ^ _gmul(col[1], 2) ^ _gmul(col[2], 3) ^ col[3]
                out[c * 4 + 2] = col[0] ^ col[1] ^ _gmul(col[2], 2) ^ _gmul(col[3], 3)
                out[c * 4 + 3] = _gmul(col[0], 3) ^ col[1] ^ col[2] ^ _gmul(col[3], 2)
            return out

        state = _add_round_key(list(block), round_keys[0])
        for r in range(1, nr):
            state = _add_round_key(mix(shift(sub(state))), round_keys[r])
        state = _add_round_key(shift(sub(state)), round_keys[nr])
        return bytes(state)

    out = bytearray()
    prev = iv
    for i in range(0, len(plaintext), 16):
        block = bytes(a ^ b for a, b in zip(plaintext[i:i + 16], prev))
        enc = enc_block(block)
        out.extend(enc)
        prev = enc
    return bytes(out)


def encrypt_salted(plaintext, password, salt=None):
    """Build an OpenSSL `Salted__` blob that aes_cbc.decrypt_salted reads back,
    in pure Python so tests need no openssl and run on every platform. PKCS#7
    pads, derives key+IV the EVP_BytesToKey way, encrypts CBC, prepends the magic
    and salt. For tests only - the tool itself never encrypts."""
    if salt is None:
        salt = os.urandom(8)
    pad = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad]) * pad
    key, iv = aes_cbc.evp_bytes_to_key(password, salt, 32, 16)
    return b"Salted__" + salt + _aes_cbc_encrypt(padded, key, iv)


if __name__ == "__main__":
    unittest.main()
