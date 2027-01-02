#!/usr/bin/env python3
"""AES-CBC decryption and OpenSSL's EVP_BytesToKey, in pure Python.

This is the one piece of cryptography the tool implements itself, so the reveal
step needs no external `openssl` binary - it runs the same everywhere Python 3
does, including a bare Windows box or a minimal Tails. It is deliberately small
and literal so it can be read and checked against the standard (FIPS-197) and
against OpenSSL's output.

Scope and safety:
  - DECRYPTION ONLY, CBC mode. No encryption, no other modes. The tool only ever
    decrypts a wallet you own.
  - It is NOT written to be constant-time, and doesn't need to be: it runs once,
    locally, on your own machine, on data that never leaves it. The thing that
    could go wrong - showing a wrong key as if it were right - is caught by the
    Base58Check test in recover_core (confirmed_wif), so a bug here fails safe:
    the reveal reports "couldn't decrypt" rather than handing you garbage.

The two public functions:
    evp_bytes_to_key()  OpenSSL's password+salt -> key+IV derivation (MD5).
    decrypt_salted()    a full `openssl enc -d -aes-256-cbc -md md5` in one call:
                        parse the Salted__ header, derive, decrypt, unpad.
"""

import hashlib

__all__ = ["evp_bytes_to_key", "aes_cbc_decrypt", "decrypt_salted",
           "InvalidPadding"]


# ---------------------------------------------------------------------------
# GF(2^8) arithmetic and the S-box, generated from first principles so there is
# no 256-entry magic table to take on faith. The field is GF(2) polynomials mod
# the AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
# ---------------------------------------------------------------------------

def _xtime(a):
    """Multiply a byte by x (i.e. by 2) in GF(2^8), reducing mod 0x11B."""
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _gmul(a, b):
    """Multiply two bytes in GF(2^8)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result & 0xFF


def _build_sbox():
    """The AES S-box: for each byte, its multiplicative inverse in GF(2^8)
    (0 maps to 0), then the fixed affine transform. Returns (sbox, inv_sbox)."""
    # multiplicative inverses, found by exhaustive search (256 entries, trivial)
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _gmul(a, b) == 1:
                inv[a] = b
                break

    # build the S-box bit by bit from the affine transform of the inverse
    sbox = [0] * 256
    for x in range(256):
        y = inv[x]
        out = 0
        for i in range(8):
            bit = (((y >> i) & 1) ^ ((y >> ((i + 4) % 8)) & 1)
                   ^ ((y >> ((i + 5) % 8)) & 1) ^ ((y >> ((i + 6) % 8)) & 1)
                   ^ ((y >> ((i + 7) % 8)) & 1) ^ ((0x63 >> i) & 1))
            out |= bit << i
        sbox[x] = out
    inv_sbox = [0] * 256
    for x in range(256):
        inv_sbox[sbox[x]] = x
    return sbox, inv_sbox


_SBOX, _INV_SBOX = _build_sbox()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
         0x6C, 0xD8, 0xAB, 0x4D]       # enough rounds for AES-128/192/256


# ---------------------------------------------------------------------------
# key schedule and the inverse cipher (decryption)
# ---------------------------------------------------------------------------

def _key_expansion(key):
    """Expand the cipher key into one 16-byte round key per round. AES-256 is a
    32-byte key, 14 rounds, so 15 round keys (240 bytes)."""
    key = list(key)
    nk = len(key) // 4                 # key length in 32-bit words (8 for AES-256)
    nr = {4: 10, 6: 12, 8: 14}[nk]     # number of rounds
    words = [key[4 * i:4 * i + 4] for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]                     # RotWord
            temp = [_SBOX[b] for b in temp]                # SubWord
            temp[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[b] for b in temp]                # extra SubWord for AES-256
        words.append([a ^ b for a, b in zip(words[i - nk], temp)])
    round_keys = []
    for r in range(nr + 1):
        rk = []
        for w in range(4):
            rk.extend(words[4 * r + w])
        round_keys.append(rk)
    return round_keys, nr


def _add_round_key(state, rk):
    return [s ^ k for s, k in zip(state, rk)]


def _inv_sub_bytes(state):
    return [_INV_SBOX[b] for b in state]


def _inv_shift_rows(state):
    # state is column-major: byte at row r, col c is state[c*4 + r].
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            out[c * 4 + r] = state[((c - r) % 4) * 4 + r]
    return out


def _inv_mix_columns(state):
    out = [0] * 16
    for c in range(4):
        col = state[c * 4:c * 4 + 4]
        out[c * 4 + 0] = _gmul(col[0], 14) ^ _gmul(col[1], 11) ^ _gmul(col[2], 13) ^ _gmul(col[3], 9)
        out[c * 4 + 1] = _gmul(col[0], 9) ^ _gmul(col[1], 14) ^ _gmul(col[2], 11) ^ _gmul(col[3], 13)
        out[c * 4 + 2] = _gmul(col[0], 13) ^ _gmul(col[1], 9) ^ _gmul(col[2], 14) ^ _gmul(col[3], 11)
        out[c * 4 + 3] = _gmul(col[0], 11) ^ _gmul(col[1], 13) ^ _gmul(col[2], 9) ^ _gmul(col[3], 14)
    return out


def _decrypt_block(block, round_keys, nr):
    """Decrypt one 16-byte block with the inverse cipher (FIPS-197 section 5.3)."""
    state = _add_round_key(list(block), round_keys[nr])
    for r in range(nr - 1, 0, -1):
        state = _inv_shift_rows(state)
        state = _inv_sub_bytes(state)
        state = _add_round_key(state, round_keys[r])
        state = _inv_mix_columns(state)
    state = _inv_shift_rows(state)
    state = _inv_sub_bytes(state)
    state = _add_round_key(state, round_keys[0])
    return bytes(state)


class InvalidPadding(Exception):
    """The decrypted data didn't end in valid PKCS#7 padding - the usual sign of
    a wrong key (wrong password)."""


def aes_cbc_decrypt(ciphertext, key, iv):
    """Decrypt AES-CBC. ciphertext length must be a non-zero multiple of 16.
    Returns the padded plaintext bytes; unpadding is the caller's to do."""
    if not ciphertext or len(ciphertext) % 16 != 0:
        raise ValueError("ciphertext must be a non-zero multiple of 16 bytes")
    round_keys, nr = _key_expansion(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i + 16]
        decrypted = _decrypt_block(block, round_keys, nr)
        out.extend(a ^ b for a, b in zip(decrypted, prev))      # CBC: XOR previous
        prev = block
    return bytes(out)


def _pkcs7_unpad(data):
    if not data:
        raise InvalidPadding("empty plaintext")
    pad = data[-1]
    if pad < 1 or pad > 16 or pad > len(data):
        raise InvalidPadding(f"bad pad length {pad}")
    if data[-pad:] != bytes([pad]) * pad:
        raise InvalidPadding("padding bytes don't match")
    return data[:-pad]


def evp_bytes_to_key(password, salt, key_len=32, iv_len=16):
    """OpenSSL's EVP_BytesToKey with MD5 and one iteration - the derivation
    `openssl enc -md md5` uses to turn a password and salt into the key and IV.
    Concatenates MD5(prev || password || salt) until key_len + iv_len bytes are
    produced, then splits them. Matches OpenSSL's default (count = 1)."""
    data = b""
    prev = b""
    while len(data) < key_len + iv_len:
        prev = hashlib.md5(prev + password + salt).digest()
        data += prev
    return data[:key_len], data[key_len:key_len + iv_len]


def decrypt_salted(blob, password):
    """Decrypt an OpenSSL `Salted__` blob exactly as
    `openssl enc -d -aes-256-cbc -md md5 -pass pass:<password>` would: read the
    8-byte salt after the magic, derive the 32-byte key and 16-byte IV, decrypt
    CBC, and strip PKCS#7 padding. `password` is raw bytes. Returns the plaintext
    bytes, or None if it isn't a Salted__ blob, the body is malformed, or the
    padding is invalid (a wrong password)."""
    if len(blob) < 16 or blob[:8] != b"Salted__":
        return None
    salt = blob[8:16]
    ciphertext = blob[16:]
    if not ciphertext or len(ciphertext) % 16 != 0:
        return None
    key, iv = evp_bytes_to_key(password, salt, 32, 16)
    try:
        return _pkcs7_unpad(aes_cbc_decrypt(ciphertext, key, iv))
    except (InvalidPadding, ValueError):
        return None


def decrypt_salted_blocks(blob, password):
    """Decrypt what can be decrypted of a `Salted__` blob whose end is damaged
    or cut off: every whole 16-byte block, with the padding stripped only
    where it is valid. CBC needs nothing but the key and the block before, so
    a ruined block costs itself and the one after it and no more. Returns the
    plaintext bytes, or None if it isn't a Salted__ blob or holds no whole
    block. It cannot tell a wrong password from damage: the caller has to
    check what comes back."""
    if len(blob) < 32 or blob[:8] != b"Salted__":
        return None
    whole = blob[16:len(blob) - (len(blob) - 16) % 16]
    key, iv = evp_bytes_to_key(password, blob[8:16], 32, 16)
    padded = aes_cbc_decrypt(whole, key, iv)
    try:
        return _pkcs7_unpad(padded)
    except InvalidPadding:
        return padded
