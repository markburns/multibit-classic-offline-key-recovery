"""Write a throwaway MultiBit Classic .key for the demo recordings.

usage: python3 -m demo.forge_wallet <out.key> <password>

The key inside is the private key for the number 1, a public test value that
every Bitcoin library's examples print. It passes the tool's key check and
holds nothing: anything sent to it is taken within seconds by whoever is
watching. The salt is fixed so each recording shows the same hash.
"""
import base64
import sys
from pathlib import Path

from test_aes_cbc import encrypt_salted

PRIVATE_KEY_ONE = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
EXPORT = f"{PRIVATE_KEY_ONE} 2014-03-01T10:00:00Z\n"
SALT = b"demosalt"


def main(out, password):
    blob = encrypt_salted(EXPORT.encode(), password.encode(), SALT)
    Path(out).write_text(base64.b64encode(blob).decode() + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:3])
