import tempfile
import unittest
from pathlib import Path

import recover_core
from demo import forge_wallet


class ForgedWalletTests(unittest.TestCase):
    def forge(self, password):
        folder = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(folder))
        path = Path(folder) / "demo-wallet.key"
        forge_wallet.main(path, password)
        return path

    def test_the_tool_opens_it_and_accepts_the_key_inside(self):
        export, _used = recover_core.decrypt_best(str(self.forge("hunter2")), "hunter2")
        keys, others = recover_core.wif_keys(export)
        self.assertEqual(keys, [forge_wallet.PRIVATE_KEY_ONE])
        self.assertEqual(others, 0)

    def test_another_password_does_not_open_it(self):
        self.assertEqual(recover_core.decrypt_best(str(self.forge("hunter2")), "hunter3"),
                         (None, None))

    def test_a_recording_made_again_shows_the_same_hash(self):
        first = recover_core.extract_hash(str(self.forge("hunter2")))
        self.assertEqual(first, recover_core.extract_hash(str(self.forge("hunter2"))))


if __name__ == "__main__":
    unittest.main()
