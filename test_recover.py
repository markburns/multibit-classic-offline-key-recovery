"""recover.py is a thin entry point: it re-exports the core API (so older
imports and the tests keep working) and wires up main(). These checks pin that
wiring so the split can't silently drop a name."""

import unittest

import recover
import recover_core
import recover_ui


class ShimTests(unittest.TestCase):
    def test_reexports_core_objects_identically(self):
        for name in ("extract_hash", "compile_shape", "build_cmd", "MASK_FILE",
                     "_fast_wordmask", "_wants_ignore_opencl", "_signature"):
            self.assertIs(getattr(recover, name), getattr(recover_core, name),
                          f"recover.{name} should be recover_core.{name}")

    def test_main_is_the_ui_main(self):
        self.assertIs(recover.main, recover_ui.main)


if __name__ == "__main__":
    unittest.main()
