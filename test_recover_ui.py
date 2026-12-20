"""Tests for the thin UI layer in recover_ui.py (loader + colour helpers).

The prompts and flow in recover_ui are interactive and belong to an integration
run, not a unit test; what's worth pinning here is the message loader and the
colour helpers.
"""

import os
import unittest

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


if __name__ == "__main__":
    unittest.main()
