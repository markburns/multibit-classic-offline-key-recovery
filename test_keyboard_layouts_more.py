"""The generated catalogue of layouts, and the layouts picked from it by name.

The tables are xkeyboard-config's. The facts here are ones that can be
checked against a picture of the keyboard."""

import ast
import unicodedata
import unittest
from pathlib import Path

import keyboard_layouts as kb
import keyboard_layouts_more as more


class TheCatalogueTests(unittest.TestCase):
    def test_it_holds_hundreds_of_layouts(self):
        self.assertGreater(len(more.TABLES), 600)

    def test_every_layout_has_a_name_and_48_keys_at_each_level(self):
        for ident, (name, *levels) in more.TABLES.items():
            with self.subTest(ident=ident):
                self.assertTrue(name)
                self.assertEqual([len(level) for level in levels], [kb.KEY_COUNT] * 3)

    def test_no_layout_takes_the_place_of_one_written_by_hand(self):
        self.assertEqual(set(more.TABLES) & set(kb.LAYOUTS), set())

    def test_every_name_is_the_name_of_a_layout_there_is(self):
        for name, ident, _ in more.NAMES:
            with self.subTest(name=name):
                self.assertTrue(kb.is_layout(ident))

    def test_every_layout_can_be_asked_for_by_some_name(self):
        named = {ident for _, ident, _ in more.NAMES}
        self.assertEqual(set(more.TABLES) - named, set())

    def test_the_file_has_no_character_that_hides_or_reorders_what_is_read(self):
        source = Path(more.__file__).read_text(encoding="utf-8")
        hidden = {c for c in source if unicodedata.category(c) in ("Cf", "Mn", "Me", "Cc")
                  and c != "\n"}
        self.assertEqual(hidden, set())

    def test_the_file_is_a_docstring_and_two_literals_and_no_code(self):
        docstring, *rest = ast.parse(Path(more.__file__).read_text(encoding="utf-8")).body
        self.assertIsInstance(docstring.value, ast.Constant)
        self.assertEqual([node.targets[0].id for node in rest], ["TABLES", "NAMES"])
        for node in rest:
            ast.literal_eval(node.value)

    def test_every_layout_is_a_layout_to_the_rest_of_the_tool(self):
        self.assertEqual(len(kb.EVERY_LAYOUT), len(kb.LAYOUTS) + len(more.TABLES))
        self.assertEqual(kb.layout_name("jp"), "Japanese")
        self.assertEqual(kb.layout_name("de"), "German")
        self.assertTrue(kb.runs_on("jp", "windows") and kb.runs_on("jp", "mac"))
        self.assertFalse(kb.is_layout("narnia"))
        self.assertFalse(kb.is_layout(["jp"]))

    def test_every_layout_retyped_as_itself_is_the_text_unchanged(self):
        for ident in more.TABLES:
            plain = kb.EVERY_LAYOUT[ident]["levels"][0]
            text = "".join(c for c in plain if c != kb.NO_CHARACTER and not kb.is_dead(c))
            text = "".join(dict.fromkeys(text))
            with self.subTest(ident=ident):
                self.assertIn(text, kb.retype(text, ident, ident))


class FactsAboutTheKeyboardsTests(unittest.TestCase):
    def test_shift_2_is_a_double_quote_on_a_japanese_keyboard(self):
        self.assertEqual(kb.retype("p@ss[", "us", "jp"), ['p"ss@'])
        self.assertEqual(kb.retype('"', "jp", "us"), ["@"])

    def test_polish_letters_are_altgr_and_the_plain_letter(self):
        self.assertEqual(kb.retype("za\u017c\u00f3\u0142\u0107", "pl", "us-intl"),
                         ["za\u00e6\u00f3\u00f8\u00a9"])
        self.assertEqual(kb.retype("\u0105", "pl", "us"), [])

    def test_latin_keys_on_a_serbian_computer_type_cyrillic(self):
        self.assertEqual(kb.retype("qwerty", "us", "rs"),
                         ["\u0459\u045a\u0435\u0440\u0442\u0437"])

    def test_the_slovak_number_row_types_letters_until_shift_is_held(self):
        self.assertEqual(kb.retype("2013", "us", "sk"), ["\u013e\u00e9+\u0161"])

    def test_the_icelandic_thorn_is_the_us_slash_key(self):
        self.assertEqual(kb.retype("/", "us", "is"), ["\u00fe"])

    def test_qwerty_keys_on_a_bepo_computer(self):
        self.assertEqual(kb.retype("qwert", "us", "fr:bepo"), ["b\u00e9po\u00e8"])

    def test_the_polish_dead_key_makes_polish_letters_on_windows(self):
        self.assertEqual(kb.retype("`a", "us", "pl:qwertz", "windows"),
                         kb.retype("`a", "us", "pl:qwertz", "linux"))


class LayoutsCalledTests(unittest.TestCase):
    def idents(self, words):
        return [ident for _, ident in kb.layouts_called(words)]

    def test_a_country_brings_its_layouts_the_usual_one_first(self):
        self.assertEqual(self.idents("japan")[0], "jp")
        self.assertIn("jp:kana", self.idents("japan"))
        self.assertEqual(self.idents("Poland")[0], "pl")

    def test_a_language_brings_the_layouts_named_for_it(self):
        self.assertEqual(self.idents("polish")[0], "pl")
        self.assertEqual(self.idents("icelandic")[0], "is")

    def test_more_words_narrow_it_to_the_layouts_that_have_them_all(self):
        self.assertEqual(self.idents("polish qwertz"), ["pl:qwertz"])

    def test_capitals_accents_and_punctuation_in_the_words_do_not_matter(self):
        self.assertEqual(self.idents("  POLISH (qwertz) "), ["pl:qwertz"])
        self.assertEqual(self.idents("b\u00e9po")[0], self.idents("bepo")[0])

    def test_a_layout_written_by_hand_is_found_and_comes_first(self):
        self.assertEqual(self.idents("german")[0], "de")
        self.assertEqual(self.idents("colemak")[0], "colemak")
        self.assertIn("de-mac", self.idents("german mac"))

    def test_a_country_of_two_words_is_found(self):
        self.assertIn("za", self.idents("south africa"))

    def test_each_layout_is_listed_once_under_the_first_name_that_fits(self):
        found = kb.layouts_called("serbia")
        self.assertEqual(len({ident for _, ident in found}), len(found))
        self.assertEqual(found[0], ("Serbian", "rs"))

    def test_words_that_name_no_layout_bring_none(self):
        self.assertEqual(kb.layouts_called("narnia"), [])
        self.assertEqual(kb.layouts_called(" , "), [])


class AgainstEveryLayoutTests(unittest.TestCase):
    def test_each_layout_picked_is_mixed_up_with_every_layout_both_ways_round(self):
        mixups = kb.against_every(["de"])
        self.assertEqual(len(mixups), 2 * (len(kb.EVERY_LAYOUT) - 1))
        self.assertIn(("de", "jp"), mixups)
        self.assertIn(("jp", "de"), mixups)
        self.assertNotIn(("de", "de"), mixups)

    def test_no_mix_up_is_there_twice(self):
        mixups = kb.against_every(["de", "us", "de"])
        self.assertEqual(len(mixups), len(set(mixups)))
        self.assertEqual(len(mixups), 4 * (len(kb.EVERY_LAYOUT) - 1) - 2)

    def test_the_computer_is_only_ever_set_to_a_layout_its_system_has(self):
        mixups = kb.against_every(["gb-mac"], "windows")
        self.assertTrue(mixups)
        self.assertTrue(all(pressed_as == "gb-mac" for pressed_as, _ in mixups))

    def test_the_count_of_layouts_is_every_layout(self):
        self.assertEqual(kb.layout_count(), len(kb.EVERY_LAYOUT))
