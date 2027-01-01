"""The keyboard layouts and what a mix-up between two of them types.

Each expected value here is a fact about a real keyboard that can be checked
against a picture of it: the German Z sits where the US Y does, the French
number row gives letters and symbols until Shift is held, and so on."""

import unittest

import keyboard_layouts as kb


class TheTablesTests(unittest.TestCase):
    def test_every_layout_has_the_same_48_keys_at_each_level(self):
        for ident, layout in kb.LAYOUTS.items():
            for level in layout["levels"]:
                self.assertEqual(len(level), kb.KEY_COUNT, ident)

    def test_no_layout_types_one_character_from_two_plain_or_shifted_keys(self):
        for ident, layout in kb.LAYOUTS.items():
            plain, shift, _third = layout["levels"]
            typed = [c for c in plain + shift if c != kb.NO_CHARACTER and not kb.is_dead(c)]
            twice = sorted({c for c in typed if typed.count(c) > 1})
            self.assertEqual(twice, kb.TYPED_BY_TWO_KEYS.get(ident, []), ident)

    def test_every_layout_types_the_ten_digits(self):
        for ident in kb.LAYOUTS:
            for digit in "0123456789":
                self.assertTrue(kb.retype(digit, ident, ident), f"{ident} has no {digit}")

    def test_a_layout_retyped_as_itself_is_the_text_unchanged(self):
        for ident, layout in kb.LAYOUTS.items():
            plain, shift, _third = layout["levels"]
            text = "".join(c for c in plain + shift
                           if c != kb.NO_CHARACTER and not kb.is_dead(c))
            self.assertEqual(kb.retype(text, ident, ident, "windows"), [text], ident)

    def test_every_place_names_layouts_that_exist(self):
        for place in kb.PLACES:
            for ident in place["layouts"]:
                self.assertIn(ident, kb.LAYOUTS, place["name"])

    def test_every_layout_can_be_reached_from_some_place(self):
        reached = {ident for place in kb.PLACES for ident in place["layouts"]}
        self.assertEqual(set(kb.LAYOUTS) - reached, set())


class RetypeTests(unittest.TestCase):
    def test_the_german_z_key_is_the_us_y_key(self):
        self.assertEqual(kb.retype("Zebra-zoo", "de", "us"), ["Yebra/yoo"])

    def test_us_keys_on_a_german_computer_swap_y_and_z_the_other_way(self):
        self.assertEqual(kb.retype("crazy", "us", "de"), ["crayz"])

    def test_shift_2_is_an_at_sign_in_the_us_and_a_double_quote_in_the_uk(self):
        self.assertEqual(kb.retype("p@ss", "us", "gb"), ['p"ss'])
        self.assertEqual(kb.retype('p"ss', "gb", "us"), ["p@ss"])

    def test_the_uk_hash_key_is_the_us_backslash_key(self):
        self.assertEqual(kb.retype("#1~", "gb", "us"), ["\\1|"])

    def test_a_mac_uk_keyboard_has_the_us_places_for_at_and_double_quote(self):
        self.assertEqual(kb.retype('me@home"', "gb-mac", "gb"), ['me"home@'])

    def test_qwerty_keys_on_a_french_computer_type_azerty(self):
        self.assertEqual(kb.retype("qwerty", "us", "fr"), ["azerty"])

    def test_the_french_number_row_types_letters_and_symbols_without_shift(self):
        self.assertEqual(kb.retype("2013", "us", "fr"), ["\u00e9\u00e0&\""])

    def test_french_digits_pressed_on_a_us_computer_are_the_shifted_symbols(self):
        self.assertEqual(kb.retype("2013", "fr", "us"), ["@)!#"])

    def test_the_french_m_key_is_the_us_semicolon_key(self):
        self.assertEqual(kb.retype("maman", "fr", "us"), [";q;qn"])

    def test_latin_keys_on_a_russian_computer_type_cyrillic(self):
        self.assertEqual(kb.retype("password", "us", "ru"),
                         ["\u0437\u0444\u044b\u044b\u0446\u0449\u043a\u0432"])

    def test_a_russian_word_on_a_us_computer_types_latin_letters(self):
        self.assertEqual(kb.retype("\u043f\u0430\u0440\u043e\u043b\u044c", "ru", "us"), ["gfhjkm"])

    def test_greek_keys_on_a_us_computer(self):
        self.assertEqual(kb.retype("\u03ba\u03c9\u03b4\u03b9\u03ba\u03cc\u03c2", "gr", "us"),
                         ["kvdik;ow"])

    def test_dvorak_keys_on_a_us_computer(self):
        self.assertEqual(kb.retype("hello", "dvorak", "us"), ["jdpps"])

    def test_a_space_is_a_space_on_every_layout(self):
        self.assertEqual(kb.retype("a b", "us", "fr"), ["q b"])

    def test_text_the_first_layout_cannot_type_gives_nothing(self):
        self.assertEqual(kb.retype("stra\u00dfe", "us", "de"), [])

    def test_a_character_typed_with_altgr_gives_nothing_where_altgr_types_nothing(self):
        self.assertEqual(kb.retype("me@home", "de", "us"), [])

    def test_a_character_typed_with_altgr_is_the_other_layouts_altgr_character(self):
        self.assertEqual(kb.retype("{x}", "de", "se"), ["{x}"])
        self.assertEqual(kb.retype("a@b", "de", "us-intl"), ["a\u00e4b"])

    def test_option_on_a_german_mac_is_not_altgr_on_a_german_pc(self):
        self.assertEqual(kb.retype("[", "de-mac", "de"), [])
        self.assertEqual(kb.retype("{", "de-mac", "de"), ["["])


class DeadKeyTests(unittest.TestCase):
    def test_a_quote_then_a_vowel_is_one_accented_letter_on_us_international(self):
        self.assertEqual(kb.retype('"Elan', "us", "us-intl"), ["\u00cblan"])
        self.assertEqual(kb.retype("caf'e", "us", "us-intl"), ["caf\u00e9"])
        self.assertEqual(kb.retype("~nu`a^o", "us", "us-intl"), ["\u00f1u\u00e0\u00f4"])

    def test_a_dead_key_then_a_space_is_the_mark_alone(self):
        self.assertEqual(kb.retype("say ' x", "us", "us-intl"), ["say 'x"])

    def test_windows_types_the_mark_and_the_letter_where_they_make_no_letter(self):
        self.assertEqual(kb.retype("don't", "us", "us-intl", "windows"), ["don't"])
        self.assertEqual(kb.retype("it's", "us", "us-intl", "windows"), ["it's"])

    def test_linux_makes_letters_of_pairs_windows_does_not(self):
        self.assertEqual(kb.retype("it's", "us", "us-intl", "linux"), ["it\u015b"])

    def test_the_apostrophe_and_c_are_a_cedilla_on_windows_and_an_acute_on_linux(self):
        self.assertEqual(kb.retype("'c", "us", "us-intl", "windows"), ["\u00e7"])
        self.assertEqual(kb.retype("'c", "us", "us-intl", "mac"), ["\u00e7"])
        self.assertEqual(kb.retype("'c", "us", "us-intl", "linux"), ["\u0107"])

    def test_with_the_system_unknown_every_reading_is_given(self):
        self.assertEqual(kb.retype("'c", "us", "us-intl"), ["\u00e7", "\u0107"])
        self.assertEqual(sorted(kb.retype("it's", "us", "us-intl")),
                         sorted(["it's", "it\u015b"]))

    def test_a_pair_that_makes_no_letter_is_read_each_way_a_system_might(self):
        self.assertEqual(kb.retype("'t", "us", "us-intl", "windows"), ["'t"])
        self.assertEqual(sorted(kb.retype("'t", "us", "us-intl", "linux")), ["", "t"])
        self.assertEqual(sorted(kb.retype("'t", "us", "us-intl")), ["", "'t", "t"])

    def test_a_dead_key_pressed_last_may_type_its_mark_or_nothing(self):
        self.assertEqual(sorted(kb.retype("abc'", "us", "us-intl")), ["abc", "abc'"])

    def test_a_dead_key_pressed_twice_types_its_mark_once_or_twice(self):
        self.assertEqual(sorted(kb.retype("''", "us", "us-intl")), ["'", "''"])

    def test_the_german_dead_keys_type_their_own_marks(self):
        self.assertEqual(kb.retype("`a", "us", "de"), ["\u00e2"])
        self.assertEqual(kb.retype("=x", "us", "de", "windows"), ["\u00b4x"])

    def test_an_accented_letter_is_the_dead_key_then_the_letter(self):
        self.assertEqual(kb.retype("\u00e2", "de", "us"), ["`a"])
        self.assertEqual(kb.retype("\u00f1", "es", "us"), [";"])

    def test_a_letter_us_international_types_two_ways_is_retyped_both_ways(self):
        self.assertEqual(sorted(kb.retype("\u00e9", "us-intl", "de")), ["\u00e4e", "\u20ac"])

    def test_the_mark_of_a_dead_key_is_that_key(self):
        self.assertEqual(kb.retype("^", "de", "us"), ["`"])

    def test_greek_accents_are_made_on_windows_too(self):
        self.assertEqual(kb.retype(";a", "us", "gr", "windows"), ["\u03ac"])

    def test_a_text_with_many_dead_keys_gives_a_bounded_number_of_readings(self):
        readings = kb.retype("'t" * 12, "us", "us-intl")
        self.assertLessEqual(len(readings), kb.MOST_READINGS)
        self.assertEqual(readings, sorted(readings))


class WhereALayoutRunsTests(unittest.TestCase):
    def test_a_mac_layout_runs_only_on_a_mac(self):
        self.assertTrue(kb.runs_on("gb-mac", "mac"))
        self.assertFalse(kb.runs_on("gb-mac", "windows"))
        self.assertFalse(kb.runs_on("gb-mac", "linux"))

    def test_a_pc_layout_with_a_mac_twin_does_not_run_on_a_mac(self):
        self.assertFalse(kb.runs_on("gb", "mac"))
        self.assertTrue(kb.runs_on("gb", "windows"))

    def test_a_pc_layout_with_no_mac_twin_stands_in_on_a_mac(self):
        self.assertTrue(kb.runs_on("es", "mac"))

    def test_with_the_system_unknown_every_layout_may_have_run(self):
        for ident in kb.LAYOUTS:
            self.assertTrue(kb.runs_on(ident, None), ident)


class MixupTests(unittest.TestCase):
    def test_each_pair_is_a_mix_up_both_ways_round(self):
        self.assertEqual(kb.mixups(["us", "de"]), [("us", "de"), ("de", "us")])

    def test_the_computer_is_only_ever_set_to_a_layout_its_system_has(self):
        pairs = kb.mixups(["gb", "gb-mac"], "windows")
        self.assertEqual(pairs, [("gb-mac", "gb")])
        self.assertEqual(kb.mixups(["gb", "gb-mac"], "mac"), [("gb", "gb-mac")])

    def test_a_layout_is_not_mixed_up_with_itself(self):
        self.assertEqual(kb.mixups(["us", "us"]), [])

    def test_every_mixup_pairs_every_layout_with_every_other(self):
        count = len(kb.LAYOUTS)
        self.assertEqual(len(kb.every_mixup()), count * (count - 1))

    def test_the_pairs_to_propose_are_each_two_layouts_once(self):
        self.assertEqual(kb.pairs(["de", "us", "fr", "us"]),
                         [("de", "us"), ("de", "fr"), ("us", "fr")])

    def test_a_pair_no_system_could_have_mixed_up_is_not_proposed(self):
        self.assertEqual(kb.pairs(["gb-mac", "de-mac", "us"], "windows"),
                         [("gb-mac", "us"), ("de-mac", "us")])

    def test_an_example_shows_keys_the_two_layouts_type_differently(self):
        self.assertEqual(kb.example_of(("de", "us")), ('Qwertz2"', "Qwerty2@"))
        self.assertEqual(kb.example_of(("us", "us-intl")), ("caf'e", "caf\u00e9"))
        self.assertEqual(kb.example_of(("be", "fr")), ("\u00a7!-\u00b5", "-_=*"))

    def test_only_the_two_swiss_german_layouts_have_no_example(self):
        # they part only in which keys type something with AltGr or Option
        without = [mixup for mixup in kb.every_mixup() if kb.example_of(mixup) is None]
        self.assertEqual(without, [("ch-de", "ch-mac"), ("ch-mac", "ch-de")])


class PlacesTests(unittest.TestCase):
    def names(self, answer):
        places, unknown = kb.places_named(answer)
        return [place["name"] for place in places], unknown

    def test_a_place_is_picked_by_its_number(self):
        first = kb.PLACES[0]["name"]
        third = kb.PLACES[2]["name"]
        self.assertEqual(self.names("1, 3"), ([first, third], []))

    def test_a_place_is_picked_by_its_country_or_its_language(self):
        self.assertEqual(self.names("netherlands")[0], ["Netherlands"])
        self.assertEqual(self.names("Dutch")[0], ["Netherlands", "Belgium"])
        self.assertEqual(self.names("deutsch, azerty")[0], ["Germany, Austria", "Belgium", "France"])

    def test_numbers_and_names_mix_and_nothing_is_picked_twice(self):
        number = 1 + [place["name"] for place in kb.PLACES].index("Russia")
        self.assertEqual(self.names(f"russian {number} Russia"), (["Russia"], []))

    def test_a_word_that_names_no_place_is_handed_back(self):
        self.assertEqual(self.names("germany, narnia, 999"), (["Germany, Austria"], ["narnia", "999"]))

    def test_a_place_brings_its_own_layouts_and_no_other(self):
        places, _ = kb.places_named("germany")
        self.assertEqual(kb.layouts_of(places), ["de", "de-mac"])

    def test_a_place_with_its_own_script_brings_the_latin_layout_installed_beside_it(self):
        for name in ("russia", "ukraine", "greece", "israel"):
            places, _ = kb.places_named(name)
            self.assertIn("us", kb.layouts_of(places), name)

    def test_the_netherlands_brings_us_international_before_the_dutch_layout(self):
        places, _ = kb.places_named("netherlands")
        self.assertEqual(kb.layouts_of(places), ["us-intl", "us", "nl"])


class RetypedListsTests(unittest.TestCase):
    def test_each_new_text_is_kept_with_the_text_and_mix_up_it_came_from(self):
        found = kb.retyped(["crazy"], [("us", "de"), ("de", "us")])
        self.assertEqual(found, {"crayz": ("crazy", ("us", "de"))})

    def test_a_text_a_mix_up_leaves_unchanged_is_left_out(self):
        self.assertEqual(kb.retyped(["hello"], [("us", "de")]), {})

    def test_the_first_mix_up_to_type_a_text_is_the_one_named(self):
        found = kb.retyped(["crazy"], [("us", "de"), ("us", "ch-de")])
        self.assertEqual(found["crayz"], ("crazy", ("us", "de")))

    def test_the_characters_a_set_of_keys_types_under_each_mix_up(self):
        self.assertEqual(kb.keys_retyped("12", [("us", "fr"), ("fr", "us")]),
                         sorted('&\u00e9!@'))

    def test_keys_that_type_themselves_are_not_listed(self):
        self.assertEqual(kb.keys_retyped("0123456789", [("us", "de"), ("de", "us")]), [])

    def test_a_dead_key_is_listed_as_its_mark(self):
        self.assertEqual(kb.keys_retyped("'", [("us", "us-intl")]), [])
        self.assertEqual(kb.keys_retyped("=", [("us", "de")]), ["\u00b4"])

    def test_the_text_whose_keys_a_mix_up_turned_into_this_one(self):
        self.assertEqual(kb.pressed_for("crayz", ("us", "de")), ["crazy"])
        self.assertEqual(kb.pressed_for("caf\u00e9", ("us", "us-intl")), ["caf'e"])

    def test_a_text_a_mix_up_cannot_have_typed_came_from_no_keys(self):
        self.assertEqual(kb.pressed_for("stra\u00dfe", ("de", "us")), [])


if __name__ == "__main__":
    unittest.main()
