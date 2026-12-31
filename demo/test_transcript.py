import json
import shutil
import tempfile
import unittest
from pathlib import Path

from demo import transcript

DOCS = Path(__file__).resolve().parent.parent / "docs"


class RecordingAsTextTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder)

    def cast(self, *events, header=None):
        path = self.folder / "demo.cast"
        lines = [json.dumps(header or {"version": 3})] + [json.dumps(event) for event in events]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_what_was_printed_comes_out_in_order(self):
        path = self.cast([0.1, "o", "Step 1\r\n"], [0.2, "o", "  Path: "], [0.9, "o", "w.key\r\n"])
        self.assertEqual(transcript.text_of(path), "Step 1\n  Path: w.key")

    def test_a_line_drawn_over_and_over_is_shown_as_it_last_stood(self):
        path = self.cast([0.1, "o", "\r\x1b[Kworking 10%"], [0.1, "o", "\r\x1b[Kworking 100%"],
                         [0.1, "o", "\r\n  no match - next\r\n"])
        self.assertEqual(transcript.text_of(path), "working 100%\n  no match - next")

    def test_colours_and_screen_wipes_are_left_out(self):
        path = self.cast([0.1, "o", "\x1b[1m\x1b[31mFOUND IT\x1b[0m\r\n"],
                         [0.1, "o", "\x1b[3J\x1b[2J\x1b[Hnext screen\r\n"])
        self.assertEqual(transcript.text_of(path), "FOUND IT\nnext screen")

    def test_only_what_the_screen_showed_is_kept(self):
        path = self.cast([0.1, "o", "Name? "], [0.2, "i", "typed but hidden"],
                         [0.1, "m", "a marker"], [0.1, "o", "\r\n"], [0.1, "x", "0"])
        self.assertEqual(transcript.text_of(path), "Name?")

    def test_it_opens_with_the_command_the_recording_names(self):
        path = self.cast([0.1, "o", "hello\r\n"], header={"version": 3, "command": "sh run.sh"})
        self.assertEqual(transcript.text_of(path), "$ sh run.sh\n\nhello")

    def test_blank_lines_at_either_end_and_spaces_after_a_prompt_are_dropped(self):
        path = self.cast([0.1, "o", "\r\n\r\n  Ready? [Y/n] \r\n\r\n  done\r\n\r\n\r\n"])
        self.assertEqual(transcript.text_of(path), "  Ready? [Y/n]\n\n  done")

    def test_a_comment_line_in_the_recording_is_skipped(self):
        path = self.cast([0.1, "o", "hello\r\n"])
        path.write_text(path.read_text(encoding="utf-8") + "# a note\n", encoding="utf-8")
        self.assertEqual(transcript.text_of(path), "hello")


class PageBlockTests(unittest.TestCase):
    PAGE = ("# A page\n\nBefore.\n\n"
            "<!-- demo.cast as text: python3 -m demo.record rewrites this -->\n"
            "```\nold text\n```\n"
            "<!-- end of demo.cast -->\n\nAfter.\n")

    def test_the_block_is_replaced_and_the_rest_of_the_page_is_kept(self):
        page = transcript.splice(self.PAGE, "demo.cast", "new text\nsecond line")
        self.assertIn("```\nnew text\nsecond line\n```", page)
        self.assertNotIn("old text", page)
        self.assertTrue(page.startswith("# A page\n\nBefore.\n\n<!-- demo.cast as text"))
        self.assertTrue(page.endswith("<!-- end of demo.cast -->\n\nAfter.\n"))

    def test_putting_the_same_text_back_changes_nothing(self):
        self.assertEqual(transcript.splice(self.PAGE, "demo.cast", "old text"), self.PAGE)

    def test_a_page_with_no_block_for_the_recording_is_refused(self):
        with self.assertRaises(ValueError):
            transcript.splice("# A page with no markers\n", "demo.cast", "text")

    def test_a_block_for_another_recording_is_not_taken_for_this_one(self):
        with self.assertRaises(ValueError):
            transcript.splice(self.PAGE, "tails-demo.cast", "text")

    def test_text_that_would_close_the_code_block_early_is_refused(self):
        with self.assertRaises(ValueError):
            transcript.splice(self.PAGE, "demo.cast", "fine\n```\nnow outside the block")


class RefreshTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder)
        (self.folder / "demo.cast").write_text(
            json.dumps({"version": 3}) + "\n" + json.dumps([0.1, "o", "hello\r\n"]) + "\n",
            encoding="utf-8")

    def test_the_page_that_shows_a_recording_is_rewritten_from_it(self):
        page = self.folder / transcript.PAGES["demo.cast"]
        page.write_text(PageBlockTests.PAGE, encoding="utf-8")
        self.assertEqual(transcript.refresh(self.folder, "demo.cast"), page)
        self.assertIn("```\nhello\n```", page.read_text(encoding="utf-8"))

    def test_a_folder_without_the_page_is_left_alone(self):
        self.assertIsNone(transcript.refresh(self.folder, "demo.cast"))
        self.assertEqual(sorted(p.name for p in self.folder.iterdir()), ["demo.cast"])

    def test_a_recording_no_page_shows_as_text_rewrites_nothing(self):
        self.assertIsNone(transcript.refresh(self.folder, "unattended.cast"))


class ThePagesInDocsTests(unittest.TestCase):
    def test_each_page_shows_the_recording_beside_it_word_for_word(self):
        for cast, page in transcript.PAGES.items():
            text = (DOCS / page).read_text(encoding="utf-8")
            recorded = transcript.text_of(DOCS / cast)
            self.assertEqual(transcript.splice(text, cast, recorded), text,
                             f"docs/{page} is out of step with docs/{cast}: "
                             "python3 -m demo.record rewrites it")


if __name__ == "__main__":
    unittest.main()
