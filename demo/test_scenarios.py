import re
import unittest
from pathlib import Path

from demo import scenarios

REPO = Path(__file__).resolve().parent.parent
PAGE = (REPO / "docs" / "index.html").read_text(encoding="utf-8")


def width_the_page_plays(cast):
    for_all = int(re.search(r"const opts = \{\s*cols: (\d+)", PAGE).group(1))
    line = next(line for line in PAGE.splitlines() if f'"{cast}"' in line)
    own = re.search(r"cols: (\d+)", line)
    return int(own.group(1)) if own else for_all


def everything_the_tool_can_print():
    shown = [REPO / "recover_ui.py", REPO / "recover_core.py"]
    shown += sorted((REPO / "messages").glob("*"))
    return "\n".join(path.read_text(encoding="utf-8") for path in shown)


class ScenarioTests(unittest.TestCase):
    def test_every_prompt_a_script_waits_for_is_one_the_tool_still_prints(self):
        printed = everything_the_tool_can_print()
        for name, scenario in scenarios.ALL.items():
            for step in scenario.steps:
                self.assertIn(step.expect, printed,
                              f"{name} waits for {step.expect!r}, which the tool no longer says")

    def test_every_demo_has_something_to_type(self):
        for name, scenario in scenarios.ALL.items():
            self.assertTrue(scenario.steps, name)

    def test_each_demo_writes_its_own_recording(self):
        casts = [scenario.cast for scenario in scenarios.ALL.values()]
        self.assertEqual(len(casts), len(set(casts)))
        for cast in casts:
            self.assertTrue(cast.endswith(".cast"), cast)

    def test_each_is_recorded_at_the_height_it_is_shown_at(self):
        for name, scenario in scenarios.ALL.items():
            self.assertEqual(scenario.size[1], scenarios.SHOWN_ROWS, name)

    def test_the_page_shows_each_recording_at_the_width_it_was_made(self):
        for name, scenario in scenarios.ALL.items():
            self.assertEqual(width_the_page_plays(scenario.cast), scenario.size[0], name)

    def test_the_gifs_are_cut_the_way_the_page_plays_the_recordings(self):
        self.assertIn(f"rows: {scenarios.SHOWN_ROWS},", PAGE)
        self.assertIn(f"idleTimeLimit: {scenarios.SHOWN_IDLE_LIMIT}, "
                      f"speed: {scenarios.SHOWN_SPEED},", PAGE)

    def test_every_recording_the_readme_shows_has_a_script(self):
        readme = (REPO / "README.md").read_text(encoding="utf-8")
        shown = set(re.findall(r"\(docs/([\w-]+)\.gif\)", readme))
        scripted = {scenario.cast[:-len(".cast")] for scenario in scenarios.ALL.values()}
        self.assertEqual(len(shown), 3)
        self.assertEqual(shown, scripted)

    def test_every_recording_the_page_plays_has_a_script(self):
        played = set(re.findall(r'AsciinemaPlayer\.create\("([\w-]+\.cast)"', PAGE))
        self.assertEqual(played, {scenario.cast for scenario in scenarios.ALL.values()})

    def test_watching_types_nothing(self):
        step = scenarios.watch("Ctrl-C to pause.", 4)
        self.assertEqual((step.reply, step.enter, step.hold), ("", False, 4))

    def test_a_step_that_presses_a_key_alone_sends_no_enter(self):
        step = scenarios.key("Searching on its own.", scenarios.CTRL_C)
        self.assertEqual((step.reply, step.enter), ("\x03", False))

    def test_an_answer_is_followed_by_enter(self):
        step = scenarios.Step("Run it?", "y")
        self.assertEqual((step.reply, step.enter), ("y", True))


if __name__ == "__main__":
    unittest.main()
