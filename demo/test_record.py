import getpass
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from demo import scenarios

try:
    from demo import record
except ImportError:          # Windows has no pty to drive
    record = None


def step(expect, reply="", **options):
    return scenarios.Step(expect, reply, **options)


@unittest.skipIf(record is None, "the recorder drives a POSIX terminal")
class PlayerTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.folder))
        self.sink = os.open(os.devnull, os.O_WRONLY)
        self.addCleanup(os.close, self.sink)

    def run_shell(self, script, size=(80, 24)):
        player = record.Player(["sh", "-c", script], self.folder, record.Pace(scale=0),
                               size, out=self.sink)
        self.addCleanup(player.stop)
        return player

    def shown(self, player):
        return record.ESCAPES.sub("", "".join(player.transcript))

    def test_it_types_the_answer_once_the_prompt_is_on_screen(self):
        player = self.run_shell('printf "Name? "; read name; echo "hello $name"')
        player.play([step("Name? ", "Ada")])
        self.assertEqual(player.finish(), 0)
        self.assertIn("hello Ada", self.shown(player))

    def test_the_tool_sees_a_terminal_of_the_size_asked_for(self):
        player = self.run_shell("stty size", size=(132, 30))
        player.finish()
        self.assertIn("30 132", self.shown(player))

    def test_the_tool_is_not_told_which_terminal_the_recording_was_started_from(self):
        # the tool asks one more question inside tmux, an editor's terminal or
        # an agent's shell, and a demo has to read the same wherever it is made
        old = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(old)))
        os.environ.update(TMUX="/tmp/tmux-0/default,1,0", STY="1.pts-0.host",
                          TERM_PROGRAM="vscode", CLAUDECODE="1")
        player = self.run_shell('echo "[$TMUX$STY$TERM_PROGRAM$CLAUDECODE]"')
        player.finish()
        self.assertIn("[]", self.shown(player))

    def test_a_prompt_seen_twice_is_answered_twice_in_order(self):
        player = self.run_shell('for n in 1 2; do printf "Run it? "; read a; echo "got $a"; done')
        player.play([step("Run it? ", "first"), step("Run it? ", "second")])
        player.finish()
        self.assertIn("got first", self.shown(player))
        self.assertIn("got second", self.shown(player))

    def test_a_prompt_split_by_colour_codes_is_still_recognised(self):
        player = self.run_shell(r'printf "\033[1mRun\033[0m it? "; read a; echo "got $a"')
        player.play([step("Run it? ", "y")])
        player.finish()
        self.assertIn("got y", self.shown(player))

    def test_a_key_pressed_alone_reaches_the_tool_as_that_key(self):
        player = self.run_shell('trap "echo stopped; exit 0" INT; printf "working "; sleep 30')
        player.play([scenarios.key("working ", scenarios.CTRL_C)])
        self.assertEqual(player.finish(), 0)
        self.assertIn("stopped", self.shown(player))

    def test_it_gives_up_and_shows_the_screen_when_the_prompt_never_comes(self):
        player = self.run_shell('echo "something else"; sleep 30')
        with self.assertRaises(record.Stuck) as stuck:
            player.play([step("Name? ", "Ada", timeout=0.05)])
        self.assertIn("something else", str(stuck.exception))

    def test_it_gives_up_when_the_tool_exits_before_the_prompt(self):
        player = self.run_shell('echo "gone"')
        with self.assertRaises(record.Stuck):
            player.play([step("Name? ", "Ada", timeout=5)])

    def test_the_exit_code_is_the_tools(self):
        player = self.run_shell("exit 7")
        self.assertEqual(player.finish(), 7)


@unittest.skipIf(record is None, "the recorder drives a POSIX terminal")
class PaceTests(unittest.TestCase):
    def test_a_long_screen_is_never_held_past_what_playback_keeps(self):
        self.assertLess(record.Pace().reading(100000), record.IDLE_TIME_LIMIT)

    def test_a_longer_screen_is_held_longer(self):
        self.assertLess(record.Pace().reading(40), record.Pace().reading(400))

    def test_a_quick_run_barely_waits(self):
        self.assertLess(record.Pace(record.Pace.QUICK).reading(100000), 0.1)


@unittest.skipIf(record is None, "the recorder drives a POSIX terminal")
class RecordingFileTests(unittest.TestCase):
    EVENTS = '[0.5, "o", "hello"]\n[0.1, "o", " there"]\n'

    def cast(self, header, events=EVENTS):
        folder = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(folder))
        path = Path(folder) / "demo.cast"
        path.write_text(json.dumps(header) + "\n" + events, encoding="utf-8")
        return path

    def test_the_colours_are_written_into_the_header_and_the_events_are_kept(self):
        path = self.cast({"version": 3, "term": {"cols": 80, "rows": 30}})
        record.tidy_header(path)
        header, events = path.read_text(encoding="utf-8").split("\n", 1)
        self.assertEqual(json.loads(header)["term"],
                         {"cols": 80, "rows": 30, "theme": record.THEME})
        self.assertEqual(events, self.EVENTS)

    def test_the_header_names_the_command_a_person_runs_not_the_recorders_own(self):
        path = self.cast({"version": 3, "term": {},
                          "command": "/opt/somewhere/python3 -m demo.record --play x --stage /tmp/y"})
        record.tidy_header(path)
        header = json.loads(path.read_text(encoding="utf-8").split("\n", 1)[0])
        self.assertEqual(header["command"], "sh run.sh")

    def test_a_recording_that_shows_this_users_temporary_folder_is_caught(self):
        own = "/var/folders/ab/c0ffee/T"
        path = self.cast({"version": 3}, f'[0.1, "o", "-r {own}/demo/rules/x.rule"]\n')
        with mock.patch.object(record.tempfile, "gettempdir", return_value=own):
            self.assertIn(own, record.names_this_machine(path))

    def test_a_demo_is_staged_where_the_path_says_nothing_of_this_machine(self):
        staged = str(record.STAGES.resolve())
        self.assertNotIn(getpass.getuser(), staged)
        self.assertFalse(staged.startswith(str(Path.home())), staged)

    def test_where_demos_are_staged_is_not_taken_for_this_users_own_folder(self):
        # on Linux, and on a Mac with TMPDIR unset, the two are the same place
        shown = f'[0.1, "o", "-r {record.STAGES.resolve()}/multibit-recovery-x/rules/x.rule"]\n'
        path = self.cast({"version": 3}, shown)
        with mock.patch.object(record.tempfile, "gettempdir", return_value=str(record.STAGES)):
            self.assertEqual(record.names_this_machine(path), [])

    def test_the_address_the_tool_is_published_at_does_not_name_this_machine(self):
        # the tool prints it at the hand-off, and the account in it can be
        # spelled the same as the user who is recording
        published = "https://github.com/ada/multibit-classic-offline-key-recovery"
        path = self.cast({"version": 3}, f'[0.1, "o", "  {published}"]\n[0.2, "o", "x"]\n')
        with mock.patch.object(record.getpass, "getuser", return_value="ada"), \
                mock.patch.object(record, "REPO_URL", published):
            self.assertEqual(record.names_this_machine(path), [])
            path.write_text(path.read_text() + '[0.3, "o", "hello ada"]\n')
            self.assertEqual(record.names_this_machine(path), ["ada"])

    def test_a_recording_that_shows_the_home_folder_is_caught(self):
        path = self.cast({"version": 3}, f'[0.1, "o", "saved to {Path.home()}/x"]\n')
        self.assertIn(str(Path.home()), record.names_this_machine(path))

    def test_a_recording_that_shows_nothing_of_this_machine_passes(self):
        self.assertEqual(record.names_this_machine(self.cast({"version": 3})), [])


if __name__ == "__main__":
    unittest.main()
