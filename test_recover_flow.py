"""Flow tests: drive the home screen and the entry routing with scripted
answers, the way a person would type them, and check what runs.

These are the by-hand QA - "run it, go to the menu, press Enter, does it
search; re-run, does it skip setup" - written down so a change doesn't need
re-walking by hand. Prompts and screen output go through recover_ui.ask/say, so
the tests replace those with a scripted queue and a capture, and stub the heavy
actions (search, build, sweep) to record that they were reached.
"""

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import recover_ui


class FlowHarness(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        self.said = []
        self.patch("enter_workdir", lambda: None)   # tests manage their own cwd

    def patch(self, name, value, obj=recover_ui):
        old = getattr(obj, name)
        setattr(obj, name, value)
        self.addCleanup(setattr, obj, name, old)

    def drive(self, answers):
        """Feed these answers to each prompt in order; capture the screen."""
        queue = list(answers)

        def fake_ask(question=""):
            self.said.append(question)
            return queue.pop(0) if queue else ""

        self.patch("ask", fake_ask)
        self.patch("say", lambda msg="": self.said.append(msg))
        self.patch("rule", lambda: None)
        self.patch("pause", lambda prompt="": None)
        self.patch("banner", lambda title: None)

    def screen(self):
        return "\n".join(self.said)


class HomeScreenTests(FlowHarness):
    def test_enter_runs_the_search(self):
        calls = []
        self.patch("unattended", lambda *a, **k: calls.append("search") or None)
        self.drive(["", "0"])              # Enter = search (misses), then quit
        recover_ui.home("hc")
        self.assertEqual(calls, ["search"])

    def test_search_is_choice_one_and_the_default(self):
        self.patch("unattended", lambda *a, **k: None)
        self.drive(["", "0"])
        recover_ui.home("hc")
        # the recommended default is spelled out on screen
        self.assertIn("search on its own", self.screen())
        self.assertIn("Enter to search", self.screen())

    def test_a_crack_goes_to_the_win_flow_and_exits(self):
        got = []
        self.patch("unattended", lambda *a, **k: "s3cr3t")
        self.patch("win", lambda pw, *a, **k: got.append(pw))
        self.drive(["1"])                  # pick search -> returns a password
        recover_ui.home("hc")
        self.assertEqual(got, ["s3cr3t"])  # win reached, loop exited

    def test_build_is_reachable_then_quit(self):
        calls = []
        self.patch("build_attempt", lambda *a, **k: calls.append("build") or None)
        self.drive(["2", "0"])
        recover_ui.home("hc")
        self.assertEqual(calls, ["build"])

    def test_quit_runs_nothing(self):
        calls = []
        self.patch("unattended", lambda *a, **k: calls.append("search") or None)
        self.patch("build_attempt", lambda *a, **k: calls.append("build") or None)
        self.drive(["0"])
        recover_ui.home("hc")
        self.assertEqual(calls, [])

    def test_bad_input_reprompts_without_running_anything(self):
        calls = []
        self.patch("unattended", lambda *a, **k: calls.append("search") or None)
        self.drive(["9", "nope", "0"])     # out of range, not a number, then quit
        recover_ui.home("hc")
        self.assertEqual(calls, [])
        self.assertIn("Type a number", self.screen())

    def test_status_line_reflects_disk_state(self):
        Path("hash.txt").write_text("$multibit$1*a*b")
        self.patch("unattended", lambda *a, **k: None)
        self.drive(["0"])
        recover_ui.home("hc")
        self.assertIn("wallet loaded", self.screen())


class EntryRoutingTests(FlowHarness):
    def test_existing_wallet_skips_setup_and_goes_home(self):
        Path("hash.txt").write_text("$multibit$1*a*b")
        ran = []
        self.patch("first_run_setup", lambda hc: ran.append("setup") or None)
        self.patch("home", lambda hc: ran.append("home"))
        self.patch("find_hashcat", lambda: "hc")
        self.patch("argv", ["recover.py"], obj=sys)
        recover_ui.main()
        self.assertEqual(ran, ["home"])          # setup NOT re-run

    def test_no_wallet_runs_setup_then_home(self):
        ran = []
        self.patch("first_run_setup", lambda hc: ran.append("setup") or None)
        self.patch("home", lambda hc: ran.append("home"))
        self.patch("find_hashcat", lambda: "hc")
        self.patch("argv", ["recover.py"], obj=sys)
        recover_ui.main()
        self.assertEqual(ran, ["setup", "home"])

    def test_setup_crack_skips_home(self):
        ran = []
        self.patch("first_run_setup", lambda hc: "cracked")
        self.patch("home", lambda hc: ran.append("home"))
        self.patch("win", lambda *a, **k: ran.append("win"))
        self.patch("find_hashcat", lambda: "hc")
        self.patch("argv", ["recover.py"], obj=sys)
        recover_ui.main()
        self.assertEqual(ran, ["win"])           # won on setup, never reached home

    def test_workshop_flag_without_a_wallet_tells_you_to_set_up(self):
        ran = []
        self.patch("home", lambda hc: ran.append("home"))
        self.patch("find_hashcat", lambda: "hc")
        self.patch("argv", ["recover.py", "--workshop"], obj=sys)
        self.drive([])
        recover_ui.main()
        self.assertEqual(ran, [])
        self.assertIn("No wallet set up yet", self.screen())


class SubMenuTests(FlowHarness):
    def test_history_menu_clears_on_c(self):
        Path("runlog.txt").write_text("[t] RUN sig\n    no match\n")
        self.patch("_show_history", lambda: None)
        self.drive(["c", "y"])             # choose clear, then confirm the wipe
        recover_ui._history_menu()
        self.assertFalse(Path("runlog.txt").exists())

    def test_history_menu_enter_keeps_everything(self):
        Path("runlog.txt").write_text("[t] RUN sig\n    no match\n")
        self.patch("_show_history", lambda: None)
        self.drive([""])                   # Enter = back, no clear
        recover_ui._history_menu()
        self.assertTrue(Path("runlog.txt").exists())

    def test_edit_setup_chunks_then_back(self):
        calls = []
        self.patch("_edit_chunks", lambda wl: calls.append("chunks"))
        self.drive(["1", "0"])
        recover_ui._edit_setup(None)
        self.assertEqual(calls, ["chunks"])

    def test_edit_setup_back_runs_nothing(self):
        calls = []
        self.patch("_edit_chunks", lambda wl: calls.append("chunks"))
        self.drive(["0"])
        recover_ui._edit_setup(None)
        self.assertEqual(calls, [])


class RevealTests(FlowHarness):
    def test_reveal_prints_the_wif_from_key_and_password(self):
        Path("w.key").write_text("x")
        self.patch("clean_path", lambda s: "w.key")
        self.patch("decrypt_to_wif", lambda p, pw: "Kyfakewifvaluehere extradata")
        self.drive(["w.key", "hunter2"])
        recover_ui.reveal_standalone()
        screen = self.screen()
        self.assertIn("Kyfakewifvaluehere", screen)
        self.assertIn("not saved", screen)

    def test_reveal_reports_a_bad_decrypt_without_crashing(self):
        Path("w.key").write_text("x")
        self.patch("clean_path", lambda s: "w.key")
        self.patch("decrypt_to_wif", lambda p, pw: None)
        self.drive(["w.key", "wrongpw"])
        recover_ui.reveal_standalone()
        self.assertIn("Couldn't decrypt", self.screen())

    def test_reveal_stops_if_the_key_file_is_missing(self):
        self.patch("clean_path", lambda s: "nope.key")
        self.drive(["nope.key"])
        recover_ui.reveal_standalone()
        self.assertIn("can't find a file", self.screen())


class ClosingNoteTests(FlowHarness):
    def test_warm_close_invites_nothing_without_a_contact(self):
        self.patch("THANKS_CONTACT", "")
        self.drive([])
        recover_ui.closing_note()
        screen = self.screen()
        self.assertIn("glad", screen.lower())
        self.assertNotIn("love to hear from you", screen)

    def test_thanks_line_shows_only_when_a_contact_is_set(self):
        self.patch("THANKS_CONTACT", "https://github.com/example/repo/discussions")
        self.drive([])
        recover_ui.closing_note()
        screen = self.screen()
        self.assertIn("love to hear from you", screen)
        self.assertIn("github.com/example/repo/discussions", screen)


class OfflineNudgeTests(FlowHarness):
    def test_warns_when_a_network_is_reachable(self):
        self.patch("network_reachable", lambda *a, **k: True)
        self.drive([])
        recover_ui.warn_if_online("still online")
        self.assertIn("still reach the internet", self.screen())

    def test_silent_when_offline(self):
        self.patch("network_reachable", lambda *a, **k: False)
        self.drive([])
        recover_ui.warn_if_online("still online")
        self.assertNotIn("still reach the internet", self.screen())


class ResumeRetryTests(FlowHarness):
    def _fake_popen(self, calls):
        class FakePopen:
            def __init__(self, cmd, **kw):
                calls.append(list(cmd))
                self._resume = "--restore-position" in cmd
                self.returncode = None
                self.stdout = iter([] if self._resume
                                   else ['{"progress":[1000000],"devices":[]}\n'])

            def wait(self, timeout=None):
                self.returncode = 254 if self._resume else 1

            def terminate(self):
                pass

            def kill(self):
                pass
        return FakePopen

    def test_a_dead_resume_runs_the_batch_fresh(self):
        calls = []
        Path(recover_ui.RUNS_DIR).mkdir(exist_ok=True)
        args = ["-a", "0", "rockyou.txt", "-r", "shape.rule"]
        rp = recover_ui.restore_path(args)
        rp.write_text("x")                       # a restore file exists -> resume tried
        self.drive([])
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("Popen", self._fake_popen(calls), obj=recover_ui.subprocess)
        out = recover_ui.run_attack("hashcat", args, "x", count=None, confirm=False)
        self.assertIsNone(out)
        batches = [c for c in calls if "-m" in c]             # skip the -I backend probe
        self.assertEqual(len(batches), 2)                     # resume, then fresh
        self.assertIn("--restore-position", batches[0])
        self.assertNotIn("--restore-position", batches[1])
        self.assertFalse(rp.exists())                         # stale restore dropped

    def test_a_clean_run_is_not_retried(self):
        calls = []
        Path(recover_ui.RUNS_DIR).mkdir(exist_ok=True)
        args = ["-a", "0", "rockyou.txt"]
        self.drive([])
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("Popen", self._fake_popen(calls), obj=recover_ui.subprocess)
        recover_ui.run_attack("hashcat", args, "x", count=None, confirm=False)
        batches = [c for c in calls if "-m" in c]             # skip the -I backend probe
        self.assertEqual(len(batches), 1)                     # no restore -> one run


class WizardStepTests(FlowHarness):
    def _patch_steps(self, calls):
        self.patch("clear_screen", lambda: calls.append("clear"))
        self.patch("do_hash_step", lambda: calls.append("hash") or "k")
        self.patch("do_rockyou_step", lambda: calls.append("rockyou") or "words")
        self.patch("do_fragments_step", lambda w: calls.append("frags") or "f")

    def test_steps_run_in_order_going_forward(self):
        calls = []
        self._patch_steps(calls)
        self.drive(["", ""])                     # continue past steps 2 and 3
        key, words, frags = recover_ui._collect_setup()
        self.assertEqual([c for c in calls if c != "clear"],
                         ["hash", "rockyou", "frags"])
        self.assertEqual((key, words, frags), ("k", "words", "f"))

    def test_b_goes_back_one_step(self):
        calls = []
        self._patch_steps(calls)
        self.drive(["b", "", ""])                # at step 2 go back to 1, then on
        recover_ui._collect_setup()
        self.assertEqual([c for c in calls if c != "clear"],
                         ["hash", "hash", "rockyou", "frags"])

    def test_the_screen_clears_once_per_step(self):
        calls = []
        self._patch_steps(calls)
        self.drive(["", ""])
        recover_ui._collect_setup()
        self.assertEqual(calls.count("clear"), 3)

    def test_no_back_prompt_on_the_first_step(self):
        calls = []
        self._patch_steps(calls)
        asked = []
        self.patch("ask", lambda q="": asked.append(q) or "")
        recover_ui._collect_setup()
        self.assertEqual(len(asked), 2)          # steps 2 and 3 only


class SweepPlanTests(FlowHarness):
    def test_plan_lays_out_the_phases_and_links_before_anything_sensitive(self):
        self.drive([""])
        recover_ui.sweep_plan()
        screen = self.screen()
        self.assertIn("Prepare", screen)
        self.assertIn("GO OFFLINE", screen)
        self.assertIn("Broadcast", screen)
        self.assertIn("electrum.readthedocs.io", screen)
        self.assertIn("tails.net", screen)

    def test_plan_states_the_no_warranty_exit(self):
        self.drive([""])
        recover_ui.sweep_plan()
        screen = self.screen().lower()
        self.assertIn("no warranty", screen)
        self.assertIn("yours to make", screen)

    def test_reminders_cover_the_address_and_the_total_fee(self):
        self.drive([])
        recover_ui.sweep_reminders()
        screen = self.screen().lower()
        self.assertIn("destination address", screen)
        self.assertIn("total fee", screen)


class WinOrderingTests(FlowHarness):
    def test_the_plan_comes_before_going_offline(self):
        order = []
        self.patch("sweep_plan", lambda: order.append("plan"))
        self.patch("commit_offline", lambda: order.append("offline"))
        self.patch("maybe_reveal_wif", lambda k, p: order.append("reveal"))
        self.patch("sweep_reminders", lambda: order.append("reminders"))
        self.patch("closing_note", lambda: order.append("close"))
        self.drive([])
        recover_ui.win("secretpw", None)
        self.assertEqual(order, ["plan", "offline", "reveal", "reminders", "close"])

    def test_win_shows_the_password_once(self):
        for fn in ("sweep_plan", "commit_offline", "sweep_reminders", "closing_note"):
            self.patch(fn, lambda *a: None)
        self.patch("maybe_reveal_wif", lambda k, p: None)
        self.drive([])
        recover_ui.win("hunter2pw", None)
        self.assertIn("hunter2pw", self.screen())


if __name__ == "__main__":
    unittest.main()
