"""Flow tests: drive the home screen and the entry routing with scripted
answers, the way a person would type them, and check what runs.

These are the by-hand QA - "run it, go to the menu, press Enter, does it
search; re-run, does it skip setup" - written down so a change doesn't need
re-walking by hand. Prompts and screen output go through recover_ui.ask/say, so
the tests replace those with a scripted queue and a capture, and stub the heavy
actions (search, build, sweep) to record that they were reached.
"""

import base64
import builtins
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import recover_ui
from test_recover_core import restore_file_recording


# The private key 1 in WIF, a public test value: it passes the Base58Check test
# the key display applies, and controls nothing anyone would keep coins on.
FORGED_KEY = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"

THE_WIPE_ITSELF = recover_ui._do_wipe

class FlowHarness(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cwd = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, cwd)
        self.said = []
        self.patch("enter_workdir", lambda *a, **k: None)   # tests manage their own cwd
        self.patch("_decide_ram", lambda: False)            # no RAM prompt during tests
        self.patch("_do_wipe", lambda: None)                # never shred a test's tempdir
        self.patch("network_reachable", lambda *a, **k: False)  # never hit the real net
        self.patch("clear_screen", lambda: None)
        self.patch("_screen_is_a_terminal", lambda: True)
        self.patch("_session_recorder", lambda: None)
        self.patch("_remote_session", lambda: False)
        self.patch("_keeper_of_what_is_shown", lambda: None)
        self.patch("_running_as_root", lambda: False)
        self.patch("forbid_core_dumps", lambda: None)       # leave this process's limits alone
        self.patch("sync_service_for", lambda folder: None)     # wherever the tests run from,
        self.patch("folder_open_to_others", lambda folder: None)  # the flow sees a private folder
        self.patch("can_resume", lambda hashcat: True)      # hashcat 8, unless a test says older
        self.patch("keyboards_of_this_computer", lambda: [])    # whatever this machine is set to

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
        self.patch("ask_secret", fake_ask)
        self.patch("say", lambda msg="": self.said.append(msg))
        self.patch("rule", lambda: None)
        self.patch("pause", lambda prompt="": None)
        self.patch("banner", lambda title: None)

    def screen(self):
        return "\n".join(self.said)

    def prose(self):
        """The screen as running text, so a sentence can be found whichever
        way its lines were wrapped."""
        return " ".join(self.screen().split())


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

    def test_quit_offers_to_wipe_and_declining_keeps_state(self):
        self.patch("unattended", lambda *a, **k: None)
        self.patch("current_workdir", lambda: Path.cwd())
        self.drive(["0", "n"])             # quit, then decline the wipe offer
        recover_ui.home("hc")
        screen = self.screen()
        self.assertIn("Wipe the working files", screen)
        self.assertIn("pick up where you left off", screen)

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
    def setUp(self):
        super().setUp()
        self.patch("_confirm_hashcat_identity", lambda hc: None)

    def test_existing_wallet_skips_setup_and_goes_home(self):
        Path("hash.txt").write_text("$multibit$1*a*b")
        ran = []
        self.patch("first_run_setup", lambda hc: ran.append("setup") or None)
        self.patch("home", lambda hc: ran.append("home"))
        self.patch("find_hashcat", lambda: "hc")
        self.patch("argv", ["recover.py"], obj=sys)
        recover_ui.main()
        self.assertEqual(ran, ["home"])          # setup NOT re-run

    def test_started_from_another_folder_it_stops_before_it_makes_a_working_folder(self):
        elsewhere = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, elsewhere, ignore_errors=True)
        self.patch("LAUNCH_DIR", elsewhere)
        entered = []
        self.patch("enter_workdir", lambda *a, **k: entered.append("entered"))
        self.patch("argv", ["recover.py"], obj=sys)
        self.drive([])
        with self.assertRaises(SystemExit) as stop:
            recover_ui.main()
        self.assertEqual(stop.exception.code, 1)
        self.assertEqual(entered, [])
        self.assertFalse((elsewhere / "tmp").exists())
        prose = self.prose()
        self.assertIn("Start me from my own folder", prose)
        self.assertIn(str(recover_ui.HERE), prose)

    def test_started_from_its_own_folder_through_a_link_it_carries_on(self):
        holder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, holder, ignore_errors=True)
        link = holder / "tool"
        os.symlink(recover_ui.HERE, link)
        self.patch("LAUNCH_DIR", link)
        self.drive([])
        recover_ui.refuse_to_start_outside_my_folder()

    def test_the_reveal_writes_nothing_and_starts_from_anywhere(self):
        self.patch("LAUNCH_DIR", Path(tempfile.gettempdir()))
        ran = []
        self.patch("reveal_standalone", lambda: ran.append("reveal"))
        self.patch("argv", ["recover.py", "--reveal"], obj=sys)
        recover_ui.main()
        self.assertEqual(ran, ["reveal"])

    def test_an_unsafe_working_folder_stops_with_a_plain_message(self):
        def refuse(*a, **k):
            raise recover_ui.UnsafeWorkdir("tmp/hash.txt is a link")
        self.patch("enter_workdir", refuse)
        self.patch("argv", ["recover.py"], obj=sys)
        self.drive([])
        with self.assertRaises(SystemExit) as stop:
            recover_ui.main()
        self.assertEqual(stop.exception.code, 1)
        self.assertIn("tmp/hash.txt is a link", self.screen())

    def test_crash_images_are_switched_off_before_anything_else(self):
        order = []
        self.patch("forbid_core_dumps", lambda: order.append("no crash images"))
        self.patch("enter_workdir", lambda *a, **k: order.append("working folder"))
        self.patch("find_hashcat", lambda: order.append("hashcat") or "hc")
        self.patch("home", lambda hc: None)
        Path("hash.txt").write_text("$multibit$1*a*b")
        self.patch("argv", ["recover.py"], obj=sys)
        recover_ui.main()
        self.assertEqual(order, ["no crash images", "working folder", "hashcat"])

    def test_crash_images_are_switched_off_for_the_reveal_too(self):
        order = []
        self.patch("forbid_core_dumps", lambda: order.append("no crash images"))
        self.patch("reveal_standalone", lambda: order.append("reveal"))
        self.patch("argv", ["recover.py", "--reveal"], obj=sys)
        recover_ui.main()
        self.assertEqual(order, ["no crash images", "reveal"])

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


class FolderChecksTests(FlowHarness):
    def in_folder(self, synced_by=None, open_because=None, ram=False):
        self.patch("current_workdir", lambda: Path("recovery") / "tmp")
        self.patch("in_ram_mode", lambda: ram)
        self.patch("sync_service_for", lambda folder: synced_by)
        self.patch("folder_open_to_others", lambda folder: open_because)

    def test_a_synced_folder_stops_unless_the_person_insists(self):
        self.in_folder(synced_by="Dropbox")
        self.drive([""])                     # Enter takes the default, which is no
        with self.assertRaises(SystemExit) as stop:
            recover_ui.refuse_a_synced_folder()
        self.assertEqual(stop.exception.code, 1)
        self.assertIn("synced by Dropbox", self.prose())
        self.assertIn("the chunks you remember, hash.txt", self.prose())

    def test_insisting_on_a_synced_folder_carries_on(self):
        self.in_folder(synced_by="OneDrive")
        self.drive(["y"])
        recover_ui.refuse_a_synced_folder()
        self.assertIn("synced by OneDrive", self.prose())

    def test_a_folder_nothing_syncs_is_not_mentioned(self):
        self.in_folder()
        self.drive([])
        recover_ui.refuse_a_synced_folder()
        recover_ui.warn_if_folder_is_shared()
        self.assertEqual(self.said, [])

    def test_working_files_kept_in_memory_are_not_in_the_synced_folder(self):
        self.in_folder(synced_by="Dropbox", ram=True)
        self.drive([])
        recover_ui.refuse_a_synced_folder()
        self.assertEqual(self.said, [])

    def test_a_batch_run_from_a_script_is_warned_but_not_asked(self):
        self.in_folder(synced_by="Dropbox")
        self.drive([])
        recover_ui.refuse_a_synced_folder(ask=False)
        self.assertIn("synced by Dropbox", self.prose())
        self.assertNotIn("Carry on here anyway", self.prose())

    def test_a_drive_that_keeps_no_permissions_is_pointed_out(self):
        self.in_folder(open_because=recover_ui.FOLDER_IGNORES_PERMISSIONS)
        waited = []
        self.drive([])
        self.patch("pause", lambda prompt="": waited.append(prompt))
        recover_ui.warn_if_folder_is_shared()
        self.assertIn("can't keep this working folder private", self.prose())
        self.assertIn("does not keep file permissions", self.prose())
        self.assertEqual(len(waited), 1)

    def test_a_windows_folder_outside_the_user_folder_is_pointed_out(self):
        self.in_folder(open_because=recover_ui.FOLDER_OUTSIDE_HOME)
        self.drive([])
        recover_ui.warn_if_folder_is_shared(wait=False)
        self.assertIn("outside your user folder", self.prose())

    def test_the_folder_is_checked_before_hashcat_is_looked_for(self):
        order = []
        self.patch("refuse_a_synced_folder", lambda ask=True: order.append(("synced?", ask)))
        self.patch("warn_if_folder_is_shared", lambda wait=True: order.append(("shared?", wait)))
        self.patch("find_hashcat", lambda: order.append("hashcat") or "hc")
        self.patch("_confirm_hashcat_identity", lambda hc: None)
        self.patch("home", lambda hc: None)
        Path("hash.txt").write_text("$multibit$1*a*b")
        self.patch("argv", ["recover.py"], obj=sys)
        recover_ui.main()
        self.assertEqual(order, [("synced?", True), ("shared?", True), "hashcat"])

    def test_a_scripted_batch_gets_both_checks_without_a_prompt(self):
        order = []
        self.patch("refuse_a_synced_folder", lambda ask=True: order.append(("synced?", ask)))
        self.patch("warn_if_folder_is_shared", lambda wait=True: order.append(("shared?", wait)))
        self.patch("run_custom", lambda argv: order.append("batch"))
        self.patch("argv", ["recover.py", "--run", "--", "-a", "3", "?d"], obj=sys)
        recover_ui.main()
        self.assertEqual(order, [("synced?", False), ("shared?", False), "batch"])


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
        self.patch("decrypt_best", lambda p, pw: (FORGED_KEY + " extradata", b""))
        self.patch("camera_warning", lambda what: True)
        self.patch("sign_walkthrough", lambda: None)
        self.drive(["w.key", "hunter2"])             # key, password (camera stubbed clear)
        recover_ui.reveal_standalone()
        screen = self.screen()
        self.assertIn(FORGED_KEY, screen)
        self.assertIn("not saved", screen)

    def test_reveal_reports_a_bad_decrypt_without_crashing(self):
        Path("w.key").write_text("x")
        self.patch("clean_path", lambda s: "w.key")
        self.patch("camera_warning", lambda what: True)
        self.patch("decrypt_best", lambda p, pw: (None, None))
        self.drive(["w.key", "wrongpw"])
        recover_ui.reveal_standalone()
        self.assertIn("Couldn't decrypt", self.screen())

    def test_a_file_with_a_damaged_ending_shows_the_keys_that_came_through(self):
        Path("w.key").write_text("x")
        self.patch("clean_path", lambda s: "w.key")
        self.patch("camera_warning", lambda what: True)
        self.patch("sign_walkthrough", lambda: None)
        self.patch("decrypt_best", lambda p, pw: (None, None))
        self.patch("decrypt_what_survives", lambda p, pw: (FORGED_KEY + "\n\x00garbage", b""))
        self.drive(["w.key", "hunter2"])
        recover_ui.reveal_standalone()
        screen = self.screen()
        self.assertIn(FORGED_KEY, screen)
        self.assertIn("damaged or cut off", self.prose())
        self.assertNotIn("Couldn't decrypt", screen)
        for line in screen.splitlines():
            self.assertLessEqual(len(line), 80, line)

    def test_an_intact_file_is_not_called_damaged(self):
        Path("w.key").write_text("x")
        self.patch("clean_path", lambda s: "w.key")
        self.patch("camera_warning", lambda what: True)
        self.patch("sign_walkthrough", lambda: None)
        self.patch("decrypt_best", lambda p, pw: (FORGED_KEY, b""))
        self.patch("decrypt_what_survives", lambda p, pw: self.fail("not needed"))
        self.drive(["w.key", "hunter2"])
        recover_ui.reveal_standalone()
        self.assertNotIn("damaged or cut off", self.prose())

    def test_a_bad_decrypt_of_a_damaged_file_says_the_file_is_damaged(self):
        Path("w.key").write_text("x")
        self.patch("clean_path", lambda s: "w.key")
        self.patch("camera_warning", lambda what: True)
        self.patch("decrypt_best", lambda p, pw: (None, None))
        self.patch("export_faults", lambda k: (2, 0))
        self.drive(["w.key", "wrongpw"])
        recover_ui.reveal_standalone()
        prose = self.prose()
        self.assertIn("Couldn't decrypt", prose)
        self.assertIn("This .key file is damaged", prose)
        for line in self.screen().splitlines():
            self.assertLessEqual(len(line), 80, line)

    def test_a_bad_decrypt_names_the_keyboard_layout(self):
        Path("w.key").write_text("x")
        self.patch("clean_path", lambda s: "w.key")
        self.patch("camera_warning", lambda what: True)
        self.patch("decrypt_best", lambda p, pw: (None, None))
        self.drive(["w.key", "wrongpw"])
        recover_ui.reveal_standalone()
        prose = self.prose()
        self.assertIn("keyboard layout", prose)
        self.assertIn("Tails starts with a US layout", prose)
        for line in self.screen().splitlines():
            self.assertLessEqual(len(line), 80, line)

    def test_reveal_asks_the_privacy_gate_before_the_password_is_typed(self):
        Path("w.key").write_text("x")
        order = []
        self.patch("clean_path", lambda s: "w.key")
        self.patch("camera_warning", lambda what: order.append("gate") or False)
        self.patch("decrypt_best", lambda p, pw: order.append("decrypt") or (None, None))
        self.drive(["w.key"])
        recover_ui.reveal_standalone()
        self.assertEqual(order, ["gate"])          # gate refused: never reached decrypt

    def test_reveal_reads_the_password_without_echoing_it(self):
        Path("w.key").write_text("x")
        self.patch("clean_path", lambda s: "w.key")
        self.patch("camera_warning", lambda what: True)
        self.patch("sign_walkthrough", lambda: None)
        got = []
        self.patch("decrypt_best", lambda p, pw: got.append(pw) or (None, None))
        self.drive(["w.key"])
        self.patch("ask_secret", lambda question="": "typed-blind")
        recover_ui.reveal_standalone()
        self.assertEqual(got, ["typed-blind"])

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

    def test_the_old_key_is_not_called_finished_while_it_holds_fork_coins(self):
        self.patch("THANKS_CONTACT", "")
        self.drive([])
        recover_ui.closing_note()
        screen = self.screen()
        self.assertNotIn("Retire the old wallet", screen)
        self.assertIn("Keep the old key secret", screen)
        self.assertIn("before 1 August 2017", screen)
        self.assertIn("Bitcoin Cash", screen)
        self.assertIn("offers to claim", screen)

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
        self.assertIn("still on a network", self.screen())

    def test_silent_when_offline(self):
        self.patch("network_reachable", lambda *a, **k: False)
        self.drive([])
        recover_ui.warn_if_online("still online")
        self.assertNotIn("still on a network", self.screen())

    def test_the_warning_waits_to_be_read_before_the_screen_moves_on(self):
        self.patch("network_reachable", lambda *a, **k: True)
        self.drive([])
        waited = []
        self.patch("pause", lambda prompt="": waited.append(1))
        recover_ui.warn_if_online("still online")
        self.assertEqual(waited, [1])

    def test_nothing_to_wait_for_when_offline(self):
        self.drive([])
        waited = []
        self.patch("pause", lambda prompt="": waited.append(1))
        recover_ui.warn_if_online("still online")
        self.assertEqual(waited, [])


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
        rp.write_bytes(restore_file_recording(os.getcwd()))    # a restore file -> resume tried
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

    def test_the_fresh_run_still_keeps_its_restore_file_in_the_working_folder(self):
        calls = []
        Path(recover_ui.RUNS_DIR).mkdir(exist_ok=True)
        args = ["-a", "0", "rockyou.txt", "-r", "shape.rule"]
        recover_ui.restore_path(args).write_bytes(restore_file_recording(os.getcwd()))
        self.drive([])
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("Popen", self._fake_popen(calls), obj=recover_ui.subprocess)
        recover_ui.run_attack("hashcat", args, "x", count=None, confirm=False)
        fresh = [c for c in calls if "-m" in c][1]
        self.assertEqual(fresh[fresh.index("--restore-file-path") + 1],
                         str(recover_ui.restore_path(args)))

    def test_progress_saved_in_another_folder_is_set_aside_and_the_batch_runs_here(self):
        calls = []
        Path(recover_ui.RUNS_DIR).mkdir(exist_ok=True)
        args = ["-a", "0", "rockyou.txt", "-r", "shape.rule"]
        elsewhere = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, elsewhere)
        kept = recover_ui.restore_path(args)
        kept.write_bytes(restore_file_recording(elsewhere))
        self.drive([])
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("Popen", self._fake_popen(calls), obj=recover_ui.subprocess)
        recover_ui.run_attack("hashcat", args, "x", count=None, confirm=False)
        (batch,) = [c for c in calls if "-m" in c]
        self.assertNotIn("--restore-position", batch)
        self.assertIn("belongs to another folder", self.prose())
        self.assertNotIn("picking up", self.prose())
        self.assertFalse(kept.exists())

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


class OlderHashcatTests(FlowHarness):
    """hashcat before version 8 resumes only by running the command stored in
    its restore file, so on those a stopped batch starts over."""

    class _Popen:
        calls = []
        lines = ['{"progress":[1000000],"devices":[]}\n']

        def __init__(self, cmd, **kw):
            type(self).calls.append(list(cmd))
            self.returncode = None
            self.stdout = self._lines()

        def _lines(self):
            yield from type(self).lines

        def wait(self, timeout=None):
            self.returncode = 1

        def terminate(self):
            pass

        def kill(self):
            pass

    class _StoppedPopen(_Popen):
        def _lines(self):
            yield from type(self).lines
            raise KeyboardInterrupt

    ARGS = ["-a", "0", "rockyou.txt", "-r", "shape.rule"]

    def setUp(self):
        super().setUp()
        self._Popen.calls = []
        Path(recover_ui.RUNS_DIR).mkdir(exist_ok=True)
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.drive([])

    def _run(self, popen=None, **kw):
        self.patch("Popen", popen or self._Popen, obj=recover_ui.subprocess)
        return recover_ui.run_attack("hashcat", self.ARGS, "x", count=None, confirm=False, **kw)

    def batches(self):
        return [c for c in self._Popen.calls if "-m" in c]

    def test_a_stopped_batch_starts_over_and_says_nothing_of_picking_up(self):
        self.patch("can_resume", lambda hashcat: False)
        recover_ui.restore_path(self.ARGS).write_text("x")
        self._run()
        self.assertEqual(len(self.batches()), 1)
        self.assertIn("--restore-disable", self.batches()[0])
        for flag in ("--restore", "--restore-position", "--session", "--restore-file-path"):
            self.assertNotIn(flag, self.batches()[0])
        self.assertNotIn("picking up", self.screen())

    def test_stopping_a_batch_says_it_will_start_over(self):
        self.patch("can_resume", lambda hashcat: False)
        self._run(self._StoppedPopen)
        self.assertIn("starts again from its beginning", self.prose())
        self.assertNotIn("picks up from here", self.prose())

    def test_stopping_a_batch_on_a_newer_hashcat_says_it_picks_up(self):
        self._run(self._StoppedPopen)
        self.assertIn("picks up from here", self.prose())
        self.assertNotIn("starts again from its beginning", self.prose())

    def test_reading_a_batch_says_a_stop_loses_nothing_when_that_is_true(self):
        recover_ui._say_how_to_read_a_batch(resumable=True)
        self.assertIn("Ctrl-C stops it, nothing is lost", self.screen())

    def test_reading_a_batch_says_a_stopped_one_starts_over(self):
        recover_ui._say_how_to_read_a_batch(resumable=False)
        self.assertNotIn("nothing is lost", self.screen())
        self.assertIn("Ctrl-C stops it and it starts over", self.screen())

    def test_how_to_read_a_batch_fits_an_80_column_terminal(self):
        for resumable in (True, False):
            self.said.clear()
            recover_ui._say_how_to_read_a_batch(resumable)
            for line in re.sub(r"\x1b\[[0-9;]*m", "", self.screen()).splitlines():
                self.assertLessEqual(len(line), 80, line)

    def test_the_search_screen_says_what_a_pause_costs(self):
        self.patch("_render_tree", lambda *a, **k: "")
        recover_ui._draw_coverage([], "frags.txt", "rockyou.txt", resumable=False)
        self.assertIn("Ctrl-C to pause; the batch running then starts over.", self.screen())

    def test_the_search_screen_stays_short_when_a_pause_costs_nothing(self):
        self.patch("_render_tree", lambda *a, **k: "")
        recover_ui._draw_coverage([], "frags.txt", "rockyou.txt")
        self.assertIn("Ctrl-C to pause.", self.screen())
        self.assertNotIn("starts over", self.screen())


class TypedTextReachesHashcatInAFileTests(FlowHarness):
    """hashcat's command line is in the process list for every account on the
    machine to read, so text typed into a shape goes to it in a file."""

    TYPED = ["-a", "3", "sesame?d?d"]

    class _NoMatchPopen:
        def __init__(self, cmd, **kw):
            self.returncode = None
            self.stdout = iter(['{"progress":[100,100],"devices":[]}\n'])

        def wait(self, timeout=None):
            self.returncode = 1

        def terminate(self):
            pass

        def kill(self):
            pass

    def setUp(self):
        super().setUp()
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        self.commands = []
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("Popen", self._spy_on(self._NoMatchPopen), obj=recover_ui.subprocess)
        self.drive([])

    def _spy_on(self, popen):
        return lambda cmd, **kw: self.commands.append(list(cmd)) or popen(cmd, **kw)

    def _batches(self):
        return [command for command in self.commands if "-m" in command]

    def test_hashcat_is_not_given_the_text_typed_into_a_shape(self):
        recover_ui.run_attack("hashcat", self.TYPED, "x", confirm=False)
        (batch,) = self._batches()
        self.assertEqual([word for word in batch if "sesame" in word], [])
        self.assertIn(recover_ui.TYPED_MASK_FILE, batch)
        self.assertEqual(Path(recover_ui.TYPED_MASK_FILE).read_text(), "sesame?d?d\n")

    def test_the_run_log_still_names_the_shape_so_it_is_not_searched_twice(self):
        recover_ui.run_attack("hashcat", self.TYPED, "x", confirm=False)
        self.assertTrue(recover_ui._batch_completed(self.TYPED))
        recover_ui.run_attack("hashcat", self.TYPED, "x", confirm=False)
        self.assertEqual(len(self._batches()), 1)
        self.assertIn("already searched this batch", self.screen())

    def test_a_batch_already_searched_writes_no_file(self):
        recover_ui.run_attack("hashcat", self.TYPED, "x", confirm=False)
        Path(recover_ui.TYPED_MASK_FILE).unlink()
        recover_ui.run_attack("hashcat", self.TYPED, "x", confirm=False)
        self.assertFalse(Path(recover_ui.TYPED_MASK_FILE).exists())

    def test_the_command_on_screen_is_the_one_hashcat_is_given(self):
        recover_ui.run_attack("hashcat", self.TYPED, "x", confirm=False)
        (shown,) = [line for line in self.said if line.strip().startswith("$ ")]
        self.assertIn(f"-a 3 {recover_ui.TYPED_MASK_FILE}", shown)
        self.assertNotIn("sesame", shown)

    def test_a_resume_that_fails_runs_fresh_from_the_file_as_well(self):
        Path(recover_ui.RUNS_DIR).mkdir(exist_ok=True)
        recover_ui.restore_path(self.TYPED).write_bytes(restore_file_recording(os.getcwd()))
        self.commands = commands = []
        self.patch("Popen", ResumeRetryTests._fake_popen(self, commands),
                   obj=recover_ui.subprocess)
        recover_ui.run_attack("hashcat", self.TYPED, "x", confirm=False)
        batches = self._batches()
        self.assertEqual(len(batches), 2)
        for batch in batches:
            self.assertEqual([word for word in batch if "sesame" in word], [])

    def test_an_older_hashcat_still_jumps_into_the_one_mask_of_that_file(self):
        self.patch("can_resume", lambda hashcat: False)
        recover_ui.run_attack("hashcat", self.TYPED, "x", confirm=False, skip=40)
        (batch,) = self._batches()
        self.assertEqual(batch[batch.index("--skip") + 1], "40")
        self.assertIn(recover_ui.TYPED_MASK_FILE, batch)

    def test_a_mask_file_counts_as_several_masks_only_when_it_holds_several(self):
        Path("one.hcmask").write_text("# a note\n\nsesame?d\n")
        Path("two.hcmask").write_text("sesame?d\nsesame?d?d\n")
        self.assertFalse(recover_ui._runs_several_masks(["-a", "3", "one.hcmask"]))
        self.assertTrue(recover_ui._runs_several_masks(["-a", "3", "two.hcmask"]))
        self.assertTrue(recover_ui._runs_several_masks(["-a", "6", "w.txt", "two.hcmask"]))

    def test_a_mask_file_that_cannot_be_read_is_not_jumped_into(self):
        self.assertTrue(recover_ui._runs_several_masks(["-a", "3", "gone.hcmask"]))

    def test_a_growing_mask_is_several_masks(self):
        self.assertTrue(recover_ui._runs_several_masks(["--increment", "-a", "3", "?d?d"]))
        self.assertFalse(recover_ui._runs_several_masks(["-a", "3", "?d?d"]))


class WhatAChunkBatchTriedTests(FlowHarness):
    """A batch of chunks runs as a file of masks, which says little about what
    was tried. The run log keeps the batch as it was asked for as well, and
    counts every mask of the file, where hashcat reports only the last."""

    DIGITS = ["--increment", "-a", "6", "frags.txt", "?d?d?d?d"]
    LAST_MASK_ONLY = '{"progress":[10000,10000],"devices":[]}\n'

    def setUp(self):
        super().setUp()
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        Path("frags.txt").write_text("sun\nmoon\n")
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.drive([])

    def _hashcat_says(self, *lines, code=1):
        class Popen:
            def __init__(self, cmd, **kw):
                self.returncode = None
                self.stdout = iter(lines)

            def wait(self, timeout=None):
                self.returncode = code

            def terminate(self):
                pass

            def kill(self):
                pass
        self.patch("Popen", Popen, obj=recover_ui.subprocess)

    def _log(self):
        return Path("runlog.txt").read_text(encoding="utf-8")

    def _history(self):
        self.said.clear()
        recover_ui._show_history()
        return self.prose()

    def test_the_log_keeps_the_batch_as_it_was_asked_for(self):
        self._hashcat_says(self.LAST_MASK_ONLY)
        recover_ui.run_attack("hashcat", self.DIGITS, "x", count=22220, confirm=False)
        asked = [line for line in self._log().splitlines() if line.strip().startswith("asked ")]
        self.assertEqual(len(asked), 1)
        self.assertIn("--increment -a 6 frags.txt#", asked[0])
        self.assertTrue(asked[0].endswith(" ?d?d?d?d"))

    def test_the_batch_is_still_known_by_the_masks_it_ran(self):
        self._hashcat_says(self.LAST_MASK_ONLY)
        recover_ui.run_attack("hashcat", self.DIGITS, "x", count=22220, confirm=False)
        self.assertIn(f"RUN -a 3 {recover_ui.MASK_FILE}#", self._log())
        self.assertTrue(recover_ui._batch_completed(["-a", "3", recover_ui.MASK_FILE]))

    def test_the_history_says_what_a_chunk_batch_tried(self):
        self._hashcat_says(self.LAST_MASK_ONLY)
        recover_ui.run_attack("hashcat", self.DIGITS, "x", count=22220, confirm=False)
        history = self._history()
        self.assertIn("each of your chunks, then up to 4 digits", history)
        self.assertNotIn("every possible short ending", history)
        self.assertIn("no match", history)

    def test_a_batch_with_no_outcome_yet_is_not_shown_as_its_own_outcome(self):
        recover_ui.log("[2026-12-31 10:00] RUN -a 3 chunk-masks.hcmask#abc ##wallet")
        recover_ui.log("    asked --increment -a 6 frags.txt#abc ?d?d?d?d")
        (entry,) = recover_ui._parse_runlog(self._log())
        self.assertEqual(entry[2], "ran")
        self.assertIn("each of your chunks, then up to 4 digits", self._history())

    RAW_BYTE = ["-a", "3", b"caf\xe9?d".decode("utf-8", "surrogateescape")]

    def test_a_batch_with_a_byte_that_is_not_utf8_runs_and_goes_on_record(self):
        # --run hands on a mask as it was typed, and a byte MultiBit stored
        # (0xe9 for an e-acute) is no UTF-8 by itself
        self._hashcat_says('{"progress":[10,10],"devices":[]}\n')
        self.assertIsNone(recover_ui.run_attack("hashcat", self.RAW_BYTE, "x", confirm=False))
        self.assertTrue(recover_ui._batch_completed(self.RAW_BYTE))
        self.assertEqual(recover_ui.cumulative_tried(recover_ui.read_run_log()), 10)

    def test_a_batch_with_a_byte_that_is_not_utf8_is_searched_once(self):
        self._hashcat_says('{"progress":[10,10],"devices":[]}\n')
        recover_ui.run_attack("hashcat", self.RAW_BYTE, "x", confirm=False)
        self.said.clear()
        recover_ui.run_attack("hashcat", self.RAW_BYTE, "x", confirm=False)
        self.assertIn("already searched this batch", self.prose())

    def test_the_history_shows_a_batch_with_a_byte_that_is_not_utf8(self):
        self._hashcat_says('{"progress":[10,10],"devices":[]}\n')
        recover_ui.run_attack("hashcat", self.RAW_BYTE, "x", confirm=False)
        self.assertIn("no match", self._history())

    def test_a_batch_run_with_hashcats_files_in_its_own_folders_is_put_on_record(self):
        self._hashcat_says(self.LAST_MASK_ONLY)
        recover_ui.run_attack("hashcat", self.DIGITS, "x", count=22220, confirm=False)
        self.assertTrue(recover_ui.load_prefs().get("hashcat_kept_files_outside"))

    def test_a_batch_run_with_hashcats_files_in_the_working_folder_is_not(self):
        self.patch("hashcat_files_are_here", lambda: True)
        self._hashcat_says(self.LAST_MASK_ONLY)
        recover_ui.run_attack("hashcat", self.DIGITS, "x", count=22220, confirm=False)
        self.assertNotIn("hashcat_kept_files_outside", recover_ui.load_prefs())

    def test_a_batch_left_unrun_puts_nothing_on_record(self):
        self.drive(["n"])
        recover_ui.run_attack("hashcat", self.DIGITS, "x", count=22220, confirm=True)
        self.assertNotIn("hashcat_kept_files_outside", recover_ui.load_prefs())

    def test_chunks_then_typed_text_that_reads_like_a_batch_starting_are_searched_once(self):
        typed = ["-a", "6", "frags.txt", "x RUN y"]
        self._hashcat_says(self.LAST_MASK_ONLY)
        recover_ui.run_attack("hashcat", typed, "x", confirm=False)
        self.said.clear()
        recover_ui.run_attack("hashcat", typed, "x", confirm=False)
        self.assertIn("already searched this batch", self.prose())
        self.assertEqual(self._log().count("no match"), 1)

    def test_typed_text_that_reads_like_a_batch_starting_is_not_an_entry_of_its_own(self):
        recover_ui.log("[2026-12-31 10:00] RUN -a 3 chunk-masks.hcmask#abc ##wallet")
        recover_ui.log("    asked -a 6 frags.txt#abc [x] RUN y")
        recover_ui.log("    no match tried=18")
        (entry,) = recover_ui._parse_runlog(self._log())
        self.assertEqual(entry[1:], ["-a 6 frags.txt#abc [x] RUN y", "no match tried=18"])

    def test_an_entry_keeps_typed_text_that_holds_a_line_separator(self):
        recover_ui.log("[2026-12-31 10:00] RUN -a 3 a\u2028b?d ##wallet")
        recover_ui.log("    no match tried=10")
        (entry,) = recover_ui._parse_runlog(self._log())
        self.assertEqual(entry[1:], ["-a 3 a\u2028b?d ##wallet", "no match tried=10"])

    def test_an_entry_from_before_this_was_kept_reads_as_it_did(self):
        recover_ui.log("[2026-12-31 10:00] RUN -a 3 chunk-masks.hcmask#abc ##wallet")
        recover_ui.log("    no match tried=10000")
        self.assertIn("each of your chunks, then every possible short ending", self._history())

    def test_a_batch_that_runs_as_asked_gets_no_second_line(self):
        Path("rockyou.txt").write_text("a\n")
        self._hashcat_says('{"progress":[1,1],"devices":[]}\n')
        recover_ui.run_attack("hashcat", ["-a", "0", "rockyou.txt"], "x", confirm=False)
        self.assertNotIn("asked", self._log())

    def test_a_finished_file_of_masks_counts_every_mask(self):
        self._hashcat_says(self.LAST_MASK_ONLY)
        recover_ui.run_attack("hashcat", self.DIGITS, "x", count=22220, confirm=False)
        self.assertIn("no match tried=22220", self._log())
        self.assertEqual(recover_ui.cumulative_tried(self._log()), 22220)

    def test_a_batch_of_one_mask_keeps_the_count_hashcat_gave(self):
        self._hashcat_says('{"progress":[990,990],"devices":[]}\n')
        recover_ui.run_attack("hashcat", ["-a", "3", "?d?d?d"], "x", count=1000, confirm=False)
        self.assertIn("no match tried=990", self._log())

    def test_a_file_of_masks_with_no_size_given_keeps_the_count_hashcat_gave(self):
        self._hashcat_says(self.LAST_MASK_ONLY)
        recover_ui.run_attack("hashcat", self.DIGITS, "x", confirm=False)
        self.assertIn("no match tried=10000", self._log())

    def test_a_jump_into_a_file_of_masks_counts_from_where_it_jumped(self):
        self._hashcat_says(self.LAST_MASK_ONLY)
        recover_ui.run_attack("hashcat", self.DIGITS, "x", count=22220, confirm=False, skip=5)
        self.assertIn("no match tried=10005", self._log())


class ABatchHashcatLeftPartOfOutTests(FlowHarness):
    """hashcat drops a rule or a mask it cannot run, says so in one line, and
    still ends the batch as exhausted, with the exit code of a batch it
    searched in full. Such a batch is no 'no match'."""

    WRAPPED = ["-a", "0", "words.txt", "-r", "shape.rule"]
    RAN_TO_ITS_END = '{"progress":[54,54],"devices":[]}\n'
    RULE_TOO_LONG = ("Cannot convert rule for use on OpenCL device in file shape.rule "
                     "on line 2: ^a^b\n")
    RULE_MALFORMED = "Skipping invalid or unsupported rule in file my.rule on line 1: $\n"
    MASK_TOO_LONG = "Invalid mask length.\n"
    MASK_OUT_OF_RANGE = ("Skipping mask '?d?d' because it is larger than the maximum "
                         "password length.\n")

    def setUp(self):
        super().setUp()
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        Path("words.txt").write_text("sunshine\n")
        Path("shape.rule").write_text(":\n^a^b\n")
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.drive([])

    def _run(self, *lines, code=1):
        class Popen:
            def __init__(self, cmd, **kw):
                self.returncode = None
                self.stdout = iter(lines)

            def wait(self, timeout=None):
                self.returncode = code

            def terminate(self):
                pass

            def kill(self):
                pass
        self.patch("Popen", Popen, obj=recover_ui.subprocess)
        return recover_ui.run_attack("hashcat", self.WRAPPED, "x", count=1350, confirm=False)

    def _log(self):
        return Path("runlog.txt").read_text(encoding="utf-8")

    def test_it_is_not_called_a_no_match_on_screen_or_in_the_log(self):
        found = self._run(self.RULE_TOO_LONG, self.RAN_TO_ITS_END)
        self.assertIs(found, recover_ui.DID_NOT_FINISH)
        self.assertNotIn("no match", self.prose())
        self.assertNotIn("no match", self._log())

    def test_it_is_not_counted_as_searched_and_runs_again_when_asked(self):
        self._run(self.RULE_TOO_LONG, self.RAN_TO_ITS_END)
        self.assertFalse(recover_ui._batch_completed(self.WRAPPED))
        self.assertIs(self._run(self.RULE_TOO_LONG, self.RAN_TO_ITS_END),
                      recover_ui.DID_NOT_FINISH)
        self.assertNotIn("already searched", self.prose())

    def test_the_screen_says_it_was_not_searched_in_full_and_where_to_read_why(self):
        self._run(self.RULE_TOO_LONG, self.RULE_TOO_LONG, self.RULE_MALFORMED,
                  self.RAN_TO_ITS_END)
        self.assertIn("hashcat left part of this batch out, so it was not searched in full. "
                      f"{recover_ui.DETAIL_LOG} has what hashcat said.", self.prose())

    def test_each_of_hashcats_notices_counts(self):
        for notice in (self.RULE_TOO_LONG, self.RULE_MALFORMED, self.MASK_TOO_LONG,
                       self.MASK_OUT_OF_RANGE):
            with self.subTest(notice=notice):
                self.assertIs(self._run(notice, self.RAN_TO_ITS_END),
                              recover_ui.DID_NOT_FINISH)

    def test_a_notice_counts_where_it_follows_hashcats_key_prompt_on_the_line(self):
        prompted = "[s]tatus [p]ause [b]ypass [c]heckpoint [f]inish [q]uit => Invalid mask length.\n"
        self.assertIs(self._run(prompted, self.RAN_TO_ITS_END), recover_ui.DID_NOT_FINISH)

    def test_the_notices_are_kept_in_the_detail_log(self):
        self._run(self.RULE_TOO_LONG, self.RAN_TO_ITS_END)
        self.assertIn("on line 2: ^a^b", Path(recover_ui.DETAIL_LOG).read_text())

    def test_the_history_says_part_of_it_was_left_out(self):
        self._run(self.RULE_TOO_LONG, self.RAN_TO_ITS_END)
        self.said.clear()
        recover_ui._show_history()
        self.assertIn("hashcat left part of it out", self.prose())
        self.assertNotIn("no match", self.prose())

    def test_its_guesses_are_not_added_to_the_count_of_those_tried(self):
        self._run(self.RULE_TOO_LONG, self.RAN_TO_ITS_END)
        self.assertEqual(recover_ui.cumulative_tried(self._log()), 0)

    def test_a_status_line_that_quotes_a_mask_reading_like_a_notice_is_no_notice(self):
        quoting = ('{"progress":[54,54],"guess":{"guess_mask":"Invalid mask"},'
                   '"devices":[]}\n')
        self.assertIsNone(self._run(quoting))
        self.assertIn("no match tried=54", self._log())

    def test_a_password_found_with_a_rule_left_out_is_still_found(self):
        found = self._run(self.RULE_TOO_LONG, "$multibit$1*aa*bb:hunter2\n", code=0)
        self.assertEqual(found, "hunter2")

    def test_a_batch_searched_in_full_is_still_a_no_match(self):
        self.assertIsNone(self._run(self.RAN_TO_ITS_END))
        self.assertTrue(recover_ui._batch_completed(self.WRAPPED))
        self.assertNotIn("left out", self.prose())

    def test_a_batch_hashcat_gave_up_on_is_still_reported_as_stopped(self):
        found = self._run(self.RULE_MALFORMED, "No valid rules left.\n", code=255)
        self.assertIs(found, recover_ui.DID_NOT_FINISH)
        self.assertIn("hashcat stopped (code 255)", self.prose())
        self.assertNotIn("left out", self.prose())


class AWrapTooLongForARuleTests(FlowHarness):
    """hashcat takes 31 functions in a rule, one for each character put around
    a word. A shape's longer ways to wrap the word are left out before hashcat
    is run, counted out of its size, and put on record."""

    BOTH_SIDES = [("chunks",), ("list",), ("chunks",)]
    RAN_TO_ITS_END = '{"progress":[54,54],"devices":[]}\n'

    def setUp(self):
        super().setUp()
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        Path("words.txt").write_text("sunshine\ndragon\n")
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.drive([])
        self._chunks("correcthorsebattery", "staple2013xyz")

    def _chunks(self, *bases):
        recover_ui._rebuild_frags(list(bases), [""])
        self.around = recover_ui._affix_chunk_words("frags.txt")
        sides = ([("chunks",)], [("chunks",)], self.around)
        self.too_long = recover_ui.ways_too_long_to_wrap(*sides)
        self.every_way = len(self.around) ** 2

    def _built(self):
        return recover_ui._compile_built(self.BOTH_SIDES, "frags.txt", "words.txt")

    def _hashcat_runs_to_its_end(self):
        class Popen:
            def __init__(self, cmd, **kw):
                self.returncode = None
                self.stdout = iter([AWrapTooLongForARuleTests.RAN_TO_ITS_END])

            def wait(self, timeout=None):
                self.returncode = 1

            def terminate(self):
                pass

            def kill(self):
                pass
        self.patch("Popen", Popen, obj=recover_ui.subprocess)

    def test_these_chunks_have_ways_that_fit_and_ways_that_do_not(self):
        self.assertGreater(self.too_long, 0)
        self.assertGreater(self.every_way, self.too_long)

    def test_the_rule_file_holds_only_the_ways_hashcat_will_run(self):
        self._built()
        rules = Path(recover_ui.AFFIX_RULE_FILE).read_text().splitlines()
        self.assertEqual(len(rules), self.every_way - self.too_long)
        self.assertLessEqual(max(rule.count("^") + rule.count("$") for rule in rules), 31)

    def test_the_shape_is_sized_by_the_ways_it_will_run(self):
        built = self._built()
        self.assertEqual(built["size"], (self.every_way - self.too_long) * 2)
        self.assertEqual(built["left_out"], self.too_long)

    def test_the_search_sizes_the_shape_the_same_before_it_builds_it(self):
        size, kind = recover_ui._node_cost((tuple(self.BOTH_SIDES), 0), "frags.txt", "words.txt")
        self.assertEqual((size, kind), (self._built()["size"], "rules"))

    def test_a_shape_with_no_way_short_enough_is_refused_and_never_queued(self):
        self._chunks("correcthorsebattery")
        with self.assertRaises(ValueError) as refused:
            self._built()
        self.assertIn("31 characters", str(refused.exception))
        node = (tuple(self.BOTH_SIDES), 0)
        self.assertEqual(recover_ui._node_cost(node, "frags.txt", "words.txt"),
                         (float("inf"), None))

    def _build_it_by_hand(self):
        parts = list(reversed(self.BOTH_SIDES))
        self.patch("_ask_part", lambda *a, **k: parts.pop() if parts else None)
        self.patch("_say_estimate", lambda *a, **k: None)
        self.patch("_run_built", lambda *a, **k: None)
        self.drive(["y", "n"])
        recover_ui.build_attempt("hc", "frags.txt", "words.txt")
        return self.prose()

    def test_building_the_shape_says_how_many_ways_are_left_out_and_why(self):
        prose = self._build_it_by_hand()
        self.assertIn(f"{self.too_long} of the {self.every_way} ways to wrap the word "
                      "are left out", prose)
        self.assertIn("more than 31 characters", prose)
        self.assertLess(prose.index("are left out"), prose.index("Run it?"))

    def test_a_shape_with_every_way_short_enough_says_nothing_of_it(self):
        self._chunks("hunter")
        self.assertNotIn("left out", self._build_it_by_hand())

    def test_the_run_log_keeps_how_many_ways_were_left_out(self):
        self._hashcat_runs_to_its_end()
        self.assertIsNone(recover_ui._run_built("hashcat", self._built(), "x"))
        log = Path("runlog.txt").read_text(encoding="utf-8")
        self.assertIn(f"no match tried=54 left_out={self.too_long * 2}", log)

    def test_the_history_says_ways_were_left_out_of_a_batch_that_found_nothing(self):
        self._hashcat_runs_to_its_end()
        recover_ui._run_built("hashcat", self._built(), "x")
        self.said.clear()
        recover_ui._show_history()
        self.assertIn(f"no match ({self.too_long * 2} guesses too long for hashcat were left out)",
                      self.prose())

    def test_a_batch_with_nothing_left_out_is_logged_as_it_always_was(self):
        self._chunks("hunter")
        self._hashcat_runs_to_its_end()
        recover_ui._run_built("hashcat", self._built(), "x")
        self.assertIn("no match tried=54\n", Path("runlog.txt").read_text(encoding="utf-8"))

    def test_the_search_sizes_two_lists_by_the_rules_that_will_be_written(self):
        Path("frags.txt").write_text("hunter\n" + "x" * 32 + "\n")
        Path("words.txt").write_text("sunshine\ndragon\nlondon\n")
        for shape in ([("chunks",), ("list",)], [("list",), ("chunks",)]):
            built = recover_ui._compile_built(shape, "frags.txt", "words.txt")
            self.assertEqual(built["size"], 1 * 3, shape)
            self.assertEqual(recover_ui._node_cost((tuple(shape), 0), "frags.txt", "words.txt"),
                             (built["size"], "rules"), shape)

    def test_the_run_log_keeps_the_guesses_a_long_chunk_took_out_of_two_lists(self):
        Path("frags.txt").write_text("hunter\n" + "x" * 32 + "\n")
        Path("words.txt").write_text("sunshine\ndragon\nlondon\n")
        self._hashcat_runs_to_its_end()
        for shape in ([("chunks",), ("list",)], [("list",), ("chunks",)]):
            built = recover_ui._compile_built(shape, "frags.txt", "words.txt")
            recover_ui._run_built("hashcat", built, "x")
        log = Path("runlog.txt").read_text(encoding="utf-8")
        self.assertEqual(log.count("no match tried=54 left_out=3\n"), 2)

    def test_two_big_lists_glued_whole_leave_nothing_out(self):
        self.patch("WORKSHOP_RULE_CAP", 1, obj=sys.modules[recover_ui.compile_attempt.__module__])
        Path("frags.txt").write_text("hunter\n" + "x" * 32 + "\n")
        Path("words.txt").write_text("sunshine\ndragon\nlondon\n")
        built = recover_ui._compile_built([("chunks",), ("list",)], "frags.txt", "words.txt")
        self.assertEqual(built["args"][:2], ["-a", "1"])
        self.assertEqual(built["guesses_left_out"], 0)

    def test_the_first_run_logs_what_a_long_chunk_took_out_of_its_rule_batches(self):
        Path("frags.txt").write_text("hunter\nHunter\n" + "x" * 32 + "\n")
        Path("words.txt").write_text("sunshine\ndragon\n")
        given = {}
        self.patch("run_attack", lambda hashcat, args, *a, left_out=0, **k:
                   given.__setitem__(tuple(args), left_out))
        self.patch("pause", lambda *a, **k: None)
        recover_ui._run_the_common_shapes("hashcat", "frags.txt", "words.txt")
        rule = recover_ui.FRAG_RULE_FILE
        self.assertEqual(given[("-a", "0", "words.txt", "-r", rule)], 1 * 2)
        self.assertEqual(given[("-a", "0", "frags.txt", "-r", rule)], 1 * 3)
        self.assertEqual(given[("-a", "0", "frags.txt")], 0)

    def test_two_lists_with_nothing_a_rule_can_carry_are_never_queued(self):
        Path("frags.txt").write_text("x" * 32 + "\n")
        shape = (("chunks",), ("list",))
        self.assertEqual(recover_ui._node_cost((shape, 0), "frags.txt", "words.txt"),
                         (float("inf"), None))

    def test_every_line_said_of_a_left_out_wrap_fits_an_80_column_terminal(self):
        self._build_it_by_hand()
        for line in re.sub(r"\x1b\[[0-9;]*m", "", self.screen()).splitlines():
            self.assertLessEqual(len(line), 80, line)


class CrackedBatchRerunTests(FlowHarness):
    class _CrackPopen:
        def __init__(self, cmd, **kw):
            self.cmd = list(cmd)
            self.returncode = None
            self.stdout = iter(['{"progress":[500],"devices":[]}\n',
                                "$multibit$1*s*c:FOUNDPW\n"])

        def wait(self, timeout=None):
            self.returncode = 0

        def terminate(self):
            pass

        def kill(self):
            pass

    class _CrackThenCtrlC(_CrackPopen):
        def __init__(self, cmd, **kw):
            super().__init__(cmd, **kw)
            self.stdout = self._lines()

        def _lines(self):
            yield "$multibit$1*s*c:FOUNDPW\n"
            raise KeyboardInterrupt

    def _stopped_in_the_instant_of_a_find(self, **kw):
        Path("rockyou.txt").write_text("a\n")
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("Popen", self._CrackThenCtrlC, obj=recover_ui.subprocess)
        self.drive([])
        return recover_ui.run_attack("hashcat", ["-a", "0", "rockyou.txt"], "x",
                                     count=None, confirm=False, **kw)

    def test_a_password_found_as_ctrl_c_lands_is_kept(self):
        self.assertEqual(self._stopped_in_the_instant_of_a_find(), "FOUNDPW")
        log = Path("runlog.txt").read_text(encoding="utf-8")
        self.assertIn("CRACKED", log)
        self.assertNotIn("stopped by you", log)

    def test_an_unattended_search_keeps_it_too(self):
        self.assertEqual(self._stopped_in_the_instant_of_a_find(interruptible=True), "FOUNDPW")

    def _log(self, args, outcome):
        recover_ui.log(f"[t] RUN {recover_ui._batch_signature(args)}")
        recover_ui.log("    " + outcome)

    def test_a_cracked_batch_reruns_instead_of_skipping(self):
        Path("rockyou.txt").write_text("a\n")
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        args = ["-a", "0", "rockyou.txt"]
        self._log(args, "CRACKED (password kept in memory only) tried=99")
        ran = []
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("Popen", lambda cmd, **kw: ran.append(list(cmd)) or self._CrackPopen(cmd),
                   obj=recover_ui.subprocess)
        self.drive([])
        pw = recover_ui.run_attack("hashcat", args, "chunk then word", confirm=False)
        self.assertEqual(pw, "FOUNDPW")
        self.assertTrue(ran)                               # it re-ran, did not skip
        self.assertIn("already found your password", self.screen())

    def test_the_rerun_jumps_back_with_skip_from_the_logged_position(self):
        Path("rockyou.txt").write_text("a\n")
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        args = ["-a", "0", "rockyou.txt"]
        self._log(args, "CRACKED (password kept in memory only) tried=85394980864 pos=14000000")
        seen = []
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("Popen", lambda cmd, **kw: seen.append(list(cmd)) or self._CrackPopen(cmd),
                   obj=recover_ui.subprocess)
        self.drive([])
        recover_ui.run_attack("hashcat", args, "chunk then word", confirm=False)
        batch = seen[0]
        self.assertIn("--skip", batch)
        self.assertEqual(int(batch[batch.index("--skip") + 1]),
                         14000000 - recover_ui.WINNER_SKIP_MARGIN)   # from pos=, not tried=

    def test_a_position_stored_for_other_list_contents_is_not_used(self):
        # Same file name, same arguments, different guesses inside: the place
        # the first batch found the password means nothing in the second.
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        args = ["-a", "3", "chunk-masks.hcmask"]
        Path("chunk-masks.hcmask").write_text("sun?d?d\n")
        recover_ui.save_prefs({"winner": {"args": args, "near": 90_000_000,
                                          "signature": recover_ui._batch_signature(args)}})
        Path("chunk-masks.hcmask").write_text("moon?d?d?d\n")
        self._log(args, "CRACKED (password kept in memory only) tried=500 pos=200000")
        seen = []
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("_fast_wordmask", lambda a: a)
        self.patch("Popen", lambda cmd, **kw: seen.append(list(cmd)) or self._CrackPopen(cmd),
                   obj=recover_ui.subprocess)
        self.drive([])
        recover_ui.run_attack("hashcat", args, "chunk then digits", confirm=False)
        batch = seen[0]
        self.assertEqual(int(batch[batch.index("--skip") + 1]),
                         200000 - recover_ui.WINNER_SKIP_MARGIN)

    def test_a_no_match_batch_still_skips(self):
        Path("rockyou.txt").write_text("a\n")
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        args = ["-a", "0", "rockyou.txt"]
        self._log(args, "no match tried=1")
        ran = []
        self.patch("Popen", lambda cmd, **kw: ran.append(1), obj=recover_ui.subprocess)
        self.drive([])
        pw = recover_ui.run_attack("hashcat", args, "chunk then word", confirm=False)
        self.assertIsNone(pw)
        self.assertEqual(ran, [])                          # skipped, never launched
        self.assertIn("already searched this batch", self.screen())

    def test_the_cracked_plain_never_reaches_the_detail_log(self):
        # The one guarantee: the found password is read from hashcat's output and
        # kept in memory, never written to disk. hashcat-details.log captures the
        # rest of hashcat's chatter, so this pins that the plain is not among it -
        # a change that routed the cracked line to the detail file would fail here.
        Path("rockyou.txt").write_text("a\n")
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        args = ["-a", "0", "rockyou.txt"]
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("Popen", lambda cmd, **kw: self._CrackPopen(cmd), obj=recover_ui.subprocess)
        self.drive([])
        pw = recover_ui.run_attack("hashcat", args, "chunk then word", confirm=False)
        self.assertEqual(pw, "FOUNDPW")                    # the plain WAS produced
        detail = Path(recover_ui.DETAIL_LOG).read_text(encoding="utf-8")
        self.assertNotIn("FOUNDPW", detail)                # ...and still kept off disk
        runlog = Path("runlog.txt").read_text(encoding="utf-8")
        self.assertNotIn("FOUNDPW", runlog)

    def test_a_cracked_line_in_any_other_layout_is_kept_off_disk_too(self):
        Path("rockyou.txt").write_text("a\n")
        Path("hash.txt").write_text("$multibit$1*aa*bb")

        class OddSeparator(self._CrackPopen):
            def __init__(self, cmd, **kw):
                super().__init__(cmd, **kw)
                self.stdout = iter(["$multibit$1*s*c,FOUNDPW\n"])

        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("Popen", lambda cmd, **kw: OddSeparator(cmd), obj=recover_ui.subprocess)
        self.drive([])
        recover_ui.run_attack("hashcat", ["-a", "0", "rockyou.txt"], "x", confirm=False)
        detail = Path(recover_ui.DETAIL_LOG).read_text(encoding="utf-8")
        self.assertNotIn("FOUNDPW", detail)

    def _found_when_hashcat_prints(self, *output):
        Path("rockyou.txt").write_text("a\n")
        Path("hash.txt").write_text("$multibit$1*aa*bb")

        class Printing(self._CrackPopen):
            def __init__(self, cmd, **kw):
                super().__init__(cmd, **kw)
                self.stdout = iter(output)

        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("Popen", lambda cmd, **kw: Printing(cmd), obj=recover_ui.subprocess)
        self.drive([])
        return recover_ui.run_attack("hashcat", ["-a", "0", "rockyou.txt"], "x", confirm=False)

    def test_a_found_password_keeps_the_spaces_hashcat_printed_at_its_end(self):
        # hashcat 6.2.6 prints a password that ends in spaces as it is, where
        # 7.1.2 and 8.1.0 wrap it as $HEX[...]
        self.assertEqual(self._found_when_hashcat_prints("$multibit$1*s*c:hunter2  \n"), "hunter2  ")

    def test_a_found_password_keeps_its_end_when_the_line_ends_as_windows_ends_one(self):
        self.assertEqual(self._found_when_hashcat_prints("$multibit$1*s*c:hunter2 \r\n"), "hunter2 ")

    def test_a_found_password_keeps_a_space_at_its_start(self):
        self.assertEqual(self._found_when_hashcat_prints("$multibit$1*s*c: hunter2\n"), " hunter2")

    def test_the_cracked_line_is_read_after_the_prompt_hashcat_blanks_out(self):
        blanked = "\r" + " " * 60 + "\r"
        self.assertEqual(self._found_when_hashcat_prints(blanked + "$multibit$1*s*c:hunter2\n"), "hunter2")

    def test_a_wrapped_password_is_unwrapped_to_the_bytes_it_stands_for(self):
        self.assertEqual(self._found_when_hashcat_prints("$multibit$1*s*c:$HEX[68756e7465723220]\n"), "hunter2 ")

    def _detail_log_after_hashcat_prints(self, *lines):
        Path("rockyou.txt").write_text("a\n")
        Path("hash.txt").write_text("$multibit$1*aa*bb")

        class Printing(self._CrackPopen):
            def __init__(self, cmd, **kw):
                super().__init__(cmd, **kw)
                self.stdout = iter(line + "\n" for line in lines)

        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("Popen", lambda cmd, **kw: Printing(cmd), obj=recover_ui.subprocess)
        self.drive([])
        recover_ui.run_attack("hashcat", ["-a", "0", "rockyou.txt"], "x", confirm=False)
        return Path(recover_ui.DETAIL_LOG).read_text(encoding="utf-8")

    def test_hashcat_8s_json_cracked_line_is_kept_off_disk(self):
        hash_hex = "$multibit$1*s*c".encode().hex()
        detail = self._detail_log_after_hashcat_prints(
            '{ "hash_hex": "%s", "password_hex": "464f554e445057" }' % hash_hex)
        self.assertNotIn("464f554e445057", detail)

    def test_a_cracked_line_behind_colour_codes_is_kept_off_disk(self):
        detail = self._detail_log_after_hashcat_prints(
            "\x1b[32m$multibit$1*s*c:FOUNDPW\x1b[0m")
        self.assertNotIn("FOUNDPW", detail)

    def test_a_broken_status_line_that_names_the_hash_is_dropped_not_logged(self):
        detail = self._detail_log_after_hashcat_prints(
            '{"progress":[1,2],"target":"$multibit$1*s*c", broken')
        self.assertNotIn("broken", detail)

    def test_ordinary_hashcat_chatter_still_reaches_the_detail_log(self):
        detail = self._detail_log_after_hashcat_prints("Dictionary cache hit:", "Started: now")
        self.assertIn("Dictionary cache hit:", detail)
        self.assertIn("Started: now", detail)


class WizardStepTests(FlowHarness):
    def _patch_steps(self, calls):
        self.patch("clear_screen", lambda: calls.append("clear"))
        self.patch("do_hash_step", lambda: calls.append("hash") or "k")
        self.patch("do_rockyou_step", lambda: calls.append("rockyou") or "words")
        self.patch("do_fragments_step", lambda w: calls.append("frags") or "f")

    def test_steps_run_in_order_going_forward(self):
        calls = []
        self._patch_steps(calls)
        self.drive([""])                         # Enter at the step-2 foot: carry on
        key, words, frags = recover_ui._collect_setup()
        self.assertEqual([c for c in calls if c != "clear"],
                         ["hash", "rockyou", "frags"])
        self.assertEqual((key, words, frags), ("k", "words", "f"))

    def test_b_goes_back_one_step(self):
        calls = []
        self._patch_steps(calls)
        self.drive(["b", ""])                    # at the step-2 foot go back to 1, then on
        recover_ui._collect_setup()
        self.assertEqual([c for c in calls if c != "clear"],
                         ["hash", "rockyou", "hash", "rockyou", "frags"])

    def test_the_screen_clears_once_per_step(self):
        calls = []
        self._patch_steps(calls)
        self.drive([""])
        recover_ui._collect_setup()
        self.assertEqual(calls.count("clear"), 3)

    def test_first_step_advances_without_a_back_option(self):
        calls = []
        self._patch_steps(calls)
        asked = []
        self.patch("ask", lambda q="": asked.append(q) or "")
        recover_ui._collect_setup()
        self.assertEqual(len(asked), 2)          # step 1's pause, then step 2's back prompt
        self.assertNotIn("go back", asked[0])    # leaving step 1 can't go anywhere back
        self.assertIn("go back", asked[1])       # leaving step 2 can return to step 1


class PrepBeforeOfflineTests(FlowHarness):
    def test_prep_tells_you_to_open_the_guides_while_online(self):
        self.drive([])
        recover_ui.prep_before_offline()
        screen = self.screen()
        self.assertIn("Open the guide pages", screen)
        self.assertIn("electrum.readthedocs.io", screen)
        self.assertIn("tails.net", screen)
        self.assertIn("address", screen.lower())

    def test_prep_says_where_electrum_comes_from_and_how_to_check_it(self):
        self.drive([])
        recover_ui.prep_before_offline()
        prose = self.prose()
        self.assertIn("Download it from electrum.org and nowhere else", prose)
        self.assertIn("electrum.readthedocs.io/en/latest/gpg-check.html", prose)
        self.assertIn("6694 D8DE 7BE8 EE56 31BE D950 2BD5 824B 7F94 70E6", prose)

    def test_prep_lists_what_signing_offline_needs(self):
        self.drive([])
        recover_ui.prep_before_offline()
        prose = self.prose()
        self.assertIn("coldstorage.html", prose)
        self.assertIn("stays online", prose)
        self.assertIn("USB stick", prose)

    def test_prep_says_the_password_will_only_ever_be_on_paper(self):
        self.drive([])
        recover_ui.prep_before_offline()
        prose = self.prose()
        self.assertIn("Keep a pen and paper by you", prose)
        self.assertIn("The password is never saved", prose)
        self.assertIn("the paper is the only copy", prose)

    def test_every_line_of_the_prep_screen_fits_an_80_column_terminal(self):
        self.drive([])
        recover_ui.prep_before_offline()
        for line in self.screen().splitlines():
            self.assertLessEqual(len(line), 80, line)

    def test_the_first_heads_up_names_what_signing_offline_needs(self):
        self.drive([])
        recover_ui.prep_heads_up()
        prose = self.prose()
        self.assertNotIn("sweep wallet", prose)
        self.assertIn("second device that stays online", prose)
        self.assertIn("USB stick", prose)

    def test_one_computer_in_two_roles_is_offered_only_where_tails_can_start(self):
        self.drive([])
        recover_ui.prep_before_offline()
        prose = self.prose()
        self.assertIn("Only one computer?", prose)
        self.assertIn("a Mac with an Apple chip cannot", prose)

    def test_prep_does_not_tell_you_to_stay_online(self):
        # the old wording ("don't disconnect until done") was the contradiction:
        # by the time we reach a secret, they're already offline
        self.drive([])
        recover_ui.prep_before_offline()
        self.assertNotIn("don't disconnect", self.screen().lower())


class ChooseSweepLocationTests(FlowHarness):
    def test_choosing_here_stores_here(self):
        self.drive(["1"])
        self.assertEqual(recover_ui.choose_sweep_location(), recover_ui.SWEEP_HERE)
        self.assertEqual(recover_ui.load_prefs().get("sweep_where"), recover_ui.SWEEP_HERE)

    def test_choosing_a_clean_machine_stores_tails_and_names_reveal(self):
        self.drive(["2"])
        self.assertEqual(recover_ui.choose_sweep_location(), recover_ui.SWEEP_TAILS)
        self.assertEqual(recover_ui.load_prefs().get("sweep_where"), recover_ui.SWEEP_TAILS)
        self.assertIn("--reveal", self.screen())

    def test_blank_defaults_to_here(self):
        self.drive([""])
        self.assertEqual(recover_ui.choose_sweep_location(), recover_ui.SWEEP_HERE)

    def test_neither_choice_promises_that_one_machine_does_everything(self):
        self.drive(["1"])
        recover_ui.choose_sweep_location()
        self.assertNotIn("do it all here", self.prose())
        self.assertIn("second device", self.prose())

    def test_the_tails_choice_says_which_computers_can_start_tails(self):
        # Tails needs an x86-64 processor, so the Mac most people run this on
        # today cannot be the clean machine
        self.drive(["2"])
        recover_ui.choose_sweep_location()
        prose = self.prose()
        self.assertIn("Tails starts on most PCs", prose)
        self.assertIn("not on a Mac with an Apple chip", prose)

    def test_every_line_of_the_choice_fits_an_80_column_terminal(self):
        self.drive(["1"])
        recover_ui.choose_sweep_location()
        for line in re.sub(r"\x1b\[[0-9;]*m", "", self.screen()).splitlines():
            self.assertLessEqual(len(line), 80, line)


class ImportWalkthroughTests(FlowHarness):
    def test_the_key_goes_into_a_wallet_on_this_machine(self):
        self.drive([])
        recover_ui.import_walkthrough()
        prose = self.prose()
        self.assertIn("on this offline machine", prose)
        self.assertIn("imports Bitcoin addresses or private keys", prose)

    def test_the_wallet_file_that_now_holds_the_key_gets_a_password(self):
        self.drive([])
        recover_ui.import_walkthrough()
        self.assertIn("encrypts the wallet file", self.prose())

    def test_the_key_is_taken_off_the_clipboard_after_pasting(self):
        self.drive([])
        recover_ui.import_walkthrough()
        self.assertIn("off the clipboard", self.prose())


class SignWalkthroughTests(FlowHarness):
    def test_walkthrough_gates_the_address_and_the_fee(self):
        self.drive(["y", "y", "y", "y"])
        recover_ui.sign_walkthrough()
        screen = self.screen().lower()
        self.assertIn("destination matches your address", screen)
        self.assertIn("fee", screen)

    def test_it_says_why_a_sweep_command_cannot_do_this_offline(self):
        self.drive(["y", "y", "y", "y"])
        recover_ui.sign_walkthrough()
        prose = self.prose()
        self.assertIn("only works online", prose)
        self.assertIn("electrum.readthedocs.io/en/latest/coldstorage.html", prose)

    def test_an_online_device_writes_the_transaction_from_the_address_alone(self):
        self.drive(["y", "y", "y", "y"])
        recover_ui.sign_walkthrough()
        prose = self.prose()
        self.assertIn("that address instead of a key", prose)
        self.assertIn("can see the coins and cannot spend them", prose)

    def test_the_unsigned_transaction_travels_as_a_file(self):
        self.drive(["y", "y", "y", "y"])
        recover_ui.sign_walkthrough()
        self.assertIn("A QR code leaves out", self.prose())

    def test_it_says_what_a_restart_costs_someone_whose_one_computer_runs_tails(self):
        # Tails keeps nothing, so the wallet holding the key is gone by the
        # time such a person comes back with the transaction to sign
        self.drive(["y", "y", "y", "y"])
        recover_ui.sign_walkthrough()
        prose = self.prose()
        self.assertIn("Tails forgets the wallet you just made when it shuts down", prose)
        self.assertIn("run sh run.sh --reveal again", prose)
        self.assertIn("carry on from step 4", prose)
        self.assertLess(prose.index("Tails forgets the wallet"),
                        prose.index("3. There, send the whole balance"))

    def test_every_line_of_the_signing_steps_fits_an_80_column_terminal(self):
        self.drive(["y", "y", "y", "y"])
        recover_ui.sign_walkthrough()
        recover_ui.broadcast_step()
        for line in re.sub(r"\x1b\[[0-9;]*m", "", self.screen()).splitlines():
            self.assertLessEqual(len(line), 80, line)

    def test_the_checks_are_made_on_the_machine_that_signs(self):
        self.drive(["y", "y", "y", "y"])
        recover_ui.sign_walkthrough()
        self.assertIn("What this machine shows is what you sign", self.prose())

    def test_nothing_in_it_needs_the_key_back_on_screen(self):
        self.drive(["y", "y", "y", "y"])
        recover_ui.sign_walkthrough()
        self.assertNotIn("shown above", self.prose())
        self.assertNotIn("Sweep box", self.prose())

    def test_a_no_on_the_address_keeps_asking_before_moving_on(self):
        asked = []
        # say no to the address check twice, then yes; yes to the fee
        answers = iter(["n", "n", "y", "y", "y", "y"])
        self.patch("yesno", lambda q, default_yes=True: asked.append(q) or next(answers) == "y")
        self.drive([])
        recover_ui.sign_walkthrough()
        self.assertIn("address-swapping malware", self.prose())   # the warning showed
        # address asked 3 times (two no's + a yes), then the rest once each
        self.assertEqual(asked.count(asked[0]), 3)

    def test_the_checks_line_up_under_the_steps_they_belong_to(self):
        asked = []
        self.patch("yesno", lambda q, default_yes=True: asked.append(q) or True)
        self.drive([])
        recover_ui.sign_walkthrough()
        self.assertEqual(len(asked), 4)
        for question in asked:
            self.assertEqual(len(question) - len(question.lstrip()), 5, question)

    def test_a_no_on_the_fee_says_what_an_unverified_fee_means(self):
        answers = iter(["y", "y", "y", "n", "y"])
        self.patch("yesno", lambda q, default_yes=True: next(answers) == "y")
        self.drive([])
        recover_ui.sign_walkthrough()
        self.assertIn("could not verify the fee", self.prose())

    def _answering(self, *answers):
        answers = iter(answers)
        asked = []
        self.patch("yesno", lambda q, default_yes=True: asked.append(q) or next(answers) == "y")
        self.drive([])
        recover_ui.sign_walkthrough()
        return asked

    def test_a_transaction_that_pays_a_second_address_is_not_signed(self):
        asked = self._answering("y", "n", "y", "y", "y")
        self.assertEqual(sum("no other" in question for question in asked), 2)
        prose = self.prose()
        self.assertIn("Don't sign. A second output sends part of your coins", prose)
        self.assertIn("Max", prose)

    def test_a_transaction_that_leaves_coins_behind_is_not_signed(self):
        asked = self._answering("y", "y", "n", "y", "y")
        self.assertEqual(sum("whole balance" in question for question in asked), 2)
        self.assertIn("stays at the old address", self.prose())

    def test_every_check_refuses_to_default_to_yes(self):
        defaults = []
        self.patch("yesno", lambda q, default_yes=True: defaults.append(default_yes) or True)
        self.drive([])
        recover_ui.sign_walkthrough()
        self.assertEqual(defaults, [False] * 4)

    def test_the_balance_to_check_against_is_written_down_online(self):
        self.drive(["y", "y", "y", "y"])
        recover_ui.sign_walkthrough()
        prose = self.prose()
        self.assertLess(prose.index("Write the balance down"), prose.index("3. There, send"))

    def _broadcast(self):
        self.drive([])
        self.patch("pause", lambda prompt="": self.said.append(prompt))  # capture the step prompts
        recover_ui.broadcast_step()
        return self.prose().lower()

    def test_the_online_device_sends_it_and_each_step_is_confirmed(self):
        s = self._broadcast()
        self.assertIn("back to the online device", s)
        self.assertIn("sent?", s)                     # each step is its own confirmation
        self.assertIn("block explorer", s)
        self.assertIn("confirmations", s)

    def test_the_wallet_made_from_the_key_is_deleted_once_the_sweep_has_confirmed(self):
        s = self._broadcast()
        self.assertLess(s.index("confirmations"),
                        s.index("delete the wallet you made from the key"))

    def test_the_broadcast_step_does_not_say_to_reconnect(self):
        # this process still holds the key and the password, and the working
        # folder has not been offered for wiping yet
        self.assertNotIn("wifi", self._broadcast())

    def test_broadcasting_no_longer_offers_to_put_this_machine_online(self):
        self.assertNotIn("broadcast from this machine", self._broadcast())


class WinRevealTests(FlowHarness):
    def test_both_the_password_and_the_wif_show_behind_the_gate(self):
        Path("w.key").write_text("x")
        self.patch("_saved_key_path", lambda: "w.key")
        self.patch("decrypt_best", lambda k, pw: (FORGED_KEY + " extradata", b""))
        self.patch("camera_warning", lambda what: True)
        self.patch("sign_walkthrough", lambda: None)
        self.drive([])
        recover_ui.win("SECRETPW123")
        screen = self.screen()
        self.assertIn("SECRETPW123", screen)            # the password they hunted for
        self.assertIn(FORGED_KEY, screen)         # and the WIF to sweep with

    def test_a_found_password_opens_a_file_with_a_damaged_ending(self):
        Path("w.key").write_text("x")
        self.patch("_saved_key_path", lambda: "w.key")
        self.patch("decrypt_best", lambda k, pw: (None, None))
        self.patch("decrypt_what_survives",
                   lambda k, pw: (FORGED_KEY + "\n\x00garbage", b"SECRETPW123"))
        self.patch("camera_warning", lambda what: True)
        self.patch("sign_walkthrough", lambda: None)
        self.drive([])
        recover_ui.win("SECRETPW123")
        screen = self.screen()
        self.assertIn(FORGED_KEY, screen)
        self.assertIn("damaged or cut off", self.prose())
        self.assertNotIn("Couldn't unlock", screen)

    def test_a_damaged_file_with_no_whole_key_left_is_not_blamed_on_the_password(self):
        Path("w.key").write_text("x")
        self.patch("_saved_key_path", lambda: "w.key")
        self.patch("decrypt_best", lambda k, pw: (None, None))
        self.patch("decrypt_what_survives", lambda k, pw: (None, None))
        self.patch("export_faults", lambda k: (0, 5))
        self.patch("camera_warning", lambda what: True)
        self.drive([])
        recover_ui.reveal_here("SECRETPW123")
        prose = self.prose()
        self.assertIn("The password is right", prose)
        self.assertIn("no key in it decrypts whole", prose)
        self.assertIn("another copy", prose)
        self.assertNotIn("wrong password", prose)
        for line in self.screen().splitlines():
            self.assertLessEqual(len(line), 80, line)

    def test_a_whole_file_that_will_not_open_is_still_put_to_the_password_or_file(self):
        Path("w.key").write_text("x")
        self.patch("_saved_key_path", lambda: "w.key")
        self.patch("decrypt_best", lambda k, pw: (None, None))
        self.patch("decrypt_what_survives", lambda k, pw: (None, None))
        self.patch("export_faults", lambda k: (0, 0))
        self.patch("camera_warning", lambda what: True)
        self.drive([])
        recover_ui.reveal_here("SECRETPW123")
        self.assertIn("wrong password, or wrong .key file", self.prose())

    def test_no_separator_is_drawn_with_nothing_under_it(self):
        Path("w.key").write_text("x")
        self.patch("_saved_key_path", lambda: "w.key")
        self.patch("camera_warning", lambda what: False)
        self.drive([])
        drawn = []
        self.patch("rule", lambda: drawn.append(1))
        recover_ui.reveal_here("SECRETPW123")
        self.assertEqual(drawn, [])

    def test_asking_for_the_key_file_gets_a_separator_of_its_own(self):
        self.patch("_saved_key_path", lambda: None)
        self.patch("path_hint", lambda: None)
        self.drive([""])
        drawn = []
        self.patch("rule", lambda: drawn.append(1))
        recover_ui.reveal_here("SECRETPW123")
        self.assertEqual(drawn, [1])

    def test_declining_the_camera_gate_shows_nothing(self):
        Path("w.key").write_text("x")
        decrypted = []
        self.patch("_saved_key_path", lambda: "w.key")
        self.patch("decrypt_best", lambda k, pw: decrypted.append(1) or (FORGED_KEY, b""))
        self.patch("camera_warning", lambda what: False)
        self.drive([])
        recover_ui.win("SECRETPW123")
        self.assertNotIn(FORGED_KEY, self.screen())
        self.assertEqual(decrypted, [])                 # never even unlocked

    def test_a_reachable_network_blocks_until_the_risk_phrase(self):
        Path("w.key").write_text("x")
        self.patch("_saved_key_path", lambda: "w.key")
        self.patch("decrypt_best", lambda k, pw: (FORGED_KEY + " here", b""))
        self.patch("camera_warning", lambda what: True)
        self.patch("sign_walkthrough", lambda: None)
        online = [True, True, False]                     # offline only after two re-checks
        self.patch("network_reachable", lambda *a, **k: online.pop(0) if online else False)
        self.drive(["", ""])                             # Enter, Enter (the two re-checks)
        recover_ui.win("SECRETPW123")
        screen = self.screen()
        self.assertIn("still on a network", screen)
        self.assertIn(FORGED_KEY, screen)               # proceeds once offline

    def test_a_found_password_that_is_not_utf8_still_reveals(self):
        # what the search hands over for a password MultiBit stored as raw bytes:
        # the bytes carried through text by surrogateescape
        found = b"caf\xe9".decode("utf-8", "surrogateescape")
        Path("w.key").write_text("x")
        self.patch("_saved_key_path", lambda: "w.key")
        self.patch("decrypt_best", lambda k, pw: (FORGED_KEY + " here", b"caf\xe9"))
        self.patch("camera_warning", lambda what: True)
        self.patch("sign_walkthrough", lambda: None)
        self.drive([])
        recover_ui.win(found)
        self.assertIn(FORGED_KEY, self.screen())
        self.assertNotIn("invisible trailing character", self.screen())

    def test_typing_the_risk_phrase_goes_ahead_online(self):
        Path("w.key").write_text("x")
        self.patch("_saved_key_path", lambda: "w.key")
        self.patch("decrypt_best", lambda k, pw: (FORGED_KEY + " here", b""))
        self.patch("camera_warning", lambda what: True)
        self.patch("sign_walkthrough", lambda: None)
        self.patch("network_reachable", lambda *a, **k: True)
        self.drive([recover_ui.MALWARE_PHRASE])
        recover_ui.win("SECRETPW123")
        self.assertIn("at your own risk", self.screen())
        self.assertIn(FORGED_KEY, self.screen())


class SecretLeavesTheScreenTests(FlowHarness):
    """ask() ends the program from inside whichever prompt is waiting when the
    person presses Ctrl-C or closes the input, so the wipe can't sit only at the
    end of the walk-through."""

    def setUp(self):
        super().setUp()
        self.cleared = []
        self.patch("clear_screen", lambda: self.cleared.append(self.screen()))

    def _stop(self, *a, **k):
        raise SystemExit(0)

    def test_stopping_part_way_through_the_import_wipes_the_key_off_the_screen(self):
        self.drive([])
        self.patch("import_walkthrough", self._stop)
        with self.assertRaises(SystemExit):
            recover_ui._show_key_and_guide(FORGED_KEY + " 2020-01-01", "SECRETPW123")
        self.assertEqual(len(self.cleared), 1)
        self.assertIn(FORGED_KEY, self.cleared[0])     # it was showing when wiped

    def test_ctrl_c_between_prompts_wipes_the_key_too(self):
        self.drive([])

        def interrupted():
            raise KeyboardInterrupt
        self.patch("import_walkthrough", interrupted)
        with self.assertRaises(KeyboardInterrupt):
            recover_ui._show_key_and_guide(FORGED_KEY + " 2020-01-01", "SECRETPW123")
        self.assertEqual(len(self.cleared), 1)

    def test_a_finished_sweep_wipes_the_key_once(self):
        self.drive([])
        self.patch("sign_walkthrough", lambda: None)
        self.patch("broadcast_step", lambda: None)
        recover_ui._show_key_and_guide(FORGED_KEY + " 2020-01-01", "SECRETPW123")
        self.assertEqual(len(self.cleared), 1)

    def test_the_key_is_off_the_screen_before_the_signing_steps_start(self):
        wiped_by_then = []
        self.drive([])
        self.patch("sign_walkthrough", lambda: wiped_by_then.append(len(self.cleared)))
        self.patch("broadcast_step", lambda: None)
        recover_ui._show_key_and_guide(FORGED_KEY + " 2020-01-01", "SECRETPW123")
        self.assertEqual(wiped_by_then, [1])
        self.assertIn(FORGED_KEY, self.cleared[0])

    def test_stopping_while_the_password_is_up_for_copying_wipes_it(self):
        self.patch("camera_warning", lambda what: True)
        self.drive([])
        self.patch("pause", self._stop)
        with self.assertRaises(SystemExit):
            recover_ui.handoff_to_tails("SECRETPW123")
        self.assertEqual(len(self.cleared), 1)
        self.assertIn("SECRETPW123", self.cleared[0])


class GoOfflineOnTheTailsPathTests(FlowHarness):
    def _go_offline_choosing_tails(self):
        self.patch("prep_before_offline", lambda: None)
        self.drive(["2"])
        recover_ui.go_offline_now()
        return self.screen()

    def test_it_does_not_claim_the_key_file_is_somewhere_else(self):
        self.assertNotIn("isn't on this machine", self._go_offline_choosing_tails())

    def test_it_says_to_move_the_key_copy_off_this_machine(self):
        screen = self._go_offline_choosing_tails()
        self.assertIn("hash.txt", screen)
        self.assertIn("off this machine", screen)


    def test_it_says_what_hash_txt_gives_away_once_the_password_is_known(self):
        self._go_offline_choosing_tails()
        self.assertNotIn("opens nothing here", self.prose())
        self.assertIn("most of your first private key", self.prose())
        self.assertIn("keep this machine offline", self.prose())

    def test_it_points_out_a_live_network_before_the_search_starts(self):
        self.patch("prep_before_offline", lambda: None)
        self.patch("network_reachable", lambda *a, **k: True)
        self.drive(["2"])
        recover_ui.go_offline_now()
        self.assertIn("still on a network", self.screen())


class HashStepTests(FlowHarness):
    def _screen_after_the_hash_step(self):
        Path("w.key").write_text("stand-in")
        self.patch("extract_hash", lambda path: "$multibit$1*aa*bb")
        self.patch("text", lambda name: "")
        self.patch("path_hint", lambda: None)
        self.drive(["w.key"])
        recover_ui.do_hash_step()
        return self.screen()

    def _prose_after_reading(self, export_text):
        Path("w.key").write_bytes(export_text)
        self.patch("text", lambda name: "")
        self.patch("path_hint", lambda: None)
        self.drive(["w.key"])
        recover_ui.do_hash_step()
        for line in self.screen().splitlines():
            if "$multibit$" not in line:
                self.assertLessEqual(len(line), 80, line)
        return self.prose()

    def _an_export(self):
        from test_aes_cbc import encrypt_salted
        return base64.b64encode(encrypt_salted(
            (FORGED_KEY + " 2014-01-01T00:00:00Z\n").encode(), b"hunter2"))

    def test_a_whole_file_is_said_to_look_whole_and_how_far_that_goes(self):
        prose = self._prose_after_reading(self._an_export())
        self.assertIn("a whole number of blocks", prose)
        self.assertIn("all I can check without the password", prose)
        self.assertNotIn("looks damaged", prose)

    def test_a_file_cut_short_is_read_all_the_same_and_called_damaged(self):
        prose = self._prose_after_reading(self._an_export()[:-9])
        self.assertIn("looks damaged", prose)
        self.assertIn("ends partway through a block", prose)
        self.assertIn("The search still works", prose)
        self.assertIn("another copy", prose)
        self.assertTrue(Path("hash.txt").exists())

    def test_stray_characters_are_counted_out_loud(self):
        export = self._an_export()
        prose = self._prose_after_reading(export[:70] + b"*" + export[71:])
        self.assertIn("looks damaged", prose)
        self.assertIn("1 character that a .key export never has", prose)

    def _turned_away(self, content):
        Path("w.key").write_bytes(content)
        self.patch("text", lambda name: "")
        self.patch("path_hint", lambda: None)
        self.drive(["w.key", "n"])
        with self.assertRaises(SystemExit):
            recover_ui.do_hash_step()
        return self.prose()

    def test_an_export_with_no_password_is_named_for_what_it_is(self):
        prose = self._turned_away(("# KEEP YOUR PRIVATE KEYS SAFE !\n"
                                   + FORGED_KEY + " 2014-01-01T00:00:00Z\n").encode())
        self.assertIn("has no password on it", prose)
        self.assertIn("nothing to search for", prose)
        self.assertIn("moving-your-coins.md", prose)
        self.assertNotIn(FORGED_KEY, prose)
        self.assertNotIn("doesn't look like", prose)

    def test_any_other_file_is_still_turned_away_as_before(self):
        self.assertIn("doesn't look like a MultiBit Classic .key file",
                      self._turned_away(b"hello"))

    def test_it_does_not_call_hash_txt_harmless(self):
        screen = self._screen_after_the_hash_step()
        self.assertNotIn("not your key", screen)
        self.assertNotIn("just a salt", screen)

    def test_it_says_hash_txt_is_to_be_kept_as_private_as_the_key_file(self):
        self._screen_after_the_hash_step()
        self.assertIn("most of your first private key", self.prose())
        self.assertIn("as private as the .key file", self.prose())


class WinHandoffToTailsTests(FlowHarness):
    def test_the_carried_password_is_not_called_useless_on_its_own(self):
        self._choose_tails()
        self.patch("camera_warning", lambda what: True)
        self.drive([])
        recover_ui.win("CARRYME123")
        self.assertNotIn("useless", self.screen())

    def test_tails_path_says_to_keep_this_machine_offline_until_the_coins_move(self):
        self._choose_tails()
        self.patch("camera_warning", lambda what: True)
        self.drive([])
        recover_ui.win("CARRYME123")
        self.assertIn("hash.txt plus the password gives away most of your first private key",
                      self.prose())
        self.assertIn("Keep this machine offline until the sweep has confirmed", self.prose())
        self.assertNotIn("Nothing secret has touched your network", self.prose())

    def test_tails_path_says_this_folder_can_still_reproduce_the_password(self):
        self._choose_tails()
        self.patch("camera_warning", lambda what: True)
        self.drive([])
        recover_ui.win("CARRYME123")
        self.assertIn("find the password again in seconds", self.screen())

    def test_the_copy_of_the_tool_run_on_the_clean_machine_should_not_come_from_this_one(self):
        # the clean machine exists because this one may not be clean, and a
        # copy of the tool carried across is the one thing that would bring
        # this machine's state with it
        self._choose_tails()
        self.patch("camera_warning", lambda what: True)
        self.drive([])
        recover_ui.win("CARRYME123")
        prose = self.prose()
        self.assertIn("Downloading it again there is safest", prose)
        self.assertIn("only as clean as this machine", prose)
        self.assertLess(prose.index("Downloading it again there"), prose.index("take Tails offline"))
        self.assertLess(prose.index("take Tails offline"), prose.index("sh run.sh --reveal"))

    def test_the_handoff_says_where_the_tool_is_published_and_that_nowhere_else_is_it(self):
        # "download it again" with no address sends a person to a search
        # engine, and the copy they find is then given the .key and password
        self._choose_tails()
        self.patch("camera_warning", lambda what: True)
        self.drive([])
        recover_ui.win("CARRYME123")
        prose = self.prose()
        self.assertIn(recover_ui.REPO_URL, prose)
        self.assertIn("a copy from anywhere else is not this tool", prose)
        self.assertLess(prose.index("Downloading it again there"), prose.index(recover_ui.REPO_URL))
        self.assertLess(prose.index(recover_ui.REPO_URL), prose.index("take Tails offline"))

    def test_every_line_of_the_handoff_fits_an_80_column_terminal(self):
        self._choose_tails()
        self.patch("camera_warning", lambda what: True)
        self.drive([])
        recover_ui.win("CARRYME123")
        for line in re.sub(r"\x1b\[[0-9;]*m", "", self.screen()).splitlines():
            self.assertLessEqual(len(line), 80, line)

    def _choose_tails(self):
        recover_ui.save_prefs({"sweep_where": recover_ui.SWEEP_TAILS})

    def test_tails_path_shows_the_password_to_carry_and_never_unlocks_here(self):
        self._choose_tails()
        unlocked = []
        self.patch("decrypt_best", lambda k, pw: unlocked.append(1) or (FORGED_KEY, b""))
        self.patch("camera_warning", lambda what: True)
        self.drive([])
        recover_ui.win("CARRYME123")
        screen = self.screen()
        self.assertIn("CARRYME123", screen)             # password must travel on paper
        self.assertIn("--reveal", screen)
        self.assertIn("Tails", screen)
        self.assertEqual(unlocked, [])                  # the key is never unlocked here

    def test_tails_path_respects_the_camera_gate(self):
        self._choose_tails()
        self.patch("camera_warning", lambda what: False)
        self.drive([])
        recover_ui.win("CARRYME123")
        self.assertNotIn("CARRYME123", self.screen())   # nothing shown when declined


class PaperCopyTests(FlowHarness):
    """Once the password is on paper the working folder is wiped, and after
    that the paper is the only copy. So the paper is checked first."""

    FOUND = "CARRYME123"

    def setUp(self):
        super().setUp()
        self.wiped = []
        self.patch("_do_wipe", lambda: self.wiped.append(1))
        self.patch("current_workdir", lambda: Path.cwd())
        self.patch("in_ram_mode", lambda: False)
        self.patch("camera_warning", lambda what: True)

    def _found_here(self, where):
        recover_ui.save_prefs({"sweep_where": where,
                               "winner": {"args": ["-a", "0", "w.txt"], "near": 0,
                                          "signature": "-a 0 w.txt"}})

    def _carry_on_paper(self, answers, found=FOUND):
        self._found_here(recover_ui.SWEEP_TAILS)
        self.drive(answers)
        recover_ui.win(found)

    def _sweep_here(self, answers):
        self._found_here(recover_ui.SWEEP_HERE)
        Path("w.key").write_text("x")
        self.patch("_saved_key_path", lambda: "w.key")
        self.patch("decrypt_best", lambda k, pw: (FORGED_KEY + " 2020-01-01", pw.encode()))
        self.patch("sign_walkthrough", lambda: None)
        self.patch("broadcast_step", lambda: None)
        self.drive(answers)
        recover_ui.win(self.FOUND)

    def test_the_paper_is_named_as_the_only_copy_before_the_password_shows(self):
        self._carry_on_paper([self.FOUND, ""])
        prose = self.prose()
        self.assertIn("The paper will be the ONLY copy", prose)
        self.assertIn("the search starts over from nothing", prose)
        self.assertLess(prose.index("The paper will be the ONLY copy"), prose.index(self.FOUND))

    def test_the_same_is_said_when_the_key_is_unlocked_on_this_machine(self):
        self._sweep_here([self.FOUND, ""])
        prose = self.prose()
        self.assertLess(prose.index("The paper will be the ONLY copy"), prose.index(self.FOUND))
        self.assertIn("write it on paper", prose)

    def test_typing_it_back_right_wipes_the_working_folder(self):
        self._carry_on_paper([self.FOUND, ""])
        self.assertEqual(self.wiped, [1])
        self.assertIn("Your paper is right", self.prose())

    def test_once_wiped_this_machine_is_no_longer_said_to_hold_the_way_back(self):
        self._carry_on_paper([self.FOUND, ""])
        self.assertNotIn("look after this machine too", self.prose())
        self.assertNotIn("find the password again in seconds, so", self.prose())
        self.assertIn("Now continue on your clean machine", self.prose())

    def test_once_wiped_it_still_says_this_machine_has_seen_the_password(self):
        self._carry_on_paper([self.FOUND, ""])
        self.assertIn("This machine has seen the password", self.prose())
        self.assertIn("Keep this machine offline until the sweep has confirmed", self.prose())
        self.assertIn("keep any copy of your .key off it", self.prose())

    def test_a_copy_that_is_off_by_a_character_shows_the_password_again(self):
        self._carry_on_paper(["CARRYME124", "", self.FOUND, ""])
        self.assertIn("That is not the password I found", self.prose())
        shown = [line for line in self.said if self.FOUND in line]
        self.assertEqual(len(shown), 2)
        self.assertEqual(self.wiped, [1])

    def test_what_was_typed_is_never_put_on_the_screen(self):
        self._carry_on_paper(["CARRYME124", "n", ""])
        self.assertNotIn("CARRYME124", self.screen())

    def test_giving_up_on_a_wrong_copy_leaves_the_folder(self):
        self._carry_on_paper(["CARRYME124", "n", ""])
        self.assertEqual(self.wiped, [])

    def test_skipping_the_check_leaves_the_folder_when_enter_is_pressed(self):
        self._carry_on_paper(["", ""])
        self.assertEqual(self.wiped, [])
        self.assertIn("Your paper has NOT been checked", self.prose())
        self.assertIn("look after this machine too", self.prose())

    def test_an_unchecked_wipe_has_to_be_asked_for(self):
        self._carry_on_paper(["", "y"])
        self.assertEqual(self.wiped, [1])
        self.assertIn("the search starts over from nothing", self.prose())

    def test_a_checked_wipe_can_still_be_declined(self):
        self._carry_on_paper([self.FOUND, "n"])
        self.assertEqual(self.wiped, [])
        self.assertIn("look after this machine too", self.prose())

    def test_a_space_at_either_end_reads_back_in_the_notation_it_was_shown_in(self):
        self.assertTrue(recover_ui._reads_back_as("hunter2\\x20", "hunter2 "))
        self.assertTrue(recover_ui._reads_back_as("\\x20hunter2", " hunter2"))
        self.assertFalse(recover_ui._reads_back_as("hunter2", " hunter2"))
        self.assertFalse(recover_ui._reads_back_as("Hunter2", "hunter2"))

    def test_text_the_non_latin_pass_found_opens_the_wallet_from_the_paper_as_shown(self):
        for found in ("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",
                      "mot\u00a0de\u00a0passe",
                      "\u043f\u0430\u0440\u043e\u043b\u044c "):
            on_paper, _ = recover_ui._safe_secret(found)
            with self.subTest(on_paper=on_paper):
                self.assertTrue(recover_ui._reads_back_as(on_paper, found))
                self.assertIn(recover_ui.multibit_truncate(found),
                              recover_ui.password_bytes_to_try(on_paper))

    def test_a_paper_that_reads_as_the_text_but_not_as_multibit_kept_it_is_refused(self):
        found = "\u043f\u0430\u0440\u043e\u043b\u044c"
        each_byte_as_a_letter = found.encode("utf-8").decode("latin-1")
        self.assertNotIn(recover_ui.multibit_truncate(found),
                         recover_ui.password_bytes_to_try(each_byte_as_a_letter))
        self.assertFalse(recover_ui._reads_back_as(each_byte_as_a_letter, found))

    def test_a_password_of_raw_bytes_reads_back_from_its_notation(self):
        found = b"caf\xe9".decode("utf-8", "surrogateescape")
        self._carry_on_paper(["caf\\xe9", ""], found=found)
        self.assertEqual(self.wiped, [1])

    def test_on_this_machine_the_paper_is_checked_once_the_key_is_off_the_screen(self):
        events = []
        self._found_here(recover_ui.SWEEP_HERE)
        self.drive([])
        self.patch("clear_screen", lambda: events.append("cleared"))
        self.patch("ask_secret", lambda question="": events.append("typed back") or self.FOUND)
        self.patch("sign_walkthrough", lambda: events.append("signing"))
        self.patch("broadcast_step", lambda: None)
        recover_ui._show_key_and_guide(FORGED_KEY + " 2020-01-01", self.FOUND)
        self.assertEqual(events, ["cleared", "typed back", "signing"])

    def test_on_this_machine_a_checked_paper_lets_enter_wipe_at_the_end(self):
        self._sweep_here([self.FOUND, ""])
        self.assertEqual(self.wiped, [1])

    def test_on_this_machine_reconnecting_comes_last_after_the_wipe(self):
        self._sweep_here([self.FOUND, ""])
        prose = self.prose()
        self.assertLess(prose.index("Now I wipe my working folder"),
                        prose.index("Close this window before you turn wifi back on"))
        self.assertIn("the key and the password stay in this program's memory", prose)
        self.assertNotIn("still here", prose)

    def test_a_folder_left_unwiped_is_named_before_reconnecting(self):
        self._sweep_here(["", ""])
        prose = self.prose()
        self.assertIn("My working folder is still here", prose)
        self.assertLess(prose.index("My working folder is still here"),
                        prose.index("Close this window before you turn wifi back on"))

    def test_revealing_from_a_key_file_alone_ends_the_same_way(self):
        self.patch("current_workdir", lambda: None)
        self.patch("sign_walkthrough", lambda: None)
        self.patch("broadcast_step", lambda: None)
        self.drive([])
        recover_ui._show_key_and_guide(FORGED_KEY + " 2020-01-01")
        self.assertIn("Close this window before you turn wifi back on", self.prose())
        self.assertNotIn("still here", self.prose())

    def test_on_this_machine_an_unchecked_paper_keeps_the_folder_on_enter(self):
        self._sweep_here(["", ""])
        self.assertEqual(self.wiped, [])
        self.assertIn("Your paper has NOT been checked", self.prose())

    def test_revealing_from_a_key_file_alone_asks_for_nothing_back(self):
        self.patch("current_workdir", lambda: None)
        self.patch("sign_walkthrough", lambda: None)
        self.patch("broadcast_step", lambda: None)
        self.drive([])
        self.patch("ask_secret", lambda question="": self.fail("no password to check"))
        recover_ui._show_key_and_guide(FORGED_KEY + " 2020-01-01")
        self.assertEqual(self.wiped, [])

    def test_quitting_with_a_found_password_in_the_folder_says_what_a_wipe_loses(self):
        self._found_here(recover_ui.SWEEP_HERE)
        self.drive([""])
        self.assertFalse(recover_ui._offer_wipe(default_yes=True, reason="  Stopping for now."))
        self.assertEqual(self.wiped, [])
        self.assertIn("the search starts over from nothing", self.prose())

    def test_quitting_before_anything_is_found_says_nothing_about_a_password(self):
        recover_ui.save_prefs({})
        self.drive(["y"])
        self.assertTrue(recover_ui._offer_wipe(default_yes=False, reason="  Stopping for now."))
        self.assertNotIn("password", self.prose().replace("password list", ""))

    def test_every_line_of_these_screens_fits_an_80_column_terminal(self):
        self._carry_on_paper(["CARRYME124", "", self.FOUND, "n"])
        self._carry_on_paper(["", ""])
        self._sweep_here([self.FOUND, ""])
        recover_ui._offer_wipe(default_yes=False, reason="  Stopping for now.")
        for line in re.sub(r"\x1b\[[0-9;]*m", "", self.screen()).splitlines():
            self.assertLessEqual(len(line), 80, line)


class AKeyFileKeptInTheWorkingFolderTests(FlowHarness):
    """On the way to a clean machine the working folder is wiped, and the next
    thing said is to put the .key file on a USB stick. A .key file kept in
    that folder has to be there still."""

    FOUND = "CARRYME123"

    def setUp(self):
        super().setUp()
        self.patch("_do_wipe", THE_WIPE_ITSELF)
        self.work = Path.cwd() / "tmp"
        self.work.mkdir()
        os.chdir(self.work)
        self.patch("current_workdir", lambda: self.work)
        self.patch("in_ram_mode", lambda: False)
        self.patch("hashcat_files_are_here", lambda: True)
        self.patch("camera_warning", lambda what: True)
        Path("hash.txt").write_text("$multibit$1*aa*bb\n")
        self.key = self.work / "mywallet.key"
        self.key.write_bytes(base64.encodebytes(b"Salted__" + bytes(8) + bytes(range(96))))
        recover_ui.save_prefs({"sweep_where": recover_ui.SWEEP_TAILS,
                               "winner": {"args": ["-a", "0", "w.txt"], "near": 0,
                                          "signature": "-a 0 w.txt"}})

    def _typed_back_then(self, *answers):
        self.drive([self.FOUND, *answers])
        recover_ui.win(self.FOUND)

    def test_enter_all_the_way_wipes_the_folder_and_keeps_the_key_file(self):
        as_it_was = self.key.read_bytes()
        self._typed_back_then("", "")
        self.assertEqual(os.listdir(self.work), ["mywallet.key"])
        self.assertEqual(self.key.read_bytes(), as_it_was)

    def test_the_key_file_is_asked_about_before_the_usb_stick_is_mentioned(self):
        self._typed_back_then("", "")
        prose = self.prose()
        self.assertLess(prose.index("Delete this .key file too?"),
                        prose.index("Put your .key file on a USB stick"))
        self.assertIn("Left the .key file where it was", prose)

    def test_it_goes_only_on_a_yes_to_its_own_question(self):
        self._typed_back_then("", "y")
        self.assertFalse(self.work.exists())


class AFileTheToolDidNotWriteInTheWorkingFolderTests(FlowHarness):
    """A wipe overwrites everything in the working folder. A wallet file its
    owner put there under a name no key file has goes only on a typed yes."""

    def setUp(self):
        super().setUp()
        self.patch("_do_wipe", THE_WIPE_ITSELF)
        self.work = Path.cwd() / "tmp"
        self.work.mkdir()
        os.chdir(self.work)
        self.patch("current_workdir", lambda: self.work)
        self.patch("in_ram_mode", lambda: False)
        self.patch("hashcat_files_are_here", lambda: True)
        Path("hash.txt").write_text("$multibit$1*aa*bb\n")
        self.wallet = self.work / "multibit.wallet"
        self.wallet.write_bytes(b"the only copy")
        recover_ui.save_prefs({})

    def _wipe_answering(self, *answers):
        self.drive(["y", *answers])
        return recover_ui._offer_wipe(default_yes=False, reason="  Stopping for now.")

    def test_the_offer_says_such_a_file_is_there(self):
        self._wipe_answering("")
        self.assertIn("1 file in this folder is not one I made", self.prose())

    def test_enter_keeps_it_and_wipes_the_rest(self):
        self._wipe_answering("")
        self.assertEqual(os.listdir(self.work), ["multibit.wallet"])
        self.assertEqual(self.wallet.read_bytes(), b"the only copy")
        self.assertIn("multibit.wallet", self.screen())
        self.assertIn("Left the file where it was", self.prose())

    def test_it_goes_only_on_a_yes_to_its_own_question(self):
        self._wipe_answering("y")
        self.assertFalse(self.work.exists())
        self.assertIn("Deleted that file too, as you asked", self.prose())

    def test_a_key_file_beside_it_gets_its_own_question_first(self):
        key = self.work / "mywallet.key"
        key.write_text("x")
        self._wipe_answering("", "")
        self.assertEqual(sorted(os.listdir(self.work)), ["multibit.wallet", "mywallet.key"])
        prose = self.prose()
        self.assertLess(prose.index("Delete this .key file too?"),
                        prose.index("Delete this file too?"))

    def test_the_working_files_counted_as_wiped_leave_it_out(self):
        self._wipe_answering("y")
        self.assertIn("Wiped 2 working file(s).", self.prose())

    def test_every_line_fits_an_80_column_terminal(self):
        (self.work / ("a-long-name-" * 4 + ".zip")).write_text("x")
        self._wipe_answering("")
        for line in re.sub(r"\x1b\[[0-9;]*m", "", self.screen()).splitlines():
            if str(self.work) not in line:
                self.assertLessEqual(len(line), 80, line)


class CameraGateTests(FlowHarness):
    def test_the_gate_asks_about_clipboard_history_and_sync(self):
        self.drive(["y"] * len(recover_ui.CAMERA_CHECKS))
        recover_ui.camera_warning("your KEY")
        self.assertIn("clipboard history", self.screen().lower())

    def test_each_question_and_its_answer_fit_on_one_80_column_row(self):
        for question in recover_ui.CAMERA_CHECKS:
            self.assertLessEqual(len(f"  {question} [y/N] y"), 80, question)

    def test_all_clear_shows_only_after_every_check_is_yes(self):
        self.drive(["y"] * len(recover_ui.CAMERA_CHECKS))
        self.assertTrue(recover_ui.camera_warning("your KEY"))

    def test_a_single_no_stops_the_gate_and_skips_the_rest(self):
        asked = []
        # say yes to everything except the second check
        self.patch("yesno", lambda q, default_yes=True: asked.append(q) or (len(asked) != 2))
        self.drive([])
        self.assertFalse(recover_ui.camera_warning("your KEY"))
        self.assertEqual(len(asked), 2)                  # stopped at the failing check


    def test_output_that_is_not_a_terminal_stops_the_gate_before_any_question(self):
        self.patch("_screen_is_a_terminal", lambda: False)
        self.drive(["y"] * len(recover_ui.CAMERA_CHECKS))
        self.assertFalse(recover_ui.camera_warning("your KEY"))
        self.assertIn("isn't going to a terminal", self.screen())
        self.assertNotIn(recover_ui.CAMERA_CHECKS[0], self.screen())

    def test_a_recorder_that_announces_itself_is_asked_about_before_anything_else(self):
        self.patch("_session_recorder", lambda: "asciinema")
        self.drive([""])                                 # Enter takes the default: no
        self.assertFalse(recover_ui.camera_warning("your KEY"))
        self.assertIn("asciinema", self.screen())
        self.assertNotIn(recover_ui.CAMERA_CHECKS[0], self.screen())

    def test_a_recording_meant_as_a_demo_can_still_go_ahead(self):
        self.patch("_session_recorder", lambda: "asciinema")
        self.drive(["y"] * (1 + len(recover_ui.CAMERA_CHECKS)))
        self.assertTrue(recover_ui.camera_warning("your KEY"))

    def test_a_remote_session_is_asked_about_before_anything_else(self):
        self.patch("_remote_session", lambda: True)
        self.drive([""])
        self.assertFalse(recover_ui.camera_warning("your KEY"))
        self.assertIn("SSH", self.screen())
        self.assertNotIn(recover_ui.CAMERA_CHECKS[0], self.screen())

    def test_a_terminal_that_keeps_what_it_shows_is_asked_about_before_anything_else(self):
        self.patch("_keeper_of_what_is_shown", lambda: recover_ui.KEEPERS_OF_WHAT_IS_SHOWN[0])
        self.drive([""])
        self.assertFalse(recover_ui.camera_warning("your KEY"))
        self.assertIn("tmux", self.screen())
        self.assertNotIn(recover_ui.CAMERA_CHECKS[0], self.screen())

    def test_such_a_terminal_can_go_ahead_once_confirmed(self):
        self.patch("_keeper_of_what_is_shown", lambda: recover_ui.KEEPERS_OF_WHAT_IS_SHOWN[0])
        self.drive(["y"] * (1 + len(recover_ui.CAMERA_CHECKS)))
        self.assertTrue(recover_ui.camera_warning("your KEY"))

    def test_what_is_said_of_each_such_terminal_fits_an_80_column_terminal(self):
        for keeper in recover_ui.KEEPERS_OF_WHAT_IS_SHOWN:
            self.said = []
            self.patch("_keeper_of_what_is_shown", lambda: keeper)
            self.drive([""])
            recover_ui.camera_warning("your KEY")
            for line in re.sub(r"\x1b\[[0-9;]*m", "", self.screen()).splitlines():
                self.assertLessEqual(len(line), 80, line)

    def test_the_gate_asks_about_capture_it_cannot_see(self):
        self.drive(["y"] * len(recover_ui.CAMERA_CHECKS))
        recover_ui.camera_warning("your KEY")
        screen = self.screen()
        self.assertIn("Recall", screen)
        self.assertIn("logging", screen)

    def test_a_remote_session_can_go_ahead_once_confirmed(self):
        self.patch("_remote_session", lambda: True)
        self.drive(["y"] * (1 + len(recover_ui.CAMERA_CHECKS)))
        self.assertTrue(recover_ui.camera_warning("your KEY"))


class SessionDetectionTests(unittest.TestCase):
    def _environment(self, **values):
        old = dict(os.environ)
        for name in ("ASCIINEMA_REC", "SCRIPT", "SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT",
                     "TMUX", "STY", "TERM_PROGRAM", "CLAUDECODE"):
            os.environ.pop(name, None)
        os.environ.update(values)

        def restore():
            os.environ.clear()
            os.environ.update(old)
        self.addCleanup(restore)

    def test_an_ordinary_local_terminal_is_neither_recorded_nor_remote(self):
        self._environment()
        self.assertIsNone(recover_ui._session_recorder())
        self.assertFalse(recover_ui._remote_session())

    def test_an_ordinary_local_terminal_keeps_nothing_that_can_be_seen_from_here(self):
        self._environment(TERM_PROGRAM="Apple_Terminal")
        self.assertIsNone(recover_ui._keeper_of_what_is_shown())

    def test_each_terminal_that_keeps_what_it_shows_is_recognised(self):
        for variable, value, named in (("TMUX", "/tmp/tmux-501/default,1,0", "tmux"),
                                       ("STY", "1234.pts-0.host", "screen"),
                                       ("TERM_PROGRAM", "vscode", "editor"),
                                       ("TERM_PROGRAM", "WarpTerminal", "Warp"),
                                       ("CLAUDECODE", "1", "AI")):
            self._environment(**{variable: value})
            keeper = recover_ui._keeper_of_what_is_shown()
            self.assertIsNotNone(keeper, variable)
            self.assertIn(named, keeper.where)

    def test_asciinema_is_recognised(self):
        self._environment(ASCIINEMA_REC="1")
        self.assertEqual(recover_ui._session_recorder(), "asciinema")

    def test_the_script_command_is_recognised(self):
        self._environment(SCRIPT="typescript")
        self.assertEqual(recover_ui._session_recorder(), "script")

    def test_an_ssh_session_is_recognised_by_any_of_its_variables(self):
        for name in ("SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT"):
            self._environment(**{name: "192.0.2.7 50000 192.0.2.8 22"})
            self.assertTrue(recover_ui._remote_session(), name)


class AskSecretTests(unittest.TestCase):
    def test_it_reads_through_getpass_so_typing_is_not_echoed(self):
        seen = []
        old = recover_ui.getpass.getpass
        recover_ui.getpass.getpass = lambda prompt="": seen.append(prompt) or " s3cret \n"
        self.addCleanup(setattr, recover_ui.getpass, "getpass", old)
        self.assertEqual(recover_ui.ask_secret("  The password: "), "s3cret")
        self.assertEqual(seen, ["  The password: "])

    def _typed(self, text):
        old = recover_ui.getpass.getpass
        recover_ui.getpass.getpass = lambda prompt="": text
        self.addCleanup(setattr, recover_ui.getpass, "getpass", old)

    def test_a_character_windows_hands_over_in_two_halves_arrives_whole(self):
        # getpass on Windows reads the keyboard one UTF-16 unit at a time, and
        # a character outside the first 65,536 is two of them. Left in halves
        # the text cannot be turned into the bytes a wallet opens with.
        self._typed("pass\ud83d\ude00word")
        typed = recover_ui.ask_secret("  The password: ")
        self.assertEqual(typed, "pass\U0001F600word")
        self.assertIn("pass\U0001F600word".encode("utf-8"), recover_ui.password_bytes_to_try(typed))

    def test_a_byte_carried_in_the_text_is_left_as_it_is(self):
        self._typed("caf\udce9")
        self.assertEqual(recover_ui.ask_secret("  The password: "), "caf\udce9")

    def test_it_stops_rather_than_let_the_password_echo(self):
        import warnings

        def echoing_getpass(prompt=""):
            warnings.warn("Can not control echo on the terminal.",
                          recover_ui.getpass.GetPassWarning)
            return "typed in plain view"

        old = recover_ui.getpass.getpass
        recover_ui.getpass.getpass = echoing_getpass
        self.addCleanup(setattr, recover_ui.getpass, "getpass", old)
        said = []
        old_say = recover_ui.say
        recover_ui.say = lambda msg="": said.append(msg)
        self.addCleanup(setattr, recover_ui, "say", old_say)
        with self.assertRaises(SystemExit):
            recover_ui.ask_secret("  The password: ")
        self.assertIn("can't hide", "\n".join(said))


class CustomRunGuardTests(FlowHarness):
    def setUp(self):
        super().setUp()
        Path("hash.txt").write_text("$multibit$1*aa*bb\n")
        self.ran = []
        self.patch("find_hashcat", lambda: "hc")
        self.patch("_confirm_hashcat_identity", lambda hc: None)
        self.patch("run_attack", lambda hc, args, *a, **k: self.ran.append(args) or None)

    def test_an_attack_that_would_write_the_password_to_a_file_is_refused(self):
        self.drive([])
        recover_ui.run_custom(["--run", "--", "-a", "0", "w.txt", "-o", "found.txt"])
        self.assertEqual(self.ran, [])
        self.assertIn("-o", self.screen())

    def test_an_attack_using_the_networked_brain_is_refused(self):
        self.drive([])
        recover_ui.run_custom(["--run", "--", "-a", "0", "w.txt", "--brain-client"])
        self.assertEqual(self.ran, [])

    def test_an_ordinary_attack_still_runs(self):
        self.drive([])
        recover_ui.run_custom(["--run", "--", "-a", "6", "frags.txt", "?d?d"])
        self.assertEqual(self.ran, [["-a", "6", "frags.txt", "?d?d"]])

    def test_an_option_this_tool_does_not_know_is_refused_and_the_docs_are_named(self):
        self.drive([])
        recover_ui.run_custom(["--run", "--", "-a", "3", "?d?d", "--json"])
        self.assertEqual(self.ran, [])
        self.assertIn("--json", self.screen())
        self.assertIn("hashcat-by-hand.md", self.screen())


class RootWarningTests(FlowHarness):
    def test_an_ordinary_user_is_not_asked_anything(self):
        self.drive([])
        recover_ui.refuse_root_unless_confirmed()
        self.assertEqual(self.said, [])

    def test_root_must_opt_in_and_the_default_is_to_stop(self):
        self.patch("_running_as_root", lambda: True)
        self.drive([""])
        with self.assertRaises(SystemExit):
            recover_ui.refuse_root_unless_confirmed()

    def test_root_can_carry_on_by_saying_yes(self):
        self.patch("_running_as_root", lambda: True)
        self.drive(["y"])
        recover_ui.refuse_root_unless_confirmed()


class HashcatIdentityTests(FlowHarness):
    def setUp(self):
        super().setUp()
        Path("hashcat-bin").write_bytes(b"real hashcat")
        self.hc = Path("hashcat-bin").resolve()

    def test_first_sight_shows_the_fingerprint_and_remembers_it(self):
        self.drive([])
        recover_ui._confirm_hashcat_identity(str(self.hc))
        fingerprint = recover_ui.sha256_of(str(self.hc))
        self.assertIn(fingerprint, self.screen())
        self.assertEqual(recover_ui.load_prefs()["hashcat"],
                         {"path": str(self.hc), "sha256": fingerprint})

    def test_first_sight_waits_to_be_read_before_the_screen_moves_on(self):
        self.drive([])
        waited = []
        self.patch("pause", lambda prompt="": waited.append(self.screen()))
        recover_ui._confirm_hashcat_identity(str(self.hc))
        self.assertEqual(len(waited), 1)
        self.assertIn(recover_ui.sha256_of(str(self.hc)), waited[0])

    def test_an_unchanged_hashcat_is_silent_next_time(self):
        self.drive([])
        recover_ui._confirm_hashcat_identity(str(self.hc))
        self.said.clear()
        recover_ui._confirm_hashcat_identity(str(self.hc))
        self.assertEqual(self.said, [])

    def test_a_changed_hashcat_stops_unless_the_person_accepts_it(self):
        self.drive([""])
        recover_ui._confirm_hashcat_identity(str(self.hc))
        self.hc.write_bytes(b"something else")
        with self.assertRaises(SystemExit):
            recover_ui._confirm_hashcat_identity(str(self.hc))

    def test_accepting_a_changed_hashcat_remembers_the_new_one(self):
        self.drive(["y"])
        recover_ui._confirm_hashcat_identity(str(self.hc))
        self.hc.write_bytes(b"upgraded hashcat")
        recover_ui._confirm_hashcat_identity(str(self.hc))
        self.assertEqual(recover_ui.load_prefs()["hashcat"]["sha256"],
                         recover_ui.sha256_of(str(self.hc)))

    def test_the_security_note_is_for_first_sight_and_not_for_every_stopped_batch(self):
        said = []
        recover_ui._say_no_resume_note(out=said.append)
        self.assertNotIn("security", " ".join(said))

    def test_hashcat_is_not_run_until_its_fingerprint_has_been_read(self):
        self.drive([])
        order = []
        self.patch("pause", lambda prompt="": order.append("read"))
        self.patch("can_resume", lambda hashcat: order.append("ran hashcat") or True)
        recover_ui._confirm_hashcat_identity(str(self.hc))
        self.assertEqual(order[:2], ["read", "ran hashcat"])

    def test_a_hashcat_i_will_not_run_is_not_remembered_as_the_one_i_ran(self):
        # the one installed in its place is then met as new, and not as a swap
        self.patch("can_resume", lambda hashcat: False)
        self.drive([])
        recover_ui._confirm_hashcat_identity(str(self.hc))
        self.assertNotIn("hashcat", recover_ui.load_prefs())

    def test_a_current_hashcat_waits_for_one_keypress_only(self):
        self.drive([])
        waits = []
        self.patch("pause", lambda prompt="": waits.append(prompt))
        recover_ui._confirm_hashcat_identity(str(self.hc))
        self.assertEqual(len(waits), 1)


class WhereToGetHashcatTests(FlowHarness):
    """What the tool says when it finds no hashcat at all."""

    def _told_on(self, platform):
        self.patch("platform", platform, obj=sys)
        self.patch("resolve_tool", lambda name: None)
        self.drive([""])
        with self.assertRaises(SystemExit):
            recover_ui.find_hashcat()
        return self.prose()

    def test_on_linux_it_is_the_hashcat_net_download(self):
        # what a Linux system packages is often older than version 8
        prose = self._told_on("linux")
        self.assertIn("https://hashcat.net/hashcat/", prose)
        self.assertNotIn("apt install", prose)

    def test_on_a_mac_it_is_homebrew(self):
        self.assertIn("brew install hashcat", self._told_on("darwin"))

    def test_on_windows_it_is_the_hashcat_net_download(self):
        self.assertIn("https://hashcat.net/hashcat/", self._told_on("win32"))

    def _found_in_the_unpacked_download_on(self, platform):
        """The hashcat.net download holds the program for Linux and the one
        for Windows side by side."""
        self.patch("resolve_tool", lambda name: None)
        self.patch("platform", platform, obj=sys)
        unpacked = Path.cwd().parent / (Path.cwd().name + "-hashcat")
        unpacked.mkdir()
        self.addCleanup(shutil.rmtree, unpacked, ignore_errors=True)
        for name in ("hashcat.bin", "hashcat.exe"):
            (unpacked / name).write_text("a program")
        self.drive([str(unpacked)])
        return Path(recover_ui.find_hashcat()).name

    def test_on_linux_the_linux_program_is_taken_from_the_unpacked_folder(self):
        self.assertEqual(self._found_in_the_unpacked_download_on("linux"), "hashcat.bin")

    def test_on_windows_the_windows_program_is_taken_from_the_unpacked_folder(self):
        self.assertEqual(self._found_in_the_unpacked_download_on("win32"), "hashcat.exe")


class AHashcatICannotUseTests(FlowHarness):
    """A hashcat older than version 8 is not run, on any system. It cannot
    pick a stopped batch back up, it lacks the security fixes of 8.0, on
    Windows it reads its own files from the working folder, and 6.2.6 found
    nothing with one of the tool's batches. Only version 8 is tested."""

    SYSTEMS = {"a Mac": "darwin", "Linux": "linux", "Windows": "win32"}

    def _refused_on(self, platform, would_not_start=None):
        self.patch("platform", platform, obj=sys)
        self.patch("can_resume", lambda hashcat: False)
        self.patch("why_hashcat_would_not_start", lambda hashcat: would_not_start)
        self.said = []
        self.drive([])
        with self.assertRaises(SystemExit) as stopped:
            recover_ui.refuse_a_hashcat_i_cannot_use("/usr/bin/hashcat")
        self.assertEqual(stopped.exception.code, 1)
        return self.prose()

    def test_a_hashcat_older_than_8_is_not_run_on_any_system(self):
        for system, platform in self.SYSTEMS.items():
            with self.subTest(system):
                prose = self._refused_on(platform)
                self.assertIn("older than version 8", prose)
                self.assertIn("/usr/bin/hashcat", prose)

    def test_hashcat_8_is_run_with_nothing_said(self):
        for system, platform in self.SYSTEMS.items():
            with self.subTest(system):
                self.patch("platform", platform, obj=sys)
                self.drive([])
                recover_ui.refuse_a_hashcat_i_cannot_use("hc")
                self.assertEqual(self.said, [])

    def test_on_linux_it_points_at_the_hashcat_net_download(self):
        prose = self._refused_on("linux")
        self.assertIn("https://hashcat.net/hashcat/", prose)
        self.assertNotIn("apt install", prose)

    def test_on_linux_it_says_to_remove_the_old_one_or_it_is_found_again(self):
        self.assertIn("remove the old one", self._refused_on("linux"))

    def test_on_a_mac_it_points_at_homebrew(self):
        self.assertIn("brew upgrade hashcat", self._refused_on("darwin"))

    def test_on_windows_it_points_at_the_hashcat_net_download(self):
        self.assertIn("https://hashcat.net/hashcat/", self._refused_on("win32"))

    def test_a_hashcat_that_would_not_start_is_not_called_old(self):
        prose = self._refused_on("linux", would_not_start="GLIBC_2.99 not found")
        self.assertIn("would not start", prose)
        self.assertIn("GLIBC_2.99 not found", prose)
        self.assertNotIn("older than version 8", prose)

    def test_a_long_reason_is_broken_between_words(self):
        reason = ("/home/me/hashcat-8.1.0/hashcat.bin: error while loading shared libraries: "
                  "libOpenCL.so.1: cannot open shared object file: No such file or directory")
        shown = self._refused_on("linux", would_not_start=reason).split()
        for word in reason.split():
            self.assertIn(word, shown)

    def test_only_the_start_of_what_it_printed_is_shown(self):
        printed = "\n".join(f"line {n} of what it printed, at some length" for n in range(40))
        prose = self._refused_on("linux", would_not_start=printed)
        self.assertIn("line 2", prose)
        self.assertNotIn("line 9", prose)

    def test_no_line_of_either_refusal_is_wider_than_a_terminal(self):
        for system, platform in self.SYSTEMS.items():
            for would_not_start in (None, "it printed this"):
                with self.subTest(system, would_not_start=would_not_start):
                    self._refused_on(platform, would_not_start)
                    for line in self.said:
                        self.assertLessEqual(len(recover_ui._OWN_COLOUR.sub("", line)), 80, line)

    def _order_of_checks(self):
        order = []
        self.patch("find_hashcat", lambda: "hc")
        self.patch("_confirm_hashcat_identity", lambda hc: order.append("fingerprint read"))
        self.patch("refuse_a_hashcat_i_cannot_use",
                   lambda hc: order.append("version asked"))
        self.patch("settle_where_hashcat_keeps_its_files", lambda hc: None)
        Path("hash.txt").write_text("$multibit$1*a*b")
        self.drive([])
        return order

    def test_the_main_flow_asks_only_after_the_fingerprint_has_been_read(self):
        # asking runs hashcat, which must not happen before the person has
        # seen which file that is
        order = self._order_of_checks()
        self.patch("home", lambda hc: None)
        self.patch("argv", ["recover.py"], obj=sys)
        recover_ui.main()
        self.assertEqual(order, ["fingerprint read", "version asked"])

    def test_a_scripted_batch_asks_only_after_the_fingerprint_has_been_read(self):
        order = self._order_of_checks()
        self.patch("run_attack", lambda *a, **k: order.append("batch run"))
        recover_ui.run_custom(["--run", "--", "-a", "3", "?d?d"])
        self.assertEqual(order, ["fingerprint read", "version asked", "batch run"])


class HashcatFilesInTheWorkingFolderTests(FlowHarness):
    """hashcat keeps a cache and session folders of its own, which name the
    word lists it read, in folders a wipe of the working folder does not
    reach. From version 8 it can keep them in the working folder."""

    FLAG = "--hashcat-files-here"

    def setUp(self):
        super().setUp()
        self.kept = []
        self.waits = []
        self.patch("keep_hashcat_files_here", lambda: self.kept.append("kept"))
        self.patch("can_keep_its_files_here", lambda hashcat: True)
        self.patch("in_ram_mode", lambda: False)
        self.started_with()
        self.drive([])
        self.patch("pause", lambda prompt="": self.waits.append(prompt))

    def started_with(self, *flags):
        self.patch("argv", ["recover.py", *flags], obj=sys)

    def settle(self):
        recover_ui.settle_where_hashcat_keeps_its_files("hc")

    def test_on_disk_hashcat_keeps_its_files_where_it_always_has(self):
        self.settle()
        self.assertEqual(self.kept, [])
        self.assertEqual(self.said, [])

    def test_with_the_working_files_in_memory_hashcats_files_go_there_too(self):
        self.patch("in_ram_mode", lambda: True)
        self.settle()
        self.assertEqual(self.kept, ["kept"])
        self.assertIn("hashcat's own cache and session files are kept in my working folder",
                      self.prose())

    def test_on_disk_the_flag_asks_for_it(self):
        self.started_with(self.FLAG)
        self.settle()
        self.assertEqual(self.kept, ["kept"])

    def test_a_working_folder_asked_once_goes_on_doing_it(self):
        self.started_with(self.FLAG)
        self.settle()
        self.started_with()
        self.settle()
        self.assertEqual(self.kept, ["kept", "kept"])

    def test_memory_mode_alone_is_not_remembered_as_asking(self):
        # a search on disk is never switched over by something it did not ask for
        self.patch("in_ram_mode", lambda: True)
        self.settle()
        self.assertNotIn("hashcat_files_here", recover_ui.load_prefs())

    def test_turned_on_in_a_folder_that_has_run_batches_it_says_what_stays_outside(self):
        recover_ui.log("[2026-12-31 10:00] RUN -a 0 w.txt ##wallet")
        self.started_with(self.FLAG)
        self.settle()
        self.assertTrue(recover_ui.load_prefs().get("hashcat_kept_files_outside"))
        self.assertIn("What it kept on earlier runs is still in its own folders", self.prose())
        self.assertIn("docs/everyday-use.md", self.prose())

    def test_a_folder_that_has_only_timed_hashcat_counts_as_having_run_it(self):
        recover_ui.save_prefs({"rates": {"mask": 5_000_000}})
        self.started_with(self.FLAG)
        self.settle()
        self.assertTrue(recover_ui.load_prefs().get("hashcat_kept_files_outside"))

    def test_what_stays_outside_is_said_at_each_start_after_that(self):
        recover_ui.log("[2026-12-31 10:00] RUN -a 0 w.txt ##wallet")
        self.started_with(self.FLAG)
        self.settle()
        self.said.clear()
        self.started_with()
        self.settle()
        self.assertIn("What it kept on earlier runs is still in its own folders", self.prose())

    def test_timing_hashcat_with_its_files_in_its_own_folders_is_put_on_record(self):
        # the probe has hashcat read the real lists, and hashcat records each one
        Path("frags.txt").write_text("sun\n")
        self.patch("probe_speed", lambda hashcat, args: 5_000_000)
        recover_ui._calibrate("hc", "frags.txt", None, {})
        on_record = recover_ui.load_prefs()
        self.assertTrue(on_record.get("hashcat_kept_files_outside"))
        self.assertTrue(on_record.get("rates"))

    def test_turned_on_in_a_fresh_folder_nothing_is_outside_to_mention(self):
        self.started_with(self.FLAG)
        self.settle()
        self.assertNotIn("hashcat_kept_files_outside", recover_ui.load_prefs())
        self.assertNotIn("its own folders", self.prose())

    def test_the_flag_is_one_of_the_tools_own_and_is_not_handed_to_hashcat(self):
        self.assertEqual(
            recover_ui._hashcat_args_from_argv(["--run", self.FLAG, "-a", "3", "?d?d"]),
            ["-a", "3", "?d?d"])

    def test_asked_of_a_hashcat_that_cannot_it_says_so_and_waits(self):
        self.patch("can_keep_its_files_here", lambda hashcat: False)
        self.started_with(self.FLAG)
        self.settle()
        self.assertEqual(self.kept, [])
        self.assertIn("older than version 8", self.prose())
        self.assertIn("Wiping my working folder does not reach them", self.prose())
        self.assertIn("docs/everyday-use.md", self.prose())
        self.assertEqual(len(self.waits), 1)
        self.assertNotIn("hashcat_files_here", recover_ui.load_prefs())

    def test_in_memory_an_older_hashcat_is_said_to_keep_its_files_outside(self):
        # "nothing is written to disk" holds for the working files only
        self.patch("can_keep_its_files_here", lambda hashcat: False)
        self.patch("in_ram_mode", lambda: True)
        self.settle()
        self.assertIn("older than version 8", self.prose())
        self.assertEqual(len(self.waits), 1)

    def test_that_is_said_once_for_a_working_folder_and_not_at_every_start(self):
        self.patch("can_keep_its_files_here", lambda hashcat: False)
        self.patch("in_ram_mode", lambda: True)
        self.settle()
        self.said.clear()
        self.settle()
        self.assertEqual(self.said, [])
        self.assertEqual(len(self.waits), 1)

    def test_typing_the_flag_again_gets_the_answer_again(self):
        self.patch("can_keep_its_files_here", lambda hashcat: False)
        self.started_with(self.FLAG)
        self.settle()
        self.settle()
        self.assertEqual(len(self.waits), 2)

    def test_what_it_says_fits_an_80_column_terminal(self):
        self.patch("in_ram_mode", lambda: True)
        self.settle()
        self.patch("can_keep_its_files_here", lambda hashcat: False)
        self.settle()
        for line in self.said:
            self.assertLessEqual(len(re.sub(r"\x1b\[[0-9;]*m", "", line)), 80, line)

    def test_a_folder_that_cannot_be_emptied_stops_the_tool(self):
        def refuse():
            raise recover_ui.UnsafeWorkdir("tmp/hashcat-cache holds files I could not remove")

        self.patch("keep_hashcat_files_here", refuse)
        self.started_with(self.FLAG)
        with self.assertRaises(SystemExit):
            self.settle()
        self.assertIn("hashcat-cache holds files I could not remove", self.prose())
        self.assertNotIn("hashcat_files_here", recover_ui.load_prefs())

    def _starts(self):
        order = []
        self.patch("find_hashcat", lambda: "hc")
        self.patch("_confirm_hashcat_identity", lambda hc: order.append("fingerprint read"))
        self.patch("refuse_a_hashcat_i_cannot_use", lambda hc: None)
        self.patch("settle_where_hashcat_keeps_its_files", lambda hc: order.append("settled"))
        Path("hash.txt").write_text("$multibit$1*a*b")
        return order

    def test_the_main_flow_settles_it_once_the_fingerprint_is_read_and_before_any_batch(self):
        # settling starts hashcat to ask what it can do
        order = self._starts()
        self.patch("home", lambda hc: order.append("home"))
        recover_ui.main()
        self.assertEqual(order, ["fingerprint read", "settled", "home"])

    def test_a_scripted_batch_settles_it_first_too(self):
        order = self._starts()
        self.patch("run_attack", lambda *a, **k: order.append("batch run"))
        recover_ui.run_custom(["--run", "--", "-a", "3", "?d?d"])
        self.assertEqual(order, ["fingerprint read", "settled", "batch run"])

    def test_the_attack_kit_names_the_folders_so_a_run_by_hand_stays_inside_too(self):
        self.patch("hashcat_files_flags",
                   lambda: ["--cache-path", "hashcat-cache", "--profile-dir", "hashcat-profile"])
        recover_ui.write_attack_kit()
        for name in ("my-attacks.sh", "my-attacks.bat"):
            self.assertIn("--status-timer 5 --cache-path hashcat-cache --profile-dir "
                          "hashcat-profile ", Path(name).read_text(encoding="utf-8"))

    def test_the_attack_kit_names_no_folders_otherwise(self):
        recover_ui.write_attack_kit()
        self.assertNotIn("--cache-path", Path("my-attacks.sh").read_text(encoding="utf-8"))


class WorkingOnACopyTests(FlowHarness):
    def _asked(self, *answers):
        answers = iter(answers)
        asked = []

        def yesno(question, default_yes=True):
            asked.append((question, default_yes))
            return next(answers) == "y"
        self.patch("yesno", yesno)
        self.drive([])
        recover_ui.keep_the_original_key_elsewhere()
        return asked

    def test_it_asks_and_a_bare_enter_is_not_a_yes(self):
        asked = self._asked("y")
        self.assertEqual(asked, [("  Is the original .key safe somewhere else?", False)])

    def test_a_no_says_how_to_make_the_copy_and_asks_again(self):
        asked = self._asked("n", "y")
        self.assertEqual(len(asked), 2)
        prose = self.prose()
        self.assertIn("Copy the file, don't move it", prose)

    def test_it_says_why_the_only_copy_must_not_be_the_one_here(self):
        self._asked("y")
        prose = self.prose()
        self.assertIn("work on a COPY of your .key file, never the original", prose)
        self.assertIn("If the only copy is lost, so are the coins", prose)
        self.assertIn("a wipe of my folder can delete", prose)

    def test_every_line_fits_an_80_column_terminal(self):
        self._asked("n", "y")
        for line in re.sub(r"\x1b\[[0-9;]*m", "", self.screen()).splitlines():
            self.assertLessEqual(len(line), 80, line)


class FirstRunBatchTests(FlowHarness):
    def setUp(self):
        super().setUp()
        Path("frags.txt").write_text("hunter\nHunter\nHUNTER\n")
        Path("words.txt").write_text("dragon\n")
        self.batches = recover_ui._first_run_batches("frags.txt", "words.txt")

    def batch(self, words):
        return next(batch for batch in self.batches if words in batch[2])

    def test_up_to_four_digits_tries_one_two_three_and_four(self):
        args, _needs_chunks, _title, count, example = self.batch("up to 4 digits")
        recover_ui._fast_wordmask(args)
        masks = Path(recover_ui.MASK_FILE).read_text().split()
        for length in ("hunter?d", "hunter?d?d", "hunter?d?d?d", "hunter?d?d?d?d"):
            self.assertIn(length, masks)
        self.assertEqual(count, 3 * 11110)
        self.assertIn("hunter2013, Hunter07", example)

    def test_the_first_batch_is_a_chunk_on_its_own(self):
        args, needs_chunks, title, count, example = self.batches[0]
        self.assertEqual(args, ["-a", "0", "frags.txt"])
        self.assertTrue(needs_chunks)
        self.assertEqual(title, "a chunk you remember, on its own or with a common ending.")
        self.assertEqual(count, 3)
        self.assertEqual(example, "hunter, Hunter, HUNTER")

    def test_the_first_batch_shows_three_different_lines_of_the_chunk_list(self):
        # with one chunk typed, the other batches' examples repeat that chunk
        Path("frags-bases.txt").write_text("hunter\n")
        Path("frags.txt").write_text("HUNTER\nHUNTER1\nHunter\nhunter\nhunter1\nhunter123\n")
        example = recover_ui._first_run_batches("frags.txt", "words.txt")[0][4]
        self.assertEqual(example, "hunter, HUNTER, hunter1")

    def test_the_first_batch_shows_what_lines_there_are_when_they_are_few(self):
        Path("frags-bases.txt").write_text("hunter\n")
        Path("frags.txt").write_text("hunter\n")
        example = recover_ui._first_run_batches("frags.txt", "words.txt")[0][4]
        self.assertEqual(example, "hunter")

    def test_one_or_two_symbols_tries_one_and_two(self):
        args, _needs_chunks, _title, count, example = self.batch("one or two symbols")
        recover_ui._fast_wordmask(args)
        masks = Path(recover_ui.MASK_FILE).read_text().split()
        self.assertIn("hunter?s", masks)
        self.assertIn("hunter?s?s", masks)
        self.assertEqual(count, 3 * (33 + 33 * 33))

    def test_a_chunk_too_long_for_a_rule_is_not_counted_where_a_rule_would_carry_it(self):
        Path("frags.txt").write_text("hunter\n" + "x" * 32 + "\n")
        batches = recover_ui._first_run_batches("frags.txt", "words.txt")
        counts = {title: count for _args, _needs, title, count, _example in batches}
        self.assertEqual(counts["a chunk you remember, then a word from the list."], 1 * 1)
        self.assertEqual(counts["one chunk you remember, then another chunk."], 1 * 2)
        self.assertEqual(counts["a chunk you remember, then one or two symbols."], 2 * (33 + 33 * 33))

    def test_every_first_run_batch_is_one_the_argument_check_lets_through(self):
        for args, *_ in self.batches:
            self.assertEqual(recover_ui.unsafe_hashcat_args(args), [], args)


class LongChunkTests(FlowHarness):
    def setUp(self):
        super().setUp()
        self.drive([])

    def test_a_chunk_no_rule_can_carry_is_pointed_out_when_it_is_given(self):
        recover_ui._rebuild_frags(["hunter", "correcthorsebatterystaple1234567"], [""])
        self.assertIn("longer than 31 characters", self.prose())
        self.assertIn("two chunks", self.prose())

    def test_the_first_run_makes_the_non_latin_pass_for_such_a_chunk_unasked(self):
        recover_ui._rebuild_frags(["caf\u00e9"], [""])
        Path("words.txt").write_text("x\n")
        passes = []
        self.patch("run_attack", lambda *a, **k: None)
        self.patch("multibit_nonlatin_fix", lambda *a, **k: passes.append(a))
        self.patch("load_prefs", lambda: {})
        recover_ui._run_the_common_shapes("hc", "frags.txt", "words.txt")
        self.assertEqual(len(passes), 1)

    def test_chunks_a_rule_can_carry_bring_no_such_note(self):
        recover_ui._rebuild_frags(["hunter", "correcthorsebatterystaple123456"], [""])
        self.assertNotIn("longer than", self.prose())

    def test_the_rule_file_holds_only_the_chunks_a_rule_can_carry(self):
        Path("frags.txt").write_text("hunter\n" + "x" * 32 + "\n" + "y" * 31 + "\n")
        self.assertEqual(recover_ui.write_prepend_rules("frags.txt"), 2)
        rules = Path(recover_ui.FRAG_RULE_FILE).read_text().split()
        self.assertEqual([len(rule) // 2 for rule in rules], [6, 31])


class UnattendedSearchTests(FlowHarness):
    def setUp(self):
        super().setUp()
        Path("frags-bases.txt").write_text("ab\n")
        Path("frags.txt").write_text("ab\n")
        Path("words.txt").write_text("x\ny\nz\n")
        self.drawn = []
        self.patch("_draw_coverage", lambda snapshot, *a, **k: self.drawn.append(
            [entry["status"] for entry in snapshot]))
        self.patch("_calibrate", lambda hashcat, frags, wordlist, rates: rates)
        self.drive([])

    def test_a_shape_hashcat_stopped_on_is_not_drawn_as_searched(self):
        runs = []
        self.patch("_run_built", lambda *a, **k: runs.append(a) or recover_ui.DID_NOT_FINISH)
        self.assertIsNone(recover_ui.unattended("hc", "frags.txt", "words.txt"))
        self.assertEqual(len(runs), 1)
        self.assertNotIn("done", self.drawn[-1])
        self.assertIn("hashcat stopped", self.prose())

    def test_a_shape_that_found_nothing_is_drawn_as_searched(self):
        self.patch("_run_built", lambda *a, **k: None)
        recover_ui.unattended("hc", "frags.txt", "words.txt", max_shapes=1)
        self.assertIn("done", self.drawn[-1])

    def test_with_chunks_and_no_word_list_it_runs_what_it_can(self):
        ran = []
        self.patch("_run_built", lambda hashcat, built, *a, **k: ran.append(built))
        self.patch("_search_paused", lambda *a, **k: ("quit", None))
        self.assertIsNone(recover_ui.unattended("hc", "frags.txt", None, max_shapes=3))
        self.assertTrue(ran)

    def test_with_no_word_list_no_shape_that_reads_one_is_queued_or_ticked(self):
        self.patch("_run_built", lambda *a, **k: None)
        self.patch("_search_paused", lambda *a, **k: ("quit", None))
        shown = []
        self.patch("_draw_coverage", lambda snapshot, *a, **k: shown.extend(
            entry["node"] for entry in snapshot))
        recover_ui.unattended("hc", "frags.txt", None, max_shapes=3)
        self.assertEqual([node for node in shown if ("list",) in node[0]], [])


    def _watch_the_queue(self):
        queues = []

        class Watched(recover_ui.Frontier):
            def __init__(queue, *a, **k):
                super().__init__(*a, **k)
                queues.append(queue)

        self.patch("Frontier", Watched)
        return lambda: [entry["node"] for entry in queues[0].snapshot()
                        if entry["status"] == "done"]

    def test_a_shape_that_will_not_compile_is_not_drawn_as_searched(self):
        compile_it = recover_ui._node_plan

        def only_without_a_list_word(node, *a, **k):
            if ("list",) in node[0]:
                raise ValueError("too many ways to wrap the word")
            return compile_it(node, *a, **k)

        ran = []
        drawn_as_searched = self._watch_the_queue()
        self.patch("_node_plan", only_without_a_list_word)
        self.patch("_run_built", lambda hashcat, built, *a, **k: ran.append(built))
        recover_ui.unattended("hc", "frags.txt", "words.txt", max_shapes=8)
        self.assertEqual(len(ran), 8)
        self.assertEqual(len(drawn_as_searched()), 8)
        self.assertEqual([node for node in drawn_as_searched() if ("list",) in node[0]], [])

    def test_a_parked_shape_that_will_not_compile_is_not_drawn_as_searched(self):
        long_shot = ((("chunks",), ("set", "d", 1, 4)), 0)
        drawn_as_searched = self._watch_the_queue()

        def will_not_compile(node, *a, **k):
            raise ValueError("too many ways to wrap the word")

        self.patch("_node_seconds", lambda node, *a, **k:
                   float(10 ** 9) if node == long_shot else float("inf"))
        self.patch("_node_plan", will_not_compile)
        self.patch("_run_built", lambda *a, **k: self.fail("nothing here can be run"))
        self.drive(["1", "q"])
        recover_ui.unattended("hc", "frags.txt", "words.txt")
        self.assertEqual(drawn_as_searched(), [])
        self.assertIn("not counted as searched", self.prose())

    def _shapes_tried(self, shapes, too_long=()):
        tried = []
        self.patch("_node_seconds", lambda node, *a, **k:
                   float(10 ** 9) if node in too_long else len(node[0]) + node[1])
        self.patch("_node_plan", lambda node, *a, **k: node)
        self.patch("_run_built", lambda hashcat, built, *a, **k: tried.append(built))
        self.patch("_search_paused", lambda *a, **k: ("quit", None))
        recover_ui.unattended("hc", "frags.txt", "words.txt", max_shapes=shapes)
        return tried

    def test_it_searches_a_chunk_alone_and_with_its_short_endings(self):
        tried = self._shapes_tried(shapes=6)
        for quick in ((("chunks",),),
                      (("chunks",), ("set", "d", 1, 4)),
                      (("chunks",), ("set", "s", 1, 2))):
            self.assertIn((quick, 0), tried)

    def test_it_does_not_search_part_of_a_quick_shape_a_second_time(self):
        tried = [segments for segments, _typos in self._shapes_tried(shapes=30)]
        self.assertNotIn((("chunks",), ("set", "d", 1, 2)), tried)
        self.assertNotIn((("chunks",), ("set", "d", 4, 4)), tried)
        self.assertIn((("chunks",), ("set", "s", 3, 3)), tried)

    def test_a_quick_shape_too_long_to_run_leaves_its_shorter_part_in_the_search(self):
        # with a great many chunks, four digits after each can be past what
        # the search will start by itself while two digits is not
        four_digits = ((("chunks",), ("set", "d", 1, 4)), 0)
        tried = self._shapes_tried(shapes=30, too_long=(four_digits,))
        self.assertNotIn(four_digits, tried)
        self.assertIn(((("chunks",), ("set", "d", 1, 2)), 0), tried)

    def test_a_typo_in_the_chunk_is_queued_only_where_it_would_be_searched(self):
        # only a chunk wrapped around a list word is widened to its typos
        with_typos = [segments for segments, typos in self._shapes_tried(shapes=30) if typos]
        self.assertTrue(with_typos)
        for segments in with_typos:
            self.assertTrue(recover_ui._wraps_a_word_in_chunks(list(segments)), segments)

    def test_it_stops_when_a_long_shot_started_from_the_pause_was_stopped_by_hashcat(self):
        runs = []

        def interrupted_once(*a, **k):
            runs.append(a)
            if len(runs) == 1:
                raise KeyboardInterrupt

        self.patch("_run_built", interrupted_once)
        self.patch("_search_paused", lambda *a, **k: ("stopped", None))
        self.assertIsNone(recover_ui.unattended("hc", "frags.txt", "words.txt", max_shapes=3))
        self.assertEqual(len(runs), 1)


class AFindOutlivesItsNotesTests(FlowHarness):
    """hashcat hands the password over once and the tool holds it in memory
    only, possibly after days of search. A note that cannot be written at
    that moment (a full disk, a file that has become a folder) must not cost
    the password."""

    BATCH = ["-a", "3", "?d?d?d?d?d?d?d?d"]
    HASHCAT_FINDS_IT = ('{"progress":[6000000,100000000],"restore_point":5,'
                        '"devices":[{"speed":7000000}]}\n',
                        "$multibit$1*aa*bb:sesame\n",
                        "Status...........: Cracked\n")

    def setUp(self):
        super().setUp()
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.drive([])
        said, ran = self.HASHCAT_FINDS_IT, []
        self.hashcat_has_run = ran

        class Popen:
            def __init__(self, cmd, **kw):
                self.returncode = None
                self.stdout = iter(said)

            def wait(self, timeout=None):
                ran.append(True)
                self.returncode = 0

            def terminate(self):
                pass

            def kill(self):
                pass
        self.patch("Popen", Popen, obj=recover_ui.subprocess)

    @staticmethod
    def _disk_full(*a, **k):
        raise OSError(28, "No space left on device")

    def _found(self):
        return recover_ui.run_attack("hashcat", self.BATCH, "x", confirm=False)

    def test_it_comes_back_when_the_prefs_cannot_be_saved(self):
        save = recover_ui.save_prefs
        self.patch("save_prefs",
                   lambda prefs: self._disk_full() if self.hashcat_has_run else save(prefs))
        self.assertEqual(self._found(), "sesame")
        self.assertIn("No space left on device", self.prose())
        self.assertIn("search again", self.prose())

    def test_it_comes_back_when_the_find_cannot_go_in_the_run_log(self):
        keep = recover_ui.log
        self.patch("log", lambda line: self._disk_full() if "CRACKED" in line else keep(line))
        self.assertEqual(self._found(), "sesame")
        self.assertIn("No space left on device", self.prose())

    def test_it_comes_back_when_the_detail_log_cannot_be_written_or_closed(self):
        # a full disk shows when the lines held back are written out
        opened = builtins.open

        def open_with_a_full_disk(path, *a, **k):
            f = opened(path, *a, **k)
            if path == recover_ui.DETAIL_LOG:
                self.addCleanup(f.close)
                f.write = f.close = self._disk_full
            return f
        self.patch("open", open_with_a_full_disk, obj=builtins)
        self.assertEqual(self._found(), "sesame")

    def test_a_find_whose_notes_were_kept_says_nothing_of_them(self):
        self.assertEqual(self._found(), "sesame")
        self.assertNotIn("search again", self.prose())
        self.assertTrue(recover_ui._batch_cracked(self.BATCH))


class SettingsOfTheWrongKindTests(FlowHarness):
    """The prefs file is read back from the working folder, which may have
    arrived from somewhere else."""

    def test_a_saved_path_that_is_no_text_reads_as_none_saved(self):
        for held in (7, [1], {"a": 1}, True):
            with self.subTest(held=held):
                recover_ui.save_prefs({"key_path": held, "wordlist": held})
                self.assertIsNone(recover_ui._saved_key_path())
                self.assertIsNone(recover_ui._current_wordlist())

    def test_a_record_of_hashcat_that_is_no_record_gets_the_warning_of_a_changed_one(self):
        Path("hashcat").write_text("#!/bin/sh\n")
        recover_ui.save_prefs({"hashcat": "x"})
        self.drive(["n"])
        with self.assertRaises(SystemExit):
            recover_ui._confirm_hashcat_identity("hashcat")
        self.assertIn("hashcat is not the program I ran last time", self.prose())


    def test_keyboards_of_the_wrong_kind_read_as_none_picked(self):
        good = {"system": "windows", "layouts": ["de", "us"], "every": False, "left_out": []}
        for held in (7, "de", ["de"], {},
                     dict(good, system="amiga"), dict(good, system=["windows"]),
                     dict(good, layouts="de"), dict(good, layouts=["de", "narnia"]),
                     dict(good, layouts=[["de"]]), dict(good, every="yes"),
                     dict(good, left_out=[["de"]]), dict(good, left_out=[["de", 7]]),
                     dict(good, left_out="de")):
            with self.subTest(held=held):
                recover_ui.save_prefs({"keyboards": held})
                self.assertIsNone(recover_ui._keyboards())

    def test_keyboards_of_the_right_kind_are_read_back(self):
        for good in ({"system": "windows", "layouts": ["de", "us"], "every": False,
                      "left_out": [["de", "us"]]},
                     {"system": None, "layouts": [], "every": True, "left_out": []},
                     {"system": "mac", "layouts": ["jp", "pl:qwertz"], "every": False,
                      "left_out": [["jp", "pl:qwertz"]]}):
            recover_ui.save_prefs({"keyboards": good})
            self.assertEqual(recover_ui._keyboards(), good)


class TypedNumberTests(FlowHarness):
    """A superscript two passes str.isdigit() and int() refuses it, so each
    prompt that takes a number has to take one for something else."""

    def test_the_home_menu_asks_again(self):
        self.patch("unattended", lambda *a, **k: self.fail("nothing was chosen"))
        self.drive(["\u00b2", "0"])
        recover_ui.home("hc")
        self.assertIn("Type a number from 0 to 7", self.prose())

    def test_the_list_of_parts_asks_again(self):
        self.drive(["\u00b2", ""])
        self.assertIsNone(recover_ui._ask_part("frags.txt", None))
        self.assertIn("Type one of the numbers above.", self.prose())

    def test_the_parked_shapes_ask_again(self):
        long_shot = ((("chunks",), ("set", "d", 1, 4)), 0)
        parked = recover_ui.Frontier([long_shot], lambda node: [], lambda node: float(10 ** 9))
        self.patch("_draw_coverage", lambda *a, **k: None)
        self.drive(["\u00b2", "q"])
        self.assertEqual(recover_ui._search_paused("hc", parked, "frags.txt", None),
                         ("quit", None))

    def test_among_the_chunks_it_is_a_chunk_like_any_other_text(self):
        Path(recover_ui.FRAG_BASES_FILE).write_text("sun\n", encoding="utf-8")
        self.drive(["-\u00b2", ""])
        recover_ui._edit_chunks(None)
        self.assertEqual(recover_ui._load_bases(), ["sun", "-\u00b2"])


class StoppedBatchWordingTests(FlowHarness):
    """Nothing said after a batch hashcat gave up on may read as 'searched'."""

    def _build_one_shape(self, result):
        parts = [("lit", "abc")]
        self.patch("_ask_part", lambda *a, **k: parts.pop() if parts else None)
        self.patch("_compile_built", lambda *a, **k: {"kind": "one", "args": [], "size": 1})
        self.patch("_describe_built", lambda *a, **k: "a shape")
        self.patch("_say_estimate", lambda *a, **k: None)
        self.patch("_run_built", lambda *a, **k: result)
        self.drive(["y", "n"])
        return recover_ui.build_attempt("hc", "frags.txt", "words.txt")

    def test_a_built_shape_hashcat_stopped_on_is_not_called_a_miss(self):
        self.assertIsNone(self._build_one_shape(recover_ui.DID_NOT_FINISH))
        self.assertIn("That shape was not searched.", self.prose())
        self.assertNotIn("No match.", self.prose())

    def test_a_built_shape_that_found_nothing_is_called_a_miss(self):
        self.assertIsNone(self._build_one_shape(None))
        self.assertIn("No match.", self.prose())
        self.assertNotIn("not searched", self.prose())

    def _non_latin_pass(self, results):
        Path(recover_ui.FRAG_BASES_FILE).write_text("caf\u00e9\n", encoding="utf-8")
        Path(recover_ui.FRAG_ENDINGS_FILE).write_text('[""]', encoding="utf-8")
        results = list(results)
        self.patch("run_attack", lambda *a, **k: results.pop(0))
        self.drive([])
        return recover_ui.multibit_nonlatin_fix("hc", None)

    def test_the_non_latin_pass_tries_one_to_four_digits_after_the_text(self):
        ran = []
        Path(recover_ui.FRAG_BASES_FILE).write_text("caf\u00e9\n", encoding="utf-8")
        Path(recover_ui.FRAG_ENDINGS_FILE).write_text('[""]', encoding="utf-8")
        self.patch("run_attack", lambda hashcat, args, title, **k: ran.append((args, title)))
        self.drive([])
        recover_ui.multibit_nonlatin_fix("hc", None)
        self.assertIn((["--increment", "-a", "6", recover_ui.MULTIBIT_WORDLIST, "?d?d?d?d"],
                       "then up to 4 digits (a year or PIN)"), ran)

    def test_a_non_latin_find_with_fewer_digits_reads_as_it_was_typed(self):
        self.assertEqual(recover_ui._multibit_hit(["caf\u00e9"], "caf\udce907", 4), "caf\u00e907")

    def test_a_non_latin_pass_hashcat_stopped_in_is_not_called_a_miss(self):
        stopped = recover_ui.DID_NOT_FINISH
        self.assertIsNone(self._non_latin_pass([None, stopped, stopped]))
        self.assertIn("hashcat stopped 2 of those batches", self.prose())
        self.assertNotIn("No match from the non-Latin pass", self.prose())

    def test_a_non_latin_pass_that_found_nothing_is_called_a_miss(self):
        self.assertIsNone(self._non_latin_pass([None, None, None]))
        self.assertIn("No match from the non-Latin pass", self.prose())
        self.assertNotIn("hashcat stopped", self.prose())

    def _common_shapes(self, result_of_the_first, result_of_the_rest):
        Path("frags.txt").write_text("hunter\n")
        Path("words.txt").write_text("x\n")
        results = [result_of_the_first]
        self.patch("run_attack",
                   lambda *a, **k: results.pop() if results else result_of_the_rest)
        self.drive([])
        return recover_ui._run_the_common_shapes("hc", "frags.txt", "words.txt")

    def test_a_first_run_where_hashcat_stopped_every_batch_is_not_summed_up_as_misses(self):
        stopped = recover_ui.DID_NOT_FINISH
        self.assertIsNone(self._common_shapes(stopped, stopped))
        self.assertIn("before they finished, so they were not searched", self.prose())
        self.assertNotIn("Nothing matched yet", self.prose())

    def test_one_stopped_batch_among_misses_is_counted_and_the_advice_still_given(self):
        self.assertIsNone(self._common_shapes(recover_ui.DID_NOT_FINISH, None))
        self.assertIn("hashcat stopped one of those batches", self.prose())
        self.assertIn("Nothing matched yet", self.prose())

    def test_a_first_run_of_misses_says_nothing_of_hashcat_stopping(self):
        self.assertIsNone(self._common_shapes(None, None))
        self.assertIn("Nothing matched yet", self.prose())
        self.assertNotIn("hashcat stopped", self.prose())

    def test_the_first_password_found_ends_the_common_shapes(self):
        self.assertEqual(self._common_shapes(None, "MYSECRET"), "MYSECRET")


class SearchPauseTests(FlowHarness):
    class FakeFrontier:
        def __init__(self, parked=()):
            self._parked = list(parked)
        def snapshot(self):
            return []
        def parked(self):
            return self._parked
        def unpark(self, key):
            pass
        def ran(self, node):
            pass

    def setUp(self):
        super().setUp()
        self.patch("_draw_coverage", lambda *a, **k: None)   # no real tree in these

    def _pause(self, answers, frontier=None, **kw):
        self.drive(answers)
        return recover_ui._search_paused("hc", frontier or self.FakeFrontier(),
                                         "frags.txt", "rockyou.txt", **kw)

    def test_enter_keeps_searching(self):
        self.assertEqual(self._pause([""]), ("resume", None))

    def test_q_quits(self):
        self.assertEqual(self._pause(["q"]), ("quit", None))

    def test_out_of_quick_enter_also_quits(self):
        self.assertEqual(self._pause([""], out_of_quick=True), ("quit", None))

    def test_picking_a_parked_shape_runs_it(self):
        node = ((("chunks",), ("list",)), 0)
        fr = self.FakeFrontier(parked=[("k", node, 3600)])
        ran = []
        self.patch("_node_plan", lambda n, f, w: {"kind": "two", "args": ["-a", "0", "x"], "size": 1})
        self.patch("_describe_built", lambda shape: "a shape")
        self.patch("_run_built", lambda *a, **k: ran.append(k.get("quiet")) or "FOUNDPW")
        self.assertEqual(self._pause(["1"], frontier=fr), ("found", "FOUNDPW"))
        self.assertEqual(ran, [True])                    # the parked run is quiet too

    def test_a_parked_shape_that_misses_resumes(self):
        node = ((("chunks",), ("list",)), 0)
        fr = self.FakeFrontier(parked=[("k", node, 3600)])
        self.patch("_node_plan", lambda n, f, w: {"kind": "two", "args": ["-a", "0", "x"], "size": 1})
        self.patch("_describe_built", lambda shape: "a shape")
        self.patch("_run_built", lambda *a, **k: None)
        self.assertEqual(self._pause(["1"], frontier=fr), ("resume", None))

    def test_a_parked_shape_hashcat_stopped_on_is_not_marked_as_searched(self):
        node = ((("chunks",), ("list",)), 0)
        fr = self.FakeFrontier(parked=[("k", node, 3600)])
        marked = []
        fr.ran = marked.append
        self.patch("_node_plan", lambda n, f, w: {"kind": "two", "args": ["-a", "0", "x"], "size": 1})
        self.patch("_describe_built", lambda shape: "a shape")
        self.patch("_run_built", lambda *a, **k: recover_ui.DID_NOT_FINISH)
        self.assertEqual(self._pause(["1"], frontier=fr), ("stopped", None))
        self.assertEqual(marked, [])
        self.assertIn("hashcat stopped", self.prose())
        self.assertIn("not counted as searched", self.prose())

    def test_a_parked_shape_is_listed_with_how_long_it_would_take_said_once(self):
        node = ((("chunks",), ("list",)), 0)
        self._pause(["q"], frontier=self.FakeFrontier(parked=[("k", node, 70 * 60)]))
        self.assertIn("about 70 minutes", self.prose())
        self.assertNotIn("~about", self.prose())

    def test_a_pause_on_an_older_hashcat_says_the_batch_starts_over(self):
        self.patch("can_resume", lambda hashcat: False)
        self._pause([""])
        self.assertIn("starts again from its beginning", self.prose())

    def test_a_pause_on_a_newer_hashcat_says_nothing_of_starting_over(self):
        self._pause([""])
        self.assertNotIn("starts again from its beginning", self.prose())

    def test_running_out_of_quick_shapes_stopped_nothing(self):
        self.patch("can_resume", lambda hashcat: False)
        self._pause([""], out_of_quick=True)
        self.assertNotIn("starts again from its beginning", self.prose())


class WinnerReshowTests(FlowHarness):
    class _CrackPopen:
        def __init__(self, cmd, **kw):
            self.cmd = list(cmd)
            self.returncode = None
            self.stdout = iter(['{"progress":[42000],"restore_point":7,"devices":[]}\n',
                                "$multibit$1*salt*ct:MYSECRET\n"])

        def wait(self, timeout=None):
            self.returncode = 0

        def terminate(self):
            pass

        def kill(self):
            pass

    def _run_cracking_batch(self):
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")
        self.patch("Popen", self._CrackPopen, obj=recover_ui.subprocess)
        return recover_ui.run_attack("hashcat", ["-a", "0", "rockyou.txt"],
                                     "x", count=None, confirm=False)

    def test_a_crack_records_the_winning_batch_not_the_password(self):
        self.drive([])
        pw = self._run_cracking_batch()
        self.assertEqual(pw, "MYSECRET")
        winner = recover_ui.load_prefs().get("winner")
        self.assertEqual(winner["args"], ["-a", "0", "rockyou.txt"])
        self.assertEqual(winner["near"], 7)     # the restore point, not progress[0]
        self.assertNotIn("MYSECRET", json.dumps(recover_ui.load_prefs()))

    def test_a_crack_records_what_the_lists_it_read_held(self):
        Path("rockyou.txt").write_text("a\nb\n")
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        self.drive([])
        self._run_cracking_batch()
        winner = recover_ui.load_prefs()["winner"]
        self.assertEqual(winner["signature"],
                         recover_ui._batch_signature(["-a", "0", "rockyou.txt"]))

    def _winner_reading(self, name, contents, near=1_000_000):
        Path(name).write_text(contents)
        Path("hash.txt").write_text("$multibit$1*aa*bb")
        args = ["-a", "3", name]
        recover_ui.save_prefs({"winner": {"args": args, "near": near,
                                          "signature": recover_ui._batch_signature(args)}})
        return args

    def _reshow_spying(self):
        launched = []
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")

        class Spy(self._CrackPopen):
            def __init__(self, cmd, **kw):
                launched.append(list(cmd))
                super().__init__(cmd, **kw)
        self.patch("Popen", Spy, obj=recover_ui.subprocess)
        self.drive([])
        return recover_ui._reshow_password("hashcat"), [c for c in launched if "-m" in c]

    def test_reshow_jumps_back_when_the_lists_are_as_they_were(self):
        self._winner_reading("chunk-masks.hcmask", "sun?d?d\n")
        pw, batches = self._reshow_spying()
        self.assertEqual(pw, "MYSECRET")
        self.assertIn("--skip", batches[0])

    def test_reshow_stops_when_a_later_batch_has_rewritten_a_list_it_read(self):
        self._winner_reading("chunk-masks.hcmask", "sun?d?d\n")
        Path("chunk-masks.hcmask").write_text("moon?d?d?d\n")
        pw, batches = self._reshow_spying()
        self.assertIsNone(pw)
        self.assertEqual(batches, [])
        self.assertIn("can't jump back", self.prose())
        self.assertIn("Search again", self.prose())

    def test_reshow_stops_when_a_list_it_read_is_gone(self):
        self._winner_reading("shape-baked.txt", "sunshine1\n")
        Path("shape-baked.txt").unlink()
        pw, batches = self._reshow_spying()
        self.assertIsNone(pw)
        self.assertEqual(batches, [])

    def test_reshow_stops_when_the_wallet_in_the_folder_is_another_one(self):
        self._winner_reading("chunk-masks.hcmask", "sun?d?d\n")
        Path("hash.txt").write_text("$multibit$1*cc*dd")
        pw, batches = self._reshow_spying()
        self.assertIsNone(pw)
        self.assertEqual(batches, [])

    def test_reshow_reruns_the_winning_batch_with_a_skip(self):
        recover_ui.save_prefs({"winner": {"args": ["-a", "0", "rockyou.txt"],
                                          "near": 1_000_000_000}})
        seen = []
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")

        class Spy(self._CrackPopen):
            def __init__(self, cmd, **kw):
                seen.append(list(cmd))
                super().__init__(cmd, **kw)
        self.patch("Popen", Spy, obj=recover_ui.subprocess)
        self.drive([])
        pw = recover_ui._reshow_password("hashcat")
        self.assertEqual(pw, "MYSECRET")
        batch = [c for c in seen if "-m" in c][0]
        self.assertIn("--skip", batch)
        skip = int(batch[batch.index("--skip") + 1])
        self.assertEqual(skip, 1_000_000_000 - recover_ui.WINNER_SKIP_MARGIN)

    def test_the_replay_writes_no_restore_file_into_hashcats_own_folder(self):
        recover_ui.save_prefs({"winner": {"args": ["-a", "0", "rockyou.txt"], "near": 5}})
        seen = []
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")

        class Spy(self._CrackPopen):
            def __init__(self, cmd, **kw):
                seen.append(list(cmd))
                super().__init__(cmd, **kw)
        self.patch("Popen", Spy, obj=recover_ui.subprocess)
        self.drive([])
        recover_ui._reshow_password("hashcat")
        self.assertIn("--restore-disable", [c for c in seen if "-m" in c][0])

    def test_reshow_refuses_a_stored_record_that_is_not_the_shape_this_tool_writes(self):
        for stored in ("-a 0 rockyou.txt",
                       ["-a", "0", "rockyou.txt"],
                       {"args": ["-a", "0", "rockyou.txt"], "near": "soon"},
                       {"args": ["-a", "0", "rockyou.txt"], "near": -4},
                       {"args": ["-a", "0", "rockyou.txt"], "near": 5, "signature": 7},
                       {"args": ["-a", "0", "rockyou.txt"]}):
            recover_ui.save_prefs({"winner": stored})
            launched = []
            self.patch("Popen", lambda cmd, **kw: launched.append(list(cmd)),
                       obj=recover_ui.subprocess)
            self.drive([])
            self.assertIsNone(recover_ui._reshow_password("hashcat"), stored)
            self.assertEqual(launched, [], stored)

    def _replayed_batch(self, stored_args):
        recover_ui.save_prefs({"winner": {"args": stored_args, "near": 1_000_000_000}})
        seen = []
        self.patch("_show_progress", lambda *a, **k: None)
        self.patch("_progress_line", lambda *a, **k: "")

        class Spy(self._CrackPopen):
            def __init__(self, cmd, **kw):
                seen.append(list(cmd))
                super().__init__(cmd, **kw)
        self.patch("Popen", Spy, obj=recover_ui.subprocess)
        self.drive([])
        self.assertEqual(recover_ui._reshow_password("hashcat"), "MYSECRET")
        return [command for command in seen if "-m" in command][0]

    def test_an_older_hashcat_replays_a_mask_file_from_its_start(self):
        # before version 8 hashcat refuses --skip beside a mask file or --increment
        self.patch("can_resume", lambda hashcat: False)
        Path("chunk-masks.hcmask").write_text("hunter?a?a?a?a\nHunter?a?a?a?a\n")
        self.assertNotIn("--skip", self._replayed_batch(["-a", "3", "chunk-masks.hcmask"]))
        self.assertNotIn("--skip", self._replayed_batch(["--increment", "-a", "3", "?a?a?a?a?a"]))

    def test_an_older_hashcat_still_jumps_into_a_batch_of_one_mask_or_one_list(self):
        self.patch("can_resume", lambda hashcat: False)
        self.assertIn("--skip", self._replayed_batch(["-a", "3", "?a?a?a?a?a?a"]))
        self.assertIn("--skip", self._replayed_batch(["-a", "0", "rockyou.txt"]))

    def test_hashcat_8_jumps_into_a_mask_file(self):
        Path("chunk-masks.hcmask").write_text("hunter?a?a?a?a\nHunter?a?a?a?a\n")
        self.assertIn("--skip", self._replayed_batch(["-a", "3", "chunk-masks.hcmask"]))

    def _reshow_with_stored_args(self, stored_args):
        recover_ui.save_prefs({"winner": {"args": stored_args, "near": 10}})
        launched = []
        self.patch("Popen", lambda cmd, **kw: launched.append(list(cmd)),
                   obj=recover_ui.subprocess)
        self.drive([])
        return recover_ui._reshow_password("hashcat"), launched

    def test_reshow_refuses_a_stored_batch_that_would_write_the_password_out(self):
        pw, launched = self._reshow_with_stored_args(
            ["-a", "3", "?d?d", "-o", "/somewhere/else.txt"])
        self.assertIsNone(pw)
        self.assertEqual(launched, [])
        self.assertIn("recover-prefs.json", self.screen())

    def test_reshow_refuses_a_stored_batch_that_switches_hashcat_to_a_bridge(self):
        pw, launched = self._reshow_with_stored_args(
            ["-m", "73000", "--bridge-parameter1", "plugin.py", "-a", "3", "?d"])
        self.assertIsNone(pw)
        self.assertEqual(launched, [])

    def test_reshow_refuses_a_stored_batch_that_has_hashcat_load_a_library(self):
        pw, launched = self._reshow_with_stored_args(["-a", "8", "./planted-feed.so"])
        self.assertIsNone(pw)
        self.assertEqual(launched, [])
        self.assertIn("recover-prefs.json", self.screen())

    def test_reshow_refuses_stored_arguments_that_are_not_a_list_of_text(self):
        for stored in ("-a 3 ?d", [["-a"], "3"], None, [1, 2]):
            pw, launched = self._reshow_with_stored_args(stored)
            self.assertIsNone(pw, stored)
            self.assertEqual(launched, [], stored)


class KeyboardQuestionTests(FlowHarness):
    GERMAN_AND_SPANISH_ON_WINDOWS = [("de", "es"), ("de-mac", "de"), ("de-mac", "es"), ("es", "de")]

    def picked(self):
        return recover_ui._mixups_picked(recover_ui.load_prefs()["keyboards"])

    def test_no_stores_nothing_and_asks_nothing_more(self):
        self.drive(["n"])
        self.assertIsNone(recover_ui._ask_keyboards())
        self.assertNotIn("keyboards", recover_ui.load_prefs())
        self.assertNotIn("Which system", self.prose())

    def test_yes_asks_the_system_and_the_places_then_proposes_pairs_of_layouts(self):
        self.drive(["y", "1", "germany, spain", ""])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice, {"system": "windows", "layouts": ["de", "de-mac", "es"],
                                  "every": False, "left_out": []})
        self.assertEqual(recover_ui.load_prefs()["keyboards"], choice)
        self.assertEqual(self.picked(), self.GERMAN_AND_SPANISH_ON_WINDOWS)
        self.assertIn("1 German and German (Mac)", self.prose())
        self.assertIn("2 German and Spanish", self.prose())
        self.assertIn("3 German (Mac) and Spanish", self.prose())

    def test_no_layout_is_added_to_the_ones_picked(self):
        self.drive(["y", "1", "germany, japan", "1", ""])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice["layouts"], ["de", "de-mac", "jp"])
        self.assertNotIn("US English", self.prose().split("From that")[1])

    def test_one_layout_alone_is_no_mix_up_and_the_other_is_asked_for(self):
        self.drive(["y", "1", "spain", "portugal", ""])
        choice = recover_ui._ask_keyboards()
        self.assertIn("A mix-up takes two keyboards, and that is one: Spanish.", self.prose())
        self.assertEqual(choice["layouts"], ["es", "pt"])

    def test_enter_for_the_other_layout_starts_the_question_again(self):
        self.drive(["y", "1", "spain", "", "germany", ""])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice["layouts"], ["de", "de-mac"])

    def test_each_proposed_pair_shows_what_it_does_to_a_few_keys(self):
        self.drive(["y", "1", "germany, united states", ""])
        recover_ui._ask_keyboards()
        self.assertIn('the keys for Qwertz2" type Qwerty2@', self.prose())

    def test_a_pair_is_shown_the_way_round_the_system_allows(self):
        self.drive(["y", "1", "germany", ""])
        recover_ui._ask_keyboards()
        self.assertIn("the keys for |{ type {[", self.prose())

    def test_the_places_are_listed_by_number_to_pick_from(self):
        self.drive(["y", "", "3", ""])
        recover_ui._ask_keyboards()
        self.assertIn("3 Netherlands", self.prose())
        self.assertEqual(recover_ui.load_prefs()["keyboards"]["layouts"], ["us-intl", "us", "nl"])

    def test_us_international_is_explained_where_it_is_proposed(self):
        self.drive(["y", "", "netherlands", ""])
        recover_ui._ask_keyboards()
        self.assertIn("wait for the next key", self.prose())

    def test_us_international_is_not_explained_where_it_is_not_proposed(self):
        self.drive(["y", "", "germany", ""])
        recover_ui._ask_keyboards()
        self.assertNotIn("wait for the next key", self.prose())

    def test_a_proposed_pair_can_be_left_out_by_its_number(self):
        self.drive(["y", "1", "germany, spain", "1, 3"])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice["left_out"], [["de", "de-mac"], ["de-mac", "es"]])
        self.assertEqual(self.picked(), [("de", "es"), ("es", "de")])

    def test_a_number_that_is_no_pair_is_asked_for_again(self):
        self.drive(["y", "1", "germany, spain", "9", "x", "2"])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice["left_out"], [["de", "es"]])
        self.assertIn("from 1 to 3", self.prose())

    def test_a_place_i_do_not_know_is_asked_for_again(self):
        self.drive(["y", "", "narnia, germany", "germany", ""])
        choice = recover_ui._ask_keyboards()
        self.assertIn("I don't know narnia", self.prose())
        self.assertEqual(choice["layouts"], ["de", "de-mac"])

    def test_enter_for_the_places_takes_every_layout_the_system_has(self):
        self.drive(["y", "2", ""])
        choice = recover_ui._ask_keyboards()
        self.assertTrue(choice["every"])
        self.assertEqual(self.picked(), recover_ui.keyboard_layouts.every_mixup("mac"))

    def test_the_offer_to_widen_is_made_with_the_proposal(self):
        self.drive(["y", "1", "germany", ""])
        recover_ui._ask_keyboards()
        count = recover_ui.keyboard_layouts.layout_count()
        self.assertIn(f"If none of these is it, I'll offer to try them against all {count} "
                      f"layouts I know", self.prose())

    def test_the_question_says_how_many_layouts_can_be_asked_for_by_name(self):
        self.drive(["y", "1", "germany", ""])
        recover_ui._ask_keyboards()
        count = recover_ui.keyboard_layouts.layout_count()
        self.assertIn(f"I know {count} layouts", self.prose())

    def test_a_name_off_the_list_that_fits_one_layout_picks_it(self):
        self.drive(["y", "1", "polish qwertz, spain", ""])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice["layouts"], ["pl:qwertz", "es"])
        self.assertIn("1 Polish (QWERTZ) and Spanish", self.prose())

    def test_a_name_that_fits_several_layouts_lists_them_to_pick_from(self):
        self.drive(["y", "1", "germany, japan", "1 2", ""])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice["layouts"], ["de", "de-mac", "jp", "jp:kana"])
        self.assertIn("1 Japanese", self.prose())
        self.assertIn("2 Japanese (Kana)", self.prose())

    def test_a_layout_listed_under_another_name_says_whose_keys_it_has(self):
        self.drive(["y", "1", "montenegro", "", "germany", ""])
        recover_ui._ask_keyboards()
        self.assertIn("Montenegrin (Cyrillic) (the same keys as Serbian)", self.prose())

    def test_a_long_list_of_layouts_is_cut_short_and_says_how_to_narrow_it(self):
        found = recover_ui.keyboard_layouts.layouts_called("india")
        listed = recover_ui.MOST_LAYOUTS_LISTED
        self.drive(["y", "1", "spain, india", str(listed + 1), "1", ""])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice["layouts"], ["es", "in"])
        self.assertIn(f"and {len(found) - listed} more. Add a word to narrow it", self.prose())
        self.assertIn(f"{listed} {found[listed - 1][0]}", self.prose())
        self.assertNotIn(found[listed][0], self.prose())
        self.assertIn(f"from 1 to {listed}", self.prose())

    def test_a_number_off_that_list_is_asked_for_again(self):
        self.drive(["y", "1", "spain, japan", "99", "1", ""])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice["layouts"], ["es", "jp"])

    def test_picking_none_of_the_layouts_listed_asks_the_places_again(self):
        self.drive(["y", "1", "japan", "", "germany", ""])
        choice = recover_ui._ask_keyboards()
        self.assertIn("Nothing picked.", self.prose())
        self.assertEqual(choice["layouts"], ["de", "de-mac"])

    def test_a_misspelt_name_is_answered_with_the_names_near_it(self):
        self.drive(["y", "1", "polnad", "germany, spain", ""])
        recover_ui._ask_keyboards()
        self.assertIn("I don't know polnad. Did you mean poland?", self.prose())

    def test_a_name_near_nothing_gets_no_suggestion(self):
        self.drive(["y", "1", "zzzzqq", "germany, spain", ""])
        recover_ui._ask_keyboards()
        self.assertNotIn("Did you mean", self.prose())

    def test_the_start_of_a_name_is_enough(self):
        self.drive(["y", "1", "spain, icel", "1", ""])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice["layouts"], ["es", "is"])

    def test_the_layouts_this_computer_is_set_to_are_offered_to_start_from(self):
        self.patch("keyboards_of_this_computer", lambda: ["pt", "us"])
        self.drive(["y", "1", "y", "", ""])
        choice = recover_ui._ask_keyboards()
        self.assertIn("This computer is set to Portuguese and US English.", self.prose())
        self.assertIn("Start from those?", self.prose())
        self.assertEqual(choice["layouts"], ["pt", "us"])

    def test_the_offer_says_the_wallet_may_be_from_another_computer(self):
        self.patch("keyboards_of_this_computer", lambda: ["pt", "us"])
        self.drive(["y", "1", "y", "", ""])
        recover_ui._ask_keyboards()
        self.assertIn("another computer", self.prose())

    def test_more_layouts_can_be_added_to_the_ones_offered(self):
        self.patch("keyboards_of_this_computer", lambda: ["pt", "us"])
        self.drive(["y", "1", "y", "germany", ""])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice["layouts"], ["pt", "us", "de", "de-mac"])

    def test_the_offer_turned_down_asks_as_it_would_with_none(self):
        self.patch("keyboards_of_this_computer", lambda: ["pt", "us"])
        self.drive(["y", "1", "n", "germany, spain", ""])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice["layouts"], ["de", "de-mac", "es"])

    def test_one_layout_offered_and_taken_still_needs_a_second(self):
        self.patch("keyboards_of_this_computer", lambda: ["pt"])
        self.drive(["y", "1", "y", "spain", ""])
        choice = recover_ui._ask_keyboards()
        self.assertIn("A mix-up takes two keyboards, and that is one: Portuguese.", self.prose())
        self.assertEqual(choice["layouts"], ["pt", "es"])

    def test_letters_in_the_chunks_point_at_the_keyboards_that_type_them(self):
        recover_ui._rebuild_frags(["gr\u00f6\u00dfe"], [""])
        self.drive(["y", "1", "y", "", ""])
        choice = recover_ui._ask_keyboards()
        self.assertIn("Your chunks have letters that these keyboards have keys for: "
                      "German and German (Mac).", self.prose())
        self.assertEqual(choice["layouts"], ["de", "de-mac"])

    def test_both_guesses_are_offered_together_and_nothing_twice(self):
        recover_ui._rebuild_frags(["gr\u00f6\u00dfe"], [""])
        self.patch("keyboards_of_this_computer", lambda: ["de", "us"])
        self.drive(["y", "1", "y", "", ""])
        choice = recover_ui._ask_keyboards()
        self.assertEqual(choice["layouts"], ["de", "us", "de-mac"])

    def test_with_nothing_to_go_on_no_start_is_offered(self):
        recover_ui._rebuild_frags(["crazy"], [""])
        self.drive(["y", "1", "germany, spain", ""])
        recover_ui._ask_keyboards()
        self.assertNotIn("Start from those?", self.prose())

    def test_a_setting_that_is_no_layout_is_not_offered(self):
        self.patch("keyboards_of_this_computer", lambda: ["narnia"])
        self.drive(["y", "1", "germany, spain", ""])
        recover_ui._ask_keyboards()
        self.assertNotIn("Start from those?", self.prose())

    def test_saying_no_later_forgets_the_keyboards_picked_before(self):
        self.drive(["y", "1", "germany", "", "n"])
        recover_ui._ask_keyboards()
        recover_ui._ask_keyboards()
        self.assertNotIn("keyboards", recover_ui.load_prefs())


class KeyboardPassTests(FlowHarness):
    def setUp(self):
        super().setUp()
        self.ran = []
        self.results = []
        self.patch("run_attack", self.fake_run)
        self.patch("_common_words_path", lambda: None)

    def fake_run(self, hashcat, args, title, count=None, **kwargs):
        self.ran.append((list(args), title, count,
                         Path(recover_ui.LAYOUT_CHUNKS).read_bytes().split()))
        return self.results.pop(0) if self.results else None

    def remember(self, chunks, layouts, system=None, every=False):
        recover_ui._rebuild_frags(chunks, [""])
        prefs = recover_ui.load_prefs()
        prefs["keyboards"] = {"system": system, "layouts": layouts, "every": every,
                              "left_out": []}
        recover_ui.save_prefs(prefs)

    def the_pass(self, answers=()):
        self.drive(list(answers))
        return recover_ui.keyboard_layout_pass("hc", None, choose=False)

    def test_the_chunks_are_tried_as_each_mix_up_types_them(self):
        self.remember(["crazy"], ["de", "us"])
        self.the_pass(["n"])
        args, _title, count, lines = self.ran[0]
        self.assertEqual(args, ["-a", "0", recover_ui.LAYOUT_CHUNKS])
        self.assertEqual(lines, [b"CRAYZ", b"Crayz", b"crayz"])
        self.assertEqual(count, 3)

    def test_then_with_up_to_four_keys_of_the_number_row_after_them(self):
        self.remember(["crazy"], ["fr", "us"])
        self.the_pass(["n"])
        digits = recover_ui.keys_as_stored_hex(
            recover_ui.number_row_keys([("fr", "us"), ("us", "fr")], None))
        args, title, count, lines = self.ran[1]
        self.assertEqual(args, ["-1", digits, "--hex-charset", "--increment", "-a", "6",
                                recover_ui.LAYOUT_CHUNKS, "?1?1?1?1"])
        self.assertIn("number row", title)
        keys = len(digits) // 2
        self.assertEqual(count, len(lines) * (keys + keys ** 2 + keys ** 3 + keys ** 4))

    def test_then_with_one_or_two_symbol_keys_and_with_another_chunk(self):
        self.remember(["crazy"], ["de", "us"])
        self.the_pass(["n"])
        symbols = recover_ui.keys_as_stored_hex(
            recover_ui.symbol_keys([("de", "us"), ("us", "de")], None))
        self.assertEqual(self.ran[2][0], ["-1", symbols, "--hex-charset", "--increment", "-a",
                                          "6", recover_ui.LAYOUT_CHUNKS, "?1?1"])
        self.assertEqual(self.ran[3][0], ["-a", "1", recover_ui.LAYOUT_CHUNKS,
                                          recover_ui.LAYOUT_CHUNKS])
        self.assertEqual(self.ran[3][2], 3 * 3)
        self.assertEqual(len(self.ran), 4)

    def test_common_words_are_retyped_and_tried_on_either_side_of_a_chunk(self):
        Path("common.txt").write_text("lazy\nhello\nzebra\n")
        self.patch("_common_words_path", lambda: "common.txt")
        self.remember(["crazy"], ["de", "us"])
        self.the_pass(["n"])
        self.assertEqual(Path(recover_ui.LAYOUT_WORDS).read_bytes().split(), [b"layz", b"yebra"])
        self.assertEqual([args for args, *_ in self.ran[4:]],
                         [["-a", "1", recover_ui.LAYOUT_CHUNKS, recover_ui.LAYOUT_WORDS],
                          ["-a", "1", recover_ui.LAYOUT_WORDS, recover_ui.LAYOUT_CHUNKS]])
        self.assertEqual(self.ran[4][2], 3 * 2)

    def test_the_common_words_are_left_out_and_said_so_when_there_are_too_many(self):
        Path("common.txt").write_text("lazy\nzebra\n")
        self.patch("_common_words_path", lambda: "common.txt")
        self.patch("LAYOUT_WORDS_CAP", 3)
        self.remember(["crazy"], ["de", "us"])
        self.the_pass(["n"])
        self.assertEqual(len(self.ran), 4)
        self.assertIn("common words are left out", self.prose())

    def test_every_batch_is_one_the_argument_check_lets_through(self):
        Path("common.txt").write_text("lazy\n")
        self.patch("_common_words_path", lambda: "common.txt")
        self.remember(["crazy"], ["fr", "us"])
        self.the_pass(["n"])
        self.assertEqual(len(self.ran), 6)
        for args, *_ in self.ran:
            self.assertEqual(recover_ui.unsafe_hashcat_args(args), [], args)

    def test_a_find_is_handed_back_and_nothing_more_is_run(self):
        self.remember(["crazy"], ["de", "us"])
        self.results = [None, "crayz07"]
        self.assertEqual(self.the_pass(), "crayz07")
        self.assertEqual(len(self.ran), 2)

    def test_the_retyped_chunks_are_kept_as_text_to_show_a_find_with(self):
        self.remember(["parol"], ["ru", "us"])
        self.the_pass(["n"])
        self.assertIn("\u0437\u0444\u043a\u0449\u0434",
                      Path(recover_ui.LAYOUT_CHUNKS_TYPED).read_text(encoding="utf-8").split())

    def test_a_miss_offers_every_other_layout_and_runs_them_on_a_yes(self):
        self.remember(["crazy"], ["de", "us"])
        self.assertIsNone(self.the_pass(["y"]))
        count = recover_ui.keyboard_layouts.layout_count()
        self.assertIn(f"Try the keyboards you picked against each of the {count} layouts I know?",
                      self.prose())
        self.assertEqual(len(self.ran), 8)
        self.assertIn(b"crqwy", self.ran[4][3])
        self.assertIn(b"crayz", self.ran[4][3])

    def test_a_no_to_widening_runs_nothing_more(self):
        self.remember(["crazy"], ["de", "us"])
        self.assertIsNone(self.the_pass(["n"]))
        self.assertEqual(len(self.ran), 4)
        self.assertIn("No match from the keyboard pass", self.prose())

    def test_a_find_among_the_other_layouts_is_handed_back(self):
        self.remember(["crazy"], ["de", "us"])
        self.results = [None, None, None, None, "crqwy"]
        self.assertEqual(self.the_pass(["y"]), "crqwy")

    def test_there_is_nothing_to_widen_to_when_every_layout_was_tried(self):
        self.remember(["crazy"], [], every=True)
        self.assertIsNone(self.the_pass())
        self.assertNotIn("layouts I know?", self.prose())
        self.assertEqual(len(self.ran), 4)

    def test_only_layouts_the_system_has_are_widened_to(self):
        self.remember(["crazy"], ["de", "us"], system="windows")
        self.the_pass(["y"])
        wider = recover_ui.keyboard_layouts.against_every
        every = len(wider(["de", "us"], "windows"))
        self.assertLess(every, len(wider(["de", "us"])))
        self.assertIn(f"Retyping your chunks for {every} mix-ups", self.prose())

    def test_a_layout_off_the_short_list_is_retyped_like_any_other(self):
        self.remember(["p@ss"], ["jp", "us"])
        self.the_pass(["n"])
        self.assertIn(b'p"ss', self.ran[0][3])

    def test_fewer_number_row_keys_are_tried_where_four_would_be_too_many_guesses(self):
        self.patch("LAYOUT_MASK_CAP", 50_000)
        self.remember(["crazy"], ["fr", "us"])
        self.the_pass(["n"])
        args, title, count, lines = self.ran[1]
        keys = len(args[1]) // 2
        self.assertEqual(args[-1], "?1?1")
        self.assertIn("up to 2 keys of the number row", title)
        self.assertEqual(count, len(lines) * (keys + keys ** 2))

    def test_a_pass_hashcat_stopped_in_is_not_called_a_miss_and_is_not_widened(self):
        self.remember(["crazy"], ["de", "us"])
        self.results = [None, recover_ui.DID_NOT_FINISH]
        self.assertIsNone(self.the_pass())
        self.assertIn("hashcat stopped one of those batches", self.prose())
        self.assertNotIn("No match from the keyboard pass", self.prose())
        self.assertNotIn("layouts I know?", self.prose())

    def test_chunks_no_mix_up_changes_run_nothing_and_go_on_to_the_offer(self):
        self.remember(["hello"], ["de", "us"])
        self.assertIsNone(self.the_pass(["n"]))
        self.assertEqual(self.ran, [])
        self.assertIn("None of those mix-ups changes your chunks", self.prose())
        self.assertIn("layouts I know?", self.prose())

    def test_with_no_chunks_the_parts_to_retype_are_asked_for(self):
        prefs = {"keyboards": {"system": None, "layouts": ["de", "us"], "every": False,
                               "left_out": []}}
        recover_ui.save_prefs(prefs)
        self.the_pass(["crazy", "", "n"])
        self.assertIn(b"crayz", self.ran[0][3])
        self.assertIn("Type the part", self.prose())

    def test_with_no_chunks_and_nothing_typed_the_pass_runs_nothing(self):
        recover_ui.save_prefs({"keyboards": {"system": None, "layouts": ["de", "us"],
                                             "every": False, "left_out": []}})
        self.assertIsNone(self.the_pass([""]))
        self.assertEqual(self.ran, [])

    def test_the_pass_asks_for_the_keyboards_when_none_were_picked(self):
        recover_ui._rebuild_frags(["crazy"], [""])
        self.drive(["", "germany, united states", "", "n"])
        recover_ui.keyboard_layout_pass("hc", None)
        self.assertEqual(recover_ui.load_prefs()["keyboards"]["layouts"],
                         ["de", "de-mac", "us", "us-intl"])
        self.assertEqual(self.ran[0][0], ["-a", "0", recover_ui.LAYOUT_CHUNKS])

    def test_the_pass_run_from_the_menu_offers_to_pick_the_keyboards_again(self):
        self.remember(["crazy"], ["de", "us"])
        self.drive(["n", "", "france", "", "n"])
        recover_ui.keyboard_layout_pass("hc", None)
        self.assertIn("German, US English", self.prose())
        self.assertEqual(recover_ui.load_prefs()["keyboards"]["layouts"], ["fr", "fr-mac"])

    def test_the_pass_run_from_the_menu_keeps_the_keyboards_on_enter(self):
        self.remember(["crazy"], ["de", "us"])
        self.drive(["", "n"])
        recover_ui.keyboard_layout_pass("hc", None)
        self.assertEqual(recover_ui.load_prefs()["keyboards"]["layouts"], ["de", "us"])
        self.assertEqual(len(self.ran), 4)

    def test_a_pair_left_out_is_tried_neither_way_round(self):
        self.remember(["crazy"], ["fr", "us", "de"])
        prefs = recover_ui.load_prefs()
        prefs["keyboards"]["left_out"] = [["fr", "us"], ["fr", "de"]]
        recover_ui.save_prefs(prefs)
        self.the_pass(["n"])
        self.assertEqual(self.ran[0][3], [b"CRAYZ", b"Crayz", b"crayz"])


class KeyboardPassIsReachedTests(FlowHarness):
    def test_the_home_screen_offers_the_keyboard_pass_as_choice_seven(self):
        calls = []
        self.patch("keyboard_layout_pass", lambda *a, **k: calls.append(a) or None)
        self.drive(["7", "0"])
        recover_ui.home("hc")
        self.assertEqual(len(calls), 1)
        self.assertIn("keyboard", self.prose())

    def test_a_find_from_the_keyboard_pass_goes_to_the_win_flow(self):
        got = []
        self.patch("keyboard_layout_pass", lambda *a, **k: "crayz")
        self.patch("win", lambda pw, *a, **k: got.append(pw))
        self.drive(["7"])
        recover_ui.home("hc")
        self.assertEqual(got, ["crayz"])

    def _first_run(self, prefs):
        Path("frags.txt").write_text("crazy\n")
        Path("words.txt").write_text("x\n")
        passes = []
        self.patch("run_attack", lambda *a, **k: None)
        self.patch("keyboard_layout_pass", lambda *a, **k: passes.append(k))
        self.patch("load_prefs", lambda: prefs)
        self.drive([])
        recover_ui._run_the_common_shapes("hc", "frags.txt", "words.txt")
        return passes

    def test_the_first_run_makes_the_keyboard_pass_when_keyboards_were_picked(self):
        keyboards = {"system": None, "layouts": ["de", "us"], "every": False, "left_out": []}
        self.assertEqual(self._first_run({"keyboards": keyboards}), [{"choose": False}])

    def test_the_first_run_makes_no_keyboard_pass_when_none_were_picked(self):
        self.assertEqual(self._first_run({}), [])

    def test_the_first_run_asks_about_keyboards_before_it_starts(self):
        asked = []
        self.patch("_ask_nonlatin", lambda: asked.append("nonlatin"))
        self.patch("_ask_keyboards", lambda: asked.append("keyboards"))
        self.patch("prep_heads_up", lambda: None)
        self.patch("_collect_setup", lambda: (None, None, None))
        self.patch("go_offline_now", lambda: None)
        self.patch("_run_the_common_shapes", lambda *a: None)
        self.patch("text", lambda name: "")
        self.drive(["", "y"])
        recover_ui.first_run_setup("hc")
        self.assertEqual(asked, ["nonlatin", "keyboards"])


class AFindFromAKeyboardMixupTests(FlowHarness):
    def setUp(self):
        super().setUp()
        self.drive([])

    def remember(self, chunks, layouts, typed=()):
        recover_ui._rebuild_frags(chunks, [""])
        prefs = recover_ui.load_prefs()
        prefs["keyboards"] = {"system": None, "layouts": layouts, "every": False,
                              "left_out": []}
        recover_ui.save_prefs(prefs)
        Path(recover_ui.LAYOUT_CHUNKS_TYPED).write_text(
            "".join(line + "\n" for line in typed), encoding="utf-8")

    def test_the_keys_meant_are_worked_back_from_the_password_found(self):
        self.remember(["crazy"], ["de", "us"])
        mixup, meant = recover_ui._keys_meant("Crayz07")
        self.assertEqual(meant, "Crazy07")
        self.assertIn(mixup, [("de", "us"), ("us", "de")])

    def test_a_password_that_holds_a_chunk_as_it_was_given_is_no_mix_up(self):
        self.remember(["crazy"], ["de", "us"])
        self.assertIsNone(recover_ui._keys_meant("crazy07"))

    def test_a_password_no_mix_up_turns_into_a_chunk_is_no_mix_up(self):
        self.remember(["crazy"], ["de", "us"])
        self.assertIsNone(recover_ui._keys_meant("sunshine"))

    def test_with_no_keyboards_picked_nothing_is_worked_back(self):
        recover_ui._rebuild_frags(["crazy"], [""])
        self.assertIsNone(recover_ui._keys_meant("crayz07"))

    def test_cyrillic_stored_as_plain_bytes_is_worked_back_through_the_retyped_chunks(self):
        typed = "\u0437\u0444\u043a\u0449\u0434"
        self.remember(["parol"], ["ru", "us"], typed=[typed])
        stored = recover_ui.multibit_truncate(typed).decode("ascii")
        self.assertEqual(recover_ui._keys_meant(stored + "12"), (("us", "ru"), "parol12"))

    def test_the_password_screen_says_which_keys_were_meant(self):
        self.remember(["crazy"], ["de", "us"])
        recover_ui._print_password("Crayz07")
        self.assertIn("Crazy07", self.screen())
        self.assertIn("German", self.prose())
        self.assertIn("US English", self.prose())

    def test_the_password_screen_says_nothing_of_keyboards_for_an_ordinary_find(self):
        self.remember(["crazy"], ["de", "us"])
        recover_ui._print_password("crazy07")
        self.assertNotIn("keyboard", self.prose())

    def test_a_find_of_greek_letters_reads_as_the_letters_and_not_their_bytes(self):
        typed = "\u03ba\u03c9\u03b4"
        self.remember(["kvd"], ["gr", "us"], typed=[typed])
        stored = recover_ui.multibit_truncate(typed).decode("utf-8", "surrogateescape")
        recover_ui._print_password(stored)
        self.assertIn(typed, self.screen())
        self.assertIn("kvd", self.screen())


if __name__ == "__main__":
    unittest.main()
