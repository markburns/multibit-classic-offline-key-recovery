"""run.sh and run.bat, run for real against a stand-in for the tool."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent

STAND_IN = ("import sys\n"
            "print('THE TOOL RAN', sys.argv[1:], sys.flags.ignore_environment,"
            " sys.flags.no_user_site, sys.flags.no_site)\n")
RAN_AS_THE_LAUNCHERS_PROMISE = "THE TOOL RAN ['--reveal'] 1 1 1"


class LauncherCase(unittest.TestCase):
    launcher = None

    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="recovery tool (copy) "))
        self.addCleanup(shutil.rmtree, self.folder, True)
        shutil.copy(HERE / self.launcher, self.folder)
        (self.folder / "recover.py").write_text(STAND_IN, encoding="utf-8")

    def run_it(self, command, **options):
        return subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, errors="replace",
                              timeout=120, **options).stdout


@unittest.skipIf(os.name == "nt", "run.sh is the launcher everywhere but Windows")
class ShellLauncherTests(LauncherCase):
    launcher = "run.sh"

    def test_it_starts_the_tool_from_its_own_folder_wherever_it_is_called_from(self):
        elsewhere = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, elsewhere, True)
        out = self.run_it(["sh", str(self.folder / "run.sh"), "--reveal"], cwd=elsewhere)
        self.assertIn(RAN_AS_THE_LAUNCHERS_PROMISE, out)


@unittest.skipUnless(os.name == "nt", "run.bat is the Windows launcher")
class BatchLauncherTests(LauncherCase):
    launcher = "run.bat"

    def launch(self, **options):
        return self.run_it(["cmd", "/d", "/c", "run.bat", "--reveal"], cwd=self.folder, **options)

    def system32(self):
        return Path(os.environ["SystemRoot"]) / "System32"

    def test_it_starts_the_tool(self):
        self.assertIn(RAN_AS_THE_LAUNCHERS_PROMISE, self.launch())

    def test_a_script_planted_beside_it_under_a_name_it_calls_is_not_run(self):
        # cmd looks in the current folder before PATH, and the launcher has
        # just made the tool's folder the current one
        for name in ("where", "py", "python"):
            for kind in (".bat", ".cmd"):
                (self.folder / (name + kind)).write_text("@echo PLANTED %~nx0\r\n")
        out = self.launch()
        self.assertNotIn("PLANTED", out)
        self.assertIn(RAN_AS_THE_LAUNCHERS_PROMISE, out)

    def test_a_program_planted_beside_it_under_pythons_name_is_not_run(self):
        for name in ("where.exe", "py.exe", "python.exe"):
            shutil.copy(self.system32() / "hostname.exe", self.folder / name)
        self.assertIn(RAN_AS_THE_LAUNCHERS_PROMISE, self.launch())

    def test_it_says_how_to_get_python_where_there_is_none(self):
        env = dict(os.environ, PATH=str(self.system32()))
        out = self.launch(env=env)
        self.assertIn("needs Python 3", out)
        self.assertNotIn("THE TOOL RAN", out)

    def test_planted_files_do_not_stand_in_for_a_python_that_is_missing(self):
        (self.folder / "python.bat").write_text("@echo PLANTED %~nx0\r\n")
        (self.folder / "py.cmd").write_text("@echo PLANTED %~nx0\r\n")
        out = self.launch(env=dict(os.environ, PATH=str(self.system32())))
        self.assertNotIn("PLANTED", out)
        self.assertIn("needs Python 3", out)


if __name__ == "__main__":
    unittest.main()
