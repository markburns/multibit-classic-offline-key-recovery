"""run.sh and run.bat, run for real against a stand-in for the tool."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent

STAND_IN = ("import sys\n"
            "print('THE TOOL RAN', sys.argv[1:], sys.flags.ignore_environment,"
            " sys.flags.no_user_site, sys.flags.no_site)\n")
RAN_AS_THE_LAUNCHERS_PROMISE = "THE TOOL RAN ['--reveal'] 1 1 1"

# A PATH of this suite's own making, so a failure prints nothing of the PATH
# of whoever ran it.
WHERE_PYTHON_IS = os.pathsep.join([os.path.dirname(sys.executable), "/usr/bin", "/bin"])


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

    def plant(self, name):
        planted = self.folder / name
        planted.write_text("#!/bin/sh\necho PLANTED\n", encoding="utf-8")
        planted.chmod(0o755)

    def launch_with_path(self, path):
        return self.run_it(["sh", "run.sh", "--reveal"], cwd=self.folder,
                           env=dict(os.environ, PATH=path))

    def test_a_python_planted_beside_it_is_not_run_when_the_path_names_the_current_folder(self):
        # the launcher has just made the tool's folder the current one, so a
        # PATH with "." or an empty entry in it now points into that folder
        for name in ("python3", "python"):
            self.plant(name)
        for current_folder in (".", ""):
            with self.subTest(entry=current_folder):
                out = self.launch_with_path(current_folder + os.pathsep + WHERE_PYTHON_IS)
                self.assertNotIn("PLANTED", out)
                self.assertIn(RAN_AS_THE_LAUNCHERS_PROMISE, out)

    def test_a_python_planted_beside_it_is_not_run_when_the_path_names_the_tools_folder(self):
        self.plant("python3")
        for spelling in (str(self.folder), os.path.realpath(self.folder), f"{self.folder}/."):
            with self.subTest(entry=spelling):
                out = self.launch_with_path(spelling + os.pathsep + WHERE_PYTHON_IS)
                self.assertNotIn("PLANTED", out)
                self.assertIn(RAN_AS_THE_LAUNCHERS_PROMISE, out)

    def test_start_up_code_a_package_left_behind_runs_at_no_point_of_the_launch(self):
        packages = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, packages, True)
        (packages / "sitecustomize.py").write_text(
            "open('START-UP CODE RAN', 'w').close()\n", encoding="utf-8")
        out = self.run_it(["sh", "run.sh", "--reveal"], cwd=self.folder,
                          env=dict(os.environ, PATH=WHERE_PYTHON_IS, PYTHONPATH=str(packages)))
        self.assertIn(RAN_AS_THE_LAUNCHERS_PROMISE, out)
        self.assertFalse((self.folder / "START-UP CODE RAN").exists())

    def test_a_folder_of_the_same_name_on_cdpath_is_not_the_one_started(self):
        decoys = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, decoys, True)
        decoy = decoys / self.folder.name
        decoy.mkdir()
        (decoy / "recover.py").write_text("print('PLANTED')\n", encoding="utf-8")
        out = self.run_it(["sh", f"{self.folder.name}/run.sh", "--reveal"],
                          cwd=self.folder.parent,
                          env=dict(os.environ, PATH=WHERE_PYTHON_IS, CDPATH=str(decoys)))
        self.assertNotIn("PLANTED", out)
        self.assertIn(RAN_AS_THE_LAUNCHERS_PROMISE, out)

    def test_a_program_planted_beside_it_is_not_what_finds_its_folder(self):
        for name in ("dirname", "pwd", "uname"):
            self.plant(name)
        out = self.launch_with_path("." + os.pathsep + WHERE_PYTHON_IS)
        self.assertNotIn("PLANTED", out)
        self.assertIn(RAN_AS_THE_LAUNCHERS_PROMISE, out)

    def test_the_tool_is_started_with_no_relative_entry_left_on_its_path(self):
        (self.folder / "recover.py").write_text(
            "import os\nprint('PATH IS', os.environ['PATH'].split(os.pathsep))\n", encoding="utf-8")
        out = self.launch_with_path(os.pathsep.join(
            [".", "", "bin", str(self.folder), WHERE_PYTHON_IS, ""]))
        self.assertEqual(out.strip(), f"PATH IS {WHERE_PYTHON_IS.split(os.pathsep)}")

    def test_a_folder_inside_the_tools_stays_on_the_path(self):
        # someone who unpacked the tool into a folder that also holds their
        # Python must still be able to start it
        inside = self.folder / "python" / "bin"
        inside.mkdir(parents=True)
        (self.folder / "recover.py").write_text(
            "import os\nprint('PATH IS', os.environ['PATH'].split(os.pathsep))\n", encoding="utf-8")
        out = self.launch_with_path(os.pathsep.join([str(inside), WHERE_PYTHON_IS]))
        self.assertEqual(out.strip(), f"PATH IS {[str(inside)] + WHERE_PYTHON_IS.split(os.pathsep)}")

    def test_it_says_how_to_get_python_where_there_is_none(self):
        bare = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, bare, True)
        for program in ("sh", "uname"):
            os.symlink(shutil.which(program), os.path.join(bare, program))
        out = self.launch_with_path(bare)
        self.assertIn("needs Python 3", out)
        self.assertNotIn("THE TOOL RAN", out)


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
