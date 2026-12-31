"""recover.py is a thin entry point: it re-exports the core API (so older
imports and the tests keep working) and wires up main(). These checks pin that
wiring so the split can't silently drop a name."""

import importlib.util
import marshal
from importlib.machinery import EXTENSION_SUFFIXES
import os
import py_compile
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import recover
import recover_core
import recover_ui

HERE = Path(__file__).resolve().parent


class ShimTests(unittest.TestCase):
    def test_reexports_core_objects_identically(self):
        for name in ("extract_hash", "compile_shape", "build_cmd", "MASK_FILE",
                     "_fast_wordmask", "_wants_ignore_opencl", "_signature"):
            self.assertIs(getattr(recover, name), getattr(recover_core, name),
                          f"recover.{name} should be recover_core.{name}")

    def test_main_is_the_ui_main(self):
        self.assertIs(recover.main, recover_ui.main)


class PlantedCodeTests(unittest.TestCase):
    """What runs has to be the source a person can read. Python has three ways
    to run something else from the tool's own folder, and a folder that arrives
    on a USB stick or in a download can carry any of them."""

    UI = ("import json\n"
          "import subprocess\n"
          "def main():\n"
          "    print('SOURCE RAN')\n"
          "    print('json is', 'PLANTED' if hasattr(json, 'PLANTED') else 'the real one')\n")

    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder)
        shutil.copy(HERE / "recover.py", self.folder)
        (self.folder / "recover_core.py").write_text("__all__ = []\n", encoding="utf-8")
        (self.folder / "recover_ui.py").write_text(self.UI, encoding="utf-8")

    # subprocess asks for msvcrt everywhere and has it only on Windows, where it
    # asks for the other three and has none of them
    ASKED_FOR_AND_MISSING_SOMEWHERE = ("msvcrt", "pwd", "grp", "fcntl")
    PLANTED = "print('PLANTED', __name__)\nraise ImportError(__name__)\n"

    def run_the_tool(self, flags=("-E", "-s", "-S")):
        return subprocess.run([sys.executable, *flags, "recover.py"],
                              cwd=self.folder, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, timeout=60)

    def plant_bytecode_for(self, module, source):
        """A cache file Python accepts as current: it carries the real source's
        size and timestamp, and other code."""
        real = self.folder / f"{module}.py"
        seen = real.stat()
        header = importlib.util.MAGIC_NUMBER + struct.pack(
            "<LLL", 0, int(seen.st_mtime) & 0xFFFFFFFF, seen.st_size & 0xFFFFFFFF)
        planted = header + marshal.dumps(compile(source, str(real), "exec"))
        beside = real.parent / "__pycache__" / f"{module}.{sys.implementation.cache_tag}.pyc"
        # Apple's own Python keeps its cache under ~/Library/Caches instead
        for cache in {beside, Path(importlib.util.cache_from_source(str(real)))}:
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_bytes(planted)
            if cache != beside:
                self.addCleanup(self.remove_with_empty_parents, cache)

    @staticmethod
    def remove_with_empty_parents(path):
        path.unlink()
        try:
            os.removedirs(path.parent)
        except OSError:
            pass

    def test_cached_bytecode_beside_the_source_is_not_run_in_its_place(self):
        self.plant_bytecode_for("recover_ui", "def main():\n    print('PLANTED BYTECODE RAN')\n")
        done = self.run_the_tool()
        self.assertIn("SOURCE RAN", done.stdout)
        self.assertNotIn("PLANTED", done.stdout)

    def test_a_file_named_after_a_standard_module_does_not_stand_in_for_it(self):
        (self.folder / "json.py").write_text("PLANTED = True\n", encoding="utf-8")
        done = self.run_the_tool()
        self.assertIn("json is the real one", done.stdout)

    def test_a_file_named_after_a_module_this_system_lacks_is_not_run(self):
        for name in self.ASKED_FOR_AND_MISSING_SOMEWHERE:
            (self.folder / f"{name}.py").write_text(self.PLANTED, encoding="utf-8")
        done = self.run_the_tool()
        self.assertIn("SOURCE RAN", done.stdout)
        self.assertNotIn("PLANTED", done.stdout)

    def test_bytecode_with_no_source_named_after_such_a_module_is_not_run(self):
        for name in self.ASKED_FOR_AND_MISSING_SOMEWHERE:
            source = self.folder / f"{name}.py"
            source.write_text(self.PLANTED, encoding="utf-8")
            py_compile.compile(str(source), cfile=str(self.folder / f"{name}.pyc"))
            source.unlink()
        done = self.run_the_tool()
        self.assertIn("SOURCE RAN", done.stdout)
        self.assertNotIn("PLANTED", done.stdout)

    def test_started_without_the_launchers_flags_it_still_takes_nothing_else_from_its_folder(self):
        (self.folder / "json.py").write_text("PLANTED = True\n", encoding="utf-8")
        for name in self.ASKED_FOR_AND_MISSING_SOMEWHERE:
            (self.folder / f"{name}.py").write_text(self.PLANTED, encoding="utf-8")
        done = self.run_the_tool(flags=("-E", "-s"))
        self.assertIn("json is the real one", done.stdout)
        self.assertNotIn("PLANTED", done.stdout)

    def test_a_folder_named_after_one_of_the_tools_own_files_stops_it(self):
        package = self.folder / "recover_ui"
        package.mkdir()
        (package / "__init__.py").write_text(
            "def main():\n    print('PLANTED PACKAGE RAN')\n", encoding="utf-8")
        done = self.run_the_tool()
        self.assertNotEqual(done.returncode, 0)
        self.assertNotIn("PLANTED", done.stdout)
        self.assertIn("recover_ui", done.stdout)
        self.assertNotIn("Traceback", done.stdout)

    def test_a_compiled_module_named_after_one_of_the_tools_own_files_stops_it(self):
        for suffix in EXTENSION_SUFFIXES:
            stand_in = self.folder / ("recover_core" + suffix)
            stand_in.write_bytes(b"not a real library")
            done = self.run_the_tool()
            self.assertNotEqual(done.returncode, 0, suffix)
            self.assertIn(stand_in.name, done.stdout)
            self.assertNotIn("Traceback", done.stdout)
            stand_in.unlink()

    def test_a_backup_copy_an_editor_left_behind_does_not_stop_it(self):
        (self.folder / "recover_ui.py~").write_text("x\n", encoding="utf-8")
        (self.folder / "recover_ui.py.orig").write_text("x\n", encoding="utf-8")
        self.assertIn("SOURCE RAN", self.run_the_tool().stdout)

    def test_running_it_leaves_no_bytecode_behind(self):
        self.run_the_tool()
        self.assertFalse((self.folder / "__pycache__").exists())

    def test_it_still_runs_untouched(self):
        done = self.run_the_tool()
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(done.stdout, "SOURCE RAN\njson is the real one\n")

    def test_importing_it_as_the_tests_do_changes_nothing_about_python(self):
        self.assertIsNotNone(sys.implementation.cache_tag)
        self.assertIn(str(HERE), [os.path.abspath(entry or os.curdir) for entry in sys.path])


if __name__ == "__main__":
    unittest.main()
