"""Mechanical checks of the trust claims, so an auditor can run one test file
instead of reading every line. These walk the source with the `ast` module and
fail if the network surface grows beyond the two functions documented in
docs/trust.md, if a program other than hashcat gets launched, or if code starts
being loaded or built at run time. If one of these fails, the claim in the docs
is no longer true - fix the code or the claim, don't loosen the test without
thought.

This catches a careless change. It is not a defence against a hostile one: a
commit that wanted to hide something could also edit this file. Reading the
diff of the commit you run is what covers that."""

import ast
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODULES = ["recover.py", "recover_core.py", "recover_ui.py", "aes_cbc.py", "keyboard_layouts.py",
           "keyboard_layouts_more.py"]

# The only two functions allowed to touch the network, both in recover_core,
# plus the helper that builds download_file's HTTPS-only opener and the
# routing-table lookup network_reachable makes first, which sends nothing.
NETWORK_FUNCTIONS = {"network_reachable", "_route_off_this_machine",
                     "download_file", "_https_only_opener"}
NETWORK_MODULES = {"socket", "urllib", "http", "ftplib", "smtplib", "ssl",
                   "asyncio", "xmlrpc", "telnetlib", "poplib", "imaplib", "webbrowser"}
# call targets that reach the network
NETWORK_CALLS = {"create_connection", "urlopen", "urlretrieve", "urlcleanup",
                 "build_opener", "OpenerDirector", "HTTPSHandler", "HTTPSConnection",
                 "HTTPConnection", "socket", "socketpair", "connect", "connect_ex",
                 "sendto", "getaddrinfo", "gethostbyname"}

# Every module the tool may import. Anything else - third-party, or a standard
# module with reach the tool has no use for (ctypes, importlib, http.client) -
# has to be added here on purpose.
ALLOWED_IMPORTS = {
    "recover.py": {"recover_core", "recover_ui", "os", "sys"},
    "recover_core.py": {"aes_cbc", "keyboard_layouts", "base64", "hashlib", "heapq",
                        "itertools", "json", "os", "pathlib", "plistlib", "winreg", "re", "resource", "shlex", "shutil", "socket",
                        "stat", "string", "subprocess", "sys", "tarfile", "urllib"},
    "recover_ui.py": {"recover_core", "keyboard_layouts", "datetime", "getpass", "json", "os", "pathlib",
                      "random", "re", "string", "subprocess", "sys", "tarfile",
                      "warnings"},
    "aes_cbc.py": {"hashlib"},
    "keyboard_layouts.py": {"keyboard_layouts_more", "difflib", "unicodedata"},
    "keyboard_layouts_more.py": set(),
}

# Names that load or build code at run time, or reach an attribute by a computed
# name - the ways a network call could be spelled without its name appearing.
DYNAMIC_NAMES = {"eval", "exec", "compile", "__import__", "getattr", "setattr",
                 "globals", "locals", "vars", "importlib", "ctypes"}

# The only functions that start another program, and every one of them starts
# hashcat. `_consume` is the reader nested inside run_attack.
SUBPROCESS_FUNCTIONS = {
    "recover_core.py": {"backend_flags", "_options_listed", "probe_speed"},
    "recover_ui.py": {"_consume"},
}
OS_PROCESS_CALLS = {"system", "popen", "startfile", "posix_spawn", "posix_spawnp", "fork",
                    "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp",
                    "execvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv",
                    "spawnve", "spawnvp", "spawnvpe"}
NETWORK_TOOLS = ("curl", "wget", "nc ", "ncat", "ssh", "scp", "ftp", "telnet",
                 "Invoke-WebRequest", "bitsadmin", "certutil", "powershell")
# Modules whose reach the checks follow by looking for `module.name`. They have
# to be imported whole and used under their own name, or a use would slip by.
WHOLE_IMPORT_ONLY = NETWORK_MODULES | {"subprocess", "os", "sys"}
REFLECTIVE_ATTRIBUTES = {"__dict__", "__getattribute__", "__builtins__", "__globals__",
                         "__subclasses__"}


def _tree(name):
    return ast.parse((HERE / name).read_text(encoding="utf-8"), filename=name)


def _imported_roots(tree):
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def _enclosing_functions(tree):
    """Map each AST node to the name of the function that encloses it (or None)."""
    owner = {}

    def visit(node, current):
        for child in ast.iter_child_nodes(node):
            name = child.name if isinstance(child, ast.FunctionDef) else current
            owner[child] = name
            visit(child, name)

    visit(tree, None)
    return owner


def _attribute_calls(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            yield node


def _import_violations(tree):
    """Imports that would let a later use dodge the checks below, which look
    for `module.name`: a name pulled out of a sensitive module, or any module
    renamed as it is imported."""
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [f"import {a.name} as {a.asname}" for a in node.names if a.asname]
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] in WHOLE_IMPORT_ONLY:
                found.append(f"from {node.module} import ...")
    return found


def _network_references(tree, allowed):
    """(function, attribute) for each network-named attribute mentioned outside
    the allowed functions. A mention counts, called or not, so the function
    can't be taken in one place and called from another."""
    owner = _enclosing_functions(tree)
    return [(owner.get(node), node.attr) for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and node.attr in NETWORK_CALLS
            and owner.get(node) not in allowed]


def _subprocess_references(tree, allowed):
    owner = _enclosing_functions(tree)
    return [(owner.get(node), node.attr) for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id == "subprocess" and owner.get(node) not in allowed]


def _modules_passed_around(tree):
    """A sensitive module named on its own, rather than as `module.something`:
    assigned to another name, put in a list, handed to a function. Asking
    hasattr() what the platform offers is the one plain use, and it only reads
    a yes or no."""
    as_base = {id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    asked_about = {id(node.args[0]) for node in ast.walk(tree)
                   if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                   and node.func.id == "hasattr" and node.args}
    return [(node.id, node.lineno) for node in ast.walk(tree)
            if isinstance(node, ast.Name) and node.id in WHOLE_IMPORT_ONLY
            and id(node) not in as_base and id(node) not in asked_about]


def _os_launches(tree):
    """(function, attribute, constant arguments) for each mention of an os-level
    way to start a program. The arguments are None when it is only mentioned,
    not called."""
    owner = _enclosing_functions(tree)
    calls = {id(node.func): node for node in ast.walk(tree) if isinstance(node, ast.Call)}
    found = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                and node.value.id == "os" and node.attr in OS_PROCESS_CALLS):
            call = calls.get(id(node))
            args = None if call is None else [
                ast.literal_eval(a) if isinstance(a, ast.Constant) else None for a in call.args]
            found.append((owner.get(node), node.attr, args))
    return found


def _reflective_lookups(tree):
    """Ways to reach a module or a builtin through a table instead of by name."""
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if node.attr in REFLECTIVE_ATTRIBUTES:
                found.append(node.attr)
            if (isinstance(node.value, ast.Name) and node.value.id == "sys"
                    and node.attr == "modules"):
                found.append("sys.modules")
        elif isinstance(node, ast.Name) and node.id in {"__builtins__", "builtins"}:
            found.append(node.id)
    return found


class NetworkConfinementTests(unittest.TestCase):
    def test_only_the_core_imports_a_network_module(self):
        for name in ("recover.py", "recover_ui.py", "aes_cbc.py", "keyboard_layouts.py",
                     "keyboard_layouts_more.py"):
            roots = _imported_roots(_tree(name))
            leaked = roots & NETWORK_MODULES
            self.assertFalse(leaked, f"{name} imports {leaked}; network belongs in recover_core")

    def test_network_calls_live_only_in_the_named_functions(self):
        for name in MODULES:
            self.assertEqual(
                _network_references(_tree(name), NETWORK_FUNCTIONS), [],
                f"{name}: a network call is named outside {NETWORK_FUNCTIONS}")

    def test_sensitive_modules_are_imported_whole_under_their_own_names(self):
        for name in MODULES:
            self.assertEqual(_import_violations(_tree(name)), [], name)

    def test_no_sensitive_module_is_handed_around(self):
        for name in MODULES:
            self.assertEqual(_modules_passed_around(_tree(name)), [], name)

    def test_the_core_exports_no_module_to_the_ui(self):
        # recover_ui takes everything in the core's __all__ with a star import,
        # so a module listed there would arrive in the UI without an import line.
        tree = _tree("recover_core.py")
        exported = set()
        for node in tree.body:
            if (isinstance(node, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets)):
                exported = set(ast.literal_eval(node.value))
        self.assertTrue(exported)
        self.assertEqual(exported & _imported_roots(tree), set())

    def test_every_import_is_on_the_allowlist(self):
        for name in MODULES:
            extra = _imported_roots(_tree(name)) - ALLOWED_IMPORTS[name]
            self.assertFalse(extra, f"{name} imports {extra}, which is not on its allowlist")

    def test_imports_happen_only_at_module_level(self):
        for name in MODULES:
            tree = _tree(name)
            owner = _enclosing_functions(tree)
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    self.assertIsNone(owner.get(node),
                                      f"{name}: an import is tucked inside {owner.get(node)!r}")


class NoDynamicCodeTests(unittest.TestCase):
    def test_nothing_loads_or_builds_code_at_run_time(self):
        for name in MODULES:
            for node in ast.walk(_tree(name)):
                if isinstance(node, ast.Name):
                    self.assertNotIn(node.id, DYNAMIC_NAMES,
                                     f"{name}:{node.lineno} uses {node.id}")

    def test_nothing_reaches_a_module_or_a_builtin_by_lookup(self):
        for name in MODULES:
            self.assertEqual(_reflective_lookups(_tree(name)), [], name)


class ProcessConfinementTests(unittest.TestCase):
    def test_subprocess_is_used_only_where_hashcat_is_launched(self):
        for name in MODULES:
            self.assertEqual(
                _subprocess_references(_tree(name), SUBPROCESS_FUNCTIONS.get(name, set())), [],
                f"{name} names subprocess outside the functions that launch hashcat")

    def test_no_subprocess_call_goes_through_a_shell(self):
        for name in MODULES:
            for node in _attribute_calls(_tree(name)):
                for kw in node.keywords:
                    self.assertNotEqual(kw.arg, "shell", f"{name}:{node.lineno} passes shell=")

    def test_the_only_os_level_launch_is_the_constant_windows_cls(self):
        launches = [(name, *launch) for name in MODULES for launch in _os_launches(_tree(name))]
        self.assertEqual(launches, [("recover_ui.py", "clear_screen", "system", ["cls"])])

    def test_the_launchers_call_no_network_tool(self):
        for name in ("run.sh", "run.bat"):
            body = (HERE / name).read_text(encoding="utf-8")
            code = "\n".join(line for line in body.splitlines()
                             if not line.lstrip().lower().startswith(("#", "rem", "echo")))
            for tool in NETWORK_TOOLS:
                self.assertNotIn(tool.lower(), code.lower(), f"{name} mentions {tool}")

    def test_the_launchers_start_python_without_installed_packages(self):
        # -E -s -S: no PYTHON* variables, no user site-packages, no site-packages.
        # A bad package leaves a .pth file or a sitecustomize there, and every
        # Python process that loads them runs its code, this tool included.
        for name in ("run.sh", "run.bat"):
            starts = [line.strip() for line in (HERE / name).read_text(encoding="utf-8").splitlines()
                      if "recover.py" in line
                      and not line.lstrip().lower().startswith(("#", "rem", "echo"))]
            self.assertTrue(starts, f"{name} never starts recover.py")
            for line in starts:
                self.assertIn(" -E -s -S recover.py", line, f"{name}: {line}")

    def test_the_tool_starts_the_way_the_launchers_start_it(self):
        started = subprocess.run([sys.executable, "-E", "-s", "-S", "-c", "import recover"],
                                 cwd=str(HERE), capture_output=True, text=True)
        self.assertEqual(started.returncode, 0, started.stderr)

    def test_nothing_the_tool_shows_names_a_start_that_skips_those_flags(self):
        shown = [HERE / "recover_ui.py"] + sorted((HERE / "messages").glob("*"))
        for path in shown:
            text = path.read_text(encoding="utf-8")
            for bare in ("python3 recover.py", "python recover.py", "py -3 recover.py"):
                self.assertFalse(bare in text, f"{path.name} tells people to run {bare}")


class TheChecksCatchTests(unittest.TestCase):
    """Each check above is only worth what it catches. These feed it the ways a
    network or process call can be spelled so that its name never appears as a
    plain call, and expect every one to be reported."""

    def _tree(self, source):
        return ast.parse(source)

    def test_pulling_a_name_out_of_a_sensitive_module_is_reported(self):
        for source in ("from socket import create_connection",
                       "from subprocess import run",
                       "from os import system",
                       "from urllib.request import urlopen"):
            self.assertTrue(_import_violations(self._tree(source)), source)

    def test_renaming_a_module_on_import_is_reported(self):
        for source in ("import subprocess as sp", "import socket as s", "import os as o"):
            self.assertTrue(_import_violations(self._tree(source)), source)

    def test_the_imports_the_tool_really_uses_are_not_reported(self):
        for source in ("import socket", "import os", "from pathlib import Path",
                       "from recover_core import *"):
            self.assertEqual(_import_violations(self._tree(source)), [], source)

    def test_taking_a_network_function_without_calling_it_is_reported(self):
        tree = self._tree("def tidy():\n    opener = socket.create_connection\n    opener(('h', 1))\n")
        self.assertEqual(_network_references(tree, NETWORK_FUNCTIONS),
                         [("tidy", "create_connection")])

    def test_a_network_call_where_it_belongs_is_not_reported(self):
        tree = self._tree("def network_reachable():\n    socket.create_connection(('h', 1))\n")
        self.assertEqual(_network_references(tree, NETWORK_FUNCTIONS), [])

    def test_taking_a_launcher_without_calling_it_is_reported(self):
        tree = self._tree("def tidy():\n    launch = subprocess.Popen\n    launch(['x'])\n")
        self.assertEqual(_subprocess_references(tree, {"_consume"}), [("tidy", "Popen")])

    def test_handing_a_sensitive_module_to_something_else_is_reported(self):
        for source in ("def tidy():\n    s = socket\n",
                       "def tidy():\n    helper(subprocess)\n",
                       "def tidy():\n    return [os][0]\n"):
            self.assertTrue(_modules_passed_around(self._tree(source)), source)

    def test_using_a_sensitive_module_the_plain_way_is_not_reported(self):
        for source in ("def tidy():\n    return os.path.join('a', 'b')\n",
                       "def tidy():\n    return hasattr(os, 'getuid') and os.getuid()\n"):
            self.assertEqual(_modules_passed_around(self._tree(source)), [], source)

    def test_taking_an_os_launcher_without_calling_it_is_reported(self):
        tree = self._tree("def tidy():\n    launch = os.system\n    launch('x')\n")
        self.assertEqual(_os_launches(tree), [("tidy", "system", None)])

    def test_reaching_a_module_or_a_builtin_by_lookup_is_reported(self):
        for source in ("sys.modules['socket'].create_connection",
                       "__builtins__['eval']('1')",
                       "builtins.eval('1')",
                       "socket.__dict__['create_connection']",
                       "x.__getattribute__('y')"):
            self.assertTrue(_reflective_lookups(self._tree(source)), source)

    def test_ordinary_code_is_not_a_reflective_lookup(self):
        tree = self._tree("def tidy():\n    return sys.argv[1:], os.environ.get('X')\n")
        self.assertEqual(_reflective_lookups(tree), [])


if __name__ == "__main__":
    unittest.main()
