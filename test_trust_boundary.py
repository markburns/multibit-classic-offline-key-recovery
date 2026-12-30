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
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODULES = ["recover.py", "recover_core.py", "recover_ui.py", "aes_cbc.py"]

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
    "recover.py": {"recover_core", "recover_ui"},
    "recover_core.py": {"aes_cbc", "base64", "hashlib", "heapq", "itertools", "json",
                        "os", "pathlib", "re", "shlex", "shutil", "socket", "stat",
                        "string", "subprocess", "sys", "tarfile", "urllib"},
    "recover_ui.py": {"recover_core", "datetime", "getpass", "json", "os", "pathlib",
                      "random", "re", "string", "subprocess", "sys", "tarfile",
                      "warnings"},
    "aes_cbc.py": {"hashlib"},
}

# Names that load or build code at run time, or reach an attribute by a computed
# name - the ways a network call could be spelled without its name appearing.
DYNAMIC_NAMES = {"eval", "exec", "compile", "__import__", "getattr", "setattr",
                 "globals", "locals", "vars", "importlib", "ctypes"}

# The only functions that start another program, and every one of them starts
# hashcat. `_consume` is the reader nested inside run_attack.
SUBPROCESS_FUNCTIONS = {
    "recover_core.py": {"backend_flags", "probe_speed"},
    "recover_ui.py": {"_consume"},
}
OS_PROCESS_CALLS = {"system", "popen", "startfile", "posix_spawn", "posix_spawnp", "fork",
                    "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp",
                    "execvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv",
                    "spawnve", "spawnvp", "spawnvpe"}
NETWORK_TOOLS = ("curl", "wget", "nc ", "ncat", "ssh", "scp", "ftp", "telnet",
                 "Invoke-WebRequest", "bitsadmin", "certutil", "powershell")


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


class NetworkConfinementTests(unittest.TestCase):
    def test_only_the_core_imports_a_network_module(self):
        for name in ("recover.py", "recover_ui.py", "aes_cbc.py"):
            roots = _imported_roots(_tree(name))
            leaked = roots & NETWORK_MODULES
            self.assertFalse(leaked, f"{name} imports {leaked}; network belongs in recover_core")

    def test_network_calls_live_only_in_the_named_functions(self):
        for name in MODULES:
            tree = _tree(name)
            owner = _enclosing_functions(tree)
            for node in _attribute_calls(tree):
                if node.func.attr in NETWORK_CALLS:
                    fn = owner.get(node, None)
                    self.assertIn(
                        fn, NETWORK_FUNCTIONS,
                        f"{name}: a network call ({node.func.attr}) appears in {fn!r}, "
                        f"not one of {NETWORK_FUNCTIONS}")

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


class ProcessConfinementTests(unittest.TestCase):
    def test_subprocess_is_used_only_where_hashcat_is_launched(self):
        for name in MODULES:
            tree = _tree(name)
            owner = _enclosing_functions(tree)
            for node in _attribute_calls(tree):
                target = node.func.value
                if isinstance(target, ast.Name) and target.id == "subprocess":
                    self.assertIn(owner.get(node), SUBPROCESS_FUNCTIONS.get(name, set()),
                                  f"{name}:{node.lineno} starts a program from "
                                  f"{owner.get(node)!r}")

    def test_no_subprocess_call_goes_through_a_shell(self):
        for name in MODULES:
            for node in _attribute_calls(_tree(name)):
                for kw in node.keywords:
                    self.assertNotEqual(kw.arg, "shell", f"{name}:{node.lineno} passes shell=")

    def test_the_only_os_level_launch_is_the_constant_windows_cls(self):
        launches = []
        for name in MODULES:
            tree = _tree(name)
            owner = _enclosing_functions(tree)
            for node in _attribute_calls(tree):
                target = node.func.value
                if (isinstance(target, ast.Name) and target.id == "os"
                        and node.func.attr in OS_PROCESS_CALLS):
                    launches.append((name, owner.get(node), node.func.attr,
                                     [ast.literal_eval(a) if isinstance(a, ast.Constant) else None
                                      for a in node.args]))
        self.assertEqual(launches, [("recover_ui.py", "clear_screen", "system", ["cls"])])

    def test_the_launchers_call_no_network_tool(self):
        for name in ("run.sh", "run.bat"):
            body = (HERE / name).read_text(encoding="utf-8")
            code = "\n".join(line for line in body.splitlines()
                             if not line.lstrip().lower().startswith(("#", "rem", "echo")))
            for tool in NETWORK_TOOLS:
                self.assertNotIn(tool.lower(), code.lower(), f"{name} mentions {tool}")


if __name__ == "__main__":
    unittest.main()
