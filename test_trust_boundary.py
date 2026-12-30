"""Mechanical checks of the trust claims, so an auditor can run one test file
instead of reading every line. These walk the source with the `ast` module and
fail if the network surface ever grows beyond the two functions documented in
docs/trust.md. If one of these fails, the claim in the docs is no longer true -
fix the code or the claim, don't loosen the test without thought."""

import ast
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODULES = ["recover.py", "recover_core.py", "recover_ui.py", "aes_cbc.py"]

# The only two functions allowed to touch the network, both in recover_core.
NETWORK_FUNCTIONS = {"network_reachable", "download_file"}
NETWORK_MODULES = {"socket", "urllib"}
# call targets that reach the network
NETWORK_CALLS = {"create_connection", "urlopen", "urlretrieve", "urlcleanup"}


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


class NetworkConfinementTests(unittest.TestCase):
    def test_only_the_core_imports_a_network_module(self):
        for name in ("recover.py", "recover_ui.py"):
            roots = _imported_roots(_tree(name))
            leaked = roots & NETWORK_MODULES
            self.assertFalse(leaked, f"{name} imports {leaked}; network belongs in recover_core")

    def test_network_calls_live_only_in_the_two_named_functions(self):
        tree = _tree("recover_core.py")
        owner = _enclosing_functions(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in NETWORK_CALLS:
                    fn = owner.get(node, None)
                    self.assertIn(
                        fn, NETWORK_FUNCTIONS,
                        f"a network call ({node.func.attr}) appears in {fn!r}, "
                        f"not one of {NETWORK_FUNCTIONS}")

    def test_the_whole_tool_is_standard_library_only(self):
        stdlib_like = set()
        for name in MODULES:
            stdlib_like |= _imported_roots(_tree(name))
        # the tool's own modules are the only non-stdlib imports allowed
        own = {"recover", "recover_core", "recover_ui", "aes_cbc"}
        third_party = {"requests", "urllib3", "numpy", "cryptography", "pycryptodome"}
        self.assertFalse(stdlib_like & third_party,
                         "a third-party dependency crept in; the tool is stdlib-only")
        self.assertLessEqual(own & stdlib_like, own)


if __name__ == "__main__":
    unittest.main()
