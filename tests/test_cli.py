import ast
import io
import json
import os
import re
import shlex
import subprocess
import sys
import unittest

from content_disp_check.cli import main
from content_disp_check.findings import show
from tests.test_names import MEASURED

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "content_disp_check")
ALLOWED = {"argparse", "json", "os", "re", "sys", "typing"}


def project_open(path, mode):
    return open(os.path.join(ROOT, path), mode)


def bytes_opener(data):
    def opener(path, mode):
        return io.BytesIO(data)
    return opener


def run(argv, opener=project_open):
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, out, err, opener)
    return code, out.getvalue(), err.getvalue()


def readme():
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        return handle.read()


class ReadmeTests(unittest.TestCase):
    def test_readme_examples_rerun(self):
        blocks = re.findall(r"```console\n\$ content-disp-check ([^\n]*)\n(.*?)```", readme(), re.S)
        self.assertEqual(len(blocks), 4)
        for command, expected in blocks:
            code, out, err = run(shlex.split(command))
            self.assertEqual(out, expected, command)
            self.assertEqual(err, "")
            self.assertIn(code, (0, 1))

    def test_readme_measured_table(self):
        text = readme()
        for row in MEASURED:
            cells = ["none" if v is None else "`" + show(v) + "`" for v in row[1:]]
            line = "| `" + row[0].replace("|", "\\|") + "` | " + " | ".join(cells) + " |"
            self.assertIn(line + "\n", text)
        self.assertIn("Python 3.12.3", text)

    def test_packaging_text(self):
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
            meta = handle.read()
        for line in ('name = "content-disp-check"', 'requires-python = ">=3.9"', 'license = "MIT"',
                     'content-disp-check = "content_disp_check.cli:main"', "dependencies = []",
                     'Homepage = "https://github.com/bde-labs/content-disp-check"',
                     'Issues = "https://github.com/bde-labs/content-disp-check/issues"'):
            self.assertIn(line + "\n", meta)
        description = re.search(r'^description = "(.*)"$', meta, re.M).group(1)
        self.assertLess(len(description), 140)
        text = readme()
        self.assertTrue(text.startswith("# content-disp-check\n\nThe same `Content-Disposition` header"))
        for part in ("actions/workflows/checks.yml/badge.svg", "uvx --from git+https://github.com/bde-labs/content-disp-check",
                     "pipx install git+https://github.com/bde-labs/content-disp-check", "python3 -B -m content_disp_check",
                     "## Scope and non-goals", "## Contributing", "untrusted input"):
            self.assertIn(part, text)


class CliTests(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(run(["parse", "attachment; filename=a.txt"])[0], 0)
        self.assertEqual(run(["parse", "attachment; filename=a; filename=b"])[0], 1)
        self.assertEqual(run(["compare", "attachment; filename*=UTF-8''%2e%2e%2fa; filename=a"])[0], 1)
        for argv in ([], ["parse"], ["parse", "x", "--file", "samples/rfc-euro.txt"], ["nope"],
                     ["parse", "x", "--content-type", "pdf"], ["compare", "x", "--content-type", "text/plain"]):
            code, out, err = run(argv)
            self.assertEqual((code, out), (2, ""), argv)
            self.assertTrue(err.startswith("content-disp-check: usage error: "), argv)
        code, out, err = run(["parse", "a", "b\nc\x1b]0;x\x07\xe9"])
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.isascii())
        self.assertEqual(err.count("\n"), 1)
        self.assertIn("b\\x0ac\\x1b]0;x\\x07\\xe9", err)
        code, out, err = run(["--help"])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("usage: content-disp-check", out)

    def test_file_input(self):
        def opener_error(path, mode):
            raise OSError("no")
        code, out, err = run(["parse", "--file", "missing\n.txt"], opener_error)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, 'content-disp-check: input error: cannot read "missing\\x0a.txt"\n')
        for data in (b"attachment; filename=a.txt", b"attachment; filename=a.txt\n", b"attachment; filename=a.txt\r\n"):
            self.assertEqual(run(["parse", "--file", "f", "--json"], bytes_opener(data))[1],
                             run(["parse", "attachment; filename=a.txt", "--json"])[1])
        code, out, _ = run(["parse", "--file", "f"], bytes_opener(b"attachment; filename=a\nb\n"))
        self.assertEqual(code, 1)
        self.assertIn("error bad-header-byte byte 22:", out)
        self.assertEqual(run(["parse", "--file", "f"], bytes_opener(b"inline" + b" " * 8186 + b"\n"))[0], 0)
        code, out, err = run(["parse", "--file", "f"], bytes_opener(b"inline" + b" " * 8187))
        self.assertEqual((code, out, err), (2, "", "content-disp-check: input error: input is longer than 8192 bytes\n"))
        self.assertEqual(run(["parse", "inline" + " " * 8187])[0], 2)

    def test_argv_bytes_and_ascii_output(self):
        value = os.fsdecode(b'attachment; filename="caf\xe9\xff"')
        code, out, _ = run(["parse", value])
        self.assertEqual(code, 0)
        self.assertIn('chosen-name: "caf\\xe9\\xff" from filename', out)
        self.assertIn("warning non-ascii-filename param 1:", out)
        code, out, _ = run(["parse", "attachment; filename*=UTF-8''a%0a%e2%80%aeb%22%5c"])
        self.assertEqual(code, 1)
        self.assertIn('chosen-name: "a\\x0a\\u202eb\\"\\\\" from filename*', out)
        self.assertTrue(out.isascii())
        self.assertEqual(len(out.splitlines()), 8)

    def test_json_shapes(self):
        code, out, _ = run(["parse", "--file", "samples/traversal.txt", "--json", "--content-type", "Application/PDF"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(sorted(data), ["chosen_from", "chosen_name", "command", "content_type", "disposition_type",
                                        "fallback_name", "findings", "parameters", "parsed", "suggested_name", "summary"])
        self.assertEqual((data["chosen_name"], data["chosen_from"], data["fallback_name"], data["suggested_name"]),
                         ("../report.pdf", "filename*", "report.pdf", "report.pdf"))
        self.assertEqual(data["content_type"], "application/pdf")
        self.assertEqual(data["parameters"], [{"form": "quoted", "index": 1, "name": "filename"},
                                              {"form": "ext", "index": 2, "name": "filename*"}])
        self.assertEqual([f["code"] for f in data["findings"]], ["path-separator", "filename-star-wins"])
        self.assertEqual(data["summary"], {"error": 1, "info": 1, "warning": 0})
        code, out, _ = run(["compare", "attachment; filename=a b", "--json"])
        data = json.loads(out)
        self.assertEqual((code, data["parsed"], data["readers"]), (1, False, None))
        self.assertEqual([f["code"] for f in data["findings"]], ["syntax-error"])
        code, out, _ = run(["compare", "attachment; filename=a b"])
        self.assertTrue(out.startswith("not compared: the header does not parse\nerror syntax-error byte 23:"))
        code, out, _ = run(["compare", 'attachment; filename="../evil"'])
        self.assertEqual(code, 0)
        self.assertIn("note: compare only checks whether readers agree; run parse to check the name itself\n", out)
        code, out, _ = run(["parse", "inline"])
        self.assertIn("chosen-name: none\n", out)
        self.assertIn("info no-filename header:", out)

    def test_module_entry_points(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for module in ("content_disp_check", "content_disp_check.cli"):
            done = subprocess.run([sys.executable, "-B", "-m", module, "compare", "--file", "samples/traversal.txt"],
                                  cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            self.assertEqual(done.returncode, 1, module)
            self.assertIn(b"error reader-disagreement header:", done.stdout)
            self.assertEqual(done.stderr, b"")

    def test_imports_allowlist(self):
        for name in sorted(os.listdir(PACKAGE)):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(PACKAGE, name), encoding="ascii") as handle:
                tree = ast.parse(handle.read())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    found = {alias.name.split(".")[0] for alias in node.names}
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    found = {node.module.split(".")[0]}
                else:
                    continue
                self.assertLessEqual(found, ALLOWED, name)
                if found & {"argparse", "json", "os"}:
                    self.assertEqual(name, "cli.py")
                if "sys" in found:
                    self.assertIn(name, ("cli.py", "__main__.py"))
                if "re" in found:
                    self.assertEqual(name, "names.py")


if __name__ == "__main__":
    unittest.main()
