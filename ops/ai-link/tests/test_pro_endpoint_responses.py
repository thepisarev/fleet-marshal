"""Wire compatibility for the legacy get and both successful prepare responses."""

import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ENDPOINT = Path(__file__).resolve().parents[2] / "codex-worker/ai-link-codex-task"


def response(function, *args):
    body = re.search(rf"^{function}\(\) \{{\n.*?^\}}\n", ENDPOINT.read_text(), re.M | re.S)[0]
    return subprocess.check_output(["/bin/bash", "-ec", body + function + ' "$@"', "test", *args])


class ProResponseTests(unittest.TestCase):
    def test_prepare_bytes(self):
        branch, tree, base = 'a/b', '/tmp/путь "📎"\n', "abcd"
        for state in ("created", "present"):
            actual = response("prepare_response", state, branch, tree, base)
            quoted = tuple(json.dumps(value) for value in (state, branch, tree, base))
            self.assertEqual(actual, ('{"state":%s,"branch":%s,"worktree":%s,"base":%s}\n' % quoted).encode())

    def test_legacy_get_bytes(self):
        meta = b'{\r\n  "raw": 42\r\n}\r'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "meta.json").write_bytes(meta + b"\n\n")
            files = ("final.txt", "stdout.log", "stderr.log", "finalizer.stdout.log",
                     "finalizer.stderr.log", "result.patch", "agent-result.json")
            for filename in files[:3]:
                (root / filename).touch()
            for populate in (False, True):
                with self.subTest(populate=populate):
                    if populate:
                        (root / "stdout.log").write_bytes(('ю\\\r\n𐐷' * 400000).encode() + b"\xff")
                        (root / "result.patch").write_bytes(b'---\n+++\t"\x00')
                        (root / "finalizer.stdout.log").touch()
                        (root / "agent-result.json").write_text('{"status":"готово"}\n')
                    quoted = [json.dumps((root / name).read_bytes().decode("utf-8", "surrogateescape")
                                         if (root / name).is_file() else "").encode() for name in files]
                    expected = (b'{"meta":%s,"final":%s,"stdout":%s,"stderr":%s,"finalizer_stdout":%s,'
                                b'"finalizer_stderr":%s,"patch":%s,"agent_result":%s}\n' % (meta, *quoted))
                    self.assertEqual(response("legacy_get_response", tmp), expected)
