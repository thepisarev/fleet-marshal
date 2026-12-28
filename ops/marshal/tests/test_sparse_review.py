"""File-level integration of the exact-base review checkout, without a provider."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from fleet_marshal.prompts import build_investigation_packet

from .harness import configure_owner_checkout, PACKAGE_ROOT


class SparseReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        home = self.root / "home"
        home.mkdir()
        self.env = dict(os.environ, HOME=str(home), GIT_CONFIG_NOSYSTEM="1",
                        GIT_CONFIG_GLOBAL=os.devnull)
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")

        self.scope = ["docs/a[1].txt", "docs/one.txt", "lib/deep/module"]
        self.controls = {"AGENTS.md", "README", ".gitattributes", "lib/CLAUDE.md",
                         "lib/deep/README.md", "docs/.gitattributes"}
        paths = self.controls | {
            "lib/deep/module/a", "lib/deep/module/.hidden", "lib/deep/module/sub/b",
            "docs/one.txt", "docs/other.txt", "other/CLAUDE.md", "lib/deep/sibling",
            "docs/a[1].txt", "docs/a1.txt", "a", "b", "a, b", "outside.bin",
        }
        for path in paths:
            file = self.repo / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(b"x" * 65536 if path == "outside.bin" else
                             ("# " + path + "\n").encode())
        self.git("add", ".")
        self.git("commit", "-qm", "review base")
        self.base = self.git("rev-parse", "HEAD").decode().strip()
        (self.repo / "docs/one.txt").write_text("operator HEAD\n")
        self.git("commit", "-qam", "newer registered checkout")

        # Exercise the shared-config form used by existing sparse source repos.
        self.source_config = self.repo / ".git/config"
        self.source_patterns = self.repo / ".git/info/sparse-checkout"
        self.source_patterns.write_text("/outside.bin\n")
        self.git("config", "core.sparseCheckout", "true")
        self.git("read-tree", "-mu", "HEAD")

        # Use the actual endpoint setup and functions so this fixture only
        # runs repository preparation.
        (endpoint,) = PACKAGE_ROOT.parent.glob("*/ai-link-codex-task")
        boundary = "\n# End of endpoint setup (used by the sparse review integration fixture).\n"
        source = endpoint.read_text()
        self.assertEqual(source.count(boundary), 1, "missing or repeated endpoint setup boundary")
        setup = source.partition(boundary)[0]
        # A public endpoint takes its bindings from the installed schema-1
        # profile; the fixture supplies them for the current account.
        reader = ('profile_data="$("${python3:-/usr/bin/python3}" -S -I "$capability_verifier" '
                  '--read-executor-profile "$0")"')
        self.assertEqual(setup.count(reader), 1)
        fixture_profile = (
            'profile_data="$(printf \'host_id\\tnode-a\\nendpoint_id\\tcodex-a\\n'
            'state_dir\\t%s\\nprojects_dir\\t%s\\nexecutor_user\\t%s\\n\' '
            '"$TEST_STATE_DIR" "$TEST_PROJECTS_DIR" "$(/usr/bin/id -un)")"'
        )
        setup = setup.replace(reader, fixture_profile).replace(
            "ai_link_package_root=/usr/local/lib/ai-link", 'ai_link_package_root="$TEST_AI_LINK_PACKAGE"')
        self.env["TEST_STATE_DIR"] = str(self.root / "state")
        self.env["TEST_PROJECTS_DIR"] = str(self.root / "projects")
        self.runner = self.root / endpoint.name
        self.env["TEST_AI_LINK_PACKAGE"] = str(PACKAGE_ROOT)
        self.runner.write_text(setup + '\nexport AI_LINK_PACKAGE_NAME=fleet_marshal AI_LINK_PACKAGE_ROOT="$TEST_AI_LINK_PACKAGE"\n'
                               'provider="${TEST_PROVIDER:-codex}"\n'
                               'export AI_LINK_NODE_PROVIDER="$provider"\n'
                               'execution_profile=investigate-readonly\n'
                               'prepare_readonly_context "$@"\n')

    def git(self, *args, cwd=None):
        return subprocess.check_output(["git", "-C", str(cwd or self.repo), *args], env=self.env)

    def checkout(self, name, packet, *, fail=False, diagnostic=None):
        attempt = self.root / name
        attempt.mkdir()
        (attempt / "packet.txt").write_bytes(packet)
        review = attempt / "review-repo"
        result = subprocess.run(["bash", str(self.runner), str(self.repo), str(review), self.base,
                                 str(attempt)], env=self.env, capture_output=True)
        if fail:
            self.assertEqual(result.returncode, 65, result.stderr)
            if diagnostic:
                self.assertIn(diagnostic, result.stderr)
            self.assertFalse(review.exists())
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("rev-parse", "HEAD", cwd=review).decode().strip(), self.base)
        self.assertEqual(self.git("status", "--porcelain", cwd=review), b"")
        return review

    def packet(self, scope, *, json_scope=True, **extra):
        return build_investigation_packet({
            "task_id": "task-00000000-0000-4000-8000-000000000000", "mode": "review",
            "repo": "demo", "repo_identity": "github.com/example-org/demo", "base_sha": self.base,
            "execution_profile": "investigate-readonly", "scope": scope,
            "prompt": "declared read scope: outside.bin", **extra,
        }, "a" * 64, json_scope=json_scope)

    def inventory(self, review):
        return {p.relative_to(review).as_posix(): p.read_bytes()
                for p in review.rglob("*") if p.is_file() and p != review / ".git"}

    def test_exact_scope_and_ancestor_files_reduce_materialized_files_and_bytes(self):
        witness = configure_owner_checkout(self.repo, self.root / "owner-hooks")
        config = self.source_config.read_bytes()
        patterns = self.source_patterns.read_bytes()
        full = self.inventory(self.checkout("full", b"legacy review packet\n"))
        review = self.checkout("sparse", self.packet(self.scope))
        # A retry reopens the existing worktree through its shared project config.
        subprocess.run(["bash", str(self.runner), str(self.repo), str(review), self.base,
                        str(review.parent)], env=self.env, check=True)
        sparse = self.inventory(review)
        scoped = self.git("--literal-pathspecs", "ls-tree", "-rz", "--name-only", self.base, "--", *self.scope)
        expected = self.controls | {p.decode() for p in scoped.split(b"\0") if p}
        self.assertEqual(sparse, {p: self.git("show", self.base + ":" + p) for p in expected})
        with self.assertRaises(FileNotFoundError):
            (review / "outside.bin").read_bytes()
        for item in [review, *review.rglob("*")]:
            self.assertEqual(item.stat().st_mode & 0o222, 0, str(item))

        before, after = ((len(items), sum(map(len, items.values()))) for items in (full, sparse))
        print(f"review checkout: {before[0]} files / {before[1]} bytes -> "
              f"{after[0]} files / {after[1]} bytes")
        self.assertLess(after[0], before[0])
        self.assertLess(after[1], before[1])
        self.assertEqual(self.source_config.read_bytes(), config)
        self.assertEqual(self.source_patterns.read_bytes(), patterns)
        self.assertFalse((self.repo / "docs/one.txt").exists())
        self.assertEqual(self.git("status", "--porcelain"), b"")
        self.assertFalse(witness.exists())

    def test_invalid_scope_falls_back_to_full_base(self):
        expected = set(self.git("ls-tree", "-r", "--name-only", self.base).decode().splitlines())
        for i, scope in enumerate((["../outside", "docs/one.txt"], ["lib/deep", "missing"], ["a, b"])):
            with self.subTest(scope=scope):
                review = self.checkout(str(i), self.packet(scope))
                self.assertEqual(set(self.inventory(review)), expected)

    def test_claude_materializes_each_literal_scoped_path(self):
        from fleet_marshal.delegation import scope_contains

        self.env["TEST_PROVIDER"] = "claude"
        scope = ["a, b", "docs/one.txt"]
        self.assertTrue(scope_contains(list(reversed(scope)), scope))
        self.assertFalse(scope_contains(scope, ["a", "b", "docs/one.txt"]))
        review = self.checkout("claude", self.packet(scope, target_agent="claude",
                                                     node_execution_profile="strict"))
        self.assertEqual(set(self.inventory(review)), {"AGENTS.md", *scope})
        subprocess.run(["bash", str(self.runner), str(self.repo), str(review), self.base,
                        str(review.parent)], env=self.env, check=True)

    def test_claude_accepts_legacy_scope_with_the_same_checkout(self):
        self.env["TEST_PROVIDER"] = "claude"
        options = dict(target_agent="claude", node_execution_profile="strict")
        legacy = self.checkout("legacy", self.packet(self.scope, json_scope=False, **options))
        modern = self.checkout("json", self.packet(self.scope, **options))
        self.assertEqual(self.inventory(legacy), self.inventory(modern))

    def test_claude_refuses_unresolvable_or_ambiguous_scope(self):
        self.env["TEST_PROVIDER"] = "claude"
        options = dict(target_agent="claude", node_execution_profile="strict")
        self.checkout("missing", self.packet(["missing"], **options), fail=True)
        legacy = self.packet(["a, b"], json_scope=False, **options)
        self.checkout("ambiguous", legacy, fail=True, diagnostic=b"legacy read scope is ambiguous")
        invalid = legacy.replace(b"scope: a, b", b"scope: a\r, b")
        self.checkout("invalid", invalid, fail=True, diagnostic=b"legacy read scope is ambiguous or invalid")
        both = legacy.replace(b"scope: a, b", b'scope: a, b\ndeclared read scope json: ["a"]')
        self.checkout("both", both, fail=True)

    def test_review_from_cone_mode_source(self):
        self.git("sparse-checkout", "set", "--cone", "other")
        source_config = self.source_config.read_bytes()
        review = self.checkout("from-cone", self.packet(self.scope))
        self.assertTrue((review / "lib/deep/module/a").is_file())
        self.assertFalse((review / "other/CLAUDE.md").exists())
        status = subprocess.run(["git", "-C", str(review), "status", "--porcelain"],
                                env=self.env, capture_output=True, check=True)
        self.assertEqual(status.stderr, b"")
        self.assertEqual(self.source_config.read_bytes(), source_config)
        self.assertEqual(self.git("sparse-checkout", "list"), b"other\n")
