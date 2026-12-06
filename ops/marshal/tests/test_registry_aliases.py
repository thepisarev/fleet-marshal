"""Human project names map to one canonical repository identity."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fleet_marshal.core_profile import CODEX_MAC
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import AiLinkError
from fleet_marshal.engine import Engine
from fleet_marshal.ledger import Store
from fleet_marshal.registry import load_registry

from .harness import BASE_SHA, FakeGit


EXAMPLE_REPO = "demo"
EXAMPLE_ALIAS = "project-alias"
EXAMPLE_REMOTE = f"https://github.com/example-org/{EXAMPLE_REPO}.git"
EXAMPLE_CHECKOUT = f"/tmp/{EXAMPLE_ALIAS}"
SOURCE_NODE = "node-a"


class RegistryAliasTests(unittest.TestCase):
    def registry(self, aliases: dict[str, str], *, checkout: str = EXAMPLE_CHECKOUT):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        path = Path(root.name) / "registry.json"
        path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "aliases": aliases,
                    "repositories": {
                        EXAMPLE_REPO: {
                            "hosts": {
                                SOURCE_NODE: {
                                    "path": checkout,
                                    "remote": EXAMPLE_REMOTE,
                                }
                            }
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        return load_registry(path)

    def test_alias_and_canonical_name_share_identity_and_hosts(self):
        registry = self.registry({EXAMPLE_ALIAS: EXAMPLE_REPO})
        self.assertEqual(registry.identity(EXAMPLE_ALIAS), registry.identity(EXAMPLE_REPO))
        self.assertEqual(
            registry.host(EXAMPLE_ALIAS, SOURCE_NODE),
            registry.host(EXAMPLE_REPO, SOURCE_NODE),
        )

    def test_alias_must_point_directly_to_a_canonical_repository(self):
        with self.assertRaises(AiLinkError):
            self.registry({"old-name": "missing"})

    def test_alias_cannot_shadow_a_canonical_name(self):
        with self.assertRaises(AiLinkError):
            self.registry({EXAMPLE_REPO: EXAMPLE_REPO})

    def test_memory_checkout_is_explicit_and_defaults_to_the_git_root(self):
        registry = self.registry({EXAMPLE_ALIAS: EXAMPLE_REPO})
        self.assertEqual(
            registry.memory_checkout(EXAMPLE_ALIAS, SOURCE_NODE),
            Path(EXAMPLE_CHECKOUT),
        )

    def test_alias_is_canonicalized_before_it_enters_a_task_packet(self):
        checkout_root = tempfile.TemporaryDirectory()
        self.addCleanup(checkout_root.cleanup)
        checkout = Path(checkout_root.name) / EXAMPLE_ALIAS
        checkout.mkdir()
        registry = self.registry(
            {EXAMPLE_ALIAS: EXAMPLE_REPO}, checkout=str(checkout)
        )
        state_root = tempfile.TemporaryDirectory()
        self.addCleanup(state_root.cleanup)
        engine = Engine(
            store=Store(Path(state_root.name)),
            registry=registry,
            git=FakeGit(
                remotes={"origin": EXAMPLE_REMOTE},
                commits={BASE_SHA},
                head=BASE_SHA,
            ),
        )
        outcome = engine.prepare(
            mode="review",
            repo=EXAMPLE_ALIAS,
            target_host=CODEX_MAC,
            source_host=SOURCE_NODE,
            target_agent="codex",
            lane=MAC_CODEX,
            base_sha=BASE_SHA,
            prompt="Review this exact project.",
            memory_policy="clean",
        )
        self.assertEqual(outcome.task.repo, EXAMPLE_REPO)
        self.assertEqual(outcome.task.packet["repo"], EXAMPLE_REPO)


if __name__ == "__main__":
    unittest.main()
