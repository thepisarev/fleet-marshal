"""`ai-link node add` / `node add-agent` edit a schema-2 source only."""

import contextlib
import io
import json
from unittest.mock import patch

from .harness import PACKAGE_ROOT, TempCase

from fleet_marshal import cli  # noqa: E402
from fleet_marshal.errors import AiLinkError  # noqa: E402
from fleet_marshal.inventory import parse_inventory, render  # noqa: E402
from fleet_marshal.inventory_source import add_agent, add_node, agent_entry  # noqa: E402
from fleet_marshal.topology import legacy_projection  # noqa: E402

EXAMPLES = PACKAGE_ROOT / "install" / "inventory-examples"


def example(name):
    return json.loads((EXAMPLES / f"{name}.json").read_text(encoding="utf-8"))


def entry(endpoint="mac2-direct"):
    return agent_entry(route="primary", transport="ssh", endpoint=endpoint,
                       description="second Mac")


class SourceEditTests(TempCase):
    def run_cli(self, *argv):
        output = io.StringIO()
        args = cli.build_parser().parse_args(["node", *argv, "--json"])
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli.command_node(args), 0)
        return json.loads(output.getvalue())

    def source(self):
        path = self.root / "next.json"
        path.write_text(json.dumps(example("single-machine")), encoding="utf-8")
        path.chmod(0o600)
        return path

    def test_node_add_writes_a_disabled_executor_with_fresh_identities(self):
        path = self.source()
        reported = self.run_cli("add", str(path), "mac2", "--platform", "darwin",
                                "--agent", "codex", "--transport", "ssh",
                                "--endpoint", "mac2-direct", "--description", "second Mac")
        self.assertEqual((reported["lane"], reported["state"]), ("mac2-codex", "disabled"))
        lanes = parse_inventory(json.loads(path.read_text()), source="edited").lanes()
        [node] = lanes["mac2-codex"]
        self.assertEqual((node.node_id, node.profile, node.state),
                         (reported["node_id"], "codex-darwin", "disabled"))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_add_agent_extends_an_existing_node(self):
        path = self.source()
        document = json.loads(path.read_text())
        document["nodes"]["node-a"] = document["nodes"].pop("local")
        del document["nodes"]["node-a"]["agents"]["codex"]
        path.write_text(json.dumps(document), encoding="utf-8")
        self.run_cli("add-agent", str(path), "node-a", "codex", "--transport", "local",
                     "--endpoint", "node-a-codex-direct", "--description", "local Codex")
        lanes = parse_inventory(json.loads(path.read_text()), source="edited").lanes()
        self.assertEqual(set(lanes), {"node-a-claude", "node-a-codex"})

    def test_refusals_leave_the_source_untouched(self):
        path = self.source()
        before = path.read_bytes()
        cases = (
            ("already exists", lambda doc: add_node(doc, "local", "linux", "codex", entry())),
            ("already runs agent", lambda doc: add_agent(doc, "local", "claude", entry())),
            ("no node", lambda doc: add_agent(doc, "nowhere", "codex", entry())),
            ("pinned by both",
             lambda doc: add_node(doc, "other", "linux", "codex", entry("local-codex"))),
        )
        for pattern, edit in cases:
            with self.subTest(pattern=pattern), self.assertRaisesRegex(AiLinkError, pattern):
                edit(json.loads(before))
        self.assertEqual(path.read_bytes(), before)

    def test_a_schema_one_source_is_refused(self):
        legacy = json.loads(render(legacy_projection()))
        with self.assertRaisesRegex(AiLinkError, "schema-2 source"):
            add_node(legacy, "mac2", "darwin", "codex", entry())

    def test_an_installed_file_is_never_edited(self):
        from fleet_marshal.inventory_source import read_source, write_source

        # Use a canonical prefix on both Linux and macOS, where /etc is a symlink.
        installed = self.root.resolve() / "etc/ai-link"
        with patch("fleet_marshal.inventory_source.INSTALLED_PREFIX", installed):
            for path in (installed / "inventory.json", installed / "x/next.json"):
                with self.subTest(path=path):
                    with self.assertRaisesRegex(AiLinkError, "never an installed file"):
                        read_source(path)
                    with self.assertRaisesRegex(AiLinkError, "never an installed file"):
                        write_source(path, {})
