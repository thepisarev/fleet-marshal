"""A project is opened to nodes by one command and is served without a restart."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal import repo_add
from fleet_marshal.errors import AiLinkError
from fleet_marshal.registry import LiveRegistry, Registry, prepare_control_registry_upgrade

from .test_marshal_node_add_transaction import PUBLISH, EnrollmentTests, InstallError

REMOTE = "https://github.com/example-org/second.git"
LAZY = Registry._lazy_name("github.com/example-org/second")


class HelperTests(unittest.TestCase):
    setUp, request = EnrollmentTests.setUp, EnrollmentTests.request
    call, stage, credentials = EnrollmentTests.call, EnrollmentTests.stage, EnrollmentTests.credentials

    def add(self, **changes):
        nodes = {"office": SimpleNamespace(platform="linux", agents=("claude",)),
                 "linux-node": SimpleNamespace(platform="linux", agents=("codex",)),
                 "laptop": SimpleNamespace(platform="macos", agents=("codex",))}
        write = PUBLISH.write_file
        with (patch.object(PUBLISH, "load_linux_nodes", return_value=nodes),
              patch.object(PUBLISH, "write_file", lambda path, data, mode, **owner: write(path, data, mode))):
            return self.coordinator.dispatch({
                "action": "repo-add", "name": "second", "remote": REMOTE, "path": "/src/second",
                "nodes": ["office"], **changes})

    def hosts(self, name):
        return json.loads(PUBLISH.REGISTRY.read_bytes())["repositories"][name]["hosts"]

    def test_new_project_gets_a_source_and_a_checkout_the_node_creates(self):
        before = PUBLISH.REGISTRY.read_bytes()
        self.assertEqual(self.add()["name"], "second")
        hosts = self.hosts("second")
        self.assertEqual(hosts["office"], {
            "path": f"/var/lib/ai-link-claude/projects/{LAZY}", "remote": REMOTE, "source_pack_agents": ["claude"]})
        self.assertEqual([entry["path"] for name, entry in hosts.items() if name != "office"], ["/src/second"])
        previous = PUBLISH.REGISTRY.with_name("registry.json.previous")
        self.assertEqual(previous.read_bytes(), before)
        after = PUBLISH.REGISTRY.read_bytes()
        self.add(name="another-name", path="/elsewhere")
        self.assertEqual(PUBLISH.REGISTRY.read_bytes(), after, "the same repository is registered once")

    def test_an_unfinished_enrollment_keeps_the_registry_it_recorded(self):
        before = PUBLISH.REGISTRY.read_bytes()
        other = self.coordinator.state / "other"
        other.mkdir(mode=0o700)
        PUBLISH.Journal(other).save(phase="publishing")
        with self.assertRaisesRegex(InstallError, "Finish enrollment of other"):
            self.add()
        self.assertEqual(PUBLISH.REGISTRY.read_bytes(), before)

    def test_a_registry_the_services_could_not_read_is_not_written(self):
        before = PUBLISH.REGISTRY.read_bytes()
        with (patch.object(PUBLISH, "MAX_PROMPT_BYTES", len(before)),
              self.assertRaisesRegex(InstallError, "size limit")):
            self.add()
        self.assertEqual(PUBLISH.REGISTRY.read_bytes(), before)

    def test_refusals_change_nothing(self):
        before = PUBLISH.REGISTRY.read_bytes()
        for changes in ({"nodes": ["laptop"]}, {"nodes": ["linux-node"]}, {"nodes": ["missing"]}, {"nodes": []}, {"name": "demo"},
                        {"name": "../x"}, {"remote": "https://user@github.com/a/b"}, {"path": "relative"}):
            with self.subTest(changes), self.assertRaises(InstallError):
                self.add(**changes)
            self.assertEqual(PUBLISH.REGISTRY.read_bytes(), before)


class CommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.checkout = Path(temporary.name).resolve() / "second"
        subprocess.run(["git", "init", "-q", str(self.checkout)], check=True)
        self.frames = []

    def origin(self):
        subprocess.run(["git", "-C", str(self.checkout), "remote", "add", "origin",
                        "git@github.com:Example-Org/Second.git"], check=True)

    def run_command(self, *argv, answer="y", tty=True, source=None):
        def run(args, *, input):
            self.frames.append(json.loads(input))
            reply = {"status": "registered", "name": "second", "nodes": ["office"], "source": source or str(self.checkout)}
            return SimpleNamespace(returncode=0, stdout=json.dumps(reply).encode(), stderr=b"")
        out, err = io.StringIO(), io.StringIO()
        with (patch.object(repo_add, "nodes_for_projects", return_value=["office"]),
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            code = repo_add.main(["add", str(self.checkout), *argv], run=run, tty=tty, ask=lambda prompt: answer)
        return code, out.getvalue(), err.getvalue()

    def test_registers_the_checkout_after_saying_what_leaves_the_machine(self):
        self.origin()
        code, out, _ = self.run_command()
        self.assertEqual(code, 0)
        self.assertIn("full Git history", out)
        self.assertEqual(self.frames, [{"action": "repo-add", "name": "second", "remote": REMOTE,
                                        "path": str(self.checkout), "nodes": ["office"]}])

    def test_the_administrator_lists_projects_without_reading_the_configuration(self):
        installed = self.checkout.parent / "registry.json"
        installed.write_text(json.dumps({"schema_version": 1, "repositories": {
            "demo": {"hosts": {"office": {"path": "/p/demo", "remote": "https://github.com/o/demo.git"}}}}}))
        out = io.StringIO()
        with (patch.object(repo_add, "INSTALLED", installed), contextlib.redirect_stdout(out),
              patch("fleet_marshal.registry.registry_path", side_effect=PermissionError)):
            self.assertEqual(repo_add.main(["list"]), 0)
        self.assertEqual(out.getvalue(), "demo: office\n")

    def test_nothing_is_sent_without_an_origin_a_yes_or_a_terminal(self):
        code, _, err = self.run_command()
        self.assertNotEqual(code, 0)
        self.assertIn("git remote add origin", err)
        self.origin()
        self.assertNotEqual(self.run_command(answer="")[0], 0)
        code, _, err = self.run_command(tty=False)
        self.assertNotEqual(code, 0)
        self.assertIn("--yes", err)
        self.assertEqual(self.frames, [])


class LiveRegistryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "registry.json"
        self.write("demo")
        self.registry = LiveRegistry(self.path)

    def write(self, *names, raw=None):
        fresh = self.path.with_suffix(".new")
        fresh.write_text(raw if raw is not None else json.dumps({"schema_version": 1, "repositories": {
            name: {"hosts": {"office": {"path": f"/p/{name}", "remote": f"https://github.com/o/{name}.git"}}}
            for name in names}}))
        os.replace(fresh, self.path)

    def test_added_project_is_served_and_a_broken_file_is_not(self):
        with self.assertRaises(AiLinkError):
            self.registry.host("second", "office")
        self.write("demo", "second")
        self.assertEqual(self.registry.host("second", "office")["path"], "/p/second")
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            self.write(raw="{broken")
            self.assertEqual(self.registry.host("second", "office")["path"], "/p/second")
            self.registry.identity("demo")
        self.assertEqual(errors.getvalue().count("kept unchanged"), 1)
        self.write("demo")
        with self.assertRaises(AiLinkError):
            self.registry.host("second", "office")

    def test_added_project_survives_a_coordinator_upgrade(self):
        reviewed = self.path.with_name("reviewed.json")
        reviewed.write_text(self.path.read_text())
        document = json.loads(self.path.read_text())
        document["repositories"]["second"] = {"hosts": {
            host: {"path": f"/p/{host}", "remote": REMOTE} for host in ("center", "office")}}
        self.path.write_text(json.dumps(document))
        with patch("fleet_marshal.registry._authority_json", side_effect=lambda path: json.loads(path.read_text())):
            merged = prepare_control_registry_upgrade(reviewed, self.path, node_hosts=["office"])
        self.assertEqual(sorted(merged.repositories["second"]["hosts"]), ["center", "office"])


if __name__ == "__main__":
    unittest.main()
