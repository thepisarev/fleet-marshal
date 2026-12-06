"""Worker-side launch, audit and installation contracts."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]
ADMISSION = ROOT / "ai-link-astra-admission"
PRIVATE_SKILLS_INSTALLER = os.environ.get("AI_LINK_PRIVATE_SKILLS_INSTALLER")
PRIVATE_WORKER_ADAPTER = os.environ.get("AI_LINK_PRIVATE_WORKER_ADAPTER")
PRIVATE_WORKER_NODE = os.environ.get("AI_LINK_PRIVATE_WORKER_NODE", "mac-node")
REVIEW_EXEC = ROOT / "codex-review-exec"
INSTALL = REPO / "ops/marshal/install"


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


class AstraAdmissionTests(unittest.TestCase):
    """The daily cap is one shared root-owned counter for both channels."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="astra-admission-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.env = {**os.environ, "AI_LINK_ASTRA_ROOT": str(self.root)}
        self.log = self.root / "astra-runs.log"

    def admit(self, channel: str = "ai-link-codex-task", sha: str = "a" * 64):
        return subprocess.run(
            [str(ADMISSION), channel, sha],
            env=self.env, capture_output=True, text=True, check=False,
        )

    def started_lines(self) -> list[str]:
        if not self.log.exists():
            return []
        return [
            line for line in self.log.read_text(encoding="utf-8").splitlines()
            if "state=started" in line
        ]

    def test_eight_starts_and_the_ninth_all_pass(self) -> None:
        for index in range(8):
            result = self.admit(sha=f"{index:064x}")
            self.assertEqual(result.returncode, 0, result.stderr)
        ninth = self.admit(channel="heavy-review", sha="f" * 64)
        self.assertEqual(ninth.returncode, 0, ninth.stderr)
        self.assertEqual(len(self.started_lines()), 9)
        self.assertIn("channel=heavy-review", self.log.read_text(encoding="utf-8"))

    def test_both_channels_count_against_the_same_cap(self) -> None:
        for index in range(4):
            self.assertEqual(self.admit("ai-link-codex-task", f"{index:064x}").returncode, 0)
        for index in range(4, 8):
            self.assertEqual(self.admit("heavy-review", f"{index:064x}").returncode, 0)
        self.assertEqual(self.admit("ai-link-codex-task", "e" * 64).returncode, 0)
        lines = self.started_lines()
        self.assertEqual(len(lines), 9)
        self.assertEqual(sum("channel=heavy-review" in line for line in lines), 4)

    def test_entries_older_than_a_day_and_non_started_lines_do_not_count(self) -> None:
        stale = int(time.time()) - 86400 - 60
        self.root.mkdir(exist_ok=True)
        self.log.write_text(
            "".join(
                f"ts={stale} channel=heavy-review packet_sha={'b' * 64} state=started\n"
                for _ in range(8)
            )
            + f"ts={int(time.time())} channel=heavy-review packet_sha={'c' * 64} state=finished\n"
            + "garbage line without fields\n",
            encoding="utf-8",
        )
        result = self.admit()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_reservation_line_names_channel_and_packet(self) -> None:
        self.assertEqual(self.admit("heavy-review", "d" * 64).returncode, 0)
        line = self.started_lines()[0]
        self.assertIn("channel=heavy-review", line)
        self.assertIn(f"packet_sha={'d' * 64}", line)
        self.assertRegex(line, r"^ts=\d+ ")
        self.assertEqual(oct(self.log.stat().st_mode & 0o777), oct(0o600))

    def test_concurrent_starts_never_exceed_the_cap(self) -> None:
        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(lambda i: self.admit(sha=f"{i:064x}").returncode, range(12)))
        self.assertEqual(sorted(results), [0] * 12)
        self.assertEqual(len(self.started_lines()), 12)

    def test_missing_operands_are_a_usage_error(self) -> None:
        result = subprocess.run(
            [str(ADMISSION), "heavy-review"], env=self.env,
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.log.exists())


class ReviewHelperFormTests(unittest.TestCase):
    """`codex-review-exec` accepts one or two operands, the second only `--astra`."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="review-form-")
        self.addCleanup(self.temporary.cleanup)
        self.home = Path(self.temporary.name)
        # Exercise the standalone form against fixture settings. The installed
        # basename activates the root-owned profile bootstrap.
        self.review = self.home / "fixture-review"
        shutil.copyfile(REVIEW_EXEC, self.review)
        helper = self.home / ".local/libexec/ai-link-provider-capacity"
        helper.parent.mkdir(parents=True)
        # Input-form cases run inside an already admitted synthetic tree.
        # The actual ancestry protocol is covered by capacity/runner tests.
        helper.write_text('#!/bin/sh\n[ "$1" = inherited ] || exit 64\nexit 0\n')
        helper.chmod(0o755)

    def run_helper(self, *argv: str, stdin: str = "packet") -> subprocess.CompletedProcess:
        # The manifest installs the helper 0755; the repository copy is plain.
        return subprocess.run(
            ["bash", str(self.review), *argv], input=stdin,
            capture_output=True, text=True, check=False,
            env={**os.environ, "HOME": str(self.home)},
        )

    def test_three_operands_are_refused_before_reading_anything(self) -> None:
        result = self.run_helper("pidfile", "--astra", "extra")
        self.assertEqual(result.returncode, 64)
        self.assertIn("invalid Codex review invocation", result.stderr)

    def test_second_operand_other_than_astra_is_refused(self) -> None:
        for operand in ("gpt-6-astra", "-astra", "--sol"):
            with self.subTest(operand=operand):
                result = self.run_helper("pidfile", operand)
                self.assertEqual(result.returncode, 64)
                self.assertIn("invalid Codex review invocation", result.stderr)

    def test_empty_packet_is_refused_for_both_forms(self) -> None:
        for argv in (("pidfile",), ("pidfile", "--astra")):
            with self.subTest(argv=argv):
                result = self.run_helper(*argv, stdin="")
                self.assertEqual(result.returncode, 64)
                self.assertIn("empty review packet", result.stderr)


class WorkerTextContractTests(unittest.TestCase):
    def test_review_exec_pins_sol_default_and_astra_on_flag(self) -> None:
        body = read("codex-review-exec")
        self.assertIn('if [[ $# -ne 1 && $# -ne 2 ]]; then', body)
        self.assertIn('pidfile="$1"', body)
        self.assertIn('review_model="gpt-5.6-sol"', body)
        self.assertIn('[[ "$astra" != "--astra" ]] || review_model="gpt-6-astra"', body)
        self.assertIn('-m "$review_model"', body)
        self.assertNotIn("gpt-5.6-terra", body)
        self.assertIn('astra_admission="/usr/local/libexec/ai-link/ai-link-astra-admission"', body)
        self.assertIn('astra_admission=/usr/local/libexec/ai-link/ai-link-astra-admission', read("ai-link-codex-task"))
        admission = body.index('"$astra_admission" heavy-review "$request_sha"')
        launch = body.index('"$codex" exec')
        self.assertLess(admission, launch, "the reservation must precede the Codex start")
        self.assertLess(body.index(' inherited "$$"'), admission)
        self.assertIn('>> "$review_root/runs.log"', body)
        self.assertIn('exit 70', body[body.index("Astra admission helper is missing") - 200:
                                       body.index("Astra admission helper is missing") + 200])

    def test_private_profile_installs_the_review_helper_once(self) -> None:
        profile_path = INSTALL / "private/mac-node.json"
        if not profile_path.is_file():
            self.skipTest("requires the private Mac install profile")
        source = "ops/codex-worker/codex-review-exec"
        self.assertNotIn(source, read("deployment-manifest.tsv"))
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        self.assertEqual([
            (str(Path(profile["optional_source_dir"]) / artifact["source"]), artifact["destination"])
            for artifact in profile["optional_artifacts"]
            if artifact["destination"].endswith("/codex-review-exec")
        ], [(source, str(Path(profile["executor_home"]) / ".local/libexec/codex-review-exec"))])

    def test_dispatch_routes_review_astra_through_the_same_pidfile(self) -> None:
        body = read("worker-dispatch")
        branch = body.split("  review|review-astra)\n", 1)[1].split("    ;;", 1)[0]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runner = root / "runner"
            runner.write_text('#!/bin/bash\nprintf "%s\\n" "$AI_LINK_WORKER_CLEANUP_ROOT" "$@"\n')
            runner.chmod(0o755)
            roots = []
            for action in ("review", "review-astra"):
                prefix = (f'root="{root}"; runner="{runner}"; project=demo; review_pidfile="{root}/demo.codex-review.pid"\n'
                          'review_helper=/usr/bin/true; capacity_helper=/capacity; capacity_prefix=; AI_LINK_WORKER_DEADLINE=1120\n'
                          'require_idle_project() { return 0; }; date() { echo 1000; }\n'
                          f'set -- {action} demo 120\n')
                result = subprocess.run(["/bin/bash", "-c", prefix + branch], text=True, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                lines = result.stdout.splitlines()
                roots.append(lines[0])
                self.assertTrue(Path(lines[0]).is_dir())
                self.assertEqual(Path(lines[0]).parent, root / "codex-review")
                expected = ["--budget-seconds", "120", "--capacity-helper", "/capacity",
                            "--capacity-owner", "heavy-review:demo", "--", "/usr/bin/true", str(root / "demo.codex-review.pid")]
                self.assertEqual(lines[1:], expected + (["--astra"] if action == "review-astra" else []))
            self.assertNotEqual(*roots)

    def test_gate_accepts_review_astra_with_exactly_three_argv(self) -> None:
        body = read("worker-ssh-gate")
        self.assertIn('"review", "review-astra"', body)
        self.assertIn('elif action in {"review", "review-astra"}:', body)

    @unittest.skipUnless(PRIVATE_WORKER_ADAPTER, "requires the private worker adapter")
    def test_private_adapter_review_astra_form_codes_and_texts(self) -> None:
        body = Path(PRIVATE_WORKER_ADAPTER).read_text(encoding="utf-8")
        block = body[body.index('if [[ "${1:-}" == review ]]; then'): body.index('[[ $# -gt 0 ]] || die "usage: heavy [--worker')]
        self.assertIn('astra="${2:-}"', block)
        self.assertIn('[[ $# -le 2 && ( -z "$astra" || "$astra" == "--astra" ) ]] \\\n    || die "usage: heavy review [--astra] < REVIEW_PACKET.md"', block)
        self.assertIn(f'dispatch {PRIVATE_WORKER_NODE} review-astra "$project"', block)
        self.assertIn(f'dispatch {PRIVATE_WORKER_NODE} review "$project"', block)
        self.assertIn('dispatch_rc="${PIPESTATUS[1]}"', block)
        self.assertRegex(block, r'126\|64\) die "[^"\n]+--astra" ;;')
        # heavy passes the dispatcher's code through and never maps busy (75)
        # to anything else.
        self.assertNotIn("75)", block, "75 is the dispatcher's busy code")
        self.assertIn("[[ $# -le 2 &&", block)
        self.assertIn('exit "$dispatch_rc"', block)
        self.assertIn("(( ${#prompt} <= 524288 ))", block)

    def test_endpoint_pins_sol_default_astra_slot_and_admission_before_launch(self) -> None:
        body = read("ai-link-codex-task")
        self.assertIn('model="gpt-5.6-sol"', body)
        self.assertIn('astra_model="gpt-6-astra"', body)
        self.assertEqual(body.count('catalog_has_model "$model" || catalog_rc=$?'), 3)
        self.assertNotIn('catalog_has_model "$spark_model"', body)
        self.assertIn('receipt["features"]["astra_investigate"] = 1', body)
        admission = body.index('"$astra_admission" ai-link-codex-task "$payload_sha"')
        published = body.index('atomic_replace "$acceptance_tmp" "$directory/acceptance.json"')
        launch = body.index("launch_codex_session &")
        self.assertLess(admission, published, "the cap is decided before acceptance is published")
        self.assertLess(published, launch)
        self.assertNotIn('77) admit_fail astra-cap', body)
        self.assertIn('admit_fail astra-admission false "Astra admission helper is unavailable"', body)
        self.assertEqual(body.count('record["model"] = acceptance.get("model", "")'), 2)
        self.assertNotIn('record["model"] = acceptance["model"]', body)
        self.assertIn('if boolean("PREFLIGHT_CATALOG_REQUIRED"):\n    receipt["checks"]["model_catalog"]', body)
        write_slot = body[
            body.index('if [[ "$mode_flag" == "--write" && -n "$readonly_base" ]]; then'):
            body.index('elif [[ "$mode_flag" == "--read-only-base" ]]; then')
        ]
        # Every *-apply-v1 profile has a write slot; investigate profiles never do.
        self.assertIn('[[ "$readonly_base" == *-apply-v1 ]]', write_slot)
        self.assertIn('die "read-only profile has no write slot" 65', write_slot)
        self.assertNotIn('execution_profile="$profile_operand"', write_slot)

    def test_profiles_select_a_closed_model_set(self) -> None:
        body = read("ai-link-codex-task")
        start = body.index('spark_model="')
        end = body.index("\n}\n", body.index("select_profile_model() {")) + 3
        selector = body[start:end]
        expected = {
            "investigate-readonly": "gpt-5.6-sol",
            "packet-review": "gpt-5.6-sol",
            "astra-investigate-v1": "gpt-6-astra",
            "astra-apply-v1": "gpt-6-astra",
            "terra-investigate-v1": "gpt-5.6-terra",
            "spark-apply-v1": "gpt-5.3-codex-spark",
        }
        for profile, model in expected.items():
            with self.subTest(profile=profile):
                result = subprocess.run(
                    ["bash", "-c", 'die() { echo "$1" >&2; exit "$2"; }\n' + selector
                     + '\nselect_profile_model "$1"; printf %s "$model"', "x", profile],
                    capture_output=True, text=True, timeout=10)
                self.assertEqual((result.returncode, result.stdout), (0, model), result.stderr)
        unknown = subprocess.run(
            ["bash", "-c", 'die() { exit "$2"; }\n' + selector + '\nselect_profile_model bogus'],
            capture_output=True, timeout=10)
        self.assertEqual(unknown.returncode, 65)

    def test_linux_catalog_is_transitional_and_darwin_is_untouched(self) -> None:
        body = read("ai-link-codex-catalog")
        self.assertIn('"versions": ("codex-cli 0.149.0", "codex-cli 0.153.0"),', body)
        self.assertIn('"models": ("gpt-5.6-terra", "gpt-5.6-sol"),', body)
        darwin = body[body.index('"codex-darwin-v1"'): body.index('"codex-linux-v1"')]
        self.assertIn('"versions": ("codex-cli 0.149.0",),', darwin)

    def test_private_manifest_installs_admission_and_skills_group(self) -> None:
        if not (ROOT / "deployment-manifest.tsv").is_file():
            self.skipTest("requires the private deployment manifest")
        manifest = read("deployment-manifest.tsv")
        self.assertNotIn("ai-link-astra-admission", manifest, "one root-owned copy, installed by the endpoint manifest")
        endpoints = (INSTALL / "ai-link-endpoints.manifest.tsv").read_text(encoding="utf-8")
        self.assertEqual(endpoints.count(
            "mac-node\tworker:ai-link-astra-admission\t/usr/local/libexec/ai-link/ai-link-astra-admission\troot\t0755\t"
        ), 1)
        transaction = (INSTALL / "pro-endpoint-transaction.py").read_text(encoding="utf-8")
        self.assertIn('ASTRA_ADMISSION = Path("/usr/local/libexec/ai-link/ai-link-astra-admission")', transaction)
        skills = ROOT.relative_to(REPO) / "claude-skills"
        entries = [line.split("\t") for line in manifest.splitlines() if line and not line.startswith("#")]
        groups = {group for group, source, _ in entries if Path(source).is_relative_to(skills)}
        self.assertEqual(len(groups), 1, groups)
        group, = groups
        rows = [(Path(source), Path(target)) for name, source, target in entries if name == group]
        self.assertEqual(len(rows), 4, rows)
        installers = [(source, target) for source, target in rows if not source.is_relative_to(skills)]
        self.assertEqual(len(installers), 1, installers)
        (installer, destination), = installers
        home = destination.parent.parent.parent
        self.assertTrue(home.is_absolute())
        self.assertEqual(destination, home / ".local/bin" / installer.name)
        for source, target in rows:
            if source != installer:
                self.assertEqual(target, home / ".claude/skills" / source.relative_to(skills))
                self.assertFalse(target.is_relative_to(home / ".claude/skills/ai-link"),
                                 "the rendered ai-link copy is verified by the installer, not by hash")

    def test_manifest_installs_one_root_owned_admission_helper(self) -> None:
        manifest = REPO / "ops/marshal/install/ai-link-endpoints.manifest.tsv"
        if not manifest.is_file():
            self.skipTest("requires the endpoint install manifest")
        rows = [line.split("\t") for line in manifest.read_text(encoding="utf-8").splitlines()]
        sources = {ADMISSION.relative_to(REPO).as_posix(), f"worker:{ADMISSION.name}"}
        installs = [row[2:5] for row in rows if len(row) >= 5 and row[1] in sources]
        self.assertEqual(installs, [["/usr/local/libexec/ai-link/ai-link-astra-admission", "root", "0755"]])


@unittest.skipUnless(PRIVATE_SKILLS_INSTALLER, "requires the private skills installer")
class PrivateClaudeSkillsInstallerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.home = Path(tempfile.mkdtemp(prefix="skills-home-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.env = {**os.environ, "HOME": str(self.home)}
        self.skills = Path(PRIVATE_SKILLS_INSTALLER).resolve().parent / "claude-skills"
        self.auxiliary_skills = sorted(
            path.relative_to(self.skills).as_posix()
            for path in self.skills.rglob("*")
            if path.is_file() and path.parent.name != "ai-link"
        )
        self.assertTrue(self.auxiliary_skills)

    def test_private_manifest_keeps_the_rendered_skill_out_of_hash_checks(self):
        manifest = Path(PRIVATE_SKILLS_INSTALLER).resolve().parent / "deployment-manifest.tsv"
        rows = [line.split("\t") for line in manifest.read_text().splitlines()]
        source = Path(PRIVATE_SKILLS_INSTALLER).resolve().relative_to(REPO).as_posix()
        group = next(row[0] for row in rows if len(row) > 1 and row[1] == source)
        group_sources = {row[1] for row in rows if row[0] == group}
        self.assertEqual(group_sources, {source} | {
            (self.skills / path).relative_to(REPO).as_posix() for path in self.auxiliary_skills
        })

    def run_installer(self, *argv: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [PRIVATE_SKILLS_INSTALLER, str(REPO), *argv], env=self.env,
            capture_output=True, text=True, check=False,
        )

    def test_absent_claude_profile_installs_nothing_and_creates_nothing(self) -> None:
        result = self.run_installer()
        self.assertEqual(result.returncode, 0)
        self.assertIn("~/.claude is absent", result.stderr)
        self.assertFalse((self.home / ".claude").exists())

    def test_install_renders_private_frontmatter_and_keeps_the_shared_body(self) -> None:
        (self.home / ".claude").mkdir()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("will be overwritten", result.stderr)
        installed = (self.home / ".claude/skills/ai-link/SKILL.md").read_text(encoding="utf-8")
        frontmatter = (self.skills / "ai-link/FRONTMATTER.md").read_text(encoding="utf-8")
        source = (REPO / "ops/marshal/skills/marshal/SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(installed.startswith(frontmatter))
        self.assertIn("проверить diff, план, расследование или код", installed)
        self.assertNotIn("Delegate durable work between Codex", installed)
        body = source.split("---\n", 2)[2]
        self.assertEqual(installed[len(frontmatter):].strip(), body.strip())
        for name in self.auxiliary_skills:
            with self.subTest(name=name):
                self.assertEqual(
                    (self.home / ".claude/skills" / name).read_bytes(),
                    (self.skills / name).read_bytes(),
                )
        check = self.run_installer("--check")
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertIn("matches the repository", check.stdout)

    def test_check_reports_a_local_edit_and_install_overwrites_it(self) -> None:
        (self.home / ".claude").mkdir()
        self.assertEqual(self.run_installer().returncode, 0)
        name = self.auxiliary_skills[0]
        target = self.home / ".claude/skills" / name
        target.write_text("local edit\n", encoding="utf-8")
        stray = target.with_name(target.name + ".before-something")
        stray.write_text("x", encoding="utf-8")
        check = self.run_installer("--check")
        self.assertEqual(check.returncode, 1)
        self.assertIn("differs:", check.stderr)
        self.assertEqual(self.run_installer().returncode, 0)
        self.assertEqual(target.read_bytes(), (self.skills / name).read_bytes())
        self.assertFalse(stray.exists())
        self.assertEqual(self.run_installer("--check").returncode, 0)

    def test_unknown_mode_is_a_usage_error(self) -> None:
        (self.home / ".claude").mkdir()
        result = self.run_installer("--force")
        self.assertEqual(result.returncode, 64)
        self.assertFalse((self.home / ".claude/skills").exists())


if __name__ == "__main__":
    unittest.main()
