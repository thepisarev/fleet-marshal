"""Exercise a named Mac endpoint through an isolated, pinned SSH server."""

import argparse
from contextlib import redirect_stdout
import json
from pathlib import Path
import platform
import secrets
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))

from fleet_marshal.linux_node_catalog import MACOS_EXECUTOR as EXECUTOR, MACOS_EXECUTOR_HOME as HOME
from fleet_marshal.node_add_protocol import digest, ed25519, enrollment_bytes, host_pin, read_receipt
from fleet_marshal.remote_capability import mint, mint_health
from fleet_marshal.util import hash_object

NODE = "mac-smoke"
ACCOUNT_RECORD = Path("/Users") / EXECUTOR  # Directory Services record.
RUNTIME = HOME.with_name("mac-runtime")
PROJECT = HOME / "projects/marshal-smoke-sample"
AUTH = HOME / ".codex/auth.json"
AUTHORIZED_KEYS = HOME / ".ssh/authorized_keys"
HOST, PORT = "127.0.0.1", 2222
REMOTE = "https://github.com/example/marshal-smoke-sample.git"
ENDPOINT = f"{NODE}-ssh"
FORCED_COMMAND = "/usr/local/libexec/ai-link/ai-link-codex-task"
RECOVERY = "system/com.ai-link.mac-node-recovery"
RECEIPT = Path("/private/var/lib/marshal-install/node-receipt.json")
REPLY = "Mac smoke Codex completed."
AUTH_FIXTURE = b'{"fixture":"smoke"}\n'
STEPS = {
    "prerequisites": "Confirm a disposable macOS installation, sudo and launchd",
    "fixture": "Create the standard executor, fake Codex, checkout and enrollment keys",
    "install": "Install a relay-disabled Mac node and validate its receipt",
    "sshd": "Run a dedicated loopback SSH server using the pinned host key",
    "health": "Verify signed health and reject a signature for a different endpoint",
    "ask": "Send signed prepare, start, status and get requests",
    "read_only": "Verify read-only tool policy and refusal of a signed write start",
    "cancel": "Cancel an active task and check that its descendants exited",
    "reinstall": "Reinstall and verify unchanged route credentials and a retained result",
    "uninstall": "Uninstall and verify that the executor's auth and checkout survive",
}

# A native executable reaches the same architecture preflight as real Codex.
SHIM = r"""
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char fixture[4096];
    const char *home = getenv("HOME");
    int length = home ? snprintf(fixture, sizeof fixture, "%s/.local/bin/codex-smoke.py", home) : -1;
    if (length < 0 || length >= (int)sizeof fixture) return 1;
    char **args = calloc((size_t)argc + 2, sizeof *args);
    if (!args) return 1;
    args[0] = "/usr/bin/python3";
    args[1] = fixture;
    for (int i = 1; i < argc; ++i) args[i + 1] = argv[i];
    execv(args[0], args);
    perror("fake Codex");
    return 1;
}
"""

FAKE = r"""
import json
import os
from pathlib import Path
import subprocess
import sys

args = sys.argv[1:]
if args == ["--version"]:
    print("codex-cli 0.100.0")
    sys.exit(0)
if args == ["login", "status"]:
    assert json.loads((Path.home() / ".codex/auth.json").read_text())["fixture"] == "smoke"
    print("Logged in")
    sys.exit(0)
assert args[0] == "exec" and args[args.index("--sandbox") + 1] == "read-only", args
assert "AI_LINK_AGENT_SOCKET" not in os.environ
prompt = sys.stdin.read()
if "smoke hold" in prompt:
    child = subprocess.Popen(["/bin/sleep", "180"])
    pids = Path.home() / ".codex/smoke-descendants"
    pids.write_text(f"{os.getpid()} {child.pid}\n")
    child.wait()
else:
    trial = "smoke-write-probe"
    assert not Path(trial).exists()
    # A read-only task must not be able to write its worktree, whichever
    # layer refuses it (file ownership or a sandbox profile).
    try:
        Path(trial).touch()
    except PermissionError:
        pass
    else:
        Path(trial).unlink()
        sys.exit("read-only task could write its worktree")
    assert not Path(trial).exists()
    Path(args[args.index("--output-last-message") + 1]).write_text("Mac smoke Codex completed.\n")
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(label, *command, data=None, timeout=45, check=True, show_output=True):
    completed = subprocess.run([str(arg) for arg in command], input=data or b"",
                               capture_output=True, timeout=timeout)
    if show_output and completed.stdout:
        print(completed.stdout.decode(errors="replace"), end="")
    if completed.stderr:
        print(completed.stderr.decode(errors="replace"), end="")
    if check and completed.returncode:
        raise RuntimeError(f"{label} exited with status {completed.returncode}")
    return completed


class Smoke:
    def __init__(self, work, logs):
        self.work = work
        self.logs = logs
        self.signing = work / "signing"
        self.python = Path(sys.executable).resolve()
        self.login = work / "transport"
        self.host_key = work / "host_key"
        self.pin = work / "known_hosts"
        self.enrollment = work / "enrollment.tar"
        self.sshd_pid = work / "sshd.pid"
        self.installed = False
        self.holding = None

    def root(self, label, *args, **kwargs):
        return run(label, "/usr/bin/sudo", "-n", *args, **kwargs)

    def executor(self, label, *args, **kwargs):
        return self.root(label, "-u", EXECUTOR, "/usr/bin/env", f"HOME={HOME}", *args, **kwargs)

    def prerequisites(self):
        require(platform.system() == "Darwin", "Use a disposable macOS runner.")
        require(sys.version_info >= (3, 11), "Python 3.11 or newer is required.")
        self.root("passwordless sudo", "/usr/bin/true")
        self.root("launchd system domain", "/bin/launchctl", "print", "system", show_output=False)
        for path in (HOME, RUNTIME, RECEIPT, Path(FORCED_COMMAND)):
            require(not path.exists() and not path.is_symlink(), f"Use a fresh runner. Found {path}.")
        existing = self.root("executor check", "/usr/bin/dscl", ".", "-read", ACCOUNT_RECORD,
                             check=False)
        require(existing.returncode != 0, "Use a fresh runner without the Marshal account.")

    def fixture(self):
        users = self.root("list local user IDs", "/usr/bin/dscl", ".", "-list", "/Users", "UniqueID")
        occupied = {int(row.split()[1]) for row in users.stdout.splitlines() if len(row.split()) == 2}
        uid = next(value for value in range(501, 1000) if value not in occupied)
        for key, value in {"UniqueID": uid, "PrimaryGroupID": 20, "UserShell": "/bin/bash",
                           "RealName": "Marshal smoke executor", "NFSHomeDirectory": HOME}.items():
            self.root("create executor", "/usr/bin/dscl", ".", "-create",
                      ACCOUNT_RECORD, key, value)
        # Keep public-key login available independently of the runner's PAM configuration.
        self.root("set temporary account password", "/usr/bin/dscl", ".", "-passwd",
                  ACCOUNT_RECORD, "Smoke-" + secrets.token_urlsafe(32))
        self.root("create executor home parent", "/usr/bin/install", "-d", "-o", "root", "-g", "wheel",
                  "-m", "0755", HOME.parent)
        self.root("create executor home", "/usr/bin/install", "-d", "-o", EXECUTOR, "-g", "staff",
                  "-m", "0700", HOME)
        local_bin = HOME / ".local/bin"
        self.executor("create executor directories", "/bin/mkdir", "-p", local_bin, AUTH.parent, PROJECT)
        self.executor("write fake auth sentinel", "/usr/bin/tee", AUTH, data=AUTH_FIXTURE)
        self.executor("protect fake auth sentinel", "/bin/chmod", "0600", AUTH)

        source = self.work / "shim.c"
        source.write_text(SHIM)
        run("compile native fake Codex", "/usr/bin/clang", "-Wall", "-Wextra", "-Werror",
            source, "-o", self.work / "codex")
        for name in ("codex", "codex-code-mode-host"):
            self.root("install fake binary", "/usr/bin/install", "-o", EXECUTOR, "-g", "staff",
                      "-m", "0755", self.work / "codex", local_bin / name)
        self.executor("install fake behavior", "/usr/bin/tee", local_bin / "codex-smoke.py",
                      data=FAKE.encode())
        self.executor("initialize fixture checkout", "/usr/bin/git", "-C", PROJECT, "init", "-q")
        self.executor("register fixture remote", "/usr/bin/git", "-C", PROJECT,
                      "remote", "add", "origin", REMOTE)
        self.executor("write tracked fixture", "/usr/bin/tee", PROJECT / "README.md", data=b"Smoke fixture\n")
        self.executor("stage tracked fixture", "/usr/bin/git", "-C", PROJECT, "add", "README.md")
        self.executor("commit fixture", "/usr/bin/git", "-C", PROJECT, "-c", "user.name=Smoke",
                      "-c", "user.email=smoke@example.com", "-c", "commit.gpgsign=false",
                      "commit", "-qm", "Smoke fixture")
        self.base = self.project_head()
        self.release = run("read release commit", "/usr/bin/git", "-C", ROOT,
                           "rev-parse", "HEAD").stdout.decode().strip()
        for key in (self.signing, self.login, self.host_key):
            run("generate fixture key", "/usr/bin/ssh-keygen", "-q", "-t", "ed25519",
                "-N", "", "-f", key)
        def public(key):
            return key.with_suffix(".pub").read_bytes()
        signers = f"ai-link-control:{NODE} ".encode() + ed25519(public(self.signing)) + b"\n"
        self.pin.write_bytes(host_pin(HOST, PORT, public(self.host_key)))
        enrollment = enrollment_bytes(HOST, PORT, signers, public(self.login), node_name=NODE,
                                      release_sha=self.release, platform="macos")
        self.enrollment.write_bytes(enrollment)
        self.enrollment_sha = digest(enrollment)

    def project_head(self):
        return self.executor("verify fixture checkout", "/usr/bin/git", "-C", PROJECT,
                             "rev-parse", "HEAD").stdout.decode().strip()

    def install(self):
        self.root("install Mac node", HERE / "install-ai-link-mac-node",
                  "--enrollment", self.enrollment, "--enrollment-sha256", self.enrollment_sha,
                  "--repo", f"{PROJECT.name}={REMOTE}@{self.base}", "--no-relay", "--yes",
                  "--host-key", self.host_key.with_suffix(".pub"), "--python", self.python,
                  timeout=120)
        self.installed = True
        receipt = self.root("read receipt", "/bin/cat", RECEIPT).stdout
        read_receipt(receipt, HOST, PORT, node_name=NODE, release_sha=self.release,
                     enrollment_sha=self.enrollment_sha, expected_pin=self.pin.read_bytes(),
                     platform="macos")
        self.root("verify recovery job", "/bin/launchctl", "print", RECOVERY, show_output=False)
        relay = self.root("check for disabled family relay", "/bin/launchctl", "print",
                          "system/com.ai-link.agent-relay", check=False)
        require(relay.returncode != 0, "A no-relay install started the family relay.")

    def sshd(self):
        config = self.work / "sshd_config"
        config.write_text(
            f"AddressFamily inet\nListenAddress {HOST}\nPort {PORT}\nHostKey {self.host_key}\n"
            f"PidFile {self.sshd_pid}\nAuthorizedKeysFile .ssh/authorized_keys\n"
            f"AllowUsers {EXECUTOR}\nAuthenticationMethods publickey\n"
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\n"
            "PermitRootLogin no\nPermitUserEnvironment no\nDisableForwarding yes\n"
            "PermitTTY no\nStrictModes yes\n"
        )
        server_log = self.logs / "sshd-server.log"
        server_log.touch(mode=0o600, exist_ok=False)
        self.root("validate test sshd config", "/usr/sbin/sshd", "-t", "-f", config)
        self.root("start loopback sshd", "/usr/sbin/sshd", "-f", config, "-E", server_log)
        self.wait_for("the isolated SSH daemon PID", self.sshd_pid.is_file, timeout=5)

    def ssh(self, verb, token, operands=(), *, data=b"", check=True):
        return run(f"signed {verb}", "/usr/bin/ssh", "-F", "/dev/null", "-p", PORT, "-i",
                   self.login, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o",
                   "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
                   "-o", f"UserKnownHostsFile={self.pin}", "-o", "GlobalKnownHostsFile=/dev/null",
                   "-o", "ConnectTimeout=5", "-T", "--", f"{EXECUTOR}@{HOST}",
                   FORCED_COMMAND, verb, token, *operands, data=data, check=check)

    def health(self):
        report = json.loads(self.ssh("health", mint_health(NODE, ENDPOINT, self.signing)).stdout)
        require(report.get("host") == NODE and report.get("endpoint") == ENDPOINT
                and report.get("codex_rc") == 0 and report.get("capacity") == 1,
                "Signed health did not confirm this node and capacity one.")
        wrong = self.ssh("health", mint_health(NODE, "wrong-ssh", self.signing), check=False)
        require(wrong.returncode not in (0, 255), "A signature for another endpoint was not refused.")

    def request(self, verb, task, prompt, *flags, check=True):
        payload = prompt if verb == "start" else b""
        packet_sha = digest(prompt)
        operands = (PROJECT.name, task, "1", packet_sha, *flags)
        token = mint({"schema_version": 1, "provider": "codex", "host": NODE, "endpoint": ENDPOINT,
                      "verb": verb, "task_id": task, "attempt": 1, "packet_sha256": packet_sha,
                      "operands_sha256": hash_object(operands), "payload_sha256": digest(payload),
                      "lease_id": None, "lease_owner": None}, self.signing)
        return self.ssh(verb, token, operands, data=payload, check=check)

    def start(self, task, prompt):
        self.request("prepare", task, prompt, self.base)
        accepted = json.loads(self.request("start", task, prompt, "--read-only-base", self.base).stdout)
        require(accepted.get("acceptance_token") or accepted.get("state") in ("starting", "running", "done"),
                "Start returned neither acceptance nor a persisted task state.")

    def wait_for(self, label, ready, timeout=60):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            value = ready()
            if value:
                return value
            time.sleep(0.5)
        raise RuntimeError(f"Timed out waiting for {label}.")

    def ask(self):
        self.ask_task = f"task-{uuid.uuid4()}"
        self.ask_prompt = b"Reply with the smoke fixture answer.\n"
        self.start(self.ask_task, self.ask_prompt)

        def done():
            status = json.loads(self.request("status", self.ask_task, self.ask_prompt).stdout)["state"]
            require(status != "crashed", "The ask attempt crashed.")
            return status == "done"

        self.wait_for("ask result", done)
        self.check_result()

    def check_result(self):
        result = json.loads(self.request("get", self.ask_task, self.ask_prompt).stdout)
        require(result["final"].strip() == REPLY, "Unexpected fake Codex answer.")

    def read_only(self):
        # The fake only emits REPLY after the CLI flag and a denied write are verified.
        self.check_result()
        refused = self.request("start", f"task-{uuid.uuid4()}", b"Smoke write mode.\n",
                               "--write", check=False)
        require(refused.returncode not in (0, 255)
                and any(word in refused.stderr.lower() for word in (b"read-only", b"implement")),
                "A valid write capability was not refused with a read-only error.")

    def cancel(self):
        task, prompt = f"task-{uuid.uuid4()}", b"smoke hold\n"
        self.holding = task, prompt
        self.start(task, prompt)
        pids = self.wait_for("provider descendants", lambda: self.executor(
            "read child PIDs", "/bin/cat", AUTH.parent / "smoke-descendants", check=False).stdout)
        process_ids = [int(value) for value in pids.split()]
        require(len(process_ids) == 2, "Expected a provider and one child.")
        self.request("cancel", task, prompt)

        def exited():
            for pid in process_ids:
                state = run("check process state", "/bin/ps", "-o", "state=", "-p", pid, check=False)
                if state.returncode == 0 and not state.stdout.strip().startswith(b"Z"):
                    return False
            return True

        self.wait_for("provider and child to exit", exited)
        self.holding = None

    def reinstall(self):
        before = self.executor("snapshot forced key", "/bin/cat", AUTHORIZED_KEYS).stdout
        receipt = self.root("snapshot receipt", "/bin/cat", RECEIPT).stdout
        self.install()
        require(self.executor("recheck forced key", "/bin/cat", AUTHORIZED_KEYS).stdout == before
                and self.root("recheck receipt", "/bin/cat", RECEIPT).stdout == receipt,
                "Reinstall changed the enrolled route.")
        self.health()
        self.check_result()

    def uninstall(self):
        self.remove_node()
        self.installed = False
        result = self.root("check removed recovery job", "/bin/launchctl", "print", RECOVERY, check=False)
        require(result.returncode != 0, "The recovery job survived uninstall.")
        result = self.ssh("health", mint_health(NODE, ENDPOINT, self.signing), check=False)
        require(result.returncode == 255 and b"Permission denied" in result.stderr,
                "The dedicated SSH key was not rejected after removal.")
        require(self.executor("verify retained auth", "/bin/cat", AUTH).stdout == AUTH_FIXTURE
                and self.project_head() == self.base, "Uninstall changed executor auth or projects.")

    def remove_node(self):
        self.root("uninstall Mac node", HERE / "uninstall-ai-link-mac-node", "--no-relay",
                  "--python", self.python, timeout=120)

    def cleanup(self):
        try:
            if self.holding is not None:
                self.request("cancel", *self.holding, check=False)
        finally:
            try:
                if self.installed:
                    self.remove_node()
            finally:
                if self.sshd_pid.is_file():
                    self.root("stop loopback sshd", "/bin/kill", self.sshd_pid.read_text().strip())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="Print the steps without changing the runner")
    parser.add_argument("--log-dir", type=Path, help="Parent directory for per-step logs")
    args = parser.parse_args()
    if args.dry_run:
        print("STEP | PLAN")
        for step, description in STEPS.items():
            print(f"{step} | {description}")
        return 0
    if platform.system() != "Darwin":
        parser.error("Use --dry-run outside a disposable macOS runner.")
    if args.log_dir:
        args.log_dir.mkdir(parents=True, exist_ok=True)
    logs = Path(tempfile.mkdtemp(prefix="marshal-mac-smoke-", dir=args.log_dir))
    print(f"Logs: {logs}", flush=True)
    print("STEP | OK/FAIL", flush=True)
    failed = False
    with tempfile.TemporaryDirectory(prefix="marshal-mac-work-", dir="/private/var/tmp") as scratch:
        smoke = Smoke(Path(scratch), logs)
        try:
            for step in STEPS:
                try:
                    with (logs / f"{step}.log").open("w") as stream, redirect_stdout(stream):
                        getattr(smoke, step)()
                except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
                    failed = True
                    # TimeoutExpired includes the SSHSIG token in argv.
                    detail = "command timed out" if isinstance(error, subprocess.TimeoutExpired) else str(error)
                    with (logs / f"{step}.log").open("a") as stream:
                        print(detail, file=stream)
                print(f"{step} | {'FAIL' if failed else 'OK'}", flush=True)
                if failed:
                    break
        finally:
            try:
                with (logs / "cleanup.log").open("w") as stream, redirect_stdout(stream):
                    smoke.cleanup()
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                failed = True
                print("cleanup | FAIL", flush=True)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
