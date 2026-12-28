"""Supervise a single bounded Claude JSON response outside the tool namespace."""

import argparse
import json
import os
import re
from pathlib import Path
import runpy
import secrets
import signal
import subprocess
import sys

MAX_OUTPUT = 4194304
MODEL_UNAVAILABLE = 78
MODEL_ERROR = re.compile(
    r"model.{0,160}(?:not found|not available|unavailable|not supported|not allowed|does not exist)"
    r"|access to (?:it|(?:this |the )?model)|(?:unknown|invalid|unsupported) model"
    r"|issue with the selected model|not support (?:this |the )?model"
    r"|model.{0,160}requires.{0,80}(?:access|plan|subscription)",
    re.IGNORECASE,
)


class ModelUnavailable(ValueError):
    pass


def check_model(raw, stderr, model, returncode):
    try:
        response = json.loads(raw)
    except (ValueError, UnicodeError):
        response = None
    if not isinstance(response, dict):
        response = {}
    failed = returncode or response.get("is_error") is True
    if failed:
        fields = (response.get("result"), response.get("errors"), response.get("error"))
        diagnostics = stderr.decode("utf-8", "replace") + "\n" + " ".join(map(str, fields))
        if MODEL_ERROR.search(diagnostics) or (not response and MODEL_ERROR.search(raw.decode("utf-8", "replace"))):
            raise ModelUnavailable(model)
    elif response.get("is_error") is False:
        usage = response.get("modelUsage")
        if not isinstance(usage, dict) or set(usage) != {model}:
            raise ModelUnavailable(model)


def result_text(raw):
    if len(raw) > MAX_OUTPUT:
        raise ValueError("oversized Claude response")
    obj = json.loads(raw)
    if (not isinstance(obj, dict) or obj.get("type", "result") != "result" or obj.get("is_error") is not False
            or not isinstance(obj.get("result"), str) or not obj["result"].strip()):
        raise ValueError("Claude did not return a successful result")
    return obj["result"]


def command(args, worktree):
    catalog = runpy.run_path(args.catalog)["CATALOGS"]["claude-linux-v1"]
    return [args.boundary, "run", "--profile", args.profile, "--worktree", worktree,
            "--access", args.access, "--model", args.model, "--claude", args.cli,
            *(arg for host in catalog["api_hosts"] for arg in ("--api-host", host)),
            *(arg for host in catalog["login_hosts"] for arg in ("--login-host", host))]


def run(args):
    # The endpoint publishes this exact process group before releasing the CLI.
    os.setsid()
    with open(args.packet, "rb") as packet, open(args.stdout, "wb") as output, open(args.stderr, "w+b") as err:
        os.kill(os.getpid(), signal.SIGSTOP)
        profile = json.loads(args.profile)
        if profile.get("outer") == "bwrap-relaxed" or profile.get("inner") == "relaxed":
            if smoke(args):
                return 70
        with subprocess.Popen(
                command(args, args.worktree), stdin=packet, stdout=subprocess.PIPE, stderr=err, close_fds=True) as proc:
            raw = proc.stdout.read(MAX_OUTPUT + 1)
            output.write(raw[:MAX_OUTPUT])
            if len(raw) > MAX_OUTPUT:
                proc.kill()
                return 70
            rc = proc.wait()
            err.seek(0)
            check_model(raw, err.read(MAX_OUTPUT), args.model, rc)
            if rc:
                return 70
        final = result_text(raw)
        target = Path(args.final)
        with target.with_suffix(".pending").open("w", encoding="utf8") as stream:
            stream.write(final)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(target.with_suffix(".pending"), target)
        # A successful CLI response is required even if Git already has a commit.
        Path(str(target) + ".verified").touch(exist_ok=False)
    return 0


def smoke(args):
    nonce = secrets.token_hex(16)
    # The scope guard creates and removes the empty smoke worktree.
    proc = subprocess.run([*command(args, "/"), "--smoke"], timeout=90,
                          input=f"Reply with exactly this string: {nonce}\n".encode(),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.stderr:
        sys.stderr.buffer.write(proc.stderr)
    check_model(proc.stdout, proc.stderr, args.model, proc.returncode)
    if proc.returncode in (75, 76, 77):
        return proc.returncode
    proc.check_returncode()
    if result_text(proc.stdout).strip() != nonce:
        raise ValueError("Claude auth/API preflight returned the wrong challenge")
    profile = json.loads(args.profile)
    if (profile.get("outer") != "none" and profile.get("credentials") == "masked"
            and "Read" in profile["tools_allow"]):
        verify_read_denials(json.loads(proc.stdout))
    return 0


def verify_read_denials(response):
    paths = {"/workspace/login-check", "/workspace/process-check"}
    recorded = {event["tool_input"].get("file_path")
                for event in response.get("permission_denials", [])
                if event.get("tool_name") == "Read" and isinstance(event.get("tool_input"), dict)}
    if not paths <= recorded:
        raise ValueError("Claude did not demonstrate both workspace alias Read denials")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["run", "smoke"])
    for name in ("boundary", "catalog", "profile", "access", "model", "cli"):
        parser.add_argument("--" + name, required=True)
    for name in ("worktree", "packet", "stdout", "stderr", "final"):
        parser.add_argument("--" + name)
    args = parser.parse_args()
    try:
        return (run if args.operation == "run" else smoke)(args)
    except ModelUnavailable:
        detail = f"Claude model {args.model} is unavailable or was not used by the CLI"
        if args.stderr:
            with open(args.stderr, "a", encoding="utf-8") as stream:
                print(detail, file=stream)
        else:
            print(detail, file=sys.stderr)
        return MODEL_UNAVAILABLE
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError) as error:
        print(f"Claude node driver refused the response: {error}", file=sys.stderr)
        return 70


if __name__ == "__main__":
    sys.exit(main())
