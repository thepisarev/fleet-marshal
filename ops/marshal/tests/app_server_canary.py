"""Explicit opt-in real-model test; never collected by unittest discovery.

Run with PYTHONPATH=ops/marshal python3 .../app_server_canary.py --model MODEL.
No repository inputs or working user sessions; only a fresh temporary cwd.
"""
import argparse
import json
import secrets
import subprocess
import tempfile
import time
from pathlib import Path

from fleet_marshal.app_server import AppServerError, CodexAppServer, endpoint_overrides


def run(model):
    with tempfile.TemporaryDirectory(prefix="ai-link-app-canary-") as folder:
        cwd = Path(folder)
        with (cwd / "stderr").open("w") as err:
            client = CodexAppServer([str(Path.home()/".local/bin/codex"),
                "app-server", "--listen", "stdio://",
                "--disable", "apps", "--disable", "hooks", "--disable", "plugins"], cwd=cwd, stderr=err)
            try:
                client.initialize()
                effective = client.rpc("config/read", {"cwd": folder, "includeLayers": False})["config"]
                config = endpoint_overrides(effective, writable_roots=[], agents=False, network=False)
                client.start_thread(model=model, cwd=cwd, sandbox="read-only", config=config,
                    instructions="Isolated transport test. Never use tools or read any files.")
                mcp = client.rpc("mcpServerStatus/list", {"threadId": client.thread_id, "limit": 100})
                active_tools = sum(len(item.get("tools") or {}) for item in mcp.get("data", []))
                assert active_tools == 0 and not mcp.get("nextCursor"), "personal MCP tools leaked"
                turn = client.start_turn("Write numbers 1 through 200 in words, one per line. No tools.", effort="low")
                marker = "STEER_OK_" + secrets.token_hex(8)
                ack = client.steer("Replace the prior requested output. Reply only: " + marker,
                                   expected_turn=turn)
                completion = wait_completed(client, turn)
                history = client.transcript()
                items = history["turns"][0]["items"]
                assert ack["turnId"] == turn and completion["status"] == "completed"
                assert len(history["turns"]) == 1
                assert any(marker in item.get("text", "") for item in items if item["type"] == "agentMessage")
                assert any(marker in json.dumps(item) for item in items if item["type"] == "userMessage")
                try:
                    client.steer("late", expected_turn=turn)
                    raise AssertionError("completed turn accepted input")
                except AppServerError:
                    pass
                print(json.dumps({"model": model, "thread": client.thread_id, "turn": turn,
                    "same_turn_steer": True, "history_has_input": True,
                    "late_refused": True, "personal_mcp_tools": active_tools}), flush=True)
                interrupted_turn = client.start_turn("Write a long essay comparing 30 sorting algorithms. No tools.", effort="low")
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    event = client.notification(timeout=1)
                    if event and event["method"] == "item/agentMessage/delta":
                        break
                    if event and event["method"] == "turn/completed":
                        raise AssertionError({"premature_completion": event})
                else:
                    raise TimeoutError("second turn did not begin producing output")
                client.interrupt(expected_turn=interrupted_turn)
                interrupted = wait_completed(client, interrupted_turn)
                assert interrupted["status"] == "interrupted", interrupted
                print(json.dumps({"model": model, "interrupt_confirmed": True}), flush=True)
            finally:
                client.close()


def wait_completed(client, turn):
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        event = client.notification(timeout=1)
        if event and event["method"] == "turn/completed" and event["params"]["turn"]["id"] == turn:
            return event["params"]["turn"]
    raise TimeoutError("turn did not complete")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True,
        choices=["gpt-6.3-astra", "gpt-6.2-astra", "gpt-6.2-sol", "gpt-6-astra", "gpt-5.6-sol", "gpt-5.6-terra", "gpt-5.6-luna"])
    run(parser.parse_args().model)
