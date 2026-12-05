#!/usr/bin/env python3
"""Count resident processes and their RSS under an endpoint runner.pid.

Example: python3 task_process_census.py "$(cat /path/to/attempt/runner.pid)"
Run from a separate shell during admission or an idle provider turn. Includes
the runner and its provider/tool descendants across process groups. Ancestors
(such as a transport shell) and reparented processes are outside this tree.
RSS can count shared pages more than once. Only processes present in both snapshots are reported.
"""
import argparse
from collections import Counter, defaultdict
import os
import subprocess
import time


def snapshot(root):
    rows = subprocess.check_output(
        ["/bin/ps", "-axww", "-o", "pid=,ppid=,rss=,lstart=,comm="],
        text=True, errors="replace", env=dict(os.environ, LC_ALL="C"),
    )
    processes = {}
    children = defaultdict(list)
    for row in rows.splitlines():
        fields = row.split(None, 8)
        if len(fields) < 8:
            continue
        pid, parent, rss = fields[:3]
        start = " ".join(fields[3:8])
        name = os.path.basename(fields[8]) if len(fields) == 9 else "(unknown)"
        processes[int(pid)] = ((int(pid), start, name), int(rss))
        children[int(parent)].append(int(pid))
    if root <= 1 or root not in processes:
        raise SystemExit("runner PID is absent from the process snapshot")
    pending = [root]
    tree = {}
    while pending:
        pid = pending.pop()
        identity, rss = processes[pid]
        tree[identity] = rss
        pending.extend(children[pid])
    return tree


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runner_pid", type=int)
    parser.add_argument("--interval", type=float, default=2.0, help="seconds between snapshots")
    args = parser.parse_args()
    first = snapshot(args.runner_pid)
    time.sleep(args.interval)
    second = snapshot(args.runner_pid)
    common = first.keys() & second.keys()
    if not any(pid == args.runner_pid for pid, _, _ in common):
        raise SystemExit("runner identity changed between snapshots")
    count, kib = Counter(), Counter()
    for identity in common:
        name = identity[2]
        count[name] += 1
        kib[name] += second[identity]
    print("executable\tprocesses\trss_KiB")
    for name in sorted(count):
        print(f"{name}\t{count[name]}\t{kib[name]}")
    print(f"TOTAL\t{len(common)}\t{sum(kib.values())}")


if __name__ == "__main__":
    main()
