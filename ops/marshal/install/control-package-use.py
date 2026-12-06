"""Check the generation of live coordinator services before retiring ai_link."""
import json
import os
from pathlib import Path
import shutil
import stat
import re
import subprocess
import sys


ENTRY_POINTS = {
    "ai-link-control": "/usr/local/lib/ai-link/controld.py",
    "ai-link-runner": "/usr/local/bin/ai-link",
    "ai-link-owner": "/usr/local/lib/ai-link/ownerd.py",
    "ai-link-blob": "/usr/local/lib/ai-link/blobd.py",
    "ai-link-telegram-owner": "/usr/local/lib/ai-link-telegram-owner/ai-link-telegram-owner",
}


def service_reason(unit, activation_us, package_root):
    result = subprocess.run(
        ["systemctl", "show", unit + ".service", "--property=LoadState,ActiveState,MainPID,"
         "ExecMainStartTimestampMonotonic,ControlPID"], capture_output=True, text=True,
    )
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if (fields.get("LoadState") == "not-found" and fields.get("ActiveState") == "inactive"
            and unit != "ai-link-control"):
        return None
    if result.returncode or fields.get("LoadState") != "loaded":
        return f"cannot establish service state for {unit}"
    pid = int(fields["MainPID"])
    if fields["ActiveState"] == "inactive" and pid == 0 and int(fields["ControlPID"]) == 0:
        if unit == "ai-link-control":
            return "cannot confirm an active ai-link-control service"
        return None
    if unit not in ENTRY_POINTS or fields["ActiveState"] != "active" or not pid or int(fields["ControlPID"]):
        return f"{unit} is {fields['ActiveState']} (PID {pid})"
    if int(fields["ExecMainStartTimestampMonotonic"]) <= activation_us:
        return f"{unit} PID {pid} predates activation of fleet_marshal"
    # The installer published and verified these entry points before the
    # timestamp. Check the actual process too: systemd supports local overrides.
    argv = (Path("/proc") / str(pid) / "cmdline").read_bytes().split(b"\0")
    script = 1
    while script < len(argv) and argv[script] in (b"-B", b"-I", b"-s", b"-E"):
        script += 1
    if (script >= len(argv) or argv[script] != ENTRY_POINTS[unit].encode()
            or not re.fullmatch(r"python3(?:\.\d+)?", Path(argv[0].decode()).name)):
        return f"unrecognized {unit} entry point for PID {pid}"
    if unit == "ai-link-telegram-owner":
        # The bot is installed by a separate transaction. A newly restarted
        # older copy could still import ai_link without keeping any fd open.
        installed = Path(ENTRY_POINTS[unit]).parent
        source = package_root / "telegram-owner"
        for path in [source / "ai-link-telegram-owner",
                     *(source / "fleet_marshal_telegram_owner").glob("*.py")]:
            if path.read_bytes() != (installed / path.relative_to(source)).read_bytes():
                return f"{unit} PID {pid} uses a different owner-bot generation"
    return None


def recover(journal, current, dry_run, root):
    """Reconcile a retirement interrupted before or after receipt publication."""
    from install_profile import retirement_tree_reason, verify_retained_package

    journal.relative_to(root)
    for parent in journal.parents:
        metadata = parent.lstat()
        if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or metadata.st_mode & 0o022):
            raise ValueError(f"unsafe retirement journal parent: {parent}")
        if parent == root:
            break
    info = journal.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError(f"unsafe retirement journal: {journal}")
    if {item.name for item in journal.iterdir()} - {"receipt", "tree"}:
        raise ValueError(f"unexpected retirement journal contents: {journal}")
    tree, prior = journal / "tree", journal / "receipt"
    logical = "/usr/local/lib/ai-link/ai_link"
    if os.path.lexists(tree):
        if not stat.S_ISREG(prior.lstat().st_mode) or prior.stat().st_nlink != 1:
            raise ValueError(f"unsafe retirement receipt: {prior}")
        previous = json.loads(prior.read_bytes())
        verify_retained_package(tree, previous, logical)
        if os.path.lexists(journal.parent / "ai_link"):
            raise ValueError("retirement journal and live ai_link tree both present")
        if previous == current or logical in current.get("trees", []):
            # A failed optional restore may leave the previous inventory in a
            # newly published receipt. Restore only its verified package.
            verify_retained_package(tree, current, logical)
            if dry_run:
                return str(tree)
            tree.rename(journal.parent / "ai_link")
        elif ("/usr/local/lib/ai-link/fleet_marshal" not in current.get("trees", [])
              or logical in current["trees"]
              or any(key.startswith(logical + "/") for key in current["files"])):
            raise ValueError("cannot reconcile retirement journal with current receipt")
        elif reason := retirement_tree_reason(tree):
            raise ValueError(f"unsafe retirement rollback tree: {reason}")
    if not dry_run:
        # Move the journal out of the recovery namespace before recursive
        # disposal. A kill during disposal cannot expose a partial generation.
        discard = journal.with_name(f".ai_link.discard.{os.getpid()}")
        if os.path.lexists(discard):
            raise ValueError(f"stale retirement disposal path: {discard}")
        journal.rename(discard)
        shutil.rmtree(discard)
    return ""


def main():
    try:
        for unit in (*ENTRY_POINTS, "ai-link-model-report",
                     *(item.removesuffix(".service") for item in sys.argv[3:] if item.endswith(".service"))):
            reason = service_reason(unit, int(sys.argv[1]), Path(sys.argv[2]))
            if reason:
                print(reason)
                break
    except (KeyError, ValueError, OSError) as error:
        print(f"cannot verify {unit}.service: {error}")


if __name__ == "__main__":
    if sys.argv[1] == "recover":
        # -I omits the source directory from the module search path.
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        print(recover(Path(sys.argv[2]), json.load(sys.stdin), sys.argv[3] == "1", Path(sys.argv[4])))
    else:
        main()
