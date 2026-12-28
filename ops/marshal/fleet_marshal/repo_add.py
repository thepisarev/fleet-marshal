"""`marshal repo`: open a project of this coordinator to its nodes, without editing files."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from .errors import AiLinkError, UsageError
from .linux_node_catalog import load_linux_nodes, project_nodes
from .marshal_output import public_text
from .node_add import confirm, helper, run_command
from .registry import NAME_RE, canonical_remote, load_registry

#: What `repo add` writes. Everybody on the coordinator may read it, unlike the configuration that names it.
INSTALLED = Path("/etc/ai-link/registry.json")


def git(checkout, *args):
    result = subprocess.run(["git", "-C", str(checkout), *args], capture_output=True, text=True, check=False)
    return result.stdout.strip() if result.returncode == 0 else ""


def project(path):
    """The main checkout and its GitHub address; a linked worktree names its owner."""
    common = git(path, "rev-parse", "--path-format=absolute", "--git-common-dir")
    if not common:
        raise UsageError(f"{path} is not inside a Git repository.")
    checkout = Path(common).parent if Path(common).name == ".git" else None
    if checkout is None or not (checkout / ".git").is_dir():
        raise UsageError("Run marshal repo add from an ordinary checkout, not a bare repository.")
    remote = git(checkout, "config", "--get", "remote.origin.url")
    if not remote:
        raise UsageError("The checkout has no origin. Add its GitHub address with git remote add origin URL.")
    return checkout, "https://" + canonical_remote(remote, "origin") + ".git"


def nodes_for_projects():
    return sorted(project_nodes(load_linux_nodes()))


def add(args, *, run, tty, ask):
    checkout, remote = project(args.path or Path.cwd())
    name = args.name or remote.removesuffix(".git").rsplit("/", 1)[1]
    if not NAME_RE.fullmatch(name):
        raise UsageError("Choose a project name with --name: letters, digits, dot, dash and underscore.")
    nodes = list(dict.fromkeys(args.node or nodes_for_projects()))
    if not nodes:
        raise UsageError("No Linux node is connected. Add one first: marshal node add NAME --host HOST.")
    print(f"Project {name}: {checkout}")
    print(f"Nodes: {', '.join(nodes)}")
    print("Each node will receive the committed files and their full Git history.")
    if not args.yes:
        if not tty:
            raise UsageError("Pass --yes when running without a terminal.")
        confirm("Register the project? [y/N] ", ask)
    reply = helper(run, "repo-add", name=name, remote=remote, path=str(checkout), nodes=nodes)
    if reply.get("status") != "registered":
        raise AiLinkError("Invalid project registration response. Retry the same command.")
    if reply["source"] != str(checkout):
        print(f"The commits are read from the checkout registered earlier: {reply['source']}")
    print(f"Registered as {reply['name']}. Tasks can start now; a node makes its copy with the first one.")


def show():
    for name, entry in sorted(load_registry(INSTALLED if INSTALLED.is_file() else None).repositories.items()):
        print(f"{name}: {', '.join(sorted(entry['hosts']))}")


def main(argv, *, run=run_command, tty=None, ask=input):
    parser = argparse.ArgumentParser(prog="marshal repo", description="Projects that nodes may work on.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="registered projects and their nodes")
    adding = commands.add_parser("add", help="open the project in the current directory to nodes")
    adding.add_argument("path", nargs="?", type=Path, help="its checkout (default: current directory)")
    adding.add_argument("--node", action="append", metavar="NAME", help="only this node; repeat for several "
                        "(default: every connected Linux node)")
    adding.add_argument("--name", help="project name (default: the GitHub name)")
    adding.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            show()
        else:
            add(args, run=run, tty=sys.stdin.isatty() if tty is None else tty, ask=ask)
        return 0
    except (AiLinkError, OSError, ValueError) as error:
        print(public_text(f"Fleet Marshal: {error}"), file=sys.stderr)
        return getattr(error, "exit_code", 65)
    except (KeyboardInterrupt, EOFError):
        print("Fleet Marshal: registration interrupted, nothing was changed.", file=sys.stderr)
        return 130
