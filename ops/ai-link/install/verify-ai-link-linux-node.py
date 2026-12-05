#!/usr/bin/env python3
"""Read-only verifier for the Fleet Marshal Linux node boundary."""
from __future__ import annotations
import argparse, base64, hashlib, json, os, pwd, re, stat, subprocess, sys
from pathlib import Path

sys.dont_write_bytecode = True
from linux_install_profile import (
    CATALOG, CODEX, COMMAND_PROFILE, DEFAULT_PROFILE, LOGIN_SHELL,
    PACKAGE, SLICE, VERIFIER_PROFILE, Refusal, canonical_path, command_profile, directory_fd,
    extension_for, find_block, forced_options, read_authorized, require_test_root, settings,
)

HERE = Path(__file__).resolve().parent


def sha(data: bytes) -> str: return hashlib.sha256(data).hexdigest()
def package_tree_hash(hashes: dict[str,str]) -> str:
    value=hashlib.sha256()
    for name,digest in sorted(hashes.items()):
        if name.startswith(PACKAGE): value.update(name.encode()+b"\0"+digest.encode()+b"\n")
    return value.hexdigest()
def target(root: Path, name: str) -> Path: return root / name.lstrip("/")
def fail(out: list[str], value: bool, message: str):
    if not value: out.append(message)

def meta(path: Path) -> dict:
    try: info=path.lstat()
    except FileNotFoundError: return {"exists":False}
    return {"exists":True,"mode":stat.S_IMODE(info.st_mode),"uid":info.st_uid,"gid":info.st_gid,"size":info.st_size,"mtime_ns":info.st_mtime_ns,"inode":info.st_ino}

def fingerprint(line: bytes, tag: str) -> str:
    options, algorithm, encoded, comment = line.split()
    if options != forced_options().encode() or algorithm != b"ssh-ed25519" or comment != tag.encode():
        raise ValueError("forced command/options differ")
    blob = base64.b64decode(encoded, validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def source_checks(out: list[str], worker: Path | None):
    for name in ("build-linux-source-bundle.py", "linux-endpoint-transaction.py",
                 "install-ai-link-linux-node", "linux-node-install.example.json",
                 "linux_install_profile.py"):
        path = HERE / name
        fail(out, path.is_file() and not path.is_symlink(), f"missing source {path}")
    if worker is not None:
        endpoint = (worker / "ai-link-codex-task").read_text()
        for token in ("MemorySwapMax=256M", "TasksMax=64", "CPUQuota=100%",
                      "min_free_mb=1024", "cgroup.controllers"):
            fail(out, token in endpoint, f"endpoint resource contract lacks {token}")
        shell = (worker / "ai-link-codex-login-shell").read_text()
        fail(out, "SSH_ORIGINAL_COMMAND" in shell and 'exec "$endpoint"' in shell,
             "forced-command login shell boundary missing")
    slice_text = (HERE / SLICE).read_text()
    for token in ("MemoryHigh=1280M", "MemoryMax=1536M", "MemorySwapMax=256M",
                  "TasksMax=64", "CPUQuota=100%"):
        fail(out, token in slice_text, f"slice lacks {token}")


def installed_checks(root: Path, out: list[str], test: bool, config: dict, rollback_pid: int | None, extension):
    marker_path = target(root, config["install_marker"])
    marker_info = marker_path.lstat()
    uid = os.geteuid() if test else 0
    if (not stat.S_ISREG(marker_info.st_mode) or marker_info.st_nlink != 1
            or stat.S_IMODE(marker_info.st_mode) != 0o600 or marker_info.st_uid != uid):
        out.append("installation marker metadata unsafe")
        return
    marker = json.loads(marker_path.read_bytes())
    fail(out, marker.get("schema_version") == 2 and marker.get("endpoint") == config["endpoint_id"],
         "wrong marker schema/endpoint")
    executor = config["executor_user"]
    home = config["home"]
    fail(out,marker.get("capacity")==1 and marker.get("profile")=="codex-linux","wrong profile/capacity")
    hashes=marker.get("source_hashes",{}); modes=marker.get("source_modes",{})
    if not isinstance(hashes, dict) or len(hashes) <= 20 or any(not canonical_path(path) for path in hashes):
        out.append("package/source hash manifest incomplete")
        return
    if extension is not None:
        extension.check_installed(root, out, uid, hashes, modes, config)
    profiles = {COMMAND_PROFILE} if extension is not None else {COMMAND_PROFILE, VERIFIER_PROFILE}
    if not profiles <= hashes.keys():
        out.append("executor command profile missing from source manifest")
        return
    fail(out,package_tree_hash(hashes)==marker.get("package_tree_sha256"),"package tree hash differs from marker")
    if extension is None:
        profile_data = command_profile(config)
        for name,expected in hashes.items():
            path=target(root,name)
            fail(out,path.is_file() and not path.is_symlink(),f"installed source absent/unsafe: {name}")
            if path.is_file() and not path.is_symlink():
                info=path.stat(); fail(out,sha(path.read_bytes())==expected,f"installed source hash differs: {name}")
                fail(out,stat.S_IMODE(info.st_mode)==modes.get(name),f"installed source mode differs: {name}")
                fail(out,not info.st_mode&0o022 and info.st_nlink==1,f"installed source mutable/multilink: {name}")
                fail(out,info.st_uid==uid,f"installed source owner differs: {name}")
                if name in profiles:
                    fail(out, stat.S_IMODE(info.st_mode) == 0o644 and path.read_bytes() == profile_data,
                         f"executor command profile differs: {name}")
    package=target(root,PACKAGE)
    if package.is_dir():
        observed={"/"+str(path.relative_to(root)) for path in package.rglob("*.py") if "__pycache__" not in path.parts}
        expected={name for name in hashes if name.startswith(PACKAGE)}
        fail(out,observed==expected,"installed package tree has missing/extra Python members")
        rollback_files = set()
        if rollback_pid is not None:
            for name in expected:
                file = target(root, name)
                rollback_files.add(file.with_name(f".{file.name}.rollback.{rollback_pid}"))
        for path in package.rglob("*"):
            if path in rollback_files:
                continue
            info=path.lstat()
            fail(out,not path.is_symlink() and (path.is_dir() or path.suffix==".py"),f"unsafe/extra package member: {path}")
            fail(out,not info.st_mode&0o022,f"writable package member: {path}")
            if not test: fail(out,info.st_uid==0,f"package member not root-owned: {path}")
    signer=target(root,config["allowed_signers"])
    try:
        signer_text=signer.read_text(); signer_info=signer.lstat(); fail(out,sha(signer.read_bytes())==marker.get("signer_sha256"),"signer hash differs")
        fail(out,stat.S_ISREG(signer_info.st_mode) and signer_info.st_nlink==1 and stat.S_IMODE(signer_info.st_mode)==0o644,"signer metadata unsafe")
        if not test: fail(out,signer_info.st_uid==0,"signer is not root-owned")
        fields=signer_text.split(); fail(out,len(fields)==3 and fields[:2]==[config["signer_principal"],"ssh-ed25519"],"signer principal is not endpoint-specific")
    except OSError as error: out.append(f"signer unavailable: {error}")
    authorized=target(root,config["authorized_keys"])
    try:
        expected_uid = uid if test else marker.get("system", {}).get("account", {}).get("uid")
        if type(expected_uid) is not int:
            raise ValueError("executor UID missing from installation marker")
        with directory_fd(root, authorized.parent, "unsafe authorized_keys parent") as parent:
            keys, _ = read_authorized(parent, authorized.name, expected_uid=expected_uid)
        start, end = find_block(config, keys)
        managed = keys[start:end]
        fail(out, sha(managed) == marker.get("authorized_block_sha256"), "forced options/key block differs")
        entry=managed.splitlines()[1]
        fail(out, fingerprint(entry, config["authorized_key_tag"]) == marker.get("transport_key_fingerprint"),
             "transport key fingerprint differs")
    except (OSError, ValueError, IndexError, Refusal) as error:
        out.append(f"authorized_keys unavailable/invalid: {error}")
    auth_expected=marker.get("auth_preservation")
    fail(out,isinstance(auth_expected,dict),"auth preservation metadata absent")
    if isinstance(auth_expected,dict): fail(out,meta(target(root,f"{home}/.codex/auth.json"))==auth_expected,"Codex auth metadata changed (auth bytes were not read)")
    system=marker.get("system",{}); account=system.get("account",{})
    if test:
        try: state=json.loads((root / config["test_state"]).read_text()); actual=state["account"]
        except (OSError,ValueError,KeyError) as error: out.append(f"test account state unavailable: {error}"); actual={}
        fail(out,actual.get("uid")==account.get("uid") and actual.get("gid")==account.get("gid") and actual.get("home")==home and actual.get("shell")==LOGIN_SHELL and actual.get("name")==executor,"test account identity differs")
        fail(out,sorted(actual.get("groups",[]))==sorted(account.get("groups",[])),"test account groups differ")
        fail(out,state.get("linger") is True and state.get("manager")=="active","test linger/user-manager unavailable")
        return
    fail(out,os.geteuid()==0,"installed verification must run as root")
    try:
        pw=pwd.getpwnam(executor); groups=subprocess.run(["id","-Gn",executor],capture_output=True,text=True,check=True).stdout.split()
        fail(out,(pw.pw_uid,pw.pw_gid,pw.pw_dir,pw.pw_shell)==(account.get("uid"),account.get("gid"),home,LOGIN_SHELL),"account uid/gid/home/shell differs")
        fail(out,sorted(groups)==sorted(account.get("groups",[])),"account supplementary groups differ")
        linger=subprocess.run(["loginctl","show-user",executor,"-p","Linger","--value"],capture_output=True,text=True)
        fail(out,linger.returncode==0 and linger.stdout.strip()=="yes","linger unavailable")
        fail(out,Path("/sys/fs/cgroup/cgroup.controllers").is_file(),"cgroup v2 unavailable")
        env={**os.environ,"XDG_RUNTIME_DIR":f"/run/user/{pw.pw_uid}","DBUS_SESSION_BUS_ADDRESS":f"unix:path=/run/user/{pw.pw_uid}/bus"}
        show=subprocess.run(["runuser","-u",executor,"--","systemctl","--user","show",SLICE,"-p","LoadState","-p","MemoryMax","-p","MemorySwapMax","-p","TasksMax","-p","CPUQuotaPerSecUSec"],env=env,capture_output=True,text=True)
        fail(out,show.returncode==0 and "LoadState=loaded" in show.stdout,"user manager/slice unavailable")
        for expected in ("MemoryMax=1610612736","MemorySwapMax=268435456","TasksMax=64","CPUQuotaPerSecUSec=1s"):
            fail(out,expected in show.stdout,f"live slice property differs: {expected}")
        version=subprocess.run(["runuser","-u",executor,"--",CODEX,"--version"],capture_output=True,text=True)
        catalog=subprocess.run(["runuser","-u",executor,"--",CATALOG,"verify","codex-linux-v1","linux",version.stdout.strip(),"gpt-5.6-sol"],capture_output=True)
        fail(out,version.returncode==0 and catalog.returncode==0,"executor Codex version/catalog unsupported")
    except (KeyError,subprocess.SubprocessError) as error: out.append(f"account/runtime verification failed: {error}")

def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-only", action="store_true")
    parser.add_argument("--worker-source", type=Path)
    parser.add_argument("--root", type=Path, default=Path("/"))
    parser.add_argument("--test-mode", action="store_true")
    parser.add_argument("--profile", type=Path, default=DEFAULT_PROFILE)
    parser.add_argument("--transaction-pid", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    failures = []
    try:
        if args.source_only:
            source_checks(failures, args.worker_source)
        else:
            if not args.test_mode and (args.root != Path("/") or os.geteuid() != 0):
                raise ValueError("live verification requires root at /")
            config = settings(args.profile, test_mode=args.test_mode)
            if args.test_mode:
                require_test_root(args.root, config)
            if args.transaction_pid is not None and args.transaction_pid != os.getppid():
                raise ValueError("verification transaction is not the parent process")
            extension = extension_for(config, test_mode=args.test_mode)
            installed_checks(args.root, failures, args.test_mode, config, args.transaction_pid, extension)
    except (OSError, ValueError, KeyError) as error:
        failures.append(str(error))
    for message in failures:
        print("FAIL " + message, file=sys.stderr)
    phase = "source" if args.source_only else "installed"
    print(("OK" if not failures else "FAILED") + f": Fleet Marshal Linux node {phase} boundary")
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
