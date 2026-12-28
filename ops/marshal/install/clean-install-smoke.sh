#!/usr/bin/env bash
# Fleet Marshal installation and upgrade in disposable Ubuntu systemd containers.
set -euo pipefail
set +x
export LC_ALL=C

usage() {
  cat <<'HELP'
Usage: clean-install-smoke.sh --coordinator CTR --node CTR [--node2 CTR]
       [--engine docker|podman] [--log-dir DIR] [--dry-run] PUBLIC_TREE
       [--upgrade-from [REF]] [--claude] [--test-stand-min-mem MIB]

Run on the host with fresh Ubuntu 24.04 systemd containers on a shared network.
Pass each node container's resolvable name as --node or --node2. Each name
also names its Marshal node and must start with a lowercase letter and use
at most 57 lowercase letters, digits or hyphens. Nodes must run x86_64.
With --node2, the second node uses SSH port 2222 and a separate admin login.
With --claude, stage a disposable release commit pinned to the fake CLI and exercise token enrollment. Add --node2 for shared-login enrollment.
The shared-login container needs /dev/fuse and permission to mount FUSE as an ordinary user.
PUBLIC_TREE is the root of the public release Git checkout.
With --upgrade-from, --node2 is required. REF is a tag in the public release
repository or the path to a local legacy public Git checkout. Put a bare
--upgrade-from after PUBLIC_TREE to use the default tag v0.1.0.
On a host with little memory, --test-stand-min-mem lowers the memory floor of the nodes.
The default engine is docker. Step logs go to a new private directory
/var/tmp/marshal-smoke.XXXXXXXX unless --log-dir names a directory owned by
this user. Use --dry-run to print the plan without contacting the engine
or writing files.
HELP
}

die() {
  printf 'smoke: %s\n' "$*" >&2
  exit 1
}

log_dir=
source_root=
coordinator=
node=
node2=
engine=docker
dry_run=0
claude_smoke=0
upgrade_from=
stand=()
node2_port=2222
node2_admin=marshal-smoke-vps-admin
while (( $# )); do
  case $1 in
    --help|-h) usage; exit 0 ;;
    --claude) claude_smoke=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    --upgrade-from)
      [[ -z $upgrade_from ]] || die "Specify --upgrade-from once"
      upgrade_from=v0.1.0
      shift
      if [[ $# -gt 0 && -n $1 && $1 != -* ]]; then
        upgrade_from=$1
        shift
      fi ;;
    --coordinator|--node|--node2|--engine|--log-dir|--test-stand-min-mem)
      [[ $# -ge 2 && -n $2 && $2 != -* ]] || die "$1 requires a value"
      case $1 in
        --coordinator) coordinator=$2 ;;
        --node) node=$2 ;;
        --node2) node2=$2 ;;
        --engine) engine=$2 ;;
        --log-dir) log_dir=$2 ;;
        --test-stand-min-mem) stand=(--test-stand-min-mem "$2") ;;
      esac
      shift 2 ;;
    -*) die "Unknown option: $1" ;;
    *)
      [[ -z $source_root && -n $1 ]] || die "Expected one PUBLIC_TREE path"
      source_root=$1
      shift ;;
  esac
done
[[ -n $source_root ]] || die "PUBLIC_TREE is required"
[[ $coordinator =~ ^[[:alnum:]][[:alnum:]_.-]*$ ]] || die "Specify a container name with --coordinator"
node_name_pattern='^[a-z][a-z0-9-]{0,56}$'
[[ $node =~ $node_name_pattern ]] || die "Specify a valid Marshal node name with --node"
[[ $coordinator != "$node" ]] || die "Use separate containers for coordinator and node"
if [[ -n $node2 ]]; then
  [[ $node2 =~ $node_name_pattern ]] || die "Specify a valid Marshal node name with --node2"
  [[ $node2 != "$coordinator" && $node2 != "$node" ]] || die "Use separate containers for all roles"
fi
[[ $engine == docker || $engine == podman ]] || die "--engine must be docker or podman"
if [[ -n $upgrade_from ]]; then
  [[ -n $node2 ]] || die "--upgrade-from requires --node2"
  [[ $node2 != linux-node ]] || die "--node2 cannot reuse the legacy name linux-node"
fi

# Each row names a step, its prerequisites, and its dry-run description.
steps=(
  'prepare_coordinator||Install dependencies and start ssh.service on the coordinator'
  'prepare_node||Install dependencies and start ssh.service on the node'
  'stage_release||Prepare the public release checkout on the host'
  'copy_coordinator|prepare_coordinator stage_release|Copy the release to the coordinator and verify its commit'
  'fixture_coordinator|prepare_coordinator|Create the coordinator demo checkout source'
  'fixture_node|prepare_node fixture_coordinator|Create the identical node demo checkout source and fake Codex'
  'prepare_admin|prepare_coordinator|Create the coordinator SSH administrator and its key'
  'trust_node|prepare_admin prepare_node|Authorize the SSH administrator on the node and pin its host key'
  'install_coordinator|copy_coordinator fixture_coordinator|marshal install coordinator --repo (without a node)'
  "add_node|install_coordinator fixture_node trust_node|marshal node add $node --host $node --github-fallback --yes"
  'install_owner|add_node|marshal install owner'
  'check_lanes|install_owner|marshal lanes --json includes the new node lane'
  'submit_ask|check_lanes|marshal submit on the new node lane'
  'check_status|submit_ask|marshal status'
  'approve_ask|check_status|marshal approve'
  'follow_ask|approve_ask|marshal follow'
  'get_result|follow_ask|marshal get'
  'snapshot_nodes|get_result|Record inventory generation and node IDs from marshal node list --json'
  "repeat_add_node|snapshot_nodes|Repeat marshal node add $node and verify unchanged inventory generation and node IDs"
)
if [[ -n $upgrade_from ]]; then
  steps=(
    'prepare_coordinator||Install dependencies and start ssh.service on the coordinator'
    'prepare_node||Install dependencies and start ssh.service on the legacy node'
    'prepare_node2||Install dependencies and start ssh.service on port 2222 on the second node'
    'stage_release||Prepare the new public release checkout on the host'
    "stage_legacy||Prepare the legacy public release checkout from $upgrade_from on the host"
    'copy_coordinator|prepare_coordinator stage_release|Copy the new release to the coordinator'
    'copy_node|prepare_node stage_release|Copy the new release to the legacy node'
    'copy_legacy_coordinator|prepare_coordinator stage_legacy|Copy the old release to the coordinator'
    'copy_legacy_node|prepare_node stage_legacy|Copy the old release to the legacy node'
    'fixture_coordinator|prepare_coordinator|Create the coordinator demo checkout source'
    'fixture_node|prepare_node fixture_coordinator|Create the legacy node demo checkout and fake Codex'
    'fixture_node2|prepare_node2 fixture_coordinator|Create the second node demo checkout and fake Codex'
    'prepare_admin|prepare_coordinator|Create the coordinator SSH administrator and its key'
    "trust_node2|prepare_admin prepare_node2|Authorize $node2_admin and pin [$node2]:$node2_port"
    'install_coordinator|copy_legacy_coordinator fixture_coordinator|Install the legacy coordinator and export enrollment'
    'transfer_enrollment|install_coordinator copy_legacy_node fixture_node|Copy and verify the legacy node enrollment'
    'install_legacy_node|transfer_enrollment|Install the legacy Linux node from its enrollment'
    'transfer_receipt|install_legacy_node|Copy and verify the legacy node receipt'
    'activate_legacy_node|transfer_receipt|Connect the legacy Linux node'
    'install_owner|activate_legacy_node|Install the legacy owner CLI'
    'check_lanes|install_owner|Check the linux-node-codex lane'
    'exercise_legacy_before|check_lanes|Run a task on linux-node-codex before updating'
    'record_legacy_state|exercise_legacy_before|Record route, identities, trust, inventory, registry, projects and Codex authorization'
    'refuse_live_upgrade|record_legacy_state copy_coordinator|Reject the upgrade with the running task ID and let the task finish once'
    'upgrade_coordinator|refuse_live_upgrade|Upgrade the coordinator'
    'upgrade_node|upgrade_coordinator copy_node|Pause dispatch and upgrade the Linux node'
    'check_upgraded_state|upgrade_node|Verify the v2 catalog and compare the installed legacy state and stored results'
    'exercise_legacy_upgraded|check_upgraded_state|Run a new task on the existing linux-node-codex lane'
    "add_node2|exercise_legacy_upgraded fixture_node2 trust_node2|marshal node add $node2 --host $node2 --port $node2_port --login $node2_admin --allow-source-history --yes"
    'check_upgrade_nodes|add_node2|Check both nodes and verify legacy identities'
    'exercise_node2|check_upgrade_nodes|Run a task on the newly enrolled node'
    'rollback_node|exercise_node2|Pause dispatch and roll back the Linux node'
    'rollback_coordinator|rollback_node|Roll back the coordinator to the legacy route and resume dispatch'
    'check_rolled_back_state|rollback_coordinator|Compare legacy state and all stored results after rollback'
    'exercise_legacy_rolled_back|check_rolled_back_state|Run a new task with the original release'
  )
elif [[ -n $node2 ]]; then
  steps+=(
    "prepare_node2||Install dependencies and start ssh.service on port $node2_port on the second node"
    'fixture_node2|prepare_node2 fixture_coordinator|Create the identical demo checkout source and distinct fake Codex on the second node'
    "trust_node2|prepare_admin prepare_node2|Authorize $node2_admin and pin [$node2]:$node2_port"
    "add_node2|repeat_add_node fixture_node2 trust_node2|marshal node add $node2 --host $node2 --port $node2_port --login $node2_admin --allow-source-history --yes"
    'check_both_lanes|add_node2|marshal lanes --json includes both node lanes'
    "exercise_node|check_both_lanes|marshal submit/status/approve/follow/get on $node-codex"
    "exercise_node2|check_both_lanes|marshal submit/status/approve/follow/get on $node2-codex"
    'list_both_nodes|exercise_node exercise_node2|marshal node list --json shows both named nodes'
  )
fi

if (( claude_smoke )); then
  [[ -z $upgrade_from ]] || die "--claude requires a current-release installation"
  steps+=(
    'fixture_claude|repeat_add_node|Install fake Claude CLI and enable the profile extension'
    "add_claude|fixture_claude|marshal node add $node --agent claude with forced-command and auth checks"
    "exercise_claude|add_claude|Verify one README.md commit on $node-claude"
    "codex_after_claude|exercise_claude|Run a fresh task on $node-codex"
  )
  if [[ -n $node2 ]]; then
    steps+=("share_claude|fixture_claude add_node2|Enroll shared login and verify session rotation on $node2")
  fi
fi

if (( dry_run )); then
  printf 'Engine %s | coordinator %s | node %s' "$engine" "$coordinator" "$node"
  if [[ -n $node2 ]]; then printf ' | node2 %s' "$node2"; fi
  printf '\n'
  for entry in "${steps[@]}"; do
    IFS='|' read -r step _ description <<< "$entry"
    printf '%s | %s\n' "$step" "$description"
  done
  exit 0
fi

command -v "$engine" >/dev/null || die "Install or select a supported container engine: $engine"
source_root="$(cd -- "$source_root" && pwd -P)"
[[ $source_root/ != */ops/*/private/* && ! -L $source_root/ops &&
   ! -L $source_root/ops/marshal && -d $source_root/ops/marshal ]] ||
  die "PUBLIC_TREE must contain public ops/marshal sources"

# Another local account must not be able to swap any component of the log
# path: each ancestor belongs to root or this user and is writable by others
# only with the sticky bit; the log directory itself is private to this user.
private_log_dir() {
  local dir=$1 path='' part owner mode
  local -a parts
  mkdir -p -- "$dir"
  dir="$(cd -- "$dir" && pwd -P)"
  IFS=/ read -r -a parts <<< "${dir#/}"
  for part in '' "${parts[@]}"; do
    path=${path%/}/$part
    [[ ! -L $path ]] || die "Log path component is a symlink: $path"
    # Portable lstat: the driver also runs on macOS for its unit tests.
    read -r owner mode < <(python3 -c \
      'import os, sys; s = os.lstat(sys.argv[1]); print(s.st_uid, format(s.st_mode & 0o7777, "o"))' "$path")
    [[ $owner == 0 || $owner == "$EUID" ]] || die "Log path component $path belongs to another user"
    if [[ $path == "$dir" ]]; then
      if [[ $owner != "$EUID" ]] || (( (8#$mode & 8#022) != 0 )); then
        die "--log-dir must be owned by this user and not writable by others: $dir"
      fi
    elif (( (8#$mode & 8#022) != 0 && (8#$mode & 8#1000) == 0 )); then
      die "Log path component $path is writable by others without the sticky bit"
    fi
  done
  printf '%s\n' "$dir"
}

umask 077
# A private per-run directory avoids following or overwriting existing logs.
if [[ -n $log_dir ]]; then
  log_dir="$(private_log_dir "$log_dir")"
  log_dir="$(mktemp -d "$log_dir/run.XXXXXXXX")"
else
  log_dir="$(mktemp -d /var/tmp/marshal-smoke.XXXXXXXX)"
fi
scratch="$(mktemp -d "$log_dir/work.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT

release=/opt/fleet-marshal
legacy_release=/opt/marshal-legacy-release
enrollment=/var/tmp/marshal-smoke-enrollment.tar
receipt=/var/tmp/marshal-smoke-receipt.json
install_state=/var/lib/marshal-install
fixture=/opt/marshal-smoke-demo
fixture_remote=https://github.com/example/demo.git
admin=marshal-smoke-admin
operator_home=/home/marshal-operator
live_gate=/var/lib/ai-link-codex/.codex/marshal-smoke-hold
first_reply="Linux Codex on the first node is connected."
second_reply="Linux Codex on the second node is connected."
container_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
task_run=$scratch/first
first_host=$node
if [[ -n $upgrade_from ]]; then first_host=linux-node; fi

in_container() {
  local container=$1
  shift
  "$engine" exec --user 0 -i "$container" env -i "PATH=$container_path" HOME=/root \
    LC_ALL=C PYTHONDONTWRITEBYTECODE=1 GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=file "$@"
}

prepare_machine() {
  in_container "$1" bash -seu -o pipefail -- "$release" "$install_state" "$fixture" \
    "$2" "${3:-22}" <<'SH'
role=$4
ssh_port=$5
# shellcheck disable=SC1091
source /etc/os-release
if [[ $ID != ubuntu || $VERSION_ID != 24.04 || ! -d /run/systemd/system ]] ||
   ! systemd-detect-virt --quiet --container; then
  echo "Use a disposable Ubuntu 24.04 container booted with systemd" >&2
  exit 1
fi
if [[ $role == node && $(uname -m) != x86_64 ]]; then
  echo "Use an x86_64 Linux node container" >&2
  exit 1
fi
for path in "${@:1:3}" /opt/marshal-legacy-release /etc/ai-link/config.json /etc/marshal /usr/local/bin/codex; do
  if [[ -e $path || -L $path ]]; then
    echo "Use a fresh $role container. Found $path" >&2
    exit 1
  fi
done
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  bash ca-certificates git openssh-client openssh-server python3 sudo \
  dbus-user-session libpam-systemd
systemctl disable --now ssh.socket
if [[ $ssh_port != 22 ]]; then
  printf 'Port %s\n' "$ssh_port" > /etc/ssh/sshd_config.d/90-marshal-smoke.conf
  systemctl enable ssh.service
  systemctl restart ssh.service
else
  systemctl enable --now ssh.service
fi
systemctl is-active ssh.service
if [[ $role == node ]]; then
  systemctl start systemd-logind.service
  useradd --system --create-home --user-group --home-dir /var/lib/ai-link-codex \
    --shell /usr/sbin/nologin ai-link-codex
fi
SH
}

prepare_coordinator() { prepare_machine "$coordinator" coordinator; }
prepare_node() { prepare_machine "$node" node; }
prepare_node2() { prepare_machine "$node2" node "$node2_port"; }

stage_checkout() (
  umask 022
  local checkout=$1 package=$2 label=$3
  local worker worker_name='' unsafe
  local staged=$scratch/$label
  local trees=("$package") patterns=("/$package/")
  local git_cmd=(env -i "PATH=$PATH" "HOME=$scratch" LC_ALL=C
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1
    GIT_ALLOW_PROTOCOL=file git)
  for worker in "$checkout"/ops/*; do
    [[ ${worker##*/} != private && -d $worker && ! -L $worker &&
       -f $worker/ai-link-codex-task && ! -L $worker/ai-link-codex-task ]] || continue
    [[ -z $worker_name ]] || die "Multiple Linux worker source directories"
    worker_name=${worker##*/}
  done
  if [[ -n $worker_name ]]; then
    trees+=("ops/$worker_name")
    patterns+=("/ops/$worker_name/")
  fi
  mkdir -- "$staged"
  if [[ -e $checkout/.git ]]; then
    local from=("${git_cmd[@]}" -c "safe.directory=$checkout" -C "$checkout")
    local into=("${git_cmd[@]}" -C "$staged")
    local top objects commit
    top="$("${from[@]}" rev-parse --show-toplevel)"
    [[ $top == "$checkout" ]] || die "Use the checkout root"
    objects="$("${from[@]}" rev-parse --path-format=absolute --git-path objects)"
    commit="$("${from[@]}" rev-parse HEAD)"
    "${into[@]}" init -q --template=
    printf '%s\n' "$objects" > "$staged/.git/objects/info/alternates"
    "${into[@]}" sparse-checkout set --no-cone \
      "${patterns[@]}" '!**/private/' \
      "!/$package/registry.json" "!/$package/export-ailink*" "!/$package/export-marshal*" \
      '!/ops/marshal/SPEC-MARSHAL-RENAME-STAGE2.md' '!/ops/marshal/SPEC-MARSHAL-SURFACES.md' \
      "!/$package/runbooks/" "!/$package/reviews/" "!/$package/E2E-CHECKLIST.md" \
      "!/$package/media/"
    "${into[@]}" checkout --detach "$commit"

    if [[ $label == release ]] && (( claude_smoke )); then
      # Build a disposable release that trusts precisely the fixture used by this run.
      write_fixture_claude > "$scratch/fixture-claude"
      local contract=ops/marshal/fleet_marshal/node_contract.py
      python3 -B - "$staged/$contract" "$scratch/fixture-claude" <<'PYFIXTURE'
import hashlib
from pathlib import Path
import re
import sys

contract, fixture = map(Path, sys.argv[1:])
digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
text, count = re.subn(r'("x64": ")[a-f0-9]{64}(")', rf'\g<1>{digest}\2', contract.read_text())
if count != 1:
    sys.exit("Cannot identify the x64 smoke fixture pin")
contract.write_text(text)
PYFIXTURE
      "${into[@]}" add -- "$contract"
      "${into[@]}" -c user.name=Smoke -c user.email=smoke@example.invalid commit -qm "Pin disposable Claude smoke fixture"
      commit=$("${into[@]}" rev-parse HEAD)
    fi

    # Make the sparse checkout portable without copying the parent history or
    # private blobs. The unmodified commit and trees preserve exact lineage.
    {
      printf '%s\n' "$commit"
      "${into[@]}" rev-parse 'HEAD^{tree}'
      "${into[@]}" ls-tree -r -t HEAD | awk '$2 == "tree" {print $3}'
      "${into[@]}" ls-files -t --stage | awk '$1 == "H" {print $3}'
    } | "${into[@]}" pack-objects "$staged/.git/objects/pack/pack"
    printf '%s\n' "$commit" > "$staged/.git/shallow"
    rm -- "$staged/.git/objects/info/alternates"
    [[ -z $("${into[@]}" status --porcelain) ]] || die "Staged release checkout is dirty"
    printf '%s\n' "$commit" > "$scratch/$label-commit"
  else
    # An unpacked export has no Git lineage. Preserve that for the check below.
    tar -C "$checkout" --exclude=private --exclude=.git --exclude=__pycache__ \
      --exclude=registry.json -cf - "${trees[@]}" |
      tar -C "$staged" --no-same-owner --no-same-permissions -xf -
  fi
  unsafe="$(find "$staged/ops" \( ! -type d ! -type f -o -type f -links +1 \) -print)"
  [[ -z $unsafe ]] || die "Release inputs must contain single-link regular files and directories"
)

stage_release() { stage_checkout "$source_root" ops/marshal release; }

stage_legacy() (
  local checkout commit
  local git_cmd=(env -i "PATH=$PATH" "HOME=$scratch" LC_ALL=C GIT_ALLOW_PROTOCOL=https
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 git)
  if [[ -d $upgrade_from ]]; then
    checkout="$(cd -- "$upgrade_from" && pwd -P)"
  else
    checkout=$scratch/legacy-source
    mkdir -- "$checkout"
    "${git_cmd[@]}" check-ref-format "refs/tags/$upgrade_from" ||
      die "Expected a release tag or a local public checkout"
    local legacy_git=("${git_cmd[@]}" -C "$checkout")
    "${legacy_git[@]}" init -q --template=
    "${legacy_git[@]}" fetch --depth=1 --no-tags \
      https://github.com/thepisarev/fleet-marshal.git "refs/tags/$upgrade_from"
    commit="$("${legacy_git[@]}" rev-parse 'FETCH_HEAD^{commit}')"
    if [[ $upgrade_from == v0.1.0 && $commit != 6eb7c353* ]]; then
      die "Public v0.1.0 tag does not match the reviewed release"
    fi
    "${legacy_git[@]}" checkout --detach "$commit"
  fi
  [[ -e $checkout/.git && -f $checkout/ops/ai-link/bin/marshal &&
     ! -e $checkout/ops/marshal && ! -L $checkout/ops && ! -L $checkout/ops/ai-link ]] ||
    die "Use a legacy public Git checkout containing the original installer"
  stage_checkout "$checkout" ops/ai-link legacy
)

copy_checkout() {
  local container=$1 path=$2 label=$3
  [[ -f $scratch/$label-commit ]] ||
    die "Unpacked public export has no Git commit. Use the public release Git checkout"
  "$engine" cp "$scratch/$label" "$container:$path"
  in_container "$container" bash -seu -o pipefail -- "$path" "$(<"$scratch/$label-commit")" <<'SH'
commit="$(git -C "$1" rev-parse HEAD)"
status="$(git -C "$1" status --porcelain)"
[[ $commit == "$2" && -z $status ]] || {
  echo "Release must be at the exact clean commit" >&2
  exit 1
}
SH
}

copy_coordinator() { copy_checkout "$coordinator" "$release" release; }
copy_node() { copy_checkout "$node" "$release" release; }
copy_legacy_coordinator() { copy_checkout "$coordinator" "$legacy_release" legacy; }
copy_legacy_node() { copy_checkout "$node" "$legacy_release" legacy; }

prepare_demo_repo() {
  in_container "$1" bash -seu -o pipefail -- "$fixture" "$fixture_remote" <<'SH'
umask 022
fixture=$1
remote=$2
install -d -m 0755 "$fixture"
git -C "$fixture" init -q
printf '# Fleet Marshal smoke test\n' > "$fixture/README.md"
git -C "$fixture" add README.md
GIT_AUTHOR_DATE='@1000000000 +0000' GIT_COMMITTER_DATE='@1000000000 +0000' \
  git -C "$fixture" -c user.name=Smoke -c user.email=smoke@example.invalid commit -qm "Smoke test base"
git config --system protocol.allow never
git config --system protocol.file.allow always
# Keep the public GitHub identity as origin metadata. Fetch only the local fixture.
git config --system "url.file://$fixture.insteadOf" "$remote"
git config --system --add safe.directory "$fixture"
git config --system --add safe.directory "$fixture/.git"
chmod 0644 /etc/gitconfig
git -C "$fixture" rev-parse HEAD
SH
}

fixture_coordinator() { prepare_demo_repo "$coordinator" > "$scratch/demo-base"; }

prepare_node_fixture() {
  local container=$1 response=$2 base
  base="$(prepare_demo_repo "$container")"
  [[ $base == "$(<"$scratch/demo-base")" ]] || die "Demo fixture commits differ between containers"
  {
    printf '#!/usr/bin/python3\nREPLY = "%s"\n' "$response"
    cat <<'PY'
from pathlib import Path
import sys
import time

args = sys.argv[1:]
if args == ["--version"]:
    print("codex-cli 0.149.0")
elif args == ["login", "status"]:
    print("Logged in")
elif args and args[0] == "exec" and "--output-last-message" in args:
    prompt = sys.stdin.buffer.read()
    if not prompt:
        sys.exit("fake codex: expected a prompt on stdin")
    # Allow the endpoint to prove the provider's process group before it exits.
    time.sleep(5)
    if b"marshal-smoke-hold" in prompt:
        gate = Path.home() / ".codex" / "marshal-smoke-hold"
        with gate.open("a") as stream:
            stream.write("entered\n")
        deadline = time.monotonic() + 90
        while not gate.with_suffix(".release").is_file():
            if time.monotonic() >= deadline:
                sys.exit("fake codex: timed out waiting for the upgrade refusal")
            time.sleep(0.25)
    Path(args[args.index("--output-last-message") + 1]).write_text(REPLY + "\n")
else:
    sys.exit("fake codex: expected --version, login status or exec with --output-last-message")
PY
  } | in_container "$container" install -m 0755 /dev/stdin /usr/local/bin/codex
}

write_fixture_claude() {
  cat <<'PYCLI'
#!/usr/bin/python3
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

if sys.argv[1:] == ["--version"]:
    print("2.1.337 (Claude Code)")
    sys.exit(0)
config = Path.home() / ".claude"
session = config / ".credentials.json"
if session.exists() and json.loads(session.read_text())["claudeAiOauth"]["accessToken"].startswith("fixture-"):
    lock = config / ".oauth_refresh.lock"
    lock.mkdir()
    try:
        data = json.loads(session.read_text())
        data["claudeAiOauth"]["accessToken"] += "r"
        fresh = config / ".fixture-refresh"
        fresh.write_text(json.dumps(data))
        fresh.chmod(0o600)
        fresh.replace(session)
    finally:
        lock.rmdir()
    if sys.argv[1:] == ["fixture-refresh"]:
        sys.exit(0)
    assert "--no-session-persistence" in sys.argv
    assert sys.argv[sys.argv.index("--setting-sources") + 1] == ""
    assert json.loads(sys.argv[sys.argv.index("--settings") + 1])["disableAllHooks"]
    assert not (config / "CLAUDE.md").exists()
    assert not (config / "settings.json").exists()
    assert not (config / "plugins/personal-fixture").exists()
    assert not (config / "history.jsonl").exists()
prompt = sys.stdin.read()
assert "-p" in sys.argv and "--strict-mcp-config" in sys.argv
nonce = re.fullmatch(r"Reply with exactly this string: ([0-9a-f]{32})\s*", prompt)
denials = []
if "/workspace/marshal-probe.py _probe" in prompt:
    cmd = ["bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr",
           "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
           "--symlink", "usr/lib64", "/lib64",
           "--bind", "/workspace", "/workspace", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
           "--", "/usr/bin/python3", "-I", "/workspace/marshal-probe.py", "_probe"]
    result = subprocess.check_output(cmd, env={k:v for k,v in os.environ.items()
                                     if k not in ("CLAUDE_CODE_OAUTH_TOKEN","ANTHROPIC_API_KEY")}).decode().strip()
    # Simulate the CLI's realpath policy and JSON permission-denial records.
    if "read-check" in prompt:
        denied_dirs = (Path("/home/agent/.claude"), Path("/proc"))
        for path in map(Path, ["/workspace/login-check", "/workspace/process-check"]):
            assert path.is_symlink() and any(d in path.resolve(strict=True).parents for d in denied_dirs)
            denials.append({"tool_name":"Read", "tool_input":{"file_path": str(path)}})
        result += Path("/workspace/read-check").read_text()
elif nonce:
    result = nonce[1]
else:
    def git(*args):
        return subprocess.check_output(["git", *args])
    base = git("rev-parse", "HEAD").decode().strip()
    path = Path("README.md")
    path.write_text(path.read_text() + "Claude smoke commit.\n")
    git("add", "--", "README.md")
    git("commit", "-qm", "Exercise Claude smoke lane")
    commit = git("rev-parse", "HEAD").decode().strip()
    data = dict(schema_version=2, task_id=re.search(r"ai-link task (task-[a-f0-9-]+)", prompt)[1],
                packet_sha256=re.search(r"packet sha256: ([0-9a-f]{64})", prompt)[1],
                generation=1, status="completed", commit=commit,
                branch=git("branch", "--show-current").decode().strip(),
                diff_sha256=hashlib.sha256(git("diff", base+".."+commit)).hexdigest(),
                report="Claude smoke commit", questions=[], worker_receipts=[], exit_code=0)
    Path(".ai-link").mkdir(exist_ok=True)
    with Path(".ai-link/result.json").open("w") as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump(data, stream)
    result = "Claude smoke commit"
print(json.dumps(dict(type="result", is_error=False, result=result, permission_denials=denials)))
PYCLI
}

install_fixture_claude() {
  local target=$1
  in_container "$target" apt-get install -y --no-install-recommends bubblewrap socat ripgrep acl
  in_container "$target" install -m 0755 /dev/stdin /usr/local/bin/claude < "$scratch/fixture-claude"
}

fixture_claude() {
  install_fixture_claude "$node"
  in_container "$coordinator" /usr/local/bin/marshal node profile enable --reason clean-install-smoke
}

add_claude() {
  # First enrollment creates the executor, which has not signed in yet.
  if enroll_node "$node" --agent claude; then
    die "Claude enrollment published without an executor credential"
  fi
  in_container "$coordinator" sudo -n -H -u "$admin" -- /usr/local/bin/marshal node \
    claude-token "$node" --type api-key <<< 'synthetic-smoke-fixture'
  [[ $(in_container "$node" stat -c '%U:%G:%a' /etc/ai-link/claude-credentials) == root:ai-link-claude:640 ]]
  enroll_node "$node" --agent claude
}

share_claude() {
  install_fixture_claude "$node2"
  in_container "$node2" apt-get install -y --no-install-recommends fuse3 python3-fusepy
  in_container "$node2" useradd --create-home --shell /bin/bash smoke-human
  # HOME must expand on the node after changing UID.
  # shellcheck disable=SC2016
  in_container "$node2" runuser -u smoke-human -- sh -ec '
    cd "$HOME"
    umask 077
    mkdir .claude
    echo "personal memory fixture" >personal.md
    ln -s ../personal.md .claude/CLAUDE.md
    echo "personal history fixture" >.claude/history.jsonl
    echo "{\"env\":{\"PERSONAL_SETTING\":\"smoke-fixture\"}}" >.claude/settings.json
    mkdir .claude/plugins
    touch .claude/plugins/personal-fixture
    cat >.claude/.credentials.json
    /usr/local/bin/claude fixture-refresh
  ' <<'SESSION'
{"claudeAiOauth":{"accessToken":"fixture-","refreshToken":"fixture-refresh","expiresAt":4102444800000}}
SESSION
  enroll_node "$node2" --port "$node2_port" --login "$node2_admin" --agent claude --share-login smoke-human
  exercise_claude "$node2"
  local task
  task=$(json_field "$scratch/$node2-claude.submit.json" task_id)
  in_container "$node2" runuser -u ai-link-claude -- env HOME=/var/lib/ai-link-claude bash -seu -- "$task" <<'SH'
state="$HOME/.local/share/ai-link-claude"
attempt="$state/tasks/$1/attempt-1"
tree="$state/worktrees/${1#task-}/attempt-1"
python3 - "$attempt/agent-result.json" "$1" <<'PYPROOF'
import json, sys
result = json.load(open(sys.argv[1]))
assert result["task_id"] == sys.argv[2] and result["report"] == "Claude smoke commit"
PYPROOF
# A completed task can already have had its checkout cleaned up.
if [[ -d $tree ]]; then
  test ! -e "$tree/.ai-link/result.json"
  host_git=(env HOME="$HOME/.local/share/ai-link-claude" /usr/bin/python3 -I /usr/local/lib/ai-link/fleet_marshal/host_git.py "$tree")
  status=$("${host_git[@]}" status --porcelain)
  test -z "$status"
  foreign=$(find "$tree" ! -user ai-link-claude -print -quit)
  test -z "$foreign"
  # The private Git view permits no helper processes for auxiliary index checks.
  "${host_git[@]}" -c core.commitGraph=false -c core.multiPackIndex=false fsck --connectivity-only
fi
SH
  in_container "$node2" runuser -u smoke-human -- python3 -c '
import json, pathlib
config = pathlib.Path.home() / ".claude"
assert json.loads((config / ".credentials.json").read_text())["claudeAiOauth"]["accessToken"].startswith("fixture-rr")
assert (config / "CLAUDE.md").read_text().strip() == "personal memory fixture"
assert json.loads((config / "settings.json").read_text())["env"]["PERSONAL_SETTING"] == "smoke-fixture"
assert (config / "plugins/personal-fixture").is_file()
'
}

exercise_claude() {
  local target=${1:-$node}
  local task_run=$scratch/$target-claude
  marshal submit --mode implement --repo demo --source-host operator-src \
    --lane "$target-claude" --target-host "$target" --target-agent claude \
    --base-sha "$(<"$scratch/demo-base")" --scope README.md \
    --prompt "Append one line to README.md and commit it." --json > "$task_run.submit.json"
  check_status
  if [[ -n $node2 && $target == "$node2" ]]; then
    [[ $(json_field "$task_run.status.json" login_profile) == share-login ]]
    [[ $(json_field "$task_run.status.json" login_user) == smoke-human ]]
    [[ $(json_field "$task_run.status.json" login_uid) == "$(in_container "$node2" id -u smoke-human)" ]]
  fi
  approve_ask
  follow_ask
  marshal get "$(json_field "$task_run.submit.json" task_id)" --json > "$task_run.result.json"
  python3 -B - "$task_run.result.json" "$(<"$scratch/demo-base")" "$target-claude" <<'PYRESULT'
import json, re, sys
result = json.load(open(sys.argv[1]))
proof = result["provenance"]
assert result["exit_code"] == 0 and result["lane"] == sys.argv[3]
assert proof["base_sha"] == sys.argv[2] and proof["changed_paths"] == ["README.md"]
assert re.fullmatch("[a-f0-9]{40}", proof["result_sha"]) and proof["result_sha"] != sys.argv[2]
PYRESULT
}

codex_after_claude() { exercise_lane "$node" "$first_reply" after-claude; }

fixture_node() {
  prepare_node_fixture "$node" "$first_reply"
  if [[ -n $upgrade_from ]]; then
    in_container "$node" runuser -u ai-link-codex -- bash -seu <<'SH'
umask 077
mkdir -- "$HOME/.codex"
printf '{"fixture":"marshal-smoke"}\n' > "$HOME/.codex/auth.json"
SH
  fi
}
fixture_node2() { prepare_node_fixture "$node2" "$second_reply"; }

prepare_admin() {
  in_container "$coordinator" bash -seu -o pipefail -- "$admin" <<'SH'
admin=$1
useradd --create-home --user-group --shell /bin/bash "$admin"
runuser -u "$admin" -- install -d -m 0700 "/home/$admin/.ssh"
runuser -u "$admin" -- ssh-keygen -q -t ed25519 -N '' -f "/home/$admin/.ssh/id_ed25519"
printf '%s ALL=(root) NOPASSWD: /usr/local/lib/ai-link/marshal_node_add.py ""\n' "$admin" |
  install -m 0440 /dev/stdin /etc/sudoers.d/marshal-smoke-admin
visudo -cf /etc/sudoers.d/marshal-smoke-admin
SH
}

configure_admin_ssh() {
  local container=$1 login=$2 address=$3 admin_key host_key kind blob
  admin_key="$(in_container "$coordinator" cat "/home/$admin/.ssh/id_ed25519.pub")"
  in_container "$container" bash -seu -o pipefail -- "$login" "$admin_key" <<'SH'
admin=$1
useradd --create-home --user-group --shell /bin/bash "$admin"
runuser -u "$admin" -- install -d -m 0700 "/home/$admin/.ssh"
printf 'restrict %s\n' "$2" |
  # shellcheck disable=SC2016
  runuser -u "$admin" -- bash -c 'umask 077; cat > "$1"' smoke-key "/home/$admin/.ssh/authorized_keys"
# The bootstrap runs Python as root on this disposable container.
printf '%s ALL=(root) NOPASSWD: /bin/sh, /usr/bin/python3\n' "$admin" |
  install -m 0440 /dev/stdin /etc/sudoers.d/marshal-smoke-admin
visudo -cf /etc/sudoers.d/marshal-smoke-admin
SH
  # Read the public host key through the container console.
  host_key="$(in_container "$container" cat /etc/ssh/ssh_host_ed25519_key.pub)"
  read -r kind blob _ <<< "$host_key"
  [[ $kind == ssh-ed25519 && -n $blob ]] || die "Missing Ed25519 host key on $container"
  # The positional argument belongs to the administrator's shell.
  # shellcheck disable=SC2016
  printf '%s %s %s\n' "$address" "$kind" "$blob" |
    in_container "$coordinator" runuser -u "$admin" -- bash -c \
      'umask 077; cat >> "$1"' smoke-pin "/home/$admin/.ssh/known_hosts"
}

trust_node() { configure_admin_ssh "$node" "$admin" "$node"; }
trust_node2() { configure_admin_ssh "$node2" "$node2_admin" "[$node2]:$node2_port"; }

marshal_install() {
  in_container "$coordinator" "$release/ops/marshal/bin/marshal" install "$@" --yes
}

install_coordinator() {
  if [[ -n $upgrade_from ]]; then
    legacy_install "$coordinator" coordinator --node-host "$node" \
      --repo "demo=$fixture_remote@$(<"$scratch/demo-base")"
  else
    marshal_install coordinator --repo "demo=$fixture_remote@$(<"$scratch/demo-base")"
  fi
}

legacy_install() {
  local container=$1
  shift
  in_container "$container" "$legacy_release/ops/ai-link/bin/marshal" install "$@" --yes
}

transfer_legacy_file() {
  local sender=$1 source=$2 recipient=$3 destination=$4 local_file=$5 digest copied
  digest="$(in_container "$sender" sha256sum -- "$source")"
  digest=${digest%% *}
  [[ $digest =~ ^[a-f0-9]{64}$ ]] || die "Invalid SHA-256 from $sender"
  printf '%s\n' "$digest" > "$local_file.sha256"
  "$engine" cp "$sender:$source" "$local_file"
  "$engine" cp "$local_file" "$recipient:$destination"
  copied="$(in_container "$recipient" sha256sum -- "$destination")"
  [[ ${copied%% *} == "$digest" ]] || die "Legacy enrollment transfer SHA-256 mismatch"
}

transfer_enrollment() {
  transfer_legacy_file "$coordinator" "$install_state/node-enrollment.tar" \
    "$node" "$enrollment" "$scratch/enrollment"
}

install_legacy_node() {
  legacy_install "$node" node --enrollment "$enrollment" \
    --enrollment-sha256 "$(<"$scratch/enrollment.sha256")" \
    --repo "demo=$fixture_remote@$(<"$scratch/demo-base")"
}

transfer_receipt() {
  transfer_legacy_file "$node" "$install_state/node-receipt.json" \
    "$coordinator" "$receipt" "$scratch/receipt"
}

activate_legacy_node() {
  legacy_install "$coordinator" coordinator --node-receipt "$receipt" \
    --node-receipt-sha256 "$(<"$scratch/receipt.sha256")"
}

enroll_node() {
  local container=$1
  shift
  in_container "$coordinator" sudo -n -H -u "$admin" -- timeout 300 \
    /usr/local/bin/marshal node add "$container" --host "$container" "$@" "${stand[@]}" --yes
}

add_node() { enroll_node "$node" --github-fallback; }
add_node2() {
  # The documented way: the coordinator sends the project from the administrator's checkout.
  local checkout=/home/$admin/demo
  in_container "$coordinator" runuser -u "$admin" -- test -d "$checkout" ||
    in_container "$coordinator" runuser -u "$admin" -- git clone -q "$fixture_remote" "$checkout"
  enroll_node "$node2" --port "$node2_port" --login "$node2_admin" \
    --allow-source-history --source-checkout "$checkout"
}
install_owner() {
  if [[ -n $upgrade_from ]]; then
    legacy_install "$coordinator" owner
  else
    marshal_install owner
  fi
}

json_field() {
  python3 -B -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}

marshal() {
  # The positional arguments belong to the unprivileged shell in the container.
  # shellcheck disable=SC2016
  in_container "$coordinator" sudo -n -H -u marshal-operator -- timeout 90 bash -c \
    'cd -- "$1"; shift; exec "$@"' smoke-owner \
    "$operator_home/projects/demo" "$operator_home/.local/bin/marshal" "$@"
}

assert_lanes() {
  marshal lanes --json | tee "$scratch/lanes.json"
  python3 -B - "$scratch/lanes.json" "$@" <<'PY'
import json
import sys

with open(sys.argv[1]) as stream:
    lanes = {row["lane"] for row in json.load(stream)}
missing = {f"{node}-codex" for node in sys.argv[2:]} - lanes
if missing:
    sys.exit(f"Missing owner lanes: {', '.join(sorted(missing))}")
PY
}

check_lanes() { assert_lanes "$first_host"; }
check_both_lanes() { assert_lanes "$first_host" "$node2"; }

submit_ask() {
  local target=${1:-$first_host} reply=${2:-$first_reply}
  local prompt=${3:-"Reply in one line: $reply"}
  marshal submit --mode ask --repo demo --source-host operator-src \
    --lane "$target-codex" --target-host "$target" --target-agent codex \
    --base-sha "$(<"$scratch/demo-base")" --scope README.md \
    --prompt "$prompt" --json | tee "$task_run.submit.json"
  local task sha
  task="$(json_field "$task_run.submit.json" task_id)"
  sha="$(json_field "$task_run.submit.json" packet_sha256)"
  [[ $task =~ ^task-[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$ &&
     $sha =~ ^[a-f0-9]{64}$ ]] || die "Submit did not return a task ID and packet digest"
}

check_status() {
  local task state deadline=$((SECONDS + 120))
  task="$(json_field "$task_run.submit.json" task_id)"
  while (( SECONDS < deadline )); do
    marshal status "$task" --json > "$task_run.status.json"
    state="$(json_field "$task_run.status.json" status)"
    case $state in
      awaiting_approval)
        cat "$task_run.status.json"
        [[ $(json_field "$task_run.status.json" packet_sha256) == \
            "$(json_field "$task_run.submit.json" packet_sha256)" ]] ||
          die "Preflight changed the submitted packet digest"
        return 0 ;;
      prepared) sleep 2 ;;
      *) cat "$task_run.status.json"; die "Preflight reached $state" ;;
    esac
  done
  die "Timed out waiting for awaiting_approval (last status: ${state:-unknown})"
}

approve_ask() {
  marshal approve "$(json_field "$task_run.submit.json" task_id)" \
    --sha "$(json_field "$task_run.submit.json" packet_sha256)"
}

follow_ask() {
  marshal follow "$(json_field "$task_run.submit.json" task_id)" --timeout 60 --json
}

get_result() {
  local reply=${1:-$first_reply}
  marshal get "$(json_field "$task_run.submit.json" task_id)" --json | tee "$task_run.result.json"
  [[ $(json_field "$task_run.result.json" exit_code) == 0 &&
     $(json_field "$task_run.result.json" final) == "$reply" ]] ||
    die "The stored result did not contain the expected fake Codex response"
}

exercise_lane() {
  local target=$1 reply=$2 task_run=$scratch/$3
  submit_ask "$target" "$reply"
  check_status
  approve_ask
  follow_ask
  get_result "$reply"
}

exercise_node() { exercise_lane "$node" "$first_reply" after-add; }
exercise_node2() { exercise_lane "$node2" "$second_reply" second-node; }
exercise_legacy_before() { exercise_lane "$first_host" "$first_reply" legacy-before; }
exercise_legacy_upgraded() { exercise_lane "$first_host" "$first_reply" legacy-upgraded; }
exercise_legacy_rolled_back() { exercise_lane "$first_host" "$first_reply" legacy-rolled-back; }

maintain() {
  local container=$1 operation=$2 role=$3
  shift 3
  in_container "$container" "$release/ops/marshal/bin/marshal" "$operation" "$role" --yes "$@"
}

upgrade_coordinator() { maintain "$coordinator" upgrade coordinator; }
rollback_coordinator() {
  maintain "$coordinator" rollback coordinator --from "$legacy_release"
  in_container "$coordinator" systemctl start ai-link-runner.service
}

maintain_node() {
  local operation=$1 rc=0
  shift
  in_container "$coordinator" systemctl stop ai-link-runner.service
  maintain "$node" "$operation" node "$@" || rc=$?
  if [[ $operation == upgrade || $rc != 0 ]]; then
    in_container "$coordinator" systemctl start ai-link-runner.service
  fi
  return "$rc"
}

upgrade_node() { maintain_node upgrade --enrollment "$enrollment"; }
rollback_node() { maintain_node rollback; }

refuse_live_upgrade() (
  local task_run=$scratch/legacy-held task deadline=$((SECONDS + 120))
  local response=$scratch/upgrade-refusal
  submit_ask "$first_host" "$first_reply" "marshal-smoke-hold: Reply in one line: $first_reply"
  check_status
  approve_ask
  task="$(json_field "$task_run.submit.json" task_id)"
  trap 'in_container "$node" touch -- "$live_gate.release"' EXIT
  until in_container "$node" test -s "$live_gate"; do
    (( SECONDS < deadline )) || die "Task $task did not start fake Codex"
    sleep 1
  done
  if upgrade_coordinator > "$response" 2>&1; then
    die "Coordinator upgrade succeeded while $task was running"
  fi
  cat "$response"
  grep -Fq "$task" "$response" || die "The refusal did not name running task $task"
  in_container "$node" touch -- "$live_gate.release"
  follow_ask
  get_result
  assert_held_task_ran_once
)

assert_held_task_ran_once() {
  [[ $(in_container "$node" cat "$live_gate") == entered ]] ||
    die "The task held for the upgrade refusal ran more than once"
}

# The logs hold digests of these test files. Credentials never leave the
# containers. Also compare the effective legacy route in both config formats.
snapshot_legacy() {
  local label=$1 format=$2
  in_container "$coordinator" python3 -B - "$format" "$node" > "$scratch/$label.coordinator" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import sys

format_name, node_host = sys.argv[1:]
etc = Path("/etc/ai-link")
catalog = etc / "linux-nodes.json"
if format_name == "catalog":
    document = json.loads(catalog.read_bytes())
    assert document["schema_version"] == 2, "expected catalog schema 2"
    node = document["nodes"]["linux-node"]
    assert node["platform"] == "linux"
    route = {"host": node["host"], **node["routes"]["codex"]}
else:
    assert not catalog.exists(), "expected the legacy transport pair"
    policy = json.loads((etc / "transports/ai-link-linux-node-transport.json").read_bytes())
    assert policy["default_endpoint"] == "linux-node-ssh"
    assert policy["gates"]["linux-node-ssh"] == "ai-link-linux-node-ssh"
    route = json.loads((etc / "transports/ai-link-linux-node-ssh.json").read_bytes())

assert (route["host"], route["port"], route["user"]) == (node_host, 22, "ai-link-codex")
# The legacy pair and the catalog spell a route differently; compare its meaning.
route = {key: route[key] for key in ("host", "port", "user", "identity", "known_hosts")}
inventory = json.loads((etc / "inventory.json").read_bytes())
if inventory["schema_version"] == 1:
    # Version 1 keys executors by node ID; the record has no node_id field.
    (node_id, entry), = ((key, value) for key, value in inventory["nodes"].items()
                         if value["lane"] == "linux-node-codex")
    host = entry["host"]
else:
    entry = inventory["nodes"]["linux-node"]["agents"]["codex"]
    node_id, host = entry["node_id"], "linux-node"
primary = entry["routes"][entry["default_route"]]
identity = {"node_id": node_id, "instance_id": entry["instance_id"], "host": host,
            "default_route": entry["default_route"], "endpoint": primary["endpoint"]}
assert identity["host"] == "linux-node" and node_id and entry["instance_id"]
assert primary["endpoint"] == "linux-node-ssh"
registry = json.loads((etc / "registry.json").read_bytes())
locations = registry["repositories"]["demo"]["hosts"]
operator = Path("/home/marshal-operator")
gateway = Path("/var/lib/ai-link-owner")
paths = [
    Path(route["identity"]), Path(route["known_hosts"]),
    etc / "remote-signing-keys/linux-node.ed25519",
    etc / "remote-authority-public/linux-node.allowed_signers",
    operator / ".ssh/ai-link-owner", operator / ".ssh/known_hosts_ai_link_owner",
    operator / ".config/ai-link/owner-ingress.key", gateway / "ingress.key",
    gateway / ".ssh/authorized_keys",
]
print(json.dumps({
    "route": route,
    "identity": identity,
    "project_locations": {name: locations[name] for name in ("linux-node", "operator-src")},
    "trust": {str(path): sha256(path.read_bytes()).hexdigest() for path in paths},
}, sort_keys=True))
PY
  in_container "$node" bash -seu -o pipefail > "$scratch/$label.node" <<'SH'
home=/var/lib/ai-link-codex
sha256sum -- "$home/.codex/auth.json" "$home/.ssh/authorized_keys" \
  /usr/local/libexec/ai-link/linux-node.allowed_signers
stat -c '%u:%g:%a' "$home/.codex/auth.json"
runuser -u ai-link-codex -- git -C "$home/projects/demo" rev-parse HEAD
runuser -u ai-link-codex -- git -C "$home/projects/demo" config --get remote.origin.url
runuser -u ai-link-codex -- /usr/local/bin/codex login status
python3 -B -c 'import json; print(json.load(open("/etc/ai-link/linux-node-endpoint.json"))["endpoint"])'
SH
  in_container "$coordinator" runuser -u marshal-operator -- git \
    -C "$operator_home/projects/demo" rev-parse HEAD >> "$scratch/$label.coordinator"
}

record_legacy_state() {
  snapshot_legacy installed legacy
  capture_installation_config legacy
}

capture_installation_config() {
  in_container "$coordinator" python3 -B - > "$scratch/$1-inventory" <<'PY'
import json
from pathlib import Path

etc = Path("/etc/ai-link")
inventory = json.loads((etc / "inventory.json").read_bytes())
registry = json.loads((etc / "registry.json").read_bytes())
registry.setdefault("agents", {})
print(json.dumps({"inventory": inventory, "registry": registry}, sort_keys=True))
PY
}

compare_legacy() {
  local label=$1 format=$2
  snapshot_legacy "$label" "$format"
  for role in coordinator node; do
    cmp -s "$scratch/installed.$role" "$scratch/$label.$role" ||
      die "Legacy $role route, identity, trust or project state changed ($label)"
  done
}

verify_saved_result() {
  local task_run=$scratch/$1 task
  task="$(json_field "$task_run.submit.json" task_id)"
  marshal get "$task" --json > "$task_run.readback.json"
  python3 -B - "$task_run.result.json" "$task_run.readback.json" "$task" <<'PY'
import json
import sys

with open(sys.argv[1]) as stream:
    before = json.load(stream)
with open(sys.argv[2]) as stream:
    after = json.load(stream)
for field in ("result_id", "exit_code", "stdout", "stderr", "final"):
    if before[field] != after[field]:
        sys.exit(f"Stored result {sys.argv[3]} changed its {field}")
PY
}

check_upgraded_state() {
  check_lanes
  compare_legacy upgraded catalog
  capture_installation_config upgraded
  cmp -s "$scratch/legacy-inventory" "$scratch/upgraded-inventory" ||
    die "Upgrading changed the installed inventory or registry"
  verify_saved_result legacy-before
  verify_saved_result legacy-held
  assert_held_task_ran_once
}

check_upgrade_nodes() {
  check_both_lanes
  capture_nodes "$scratch/upgraded-nodes.json" "$first_host" "$node2"
  compare_legacy with-node2 catalog
}

check_rolled_back_state() {
  check_lanes
  python3 -B - "$scratch/lanes.json" "$node2-codex" <<'PY'
import json
import sys

with open(sys.argv[1]) as stream:
    if any(row["lane"] == sys.argv[2] for row in json.load(stream)):
        sys.exit("The rolled-back coordinator still serves the added node")
PY
  compare_legacy rolled-back legacy
  capture_installation_config rolled-back
  cmp -s "$scratch/legacy-inventory" "$scratch/rolled-back-inventory" ||
    die "Rollback did not restore the original inventory and registry"
  verify_saved_result legacy-before
  verify_saved_result legacy-held
  verify_saved_result legacy-upgraded
  verify_saved_result second-node
  assert_held_task_ran_once
}

capture_nodes() {
  local snapshot=$1
  shift
  marshal node list --json | tee "$scratch/nodes.json"
  python3 -B - "$scratch/nodes.json" "$@" > "$snapshot" <<'PY'
import json
import sys

with open(sys.argv[1]) as stream:
    listing = json.load(stream)
generation = listing["inventory_generation"]
if not isinstance(generation, str) or not generation:
    sys.exit("Missing inventory generation")
expected = {(node, f"{node}-codex") for node in sys.argv[2:]}
rows = listing["nodes"]
if len(rows) != len(expected) or {(row["host"], row["lane"]) for row in rows} != expected:
    sys.exit("Node list does not match the expected hosts and lanes")
for field in ("node_id", "instance_id"):
    ids = [row[field] for row in rows]
    if not all(isinstance(value, str) and value for value in ids) or len(set(ids)) != len(rows):
        sys.exit(f"Node list has missing or duplicate {field} values")
identities = {row["host"]: [row["node_id"], row["instance_id"]] for row in rows}
print(json.dumps({"generation": generation, "identities": identities}, sort_keys=True))
PY
}

snapshot_nodes() { capture_nodes "$scratch/before-repeat.json" "$node"; }

repeat_add_node() {
  add_node | tee "$scratch/repeat-add.log"
  grep -Fxq "$node is already connected." "$scratch/repeat-add.log" ||
    die "Repeated node add did not report already connected"
  capture_nodes "$scratch/after-repeat.json" "$node"
  cmp -s "$scratch/before-repeat.json" "$scratch/after-repeat.json" ||
    die "Repeated node add changed the inventory generation or node IDs"
}

list_both_nodes() { capture_nodes "$scratch/both-nodes.json" "$node" "$node2"; }

# Invoke each step in a fresh Bash so the conditional cannot suppress errexit
# inside step functions. The engine inherits the host's connection settings.
step_script="$(printf 'set -euo pipefail\numask 077\n'
  declare -p coordinator node node2 engine source_root scratch release legacy_release install_state \
    fixture fixture_remote admin node2_admin node2_port operator_home live_gate first_reply second_reply \
    container_path task_run upgrade_from first_host enrollment receipt claude_smoke stand
  declare -f
  # shellcheck disable=SC2016
  printf '\n%s\n' '"$1"')"

run_step() {
  local step=$1 rc detail
  local logfile=$log_dir/$step.log
  if env -u BASH_ENV bash -c "$step_script" smoke-step "$step" </dev/null > "$logfile" 2>&1; then
    printf -v "outcome_$step" '%s' OK
    printf -v "reason_$step" '%s' "see $logfile"
  else
    rc=$?
    detail="$(tail -n 1 "$logfile")"
    printf -v "outcome_$step" '%s' FAIL
    printf -v "reason_$step" '%s' "exit $rc${detail:+ (${detail:0:200})}; see $logfile"
  fi
}

for entry in "${steps[@]}"; do
  IFS='|' read -r step dependencies _ <<< "$entry"
  read -r -a needs <<< "$dependencies"
  outcome=outcome_$step
  printf -v "$outcome" '%s' ""
  for dependency in ${needs[@]+"${needs[@]}"}; do
    prerequisite=outcome_$dependency
    if [[ ${!prerequisite} != OK ]]; then
      printf -v "$outcome" '%s' SKIP
      printf -v "reason_$step" '%s' "requires $dependency (${!prerequisite})"
      reason=reason_$step
      printf '%s\n' "${!reason}" > "$log_dir/$step.log"
      break
    fi
  done
  if [[ -z ${!outcome:-} ]]; then
    run_step "$step"
  fi
done

printf 'STEP | OK/FAIL | reason\n'
ok=1
for entry in "${steps[@]}"; do
  step=${entry%%|*}
  outcome=outcome_$step
  reason=reason_$step
  printf '%s | %s | %s\n' "$step" "${!outcome}" "${!reason}"
  if [[ ${!outcome} != OK ]]; then ok=0; fi
done
(( ok ))
