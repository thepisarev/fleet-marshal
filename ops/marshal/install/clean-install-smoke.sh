#!/usr/bin/env bash
# Fleet Marshal Quick start in disposable Ubuntu systemd containers.
set -euo pipefail
set +x
export LC_ALL=C

usage() {
  cat <<'HELP'
Usage: clean-install-smoke.sh --coordinator CTR --node CTR [--node2 CTR]
       [--engine docker|podman] [--log-dir DIR] [--dry-run] PUBLIC_TREE

Run on the host with fresh Ubuntu 24.04 systemd containers on a shared network.
Pass each node container's resolvable name as --node or --node2. Each name
also names its Marshal node and must start with a lowercase letter and use
at most 57 lowercase letters, digits or hyphens. Nodes must run x86_64.
With --node2, the second node uses SSH port 2222 and a separate admin login.
PUBLIC_TREE is the root of the public release Git checkout.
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
node2_port=2222
node2_admin=marshal-smoke-vps-admin
while (( $# )); do
  case $1 in
    --help|-h) usage; exit 0 ;;
    --dry-run) dry_run=1; shift ;;
    --coordinator|--node|--node2|--engine|--log-dir)
      [[ $# -ge 2 && -n $2 && $2 != -* ]] || die "$1 requires a value"
      case $1 in
        --coordinator) coordinator=$2 ;;
        --node) node=$2 ;;
        --node2) node2=$2 ;;
        --engine) engine=$2 ;;
        --log-dir) log_dir=$2 ;;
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
  "add_node|install_coordinator fixture_node trust_node|marshal node add $node --host $node --yes"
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
if [[ -n $node2 ]]; then
  steps+=(
    "prepare_node2||Install dependencies and start ssh.service on port $node2_port on the second node"
    'fixture_node2|prepare_node2 fixture_coordinator|Create the identical demo checkout source and distinct fake Codex on the second node'
    "trust_node2|prepare_admin prepare_node2|Authorize $node2_admin and pin [$node2]:$node2_port"
    "add_node2|repeat_add_node fixture_node2 trust_node2|marshal node add $node2 --host $node2 --port $node2_port --login $node2_admin --yes"
    'check_both_lanes|add_node2|marshal lanes --json includes both node lanes'
    "exercise_node|check_both_lanes|marshal submit/status/approve/follow/get on $node-codex"
    "exercise_node2|check_both_lanes|marshal submit/status/approve/follow/get on $node2-codex"
    'list_both_nodes|exercise_node exercise_node2|marshal node list --json shows both named nodes'
  )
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
install_state=/var/lib/marshal-install
fixture=/opt/marshal-smoke-demo
fixture_remote=https://github.com/example/demo.git
admin=marshal-smoke-admin
operator_home=/home/marshal-operator
first_reply="Linux Codex on the first node is connected."
second_reply="Linux Codex on the second node is connected."
container_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
task_run=$scratch/first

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
for path in "${@:1:3}" /etc/ai-link/config.json /etc/marshal /usr/local/bin/codex; do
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

stage_release() (
  umask 022
  local worker worker_name='' unsafe
  local staged=$scratch/release
  local trees=(ops/marshal) patterns=('/ops/marshal/')
  local git_cmd=(env -i "PATH=$PATH" "HOME=$scratch" LC_ALL=C
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1
    GIT_ALLOW_PROTOCOL=file git)
  for worker in "$source_root"/ops/*; do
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
  if [[ -e $source_root/.git ]]; then
    local from=("${git_cmd[@]}" -c "safe.directory=$source_root" -C "$source_root")
    local into=("${git_cmd[@]}" -C "$staged")
    local top objects commit
    top="$("${from[@]}" rev-parse --show-toplevel)"
    [[ $top == "$source_root" ]] || die "PUBLIC_TREE must point to the checkout root"
    objects="$("${from[@]}" rev-parse --path-format=absolute --git-path objects)"
    commit="$("${from[@]}" rev-parse HEAD)"
    "${into[@]}" init -q --template=
    printf '%s\n' "$objects" > "$staged/.git/objects/info/alternates"
    "${into[@]}" sparse-checkout set --no-cone \
      "${patterns[@]}" '!**/private/' \
      '!/ops/marshal/registry.json' '!/ops/marshal/export-ailink*' '!/ops/marshal/export-marshal*' \
      '!/ops/marshal/SPEC-MARSHAL-RENAME-STAGE2.md' '!/ops/marshal/SPEC-MARSHAL-SURFACES.md' \
      '!/ops/marshal/runbooks/' '!/ops/marshal/reviews/' '!/ops/marshal/E2E-CHECKLIST.md' \
      '!/ops/marshal/media/'
    "${into[@]}" checkout --detach "$commit"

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
    printf '%s\n' "$commit" > "$scratch/release-commit"
  else
    # An unpacked export has no Git lineage. Preserve that for the check below.
    tar -C "$source_root" --exclude=private --exclude=.git --exclude=__pycache__ \
      --exclude=registry.json -cf - "${trees[@]}" |
      tar -C "$staged" --no-same-owner --no-same-permissions -xf -
  fi
  unsafe="$(find "$staged/ops" \( ! -type d ! -type f -o -type f -links +1 \) -print)"
  [[ -z $unsafe ]] || die "Release inputs must contain single-link regular files and directories"
)

copy_coordinator() {
  [[ -f $scratch/release-commit ]] ||
    die "Unpacked public export has no Git commit. Use the public release Git checkout"
  "$engine" cp "$scratch/release" "$coordinator:$release"
  in_container "$coordinator" bash -seu -o pipefail -- "$release" "$(<"$scratch/release-commit")" <<'SH'
commit="$(git -C "$1" rev-parse HEAD)"
status="$(git -C "$1" status --porcelain)"
[[ $commit == "$2" && -z $status ]] || {
  echo "Release must be at the exact clean commit" >&2
  exit 1
}
SH
}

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
    if not sys.stdin.buffer.read():
        sys.exit("fake codex: expected a prompt on stdin")
    # Allow the endpoint to prove the provider's process group before it exits.
    time.sleep(5)
    Path(args[args.index("--output-last-message") + 1]).write_text(REPLY + "\n")
else:
    sys.exit("fake codex: expected --version, login status or exec with --output-last-message")
PY
  } | in_container "$container" install -m 0755 /dev/stdin /usr/local/bin/codex
}

fixture_node() { prepare_node_fixture "$node" "$first_reply"; }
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
printf '%s ALL=(root) NOPASSWD: /usr/bin/python3\n' "$admin" |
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
  marshal_install coordinator --repo "demo=$fixture_remote@$(<"$scratch/demo-base")"
}

enroll_node() {
  local container=$1
  shift
  in_container "$coordinator" sudo -n -H -u "$admin" -- timeout 300 \
    /usr/local/bin/marshal node add "$container" --host "$container" "$@" --yes
}

add_node() { enroll_node "$node"; }
add_node2() { enroll_node "$node2" --port "$node2_port" --login "$node2_admin"; }
install_owner() { marshal_install owner; }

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

check_lanes() { assert_lanes "$node"; }
check_both_lanes() { assert_lanes "$node" "$node2"; }

submit_ask() {
  local target=${1:-$node} reply=${2:-$first_reply}
  marshal submit --mode ask --repo demo --source-host operator-src \
    --lane "$target-codex" --target-host "$target" --target-agent codex \
    --base-sha "$(<"$scratch/demo-base")" --scope README.md \
    --prompt "Reply in one line: $reply" --json | tee "$task_run.submit.json"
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
  enroll_node "$node" | tee "$scratch/repeat-add.log"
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
  declare -p coordinator node node2 engine source_root scratch release install_state \
    fixture fixture_remote admin node2_admin node2_port operator_home first_reply second_reply \
    container_path task_run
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
