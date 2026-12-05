#!/usr/bin/env bash
# Fleet Marshal Quick start in two disposable Ubuntu 24.04 systemd containers.
set -euo pipefail
set +x
export LC_ALL=C

usage() {
  cat <<'HELP'
Usage: clean-install-smoke.sh --coordinator CTR --node CTR
       [--engine docker|podman] [--log-dir DIR] [--dry-run] PUBLIC_TREE

Run on the host with two fresh Ubuntu 24.04 systemd containers in a shared
network. Use the node container's resolvable name as --node. The Linux node
container must run x86_64. PUBLIC_TREE is the root of the public release checkout.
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
engine=docker
dry_run=0
while (( $# )); do
  case $1 in
    --help|-h) usage; exit 0 ;;
    --dry-run) dry_run=1; shift ;;
    --coordinator|--node|--engine|--log-dir)
      [[ $# -ge 2 && -n $2 && $2 != -* ]] || die "$1 requires a value"
      case $1 in
        --coordinator) coordinator=$2 ;;
        --node) node=$2 ;;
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
[[ $node =~ ^[[:alnum:]][[:alnum:]_.-]*$ ]] || die "Specify a container name with --node"
[[ $coordinator != "$node" ]] || die "Use separate containers for coordinator and node"
[[ $engine == docker || $engine == podman ]] || die "--engine must be docker or podman"

# Each row names a step, its prerequisites, and its dry-run description.
steps=(
  'prepare_coordinator||Install dependencies and start ssh.service on the coordinator'
  'prepare_node||Install dependencies and start ssh.service on the node'
  'stage_release||Prepare the public release checkout on the host'
  'copy_coordinator|prepare_coordinator stage_release|Copy the release to the coordinator and verify its commit'
  'copy_node|prepare_node stage_release|Copy the release to the node and verify its commit'
  'fixture_coordinator|prepare_coordinator|Create the coordinator demo checkout source'
  'fixture_node|prepare_node fixture_coordinator|Create the identical node demo checkout source and fake Codex'
  'install_coordinator|copy_coordinator fixture_coordinator|marshal install coordinator'
  'transfer_enrollment|install_coordinator copy_node|Copy and verify the coordinator enrollment digest on the node'
  'install_node|transfer_enrollment fixture_node|marshal install node'
  'transfer_receipt|install_node|Copy the node receipt and its digest to the coordinator'
  'activate_node|transfer_receipt|marshal install coordinator --node-receipt'
  'install_owner|activate_node|marshal install owner'
  'submit_ask|install_owner|marshal doctor, lanes and submit'
  'check_status|submit_ask|marshal status'
  'approve_ask|check_status|marshal approve'
  'follow_ask|approve_ask|marshal follow'
  'get_result|follow_ask|marshal get'
)

if (( dry_run )); then
  printf 'Engine %s | coordinator %s | node %s\n' "$engine" "$coordinator" "$node"
  for entry in "${steps[@]}"; do
    IFS='|' read -r step _ description <<< "$entry"
    printf '%s | %s\n' "$step" "$description"
  done
  exit 0
fi

command -v "$engine" >/dev/null || die "Install or select a supported container engine: $engine"
source_root="$(cd -- "$source_root" && pwd -P)"
[[ $source_root/ != */ops/*/private/* && ! -L $source_root/ops &&
   ! -L $source_root/ops/ai-link && -d $source_root/ops/ai-link ]] ||
  die "PUBLIC_TREE must contain public ops/ai-link sources"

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
enrollment=/var/tmp/marshal-smoke-enrollment.tar
receipt=/var/tmp/marshal-smoke-receipt.json
fixture=/opt/marshal-smoke-demo
fixture_remote=https://github.com/example/demo.git
operator_home=/home/marshal-operator
fixture_result="Linux Codex is connected."
container_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

in_container() {
  local container=$1
  shift
  "$engine" exec --user 0 -i "$container" env -i "PATH=$container_path" HOME=/root \
    LC_ALL=C PYTHONDONTWRITEBYTECODE=1 GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=file "$@"
}

prepare_machine() {
  in_container "$1" bash -seu -o pipefail -- "$release" "$install_state" "$fixture" \
    "$enrollment" "$receipt" "$2" <<'SH'
role=$6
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
for path in "${@:1:5}" /etc/ai-link/config.json /etc/marshal /usr/local/bin/codex; do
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
systemctl enable --now ssh.service
systemctl is-active ssh.service
SH
}

prepare_coordinator() { prepare_machine "$coordinator" coordinator; }
prepare_node() { prepare_machine "$node" node; }

stage_release() (
  umask 022
  local worker worker_name='' unsafe
  local staged=$scratch/release
  local trees=(ops/ai-link) patterns=('/ops/ai-link/')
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
      '!/ops/ai-link/registry.json' '!/ops/ai-link/export-ailink*' \
      '!/ops/ai-link/runbooks/' '!/ops/ai-link/reviews/' '!/ops/ai-link/E2E-CHECKLIST.md'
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

copy_release() {
  local container=$1
  "$engine" cp "$scratch/release" "$container:$release"
  [[ -f $scratch/release-commit ]] ||
    die "Unpacked public export has no Git commit. Use the public release Git checkout"
  in_container "$container" bash -seu -o pipefail -- "$release" "$(<"$scratch/release-commit")" <<'SH'
commit="$(git -C "$1" rev-parse HEAD)"
status="$(git -C "$1" status --porcelain)"
[[ $commit == "$2" && -z $status ]] || {
  echo "Release must be at the exact clean commit" >&2
  exit 1
}
SH
}

copy_coordinator() { copy_release "$coordinator"; }
copy_node() { copy_release "$node"; }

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

fixture_node() {
  local base
  base="$(prepare_demo_repo "$node")"
  [[ $base == "$(<"$scratch/demo-base")" ]] || die "Demo fixture commits differ between containers"
  in_container "$node" install -m 0755 /dev/stdin /usr/local/bin/codex <<'PY'
#!/usr/bin/python3
from pathlib import Path
import sys
import time

args = sys.argv[1:]
if args == ["--version"]:
    print("codex-cli 0.149.0")
elif args and args[0] == "exec" and "--output-last-message" in args:
    if not sys.stdin.buffer.read():
        sys.exit("fake codex: expected a prompt on stdin")
    # Allow the endpoint to prove the provider's process group before it exits.
    time.sleep(5)
    Path(args[args.index("--output-last-message") + 1]).write_text("Linux Codex is connected.\n")
else:
    sys.exit("fake codex: expected --version or exec with --output-last-message")
PY
}

marshal_install() {
  local container=$1
  shift
  in_container "$container" "$release/ops/ai-link/bin/marshal" install "$@" --yes
}

install_coordinator() {
  marshal_install "$coordinator" coordinator --node-host "$node" \
    --repo "demo=$fixture_remote@$(<"$scratch/demo-base")"
}

transfer() {
  local sender=$1 source=$2 recipient=$3 destination=$4 local_file=$5 digest
  digest="$(in_container "$sender" sha256sum -- "$source")"
  digest=${digest%% *}
  [[ $digest =~ ^[a-f0-9]{64}$ ]] || die "Invalid SHA-256 from $sender"
  printf '%s\n' "$digest" > "$local_file.sha256"
  "$engine" cp "$sender:$source" "$local_file"
  "$engine" cp "$local_file" "$recipient:$destination"
}

transfer_enrollment() {
  transfer "$coordinator" "$install_state/node-enrollment.tar" "$node" "$enrollment" "$scratch/enrollment"
}

install_node() {
  marshal_install "$node" node --enrollment "$enrollment" \
    --enrollment-sha256 "$(<"$scratch/enrollment.sha256")" \
    --repo "demo=$fixture_remote@$(<"$scratch/demo-base")"
}

transfer_receipt() {
  transfer "$node" "$install_state/node-receipt.json" "$coordinator" "$receipt" "$scratch/receipt"
}

activate_node() {
  marshal_install "$coordinator" coordinator --node-receipt "$receipt" \
    --node-receipt-sha256 "$(<"$scratch/receipt.sha256")"
}

install_owner() {
  marshal_install "$coordinator" owner --repo "demo=$fixture_remote@$(<"$scratch/demo-base")"
}

json_field() {
  python3 -B -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}

marshal() {
  # The positional arguments belong to the unprivileged shell in the container.
  # shellcheck disable=SC2016
  in_container "$coordinator" sudo -H -u marshal-operator -- timeout 90 bash -c \
    'cd -- "$1"; shift; exec "$@"' smoke-owner \
    "$operator_home/projects/demo" "$operator_home/.local/bin/marshal" "$@"
}

submit_ask() {
  marshal doctor
  marshal lanes
  marshal submit --mode ask --repo demo --source-host operator-src \
    --lane linux-node-codex --target-host linux-node --target-agent codex \
    --base-sha "$(<"$scratch/demo-base")" --scope README.md \
    --prompt "Reply in one line: $fixture_result" --json | tee "$scratch/submit.json"
  local task sha
  task="$(json_field "$scratch/submit.json" task_id)"
  sha="$(json_field "$scratch/submit.json" packet_sha256)"
  [[ $task =~ ^task-[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$ &&
     $sha =~ ^[a-f0-9]{64}$ ]] || die "Submit did not return a task ID and packet digest"
}

check_status() {
  local task state deadline=$((SECONDS + 120))
  task="$(json_field "$scratch/submit.json" task_id)"
  while (( SECONDS < deadline )); do
    marshal status "$task" --json > "$scratch/status.json"
    state="$(json_field "$scratch/status.json" status)"
    case $state in
      awaiting_approval)
        cat "$scratch/status.json"
        [[ $(json_field "$scratch/status.json" packet_sha256) == \
            "$(json_field "$scratch/submit.json" packet_sha256)" ]] ||
          die "Preflight changed the submitted packet digest"
        return 0 ;;
      prepared) sleep 2 ;;
      *) cat "$scratch/status.json"; die "Preflight reached $state" ;;
    esac
  done
  die "Timed out waiting for awaiting_approval (last status: ${state:-unknown})"
}

approve_ask() {
  marshal approve "$(json_field "$scratch/submit.json" task_id)" \
    --sha "$(json_field "$scratch/submit.json" packet_sha256)"
}

follow_ask() {
  marshal follow "$(json_field "$scratch/submit.json" task_id)" --timeout 60 --json
}

get_result() {
  marshal get "$(json_field "$scratch/submit.json" task_id)" --json | tee "$scratch/result.json"
  [[ $(json_field "$scratch/result.json" exit_code) == 0 &&
     $(json_field "$scratch/result.json" final) == "$fixture_result" ]] ||
    die "The stored result did not contain the expected fake Codex response"
}

# Invoke each step in a fresh Bash so the conditional cannot suppress errexit
# inside step functions. The engine inherits the host's connection settings.
step_script="$(printf 'set -euo pipefail\numask 077\n'
  declare -p coordinator node engine source_root scratch release install_state enrollment receipt \
    fixture fixture_remote operator_home fixture_result container_path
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
for entry in "${steps[@]}"; do
  step=${entry%%|*}
  outcome=outcome_$step
  reason=reason_$step
  printf '%s | %s | %s\n' "$step" "${!outcome}" "${!reason}"
done
outcome=outcome_get_result
[[ ${!outcome} == OK ]]
