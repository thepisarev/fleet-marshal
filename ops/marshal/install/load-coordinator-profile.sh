# Shared by the coordinator installer and uninstaller, after fake-root gates.
load_coordinator_profile() {
  profile_file=$1
  profile_args=()
  if (( $2 )); then
    profile_args+=(--test-mode)
    if [[ -z "$profile_file" && -f "$here/private/coordinator.json" ]]; then
      profile_file="$(cd -P "$here/private" && pwd)/coordinator.json"
    fi
  else
    if [[ -z "$profile_file" && ( -e /etc/ai-link/coordinator-install.json || -L /etc/ai-link/coordinator-install.json ) ]]; then
      profile_file=/etc/ai-link/coordinator-install.json
    fi
    [[ -n "$profile_file" ]] || profile_file=/etc/marshal/coordinator-install.json
  fi
  [[ -z "$profile_file" ]] || profile_args+=(--profile "$profile_file")
  local assignments
  assignments="$(python3 -B "$here/coordinator_profile.py" "${profile_args[@]}" --shell)"
  eval "$assignments"
  private_units=()
  private_purge_files=()
  private_remove_files=()
  private_agent_bin=
  private_sidecar_config=
  if (( $2 == 0 )) && [[ "${3:-}" == install ]]; then
    python3 -B - "$here" "$registry_source" <<'PYTHON'
import sys
sys.path.insert(0, sys.argv[1])
from install_profile import read_protected

try:
    read_protected(sys.argv[2])
except (OSError, ValueError) as error:
    raise SystemExit(f"Coordinator registry source unavailable or unsafe: {error}")
PYTHON
  fi
  if [[ -n "$private_module" ]]; then
    if (( $2 )); then
      [[ -f "$private_module" && ! -L "$private_module" ]] || return 65
    else
      python3 -B - "$here" "$private_module" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from install_profile import read_protected

extension = Path(sys.argv[2])
for source in (
    extension, extension.with_name("coordinator.sudoers"),
    extension.with_name("coordinator-extension.manifest.tsv"),
    extension.with_name("coordinator-extension.endpoints.tsv"),
):
    try:
        read_protected(source)
    except (OSError, ValueError) as error:
        raise SystemExit(f"Requested private coordinator extension unavailable: {source}: {error}")
PY
    fi
    source "$private_module"
  fi
}

profile_render() {
  if [[ "$1" == --runtime ]]; then
    python3 -B "$here/coordinator_profile.py" "${profile_args[@]}" --runtime
  else
    python3 -B "$here/coordinator_profile.py" "${profile_args[@]}" --render "$1"
  fi
}


activate_profile_file() {
  local template=$1 payload
  shift
  payload="$(profile_render "$template")" || return
  activate_file <(printf '%s\n' "$payload") "$@"
}
