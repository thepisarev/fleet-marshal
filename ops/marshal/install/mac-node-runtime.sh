# shellcheck shell=bash
# Shared entry point for the explicit relay-free mode. The original wrapper
# arguments still select the private/relay-capable installation.
mac_node_mode() {
  local operation="$1" helper="$2" python="" candidate
  shift 2
  local -a args=()
  local no_relay=0
  while (( $# )); do
    case "$1" in
      --no-relay) no_relay=1; shift ;;
      --python) python="${2:?missing Python executable}"; shift 2 ;;
      *) args+=("$1"); shift ;;
    esac
  done
  (( no_relay )) || return 0
  if [[ "$(uname -s)" != Darwin || "$EUID" != 0 ]]; then
    echo "macOS relay-free installer requires root on macOS" >&2
    exit 77
  fi
  if [[ -n "$python" ]]; then
    [[ "$python" == /* ]] || { echo "--python requires an absolute path" >&2; exit 64; }
  else
    for candidate in /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 || true)" /usr/bin/python3; do
      if [[ -x "$candidate" ]] && "$candidate" -IB -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
        python="$candidate"
        break
      fi
    done
  fi
  if [[ -z "$python" ]] || ! "$python" -IB -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
    echo "named Mac installer requires Python 3.11 or later; pass --python /absolute/path" >&2
    exit 78
  fi
  if (( ${#args[@]} )); then
    exec "$python" -IB "$helper" "$operation" "${args[@]}"
  fi
  exec "$python" -IB "$helper" "$operation"
}
