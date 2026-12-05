# Shared integration for the launcher and session runner.
host_client_variable=AI_LINK_CLIENT_SESSION
host_usage="  kzc accept-workspace-trust <id> --expected-title T --expected-cwd P"
host_session_args=(--permission-mode auto)

host_profile=${KZC_SESSION_PROFILE:-"$(dirname "${BASH_SOURCE[0]}")/claude-session-profile.sh"}
if [[ -f "$host_profile" ]]; then
    source "$host_profile"
fi

host_command() {
    case "$1" in
        accept-workspace-trust)
            shift
            cmd_accept_workspace_trust "$@"
            return
            ;;
        recap)
            if [[ -n "${host_recap:-}" ]]; then
                shift
                "$host_recap" "$@"
                return
            fi
            ;;
    esac
    echo "Unknown command: $1" >&2
    usage >&2
    return 2
}

cmd_accept_workspace_trust() (
    local id="" expected_title="" expected_cwd="" meta title workdir socket pane deadline confirmed=0
    while (( $# )); do
        case "$1" in
            --expected-title)
                expected_title=${2:-}
                shift 2
                ;;
            --expected-cwd)
                expected_cwd=${2:-}
                shift 2
                ;;
            --*)
                echo "Unknown option: $1" >&2
                return 2
                ;;
            *)
                [[ -z "$id" ]] || { echo "Usage: kzc accept-workspace-trust <id> --expected-title T --expected-cwd P" >&2; return 2; }
                id=$1
                shift
                ;;
        esac
    done
    [[ -n "$id" && -n "$expected_title" && -n "$expected_cwd" ]] || {
        echo "Usage: kzc accept-workspace-trust <id> --expected-title T --expected-cwd P" >&2
        return 2
    }
    [[ "$expected_title" =~ ^ai-link-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}-[0-9a-f]{16}$ ]] || {
        echo "Refusing workspace trust: title is not an AI-Link session title" >&2
        return 65
    }
    id=$(resolve_id "$id")
    require_live_tmux "$id"
    meta="$state_dir/$id.json"
    [[ -f "$meta" ]] || { echo "Session metadata not found: $id" >&2; return 1; }
    title=$(jq -er '.title | strings' "$meta") || { echo "Invalid session title" >&2; return 1; }
    workdir=$(jq -er '.workdir | strings' "$meta") || { echo "Invalid session workdir" >&2; return 1; }
    [[ "$title" == "$expected_title" ]] || {
        echo "Refusing workspace trust: session title does not match the bound AI-Link task" >&2
        return 65
    }
    local actual_path expected_path
    actual_path=$(realpath -- "$workdir") && [[ -d "$actual_path" ]] &&
        expected_path=$(realpath -- "$expected_cwd") && [[ "$actual_path" == "$expected_path" ]] || {
        echo "Refusing workspace trust: session workdir does not match the pinned worktree" >&2
        return 65
    }
    exec 8>"$state_dir/.send-${id}.lock"
    flock -x 8
    socket=$(socket_path "$id")
    deadline=$(( $(date +%s) + ${KZC_TRUST_WAIT_SECONDS:-45} ))
    while (( $(date +%s) <= deadline )); do
        if current_input_text "$id" >/dev/null 2>&1; then
            echo "READY"
            return 0
        fi
        pane=$(tmux -S "$socket" capture-pane -p -J -t main)
        if pane_is_workspace_trust "$pane"; then
            if (( confirmed == 0 )); then
                tmux -S "$socket" send-keys -t main Enter
                confirmed=1
            fi
            sleep "${KZC_TRUST_CONFIRM_DELAY:-0.25}"
            continue
        fi
        if pane_looks_like_other_modal "$pane"; then
            echo "Refusing workspace trust: a different modal is open" >&2
            return 65
        fi
        sleep "${KZC_TRUST_POLL_SECONDS:-0.25}"
    done
    pane=$(tmux -S "$socket" capture-pane -p -J -t main 2>/dev/null || true)
    if pane_is_workspace_trust "$pane"; then
        echo "Workspace trust dialog was not confirmed in time" >&2
        return 69
    fi
    echo "Claude did not reach a prompt or workspace-trust dialog in time" >&2
    return 69
)
