#!/bin/sh
# marshal-node-join.sh — prepare THIS Linux server so a Fleet Marshal
# coordinator can install an executor on it with one command.
#
# Run as root on the new server:
#   sudo sh marshal-node-join.sh 'ssh-ed25519 AAAA... coordinator-join' COORDINATOR_IP[,IP...] [HOURS]
#
# It creates a temporary admin login `marshal-admin` that accepts only the
# coordinator's key, only from the coordinator's addresses, with sudo. The
# access expires after HOURS (default 24) even across reboots, and the
# coordinator removes it earlier when the installation finishes. Nothing else
# on the server is changed. An existing `marshal-admin` that this script did
# not create is never touched.
#
# Remove the access at any time:
#   sudo sh marshal-node-join.sh --remove
set -eu

USER_NAME=marshal-admin
SUDOERS=/etc/sudoers.d/marshal-admin
MARKER=/etc/marshal-node-join.created
UNIT=marshal-join-expire
INSTALLED=/usr/local/sbin/marshal-node-join

remove_access() {
    rm -f "$SUDOERS"
    if [ -f "$MARKER" ] && id "$USER_NAME" >/dev/null 2>&1; then
        pkill -u "$USER_NAME" 2>/dev/null || true
        userdel -r "$USER_NAME" 2>/dev/null || userdel "$USER_NAME"
    fi
    rm -f "$MARKER"
    systemctl disable --now "$UNIT.timer" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/$UNIT.timer" "/etc/systemd/system/$UNIT.service"
    systemctl daemon-reload >/dev/null 2>&1 || true
    echo "Temporary Fleet Marshal access removed."
}

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root: sudo sh $0 ..." >&2
    exit 1
fi

if [ "${1:-}" = "--remove" ]; then
    remove_access
    exit 0
fi

KEY=${1:-}
FROM=${2:-}
HOURS=${3:-24}
# Exactly one ed25519 key on one line: type, base64 body, optional comment.
if [ "$(printf '%s' "$KEY" | wc -l)" -ne 0 ] \
        || ! printf '%s\n' "$KEY" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9@._+-]+)?$'; then
    echo "First argument must be exactly one ssh-ed25519 public key line." >&2
    exit 64
fi
case "$FROM" in
    ''|*[!0-9.,:a-fA-F]*) echo "Second argument must be the coordinator IP address(es), comma separated." >&2; exit 64 ;;
esac
case "$HOURS" in
    ''|*[!0-9]*) echo "Third argument (hours) must be a number." >&2; exit 64 ;;
esac
if [ "$HOURS" -lt 1 ] || [ "$HOURS" -gt 168 ]; then
    echo "Hours must be between 1 and 168." >&2
    exit 64
fi

. /etc/os-release
case "${ID:-}" in
    debian|ubuntu) ;;
    *) echo "Only Debian or Ubuntu are supported (found ${PRETTY_NAME:-unknown})." >&2; exit 69 ;;
esac

if id "$USER_NAME" >/dev/null 2>&1 && [ ! -f "$MARKER" ]; then
    echo "A user named $USER_NAME already exists and was not created by this script; refusing to change it." >&2
    exit 73
fi

need=""
command -v sudo >/dev/null 2>&1 || need="$need sudo"
command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ] || need="$need openssh-server"
command -v python3 >/dev/null 2>&1 || need="$need python3"
command -v git >/dev/null 2>&1 || need="$need git"
if [ -n "$need" ]; then
    echo "Installing:$need"
    DEBIAN_FRONTEND=noninteractive apt-get -qq update
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get -qq install -y $need >/dev/null
fi
systemctl enable --now ssh >/dev/null 2>&1 || systemctl enable --now sshd >/dev/null 2>&1 || true

# Expiry first, persistent across reboots, before any access exists.
script=$(readlink -f "$0" 2>/dev/null || echo "$0")
install -m 755 "$script" "$INSTALLED"
expires=$(date -u -d "+${HOURS} hours" '+%Y-%m-%d %H:%M:%S UTC')
cat > "/etc/systemd/system/$UNIT.service" <<EOF
[Unit]
Description=Remove temporary Fleet Marshal join access

[Service]
Type=oneshot
ExecStart=/bin/sh $INSTALLED --remove
EOF
cat > "/etc/systemd/system/$UNIT.timer" <<EOF
[Unit]
Description=Expire temporary Fleet Marshal join access

[Timer]
OnCalendar=$expires
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now "$UNIT.timer" >/dev/null
# The account itself also expires by date, so a missed timer still locks it.
expiry_day=$(date -u -d "+$(( (HOURS + 23) / 24 )) days" '+%Y-%m-%d')

touch "$MARKER"
id "$USER_NAME" >/dev/null 2>&1 || useradd -m -s /bin/bash "$USER_NAME"
chage -E "$expiry_day" "$USER_NAME"
home=$(getent passwd "$USER_NAME" | cut -d: -f6)
install -d -m 700 -o "$USER_NAME" -g "$USER_NAME" "$home/.ssh"
printf 'from="%s",no-agent-forwarding,no-X11-forwarding,no-port-forwarding %s\n' "$FROM" "$KEY" > "$home/.ssh/authorized_keys"
chown "$USER_NAME:$USER_NAME" "$home/.ssh/authorized_keys"
chmod 600 "$home/.ssh/authorized_keys"
printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$USER_NAME" > "$SUDOERS.tmp"
chmod 440 "$SUDOERS.tmp"
visudo -c -q -f "$SUDOERS.tmp"
mv "$SUDOERS.tmp" "$SUDOERS"

port=$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}')
addr=$(hostname -I 2>/dev/null | awk '{print $1}')
fp=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')
echo
echo "Ready. Temporary access expires at $expires (or when the coordinator finishes)."
echo "Tell the coordinator:"
echo "  node ready: host ${addr:-?} port ${port:-22} login $USER_NAME fingerprint $fp"
