#!/bin/sh
# Set up the read-only audit account on a Debian/Ubuntu/Proxmox host. Run as root, from this
# directory:
#
#     ./install.sh "ssh-ed25519 AAAA... mcp-audit" [client-ip]
#
# It creates user mcp-audit, whose only way in is that key, and whose key can only run
# /usr/local/sbin/mcp-check. With client-ip, the key works from that address only.
# Re-running updates everything in place. To remove: ./install.sh --remove
set -eu

USER_NAME=mcp-audit
HOME_DIR=/var/lib/mcp-audit
CHECK=/usr/local/sbin/mcp-check
SUDOERS=/etc/sudoers.d/mcp-audit

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

if [ "${1:-}" = "--remove" ]; then
    rm -f "$SUDOERS" "$CHECK"
    id "$USER_NAME" >/dev/null 2>&1 && userdel "$USER_NAME"
    rm -rf "$HOME_DIR"
    echo "removed"
    exit 0
fi

KEY=${1:?usage: ./install.sh \"<public key>\" [client-ip]}
FROM=${2:-}
case "$KEY" in
ssh-ed25519\ * | sk-ssh-ed25519@openssh.com\ * | ecdsa-sha2-* | ssh-rsa\ *) ;;
*) echo "first argument must be a public key line" >&2; exit 1 ;;
esac
# The key and address are written into authorized_keys; refuse anything that could add options.
case "$KEY$FROM" in *\"* | *"
"*) echo "invalid characters in key or address" >&2; exit 1 ;; esac

command -v sudo >/dev/null 2>&1 || { echo "install sudo first (apt install sudo)" >&2; exit 1; }

id "$USER_NAME" >/dev/null 2>&1 ||
    useradd --system --home-dir "$HOME_DIR" --no-create-home --shell /bin/sh --password '*' "$USER_NAME"

install -o root -g root -m 0755 "$(dirname "$0")/mcp-check" "$CHECK"

# Home, .ssh and authorized_keys belong to root, so the account can't change its own key or
# lift the restrictions on it.
install -d -o root -g root -m 0755 "$HOME_DIR" "$HOME_DIR/.ssh"
OPTS="restrict,command=\"$CHECK\""
[ -n "$FROM" ] && OPTS="$OPTS,from=\"$FROM\""
printf '%s %s\n' "$OPTS" "$KEY" >"$HOME_DIR/.ssh/authorized_keys"
chmod 0644 "$HOME_DIR/.ssh/authorized_keys"

# Exactly the command lines mcp-check runs as root. Arguments are part of the match.
TMP=$(mktemp)
cat >"$TMP" <<EOF
$USER_NAME ALL=(root) NOPASSWD: /usr/bin/ss -tulnpH, /usr/sbin/nft list ruleset, /usr/sbin/iptables-save "", /usr/sbin/nginx -T, /usr/sbin/sshd -T, /usr/bin/fail2ban-client status
EOF
visudo -cf "$TMP" >/dev/null
install -o root -g root -m 0440 "$TMP" "$SUDOERS"
rm -f "$TMP"

echo "installed. Test from the client:  ssh -i <key> $USER_NAME@<this host> list"
