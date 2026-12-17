#!/bin/sh
# Optional: let approved nginx changes be applied on this host. Run as root, from this
# directory, on hosts where you want that (install.sh sets up the read-only checks):
#
#     ./install-apply.sh "ssh-ed25519 AAAA... mcp-apply" [client-ip]
#
# Use a different key from the audit one. It can replace files in /etc/nginx/conf.d and
# /etc/nginx/sites-available (keeping a backup and undoing the change if `nginx -t` fails),
# reload nginx, and nothing else. To remove: ./install-apply.sh --remove
set -eu

USER_NAME=mcp-apply
HOME_DIR=/var/lib/mcp-apply
SHIM=/usr/local/sbin/mcp-apply
ROOT_SCRIPT=/usr/local/sbin/mcp-apply-root
SUDOERS=/etc/sudoers.d/mcp-apply

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

if [ "${1:-}" = "--remove" ]; then
    rm -f "$SUDOERS" "$SHIM" "$ROOT_SCRIPT"
    id "$USER_NAME" >/dev/null 2>&1 && userdel "$USER_NAME"
    rm -rf "$HOME_DIR"
    echo "removed (backups stay in /var/backups/mcp-apply)"
    exit 0
fi

KEY=${1:?usage: ./install-apply.sh \"<public key>\" [client-ip]}
FROM=${2:-}
case "$KEY" in
ssh-ed25519\ * | sk-ssh-ed25519@openssh.com\ * | ecdsa-sha2-* | ssh-rsa\ *) ;;
*) echo "first argument must be a public key line" >&2; exit 1 ;;
esac
case "$KEY$FROM" in *\"* | *"
"*) echo "invalid characters in key or address" >&2; exit 1 ;; esac

command -v sudo >/dev/null 2>&1 || { echo "install sudo first (apt install sudo)" >&2; exit 1; }
command -v nginx >/dev/null 2>&1 || { echo "nginx is not installed on this host" >&2; exit 1; }

id "$USER_NAME" >/dev/null 2>&1 ||
    useradd --system --home-dir "$HOME_DIR" --no-create-home --shell /bin/sh --password '*' "$USER_NAME"

HERE=$(dirname "$0")
install -o root -g root -m 0755 "$HERE/mcp-apply" "$SHIM"
install -o root -g root -m 0755 "$HERE/mcp-apply-root" "$ROOT_SCRIPT"

install -d -o root -g root -m 0755 "$HOME_DIR" "$HOME_DIR/.ssh"
OPTS="restrict,command=\"$SHIM\""
[ -n "$FROM" ] && OPTS="$OPTS,from=\"$FROM\""
printf '%s %s\n' "$OPTS" "$KEY" >"$HOME_DIR/.ssh/authorized_keys"
chmod 0644 "$HOME_DIR/.ssh/authorized_keys"

TMP=$(mktemp)
echo "$USER_NAME ALL=(root) NOPASSWD: $ROOT_SCRIPT" >"$TMP"
visudo -cf "$TMP" >/dev/null
install -o root -g root -m 0440 "$TMP" "$SUDOERS"
rm -f "$TMP"

echo "installed. Test from the client:  ssh -i <apply key> $USER_NAME@<this host> show conf.d nothing"
