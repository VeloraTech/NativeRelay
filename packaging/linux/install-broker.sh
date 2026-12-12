#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
POLICY_DIR="/usr/share/polkit-1/actions"

mkdir -p "$UNIT_DIR"
install -m 0644 "$ROOT/packaging/systemd/user/nativerelay-broker.service" "$UNIT_DIR/nativerelay-broker.service"

if [ ! -x "${HOME}/.local/bin/nativerelay-broker" ]; then
  echo "Install NativeRelay into this user's Python environment first (pip install --user .)." >&2
  exit 2
fi

if [ ! -w "$POLICY_DIR" ]; then
  echo "Install the Polkit action with administrator privileges:" >&2
  echo "  sudo install -m 0644 '$ROOT/packaging/polkit/org.nativerelay.network-identity.read.policy' '$POLICY_DIR/'" >&2
  exit 2
fi
install -m 0644 "$ROOT/packaging/polkit/org.nativerelay.network-identity.read.policy" "$POLICY_DIR/"
systemctl --user daemon-reload
systemctl --user enable --now nativerelay-broker.service
echo "NativeRelay broker enabled for this user session."
