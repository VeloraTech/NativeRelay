#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
POLICY_DIR="/usr/share/polkit-1/actions"
VENV="${HOME}/.local/share/nativerelay/venv"
BROKER="$VENV/bin/nativerelay-broker"

mkdir -p "$(dirname -- "$VENV")"
python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install --upgrade "$ROOT"
if [ ! -x "$BROKER" ]; then
  echo "NativeRelay broker executable was not installed at $BROKER." >&2
  exit 2
fi

mkdir -p "$UNIT_DIR"
install -m 0644 "$ROOT/packaging/systemd/user/nativerelay-broker.service" "$UNIT_DIR/nativerelay-broker.service"
sudo install -m 0644 "$ROOT/packaging/polkit/org.nativerelay.network-identity.read.policy" "$POLICY_DIR/org.nativerelay.network-identity.read.policy"
sudo install -m 0644 "$ROOT/packaging/polkit/org.nativerelay.network-identity.token.read.policy" "$POLICY_DIR/org.nativerelay.network-identity.token.read.policy"
systemctl --user daemon-reload
systemctl --user enable --now nativerelay-broker.service
echo "NativeRelay broker enabled for this user session."
