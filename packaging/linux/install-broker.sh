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
if systemctl --user daemon-reload; then
  systemctl --user enable nativerelay-broker.service
  echo "NativeRelay broker installed and enabled. Start it after checking prerequisites with: nativerelay-privacy start"
else
  echo "NativeRelay is installed, but the systemd user manager is unavailable in this shell." >&2
  echo "After starting a supported desktop user session, run: systemctl --user daemon-reload && systemctl --user enable nativerelay-broker.service" >&2
  echo "Then run: nativerelay-privacy doctor" >&2
fi
