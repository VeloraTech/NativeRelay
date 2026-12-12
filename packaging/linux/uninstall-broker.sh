#!/bin/sh
set -eu
systemctl --user disable --now nativerelay-broker.service 2>/dev/null || true
rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/nativerelay-broker.service"
systemctl --user daemon-reload
echo "User service removed. The system Polkit policy is intentionally left installed."
