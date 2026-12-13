#!/usr/bin/env python3
"""Interactive end-to-end smoke test for NativeRelay raw network identity access.

Run from the same interactive desktop session as the broker. The OS will
authenticate the permission request; this script prints raw values only after
the broker returns a valid one-time grant.
"""
from __future__ import annotations

import argparse
import json
import sys

from nativerelay.privacy.client import (
    BrokerClientError,
    read_network_identity,
    request_network_identity_grant,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kinds", default="ip,mac", help="comma-separated ip,mac")
    parser.add_argument("--interfaces", default="", help="comma-separated OS interface names; default all")
    parser.add_argument("--ttl", type=int, default=120, help="grant lifetime in seconds")
    args = parser.parse_args()
    kinds = tuple(item.strip() for item in args.kinds.split(",") if item.strip())
    interfaces = tuple(item.strip() for item in args.interfaces.split(",") if item.strip())
    try:
        grant_id = request_network_identity_grant(
            kinds=kinds, interfaces=interfaces, ttl_seconds=args.ttl, one_time=True,
        )
        identities = read_network_identity(
            grant_id, kinds=kinds, interfaces=interfaces,
        )
    except (BrokerClientError, OSError, ValueError) as exc:
        print(f"NativeRelay smoke test failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"authorized": True, "identities": identities}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
