#!/usr/bin/env python3
"""Interactive end-to-end smoke test for token-first and raw network identity access.

The default mode tests both permission boundaries in sequence. Token access is
requested first and returns only pseudonyms. Raw IP/MAC disclosure requires a
second, separate OS authentication decision. Run from the same interactive
desktop session as the NativeRelay broker.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Direct script execution sets sys.path[0] to scripts/, not the repository root.
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from nativerelay.privacy.client import (
    BrokerClientError,
    read_network_identity_tokens,
    read_raw_network_identity,
    request_network_identity_token_grant,
    request_raw_network_identity_grant,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode", choices=("both", "token", "raw"), default="both",
        help="test both permission boundaries (default), token access only, or raw disclosure only",
    )
    parser.add_argument("--kinds", default="ip,mac", help="comma-separated ip,mac")
    parser.add_argument("--interfaces", default="", help="comma-separated OS interface names; default all")
    parser.add_argument("--ttl", type=int, default=120, help="grant lifetime in seconds")
    args = parser.parse_args(argv)
    kinds = tuple(item.strip() for item in args.kinds.split(",") if item.strip())
    interfaces = tuple(item.strip() for item in args.interfaces.split(",") if item.strip())
    if not kinds or not set(kinds).issubset({"ip", "mac"}) or len(set(kinds)) != len(kinds):
        parser.error("--kinds must contain ip and/or mac without duplicates")
    if args.ttl < 1 or args.ttl > 86400:
        parser.error("--ttl must be between 1 and 86400 seconds")

    result: dict[str, object] = {"mode": args.mode}
    try:
        if args.mode in {"both", "token"}:
            token_grant = request_network_identity_token_grant(
                kinds=kinds, interfaces=interfaces, ttl_seconds=args.ttl, one_time=True,
            )
            tokens = read_network_identity_tokens(
                token_grant, kinds=kinds, interfaces=interfaces,
            )
            result["token_access"] = {
                "authorized": True,
                "permission": "network.identity.token.read",
                "identity_tokens": tokens,
            }

        if args.mode in {"both", "raw"}:
            raw_grant = request_raw_network_identity_grant(
                kinds=kinds, interfaces=interfaces, ttl_seconds=args.ttl, one_time=True,
            )
            identities = read_raw_network_identity(
                raw_grant, kinds=kinds, interfaces=interfaces,
            )
            result["raw_disclosure"] = {
                "authorized": True,
                "permission": "network.identity.read",
                "identities": identities,
            }
    except (BrokerClientError, OSError, ValueError) as exc:
        print(f"NativeRelay smoke test failed: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
