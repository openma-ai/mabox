#!/usr/bin/env python3
"""Validate Mabox benchmark result JSON files and enforce production integrity rules.

Usage:
    python3 benchmarks/harness/validate_result.py [--require-public-internet] [--max-client-rtt-ms 80] <result.json> [...]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REQUIRED_TOP_LEVEL = (
    "schema_version",
    "run_id",
    "timestamp_utc",
    "profile",
    "git",
    "environment",
    "production_checks",
    "pricing",
    "suites",
)

REQUIRED_PRODUCTION_CHECKS = (
    "postgres_normalized",
    "mtls_and_token_auth",
    "tap_and_nftables_firewall",
    "memory_guardrail_85pct",
    "real_remote_object_store",
    "multi_node_private_network",
    "single_hardware_profile",
)

REQUIRED_ENV_FIELDS = (
    "provider",
    "region",
    "instance_type",
    "virtualization",
    "cpu_model",
    "vcpus",
    "memory_gib",
    "object_store_provider",
)

VALID_PROFILES = {"production", "exploratory"}
VALID_VIRTUALIZATION = {"l0_bare_metal", "l1_nested_kvm"}
VALID_OBJECT_STORES = {"s3", "gcs", "local", "mixed_none"}
VALID_CLIENT_NETWORK_ORIGINS = {"public_internet", "vpc_internal"}


def validate_result_dict(
    data: dict[str, Any],
    label: str,
    *,
    require_public_internet: bool = False,
    max_client_rtt_ms: float | None = None,
) -> list[str]:
    errors: list[str] = []

    for key in REQUIRED_TOP_LEVEL:
        if key not in data:
            errors.append(f"{label}: missing required top-level key '{key}'")

    if data.get("schema_version") != "1.0":
        errors.append(f"{label}: schema_version must be '1.0', got {data.get('schema_version')!r}")

    profile = data.get("profile")
    if profile not in VALID_PROFILES:
        errors.append(f"{label}: profile must be one of {sorted(VALID_PROFILES)}, got {profile!r}")

    git_info = data.get("git")
    if not isinstance(git_info, dict) or not git_info.get("commit") or not git_info.get("branch"):
        errors.append(f"{label}: git.commit and git.branch are required")

    env = data.get("environment")
    if not isinstance(env, dict):
        errors.append(f"{label}: environment must be an object")
    else:
        for field in REQUIRED_ENV_FIELDS:
            if field not in env or env[field] is None or env[field] == "":
                errors.append(f"{label}: environment.{field} is required")
        if env.get("virtualization") not in VALID_VIRTUALIZATION:
            errors.append(
                f"{label}: environment.virtualization must be one of {sorted(VALID_VIRTUALIZATION)}"
            )
        if env.get("object_store_provider") not in VALID_OBJECT_STORES:
            errors.append(
                f"{label}: environment.object_store_provider must be one of {sorted(VALID_OBJECT_STORES)}"
            )
        client_origin = env.get("client_network_origin")
        if client_origin is not None and client_origin not in VALID_CLIENT_NETWORK_ORIGINS:
            errors.append(
                f"{label}: environment.client_network_origin must be one of {sorted(VALID_CLIENT_NETWORK_ORIGINS)}"
            )
        public_rtt = env.get("public_https_rtt_ms")
        if public_rtt is not None and (not isinstance(public_rtt, (int, float)) or public_rtt < 0):
            errors.append(f"{label}: environment.public_https_rtt_ms must be a non-negative number")
        if require_public_internet and profile == "production":
            if client_origin != "public_internet":
                errors.append(
                    f"{label}: --require-public-internet REJECTED client_network_origin={client_origin!r} "
                    "(must be 'public_internet' from an external US cloud host)"
                )
            if not env.get("client_region"):
                errors.append(
                    f"{label}: --require-public-internet requires non-empty environment.client_region"
                )
        if (
            max_client_rtt_ms is not None
            and isinstance(public_rtt, (int, float))
            and public_rtt > max_client_rtt_ms
        ):
            errors.append(
                f"{label}: environment.public_https_rtt_ms={public_rtt:.2f}ms exceeds "
                f"max_client_rtt_ms={max_client_rtt_ms:.2f}ms (likely non-US / residential link)"
            )

    checks = data.get("production_checks")
    if not isinstance(checks, dict):
        errors.append(f"{label}: production_checks must be an object")
    else:
        for key in REQUIRED_PRODUCTION_CHECKS:
            if key not in checks or not isinstance(checks[key], bool):
                errors.append(f"{label}: production_checks.{key} must be a boolean")

        if profile == "production":
            failed = [k for k in REQUIRED_PRODUCTION_CHECKS if checks.get(k) is not True]
            if failed:
                errors.append(
                    f"{label}: profile='production' REJECTED because production_checks failed: {', '.join(failed)}"
                )
            if isinstance(env, dict) and env.get("object_store_provider") not in {"s3", "gcs"}:
                errors.append(
                    f"{label}: profile='production' requires real object_store_provider ('s3' or 'gcs')"
                )
        if checks.get("single_hardware_profile") is not True:
            errors.append(
                f"{label}: single_hardware_profile must be true (never mix hardware profiles in one result)"
            )

    pricing = data.get("pricing")
    if not isinstance(pricing, dict):
        errors.append(f"{label}: pricing must be an object")
    else:
        hourly = pricing.get("host_hourly_usd")
        slots = pricing.get("active_2c_2g_slots_100pct")
        if not isinstance(hourly, (int, float)) or hourly < 0:
            errors.append(f"{label}: pricing.host_hourly_usd must be a non-negative number")
        if not isinstance(slots, int) or slots < 1:
            errors.append(f"{label}: pricing.active_2c_2g_slots_100pct must be an integer >= 1")

    suites = data.get("suites")
    if not isinstance(suites, dict) or not suites:
        errors.append(f"{label}: suites must be a non-empty object")

    return errors


def validate_baseline_json(path: Path) -> list[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"{path}: invalid JSON: {exc}"]
    if data.get("schema_version") != "1.0":
        return [f"{path}: baseline schema_version must be '1.0'"]
    return []


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Validate Mabox benchmark result JSON files.")
    parser.add_argument(
        "--require-public-internet",
        action="store_true",
        help="Require production results to have environment.client_network_origin=='public_internet' and client_region.",
    )
    parser.add_argument(
        "--max-client-rtt-ms",
        type=float,
        default=None,
        help="Optional upper bound on environment.public_https_rtt_ms (e.g. 80 for US public vantage).",
    )
    parser.add_argument("files", nargs="+", help="Result JSON file path(s) to validate")
    args = parser.parse_args(argv)

    all_errors: list[str] = []
    checked = 0
    for arg in args.files:
        path = Path(arg)
        if not path.is_file():
            all_errors.append(f"{path}: file not found")
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            all_errors.append(f"{path}: invalid JSON: {exc}")
            continue
        all_errors.extend(
            validate_result_dict(
                data,
                str(path),
                require_public_internet=args.require_public_internet,
                max_client_rtt_ms=args.max_client_rtt_ms,
            )
        )
        checked += 1

    # Also sanity-check baselines when invoked from the repo
    baselines_dir = Path(__file__).resolve().parent.parent / "baselines"
    if baselines_dir.is_dir():
        for bfile in sorted(baselines_dir.glob("*.json")):
            all_errors.extend(validate_baseline_json(bfile))

    if all_errors:
        for err in all_errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(f"OK: validated {checked} benchmark result file(s) and baseline registries")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
