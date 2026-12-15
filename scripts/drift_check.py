#!/usr/bin/env python3
import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

# Upstream Kubernetes lifecycle & latest patch reference (updated Dec 2026)
LIFECYCLE = {
    "1.37": {
        "latest_patch": "1.37.4",
        "maintenance_start": dt.date(2027, 8, 28),
        "eol": dt.date(2027, 10, 28),
    },
    "1.36": {
        "latest_patch": "1.36.8",
        "maintenance_start": dt.date(2027, 4, 28),
        "eol": dt.date(2027, 6, 28),
    },
    "1.35": {
        "latest_patch": "1.35.12",
        "maintenance_start": dt.date(2026, 12, 28),
        "eol": dt.date(2027, 2, 28),
    },
    "1.34": {
        "latest_patch": "1.34.13",
        "maintenance_start": dt.date(2026, 8, 27),
        "eol": dt.date(2026, 10, 27),
    },
}


def parse_semver(raw: str) -> tuple[int, int, int]:
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", raw or "")
    if not m:
        raise ValueError(f"Unparseable version string: {raw!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def minor_key(ver: tuple[int, int, int]) -> str:
    return f"{ver[0]}.{ver[1]}"


def fmt_semver(ver: tuple[int, int, int]) -> str:
    return f"{ver[0]}.{ver[1]}.{ver[2]}"


def run_kubectl(args: list[str]) -> dict:
    proc = subprocess.run(["kubectl", *args], capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


def classify_lifecycle(minor: str, today: dt.date, warn_days: int) -> tuple[str, dict]:
    meta = LIFECYCLE.get(minor)
    if not meta:
        return "UNKNOWN_OR_LEGACY_EOL", {"eol": None, "maintenance_start": None, "latest_patch": None}

    eol: dt.date = meta["eol"]
    maint: dt.date = meta["maintenance_start"]
    days_to_eol = (eol - today).days
    days_to_maint = (maint - today).days

    if today >= eol:
        status = "EOL"
    elif today >= maint:
        status = "MAINTENANCE_MODE"
    elif days_to_maint <= warn_days:
        status = "ENTERING_MAINTENANCE_SOON"
    elif days_to_eol <= warn_days:
        status = "ENTERING_EOL_SOON"
    else:
        status = "ACTIVE_SUPPORT"

    return status, {
        "latest_patch": meta["latest_patch"],
        "maintenance_start": maint.isoformat(),
        "eol": eol.isoformat(),
        "days_to_maintenance": days_to_maint,
        "days_to_eol": days_to_eol,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="KubePatch-Gate version drift & lifecycle checker")
    parser.add_argument("--mock-file", help="Optional JSON file containing {version_info, nodes} for offline testing")
    parser.add_argument("--out", default="drift-report.json", help="Output report path")
    parser.add_argument("--warn-days", type=int, default=21, help="Days threshold for approaching maintenance/EOL")
    parser.add_argument("--fail-on-maintenance", action="store_true", help="Exit 1 if cluster minor is in maintenance or approaching it")
    parser.add_argument("--fail-on-patch-lag", action="store_true", help="Exit 1 if server or node patch lags latest minor patch")
    parser.add_argument("--allow-eol", action="store_true", help="Do not fail solely on EOL version (default: fail on EOL)")
    args = parser.parse_args()

    today = dt.date.today()

    if args.mock_file:
        data = json.loads(Path(args.mock_file).read_text(encoding="utf-8"))
        version_info = data["version_info"]
        nodes_obj = data["nodes"]
    else:
        version_info = run_kubectl(["version", "-o", "json"])
        nodes_obj = run_kubectl(["get", "nodes", "-o", "json"])

    client_raw = version_info.get("clientVersion", {}).get("gitVersion", "")
    server_raw = version_info.get("serverVersion", {}).get("gitVersion", "")

    client_ver = parse_semver(client_raw)
    server_ver = parse_semver(server_raw)
    server_minor = minor_key(server_ver)

    lifecycle_status, lifecycle_meta = classify_lifecycle(server_minor, today, args.warn_days)

    latest_patch_str = lifecycle_meta.get("latest_patch")
    latest_patch_ver = parse_semver(latest_patch_str) if latest_patch_str else None
    server_patch_lag = bool(latest_patch_ver and server_ver < latest_patch_ver)

    client_minor_skew = (server_ver[0] - client_ver[0]) * 12 + (server_ver[1] - client_ver[1])

    node_findings = []
    node_skew_breaches = []
    node_patch_lag_breaches = []

    for item in nodes_obj.get("items", []):
        name = item.get("metadata", {}).get("name", "unknown")
        kubelet_raw = item.get("status", {}).get("nodeInfo", {}).get("kubeletVersion", "")
        k_ver = parse_semver(kubelet_raw)
        minor_diff = (server_ver[0] - k_ver[0]) * 12 + (server_ver[1] - k_ver[1])
        patch_lag = bool(latest_patch_ver and k_ver < latest_patch_ver)

        # Upstream kubelet skew policy: kubelet must not be newer than apiserver and at most 3 minor versions behind
        skew_ok = (minor_diff >= 0) and (minor_diff <= 3)
        if not skew_ok:
            node_skew_breaches.append({"node": name, "kubelet": fmt_semver(k_ver), "server": fmt_semver(server_ver), "minor_diff": minor_diff})
        if patch_lag:
            node_patch_lag_breaches.append({"node": name, "kubelet": fmt_semver(k_ver), "latest_patch": fmt_semver(latest_patch_ver)})

        node_findings.append({
            "node": name,
            "kubelet_version": fmt_semver(k_ver),
            "minor_skew_behind_server": minor_diff,
            "patch_lag": patch_lag,
            "skew_compliant": skew_ok,
        })

    violations = []
    if lifecycle_status in ("EOL", "UNKNOWN_OR_LEGACY_EOL") and not args.allow_eol:
        violations.append(f"Control plane minor {server_minor} is {lifecycle_status}")
    if args.fail_on_maintenance and lifecycle_status in ("MAINTENANCE_MODE", "ENTERING_MAINTENANCE_SOON"):
        violations.append(f"Control plane minor {server_minor} is in {lifecycle_status}")
    if args.fail_on_patch_lag and (server_patch_lag or node_patch_lag_breaches):
        violations.append(f"Patch lag detected (server={fmt_semver(server_ver)}, latest_patch={latest_patch_str}, lagged_nodes={len(node_patch_lag_breaches)})")
    if node_skew_breaches:
        violations.append(f"Kubelet skew breach on {len(node_skew_breaches)} node(s)")

    report = {
        "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "client_version": fmt_semver(client_ver),
        "server_version": fmt_semver(server_ver),
        "server_minor": server_minor,
        "client_server_minor_skew": client_minor_skew,
        "lifecycle_status": lifecycle_status,
        "lifecycle": lifecycle_meta,
        "server_patch_lag": server_patch_lag,
        "nodes": node_findings,
        "violations": violations,
        "passed": len(violations) == 0,
    }

    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
