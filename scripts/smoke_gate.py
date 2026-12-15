#!/usr/bin/env python3
import argparse
import json
import subprocess
import sys
from pathlib import Path


def run_cmd(args: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(args, capture_output=True, text=True)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def run_kubectl_json(args: list[str]) -> dict:
    rc, out, err = run_cmd(["kubectl", *args])
    if rc != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {err}")
    return json.loads(out)


def check_nodes_ready() -> list[str]:
    failures = []
    nodes = run_kubectl_json(["get", "nodes", "-o", "json"]).get("items", [])
    if not nodes:
        return ["No nodes returned by cluster API"]
    for n in nodes:
        name = n.get("metadata", {}).get("name", "unknown")
        unschedulable = bool(n.get("spec", {}).get("unschedulable", False))
        conditions = {c.get("type"): c.get("status") for c in n.get("status", {}).get("conditions", [])}
        if conditions.get("Ready") != "True":
            failures.append(f"Node {name} is not Ready (Ready={conditions.get('Ready')})")
        if unschedulable:
            failures.append(f"Node {name} is still cordoned (spec.unschedulable=true)")
    return failures


def check_deployment(namespace: str, name: str) -> list[str]:
    failures = []
    dep = run_kubectl_json(["get", "deployment", name, "-n", namespace, "-o", "json"])
    desired = dep.get("spec", {}).get("replicas", 0)
    ready = dep.get("status", {}).get("readyReplicas", 0)
    available = dep.get("status", {}).get("availableReplicas", 0)
    if ready < desired or available < desired:
        failures.append(
            f"Deployment {namespace}/{name} unhealthy: desired={desired}, ready={ready}, available={available}"
        )
    return failures


def check_coredns() -> list[str]:
    failures = []
    pods = run_kubectl_json(["get", "pods", "-n", "kube-system", "-l", "k8s-app=kube-dns", "-o", "json"]).get("items", [])
    if not pods:
        return ["No kube-dns/CoreDNS pods found in kube-system"]
    ready_count = 0
    for p in pods:
        name = p.get("metadata", {}).get("name", "unknown")
        phase = p.get("status", {}).get("phase", "Unknown")
        statuses = p.get("status", {}).get("containerStatuses", []) or []
        all_ready = bool(statuses) and all(cs.get("ready", False) for cs in statuses)
        if phase == "Running" and all_ready:
            ready_count += 1
        else:
            failures.append(f"CoreDNS pod {name} not ready (phase={phase}, ready={all_ready})")
    if ready_count == 0:
        failures.append("Zero CoreDNS pods are Ready")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="KubePatch-Gate Stage 4 pre/post-upgrade smoke gate")
    parser.add_argument("--phase", choices=["pre-upgrade", "post-upgrade"], required=True)
    parser.add_argument("--namespace", default="default")
    parser.add_argument("--deployment", default="web-ha")
    parser.add_argument("--out", default="smoke-report.json")
    args = parser.parse_args()

    checks = {
        "nodes_ready": check_nodes_ready(),
        "deployment_health": check_deployment(args.namespace, args.deployment),
        "coredns_health": check_coredns(),
    }

    failures = [msg for items in checks.values() for msg in items]
    report = {
        "phase": args.phase,
        "target": f"{args.namespace}/{args.deployment}",
        "checks": {k: {"passed": len(v) == 0, "failures": v} for k, v in checks.items()},
        "passed": len(failures) == 0,
    }

    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
