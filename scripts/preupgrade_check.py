#!/usr/bin/env python3
import argparse
import json
import subprocess
import sys
from pathlib import Path


def run_kubectl_json(args: list[str]) -> dict:
    proc = subprocess.run(["kubectl", *args], capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


def check_webhooks() -> tuple[list[dict], list[str]]:
    findings = []
    issues = []

    for kind_plural, kind_label in [
        ("validatingwebhookconfigurations", "ValidatingWebhookConfiguration"),
        ("mutatingwebhookconfigurations", "MutatingWebhookConfiguration"),
    ]:
        data = run_kubectl_json(["get", kind_plural, "-o", "json"])
        for cfg in data.get("items", []):
            cfg_name = cfg.get("metadata", {}).get("name", "unknown")
            for wh in cfg.get("webhooks", []):
                wh_name = wh.get("name", "unknown")
                failure_policy = wh.get("failurePolicy", "Fail")
                timeout_sec = wh.get("timeoutSeconds", 10)
                client_cfg = wh.get("clientConfig", {})
                has_ca = bool(client_cfg.get("caBundle"))

                entry = {
                    "kind": kind_label,
                    "config": cfg_name,
                    "webhook": wh_name,
                    "failurePolicy": failure_policy,
                    "timeoutSeconds": timeout_sec,
                    "hasCaBundle": has_ca,
                }
                findings.append(entry)

                if failure_policy == "Fail" and timeout_sec > 10:
                    issues.append(f"{kind_label}/{cfg_name} ({wh_name}) has failurePolicy=Fail with timeoutSeconds={timeout_sec} (>10s)")
                if not has_ca and "service" in client_cfg:
                    issues.append(f"{kind_label}/{cfg_name} ({wh_name}) targets a service without inline caBundle")

    return findings, issues


def check_cni_and_csi() -> tuple[dict, list[str]]:
    pods_data = run_kubectl_json(["get", "pods", "-A", "-o", "json"])
    cni_keywords = ("cilium", "calico", "kindnet", "flannel", "weave", "aws-node", "antrea")
    csi_keywords = ("csi", "ebs", "efs", "local-path", "ceph", "longhorn")

    cni_pods = []
    csi_pods = []
    unhealthy_core = []

    for pod in pods_data.get("items", []):
        ns = pod.get("metadata", {}).get("namespace", "")
        name = pod.get("metadata", {}).get("name", "")
        phase = pod.get("status", {}).get("phase", "Unknown")
        combined = f"{ns}/{name}".lower()

        statuses = pod.get("status", {}).get("containerStatuses", []) or []
        all_ready = bool(statuses) and all(cs.get("ready", False) for cs in statuses)
        restarts = sum(cs.get("restartCount", 0) for cs in statuses)

        summary = {
            "namespace": ns,
            "name": name,
            "phase": phase,
            "ready": all_ready,
            "restarts": restarts,
        }

        if any(k in combined for k in cni_keywords):
            cni_pods.append(summary)
            if phase != "Running" or not all_ready:
                unhealthy_core.append(f"CNI pod unhealthy: {ns}/{name} (phase={phase}, ready={all_ready})")

        if any(k in combined for k in csi_keywords):
            csi_pods.append(summary)
            if phase != "Running" or not all_ready:
                unhealthy_core.append(f"CSI pod unhealthy: {ns}/{name} (phase={phase}, ready={all_ready})")

    csidrivers = run_kubectl_json(["get", "csidrivers", "-o", "json"]).get("items", [])
    driver_names = [d.get("metadata", {}).get("name", "unknown") for d in csidrivers]

    if not cni_pods:
        unhealthy_core.append("No recognizable CNI pods detected across namespaces")

    return {
        "cni_pods": cni_pods,
        "csi_pods": csi_pods,
        "csi_drivers": driver_names,
    }, unhealthy_core


def main() -> int:
    parser = argparse.ArgumentParser(description="KubePatch-Gate Stage 3 pre-upgrade webhook, CNI, and CSI check")
    parser.add_argument("--out", default="preupgrade-report.json", help="Output JSON report path")
    parser.add_argument("--strict-webhooks", action="store_true", help="Fail if any webhook uses failurePolicy=Fail")
    args = parser.parse_args()

    webhooks, webhook_issues = check_webhooks()
    storage_net, infra_issues = check_cni_and_csi()

    if args.strict_webhooks:
        for w in webhooks:
            if w["failurePolicy"] == "Fail":
                webhook_issues.append(f"Strict check flagged {w['kind']}/{w['config']} ({w['webhook']}) with failurePolicy=Fail")

    all_issues = webhook_issues + infra_issues
    report = {
        "webhooks": webhooks,
        "network_and_storage": storage_net,
        "issues": all_issues,
        "passed": len(all_issues) == 0,
    }

    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
