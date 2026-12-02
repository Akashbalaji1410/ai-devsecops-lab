
import argparse
import ipaddress
import json
from pathlib import Path


RULES = {
    "AWS-IAM-001": ("CRITICAL", "Wildcard IAM actions"),
    "AWS-IAM-002": ("HIGH", "Wildcard IAM resources"),
    "AWS-S3-001": ("CRITICAL", "Public S3 access"),
    "AWS-S3-002": ("HIGH", "S3 encryption disabled"),
    "AWS-NET-001": ("HIGH", "SSH exposed to the internet"),
    "AWS-LOG-001": ("HIGH", "CloudTrail disabled"),
}


def analyze(data):
    if data.get("synthetic_data") is not True:
        raise ValueError("Only explicitly labeled synthetic data is supported")

    findings = []

    def add(rule_id, resource, recommendation):
        severity, title = RULES[rule_id]
        findings.append({
            "id": rule_id,
            "title": title,
            "severity": severity,
            "resource": resource,
            "status": "OPEN",
            "recommendation": recommendation
        })

    for role in data.get("iam", []):
        name = role.get("name", "unknown-role")

        if "*" in role.get("actions", []):
            add(
                "AWS-IAM-001", name,
                "Replace wildcard actions with required permissions"
            )

        if "*" in role.get("resources", []):
            add(
                "AWS-IAM-002", name,
                "Restrict permissions to specific resources"
            )

    for bucket in data.get("s3", []):
        name = bucket.get("name", "unknown-bucket")

        if bucket.get("public_access") is True:
            add(
                "AWS-S3-001", name,
                "Disable unintended public bucket access"
            )

        if bucket.get("encryption_enabled") is False:
            add(
                "AWS-S3-002", name,
                "Enable appropriate encryption at rest"
            )

    for group in data.get("security_groups", []):
        for rule in group.get("ingress", []):
            try:
                network = ipaddress.ip_network(
                    rule.get("cidr", ""), strict=False
                )
            except ValueError:
                continue

            if (
                rule.get("port") == 22
                and network.prefixlen == 0
            ):
                add(
                    "AWS-NET-001",
                    group.get("name", "unknown-group"),
                    "Restrict SSH access to approved networks"
                )

    if data.get("logging", {}).get("cloudtrail_enabled") is False:
        add(
            "AWS-LOG-001",
            "cloudtrail",
            "Enable appropriate CloudTrail audit logging"
        )

    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for finding in findings:
        counts[finding["severity"]] += 1

    return {
        "environment": data["environment"],
        "synthetic_data": True,
        "tool": "cloud-security-analyzer",
        "summary": {
            "total_findings": len(findings),
            "severity_counts": counts
        },
        "findings": findings
    }


def main():
    parser = argparse.ArgumentParser(
        description="Synthetic AWS cloud security assessment"
    )
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    with open(args.input, encoding="utf-8") as file:
        data = json.load(file)

    report = analyze(data)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)

    print(f"Environment: {report['environment']}")
    print(f"Findings: {report['summary']['total_findings']}")
    print(f"Report: {output}")


if __name__ == "__main__":
    main()
