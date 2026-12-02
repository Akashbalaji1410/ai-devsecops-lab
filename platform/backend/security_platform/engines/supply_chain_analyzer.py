
import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def load_json(path):
    with open(path, encoding="utf-8") as file:
        return json.load(file)


def package_key(name, version):
    return (
        str(name or "").strip().lower(),
        str(version or "").strip()
    )


def analyze(sbom, trivy):
    if not isinstance(sbom, dict):
        raise ValueError("SBOM must be a JSON object.")

    if not isinstance(trivy, dict):
        raise ValueError("Trivy output must be a JSON object.")

    if sbom.get("bomFormat") != "CycloneDX":
        raise ValueError("Expected a CycloneDX SBOM.")

    components = sbom.get("components", [])
    results = trivy.get("Results", [])

    if not isinstance(components, list):
        raise ValueError("SBOM components must be a list.")

    if not isinstance(results, list):
        raise ValueError("Trivy Results must be a list.")

    inventory = {}

    for component in components:
        if not isinstance(component, dict):
            continue

        name = component.get("name")
        version = component.get("version")

        if not name:
            continue

        inventory[package_key(name, version)] = {
            "name": name,
            "version": version,
            "type": component.get("type", "unknown"),
            "purl": component.get("purl")
        }

    findings = []
    seen = set()
    matched_components = set()

    for result in results:
        if not isinstance(result, dict):
            continue

        vulnerabilities = result.get("Vulnerabilities") or []

        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue

            vuln_id = vulnerability.get("VulnerabilityID", "UNKNOWN")
            name = vulnerability.get("PkgName", "unknown")
            version = vulnerability.get("InstalledVersion", "unknown")

            severity = str(
                vulnerability.get("Severity") or "UNKNOWN"
            ).upper()

            if severity not in SEVERITIES:
                severity = "UNKNOWN"

            key = package_key(name, version)
            unique_id = (vuln_id, key)

            if unique_id in seen:
                continue

            seen.add(unique_id)

            if key in inventory:
                matched_components.add(key)

            findings.append({
                "id": vuln_id,
                "scanner": "Trivy",
                "package": name,
                "installed_version": version,
                "fixed_version": vulnerability.get("FixedVersion"),
                "severity": severity,
                "title": vulnerability.get(
                    "Title", "Known dependency vulnerability"
                ),
                "description": vulnerability.get(
                    "Description", ""
                ),
                "primary_url": vulnerability.get("PrimaryURL"),
                "sbom_match": key in inventory,
                "status": "OPEN",
                "recommendation": (
                    f"Review and upgrade to "
                    f"{vulnerability.get('FixedVersion')}"
                    if vulnerability.get("FixedVersion")
                    else "Review vendor advisories and mitigation options."
                )
            })

    counts = Counter(f["severity"] for f in findings)

    return {
        "tool": "custom-supply-chain-analyzer",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_components": len(inventory),
            "components_with_matched_vulnerabilities": len(
                matched_components
            ),
            "total_findings": len(findings),
            "severity_counts": {
                severity: counts.get(severity, 0)
                for severity in SEVERITIES
            }
        },
        "components": list(inventory.values()),
        "findings": findings
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sbom", required=True)
    parser.add_argument("--trivy", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    sbom = load_json(args.sbom)
    trivy = load_json(args.trivy)

    report = analyze(sbom, trivy)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)

    print("Software Supply Chain Security Assessment")
    print("-----------------------------------------")
    print(f"Components: {report['summary']['total_components']}")
    print(f"Findings: {report['summary']['total_findings']}")

    for severity, count in report["summary"]["severity_counts"].items():
        print(f"{severity}: {count}")

    print(f"Report: {output}")


if __name__ == "__main__":
    main()
