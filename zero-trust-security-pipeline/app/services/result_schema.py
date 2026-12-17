"""Normalized result schema shared by API consumers and the dashboard."""

from hashlib import sha256


SCHEMA_VERSION = "1.0"
SEVERITIES = ("critical", "high", "medium", "low", "info")


def _fingerprint(tool, rule_id, file_name, line):
    value = "|".join(
        str(part or "")
        for part in (tool, rule_id, file_name, line)
    )
    return sha256(value.encode("utf-8")).hexdigest()


def _finding(tool, rule_id, file_name, line, severity, title, message, fix):
    normalized_severity = severity if severity in SEVERITIES else "info"
    return {
        "severity": normalized_severity,
        "rule_id": str(rule_id or "unknown"),
        "file": file_name or "",
        "line": line,
        "tool": tool,
        "fingerprint": _fingerprint(tool, rule_id, file_name, line),
        "title": title or str(rule_id or "Security finding"),
        "message": message or "",
        "fix": fix or "",
    }


def normalize_run(run_data):
    """Convert a pipeline run to the stable internal scan result schema."""
    findings = []

    for item in (run_data.get("secrets") or {}).get("findings", []):
        findings.append(_finding(
            tool="Gitleaks",
            rule_id=item.get("rule"),
            file_name=item.get("file"),
            line=item.get("line"),
            severity=item.get("severity"),
            title=item.get("rule"),
            message="Potential secret detected. The secret value was redacted.",
            fix="Rotate the credential and remove it from source history.",
        ))

    for item in (run_data.get("vulnerabilities") or {}).get("findings", []):
        findings.append(_finding(
            tool="Trivy",
            rule_id=item.get("vuln_id") or item.get("cve"),
            file_name=item.get("package") or item.get("file"),
            line=item.get("line"),
            severity=item.get("severity"),
            title=item.get("title") or item.get("vuln_id") or item.get("cve"),
            message=item.get("description") or "",
            fix=item.get("fixed_version")
                and f"Upgrade to version {item['fixed_version']} or later."
                or "No fixed version is currently available.",
        ))

    severity_counts = {severity: 0 for severity in SEVERITIES}
    tool_counts = {}
    for finding in findings:
        severity_counts[finding["severity"]] += 1
        tool_counts[finding["tool"]] = tool_counts.get(finding["tool"], 0) + 1

    return {
        "schema_version": SCHEMA_VERSION,
        "scan_id": run_data.get("run_id"),
        "status": run_data.get("overall_status", "blocked"),
        "started_at": run_data.get("timestamp"),
        "duration_seconds": run_data.get("duration_s", 0),
        "summary": {
            "total": len(findings),
            "severity": severity_counts,
            "by_tool": tool_counts,
        },
        "findings": findings,
    }
