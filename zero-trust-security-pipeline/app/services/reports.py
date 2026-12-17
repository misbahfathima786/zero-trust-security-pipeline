"""Security Reports aggregation and export service (PDF, JSON, CSV, SBOM)."""

import csv
import io
import json
from datetime import datetime, timezone

from app.services import policy_engine, runs as run_service
from app.services import sbom as sbom_service


def _run_vuln_counts(run):
    vuln = run.get("vulnerabilities") or {}
    counts = vuln.get("counts") or {}
    findings = vuln.get("findings") or []
    summary = {
        "critical": int(counts.get("critical", 0) or 0),
        "high": int(counts.get("high", 0) or 0),
        "medium": int(counts.get("medium", 0) or 0),
        "low": int(counts.get("low", 0) or 0),
    }
    if not any(summary.values()) and findings:
        for item in findings:
            sev = (item.get("severity") or "low").lower()
            if sev in summary:
                summary[sev] += 1
    return summary, sum(summary.values())


def _run_secret_count(run):
    sec = run.get("secrets") or {}
    count = sec.get("count")
    if count is None:
        return len(sec.get("findings") or [])
    return int(count)


def _extract_vulnerabilities(run):
    findings = (run.get("vulnerabilities") or {}).get("findings") or []
    rows = []
    for item in findings:
        fixed = item.get("fixed_version") or ""
        pkg = item.get("package") or item.get("pkg_name") or "-"
        rows.append({
            "cve": item.get("vuln_id") or item.get("cve") or "N/A",
            "package": pkg,
            "version": item.get("installed_version") or item.get("version") or "-",
            "severity": (item.get("severity") or "low").lower(),
            "fixed_version": fixed or "None available",
            "remediation": (
                f"Upgrade {pkg} to {fixed} or later."
                if fixed
                else "Review advisory and apply vendor mitigation."
            ),
        })
    return rows


def _extract_secrets(run):
    findings = (run.get("secrets") or {}).get("findings") or []
    rows = []
    for item in findings:
        # Never expose actual secret values.
        rows.append({
            "secret_type": item.get("rule") or item.get("rule_id") or "Potential Secret",
            "file": item.get("file") or "-",
            "line": item.get("line") if item.get("line") is not None else "-",
            "severity": (item.get("severity") or "high").lower(),
            "status": "Redacted",
        })
    return rows


def _extract_policy(run):
    policy_data = run.get("policy") or {}
    rules = policy_data.get("rules") or []
    decision = policy_data.get("decision") or policy_data.get("result") or run.get("overall_status") or "pending"
    normalized_rules = []
    passed = 0
    failed = 0
    for rule in rules:
        status = (rule.get("status") or rule.get("result") or "unknown").lower()
        if status == "passed":
            passed += 1
        elif status in ("failed", "blocked"):
            failed += 1
        normalized_rules.append({
            "name": rule.get("name") or rule.get("rule") or "Policy Rule",
            "status": status,
            "message": rule.get("message") or rule.get("detail") or rule.get("details") or "",
        })
    return {
        "decision": decision,
        "rules": normalized_rules,
        "passed_count": passed,
        "failed_count": failed,
        "total_rules": len(normalized_rules),
    }


def _matches_filters(run, project_filter, status_filter, severity_filter, date_from, date_to, search_query):
    project_name = (run.get("project_name") or f"Build #{run.get('run_id')}").strip()
    if project_filter and project_filter != "all" and project_name != project_filter:
        return False

    status = (run.get("overall_status") or "").lower()
    if status_filter and status_filter != "all" and status != status_filter.lower():
        return False

    sev_counts, _ = _run_vuln_counts(run)
    if severity_filter and severity_filter != "all":
        if sev_counts.get(severity_filter.lower(), 0) == 0:
            return False

    ts = (run.get("timestamp") or "")[:10]
    if date_from and (not ts or ts < date_from):
        return False
    if date_to and (not ts or ts > date_to):
        return False

    if search_query:
        q = search_query.strip().lower()
        vuln_terms = " ".join(
            f"{v.get('vuln_id', '')} {v.get('cve', '')} {v.get('package', '')}"
            for v in ((run.get("vulnerabilities") or {}).get("findings") or [])
        )
        secret_terms = " ".join(
            f"{s.get('rule', '')} {s.get('file', '')}"
            for s in ((run.get("secrets") or {}).get("findings") or [])
        )
        haystack = f"{run.get('run_id')} {project_name} {run.get('branch', '')} {status} {vuln_terms} {secret_terms}".lower()
        if q not in haystack:
            return False

    return True


def build_reports_context(
    run_id=None,
    project_filter="all",
    status_filter="all",
    severity_filter="all",
    date_from="",
    date_to="",
    search_query="",
):
    """Aggregate real scan runs into the Reports module view model."""
    all_runs = run_service.list_runs()
    projects = sorted({
        (r.get("project_name") or f"Build #{r.get('run_id')}").strip()
        for r in all_runs
    })

    filtered_runs = [
        r for r in all_runs
        if _matches_filters(r, project_filter, status_filter, severity_filter, date_from, date_to, search_query)
    ]

    total_scans = len(filtered_runs)
    passed_scans = sum(1 for r in filtered_runs if (r.get("overall_status") or "").lower() == "passed")
    failed_scans = sum(1 for r in filtered_runs if (r.get("overall_status") or "").lower() in ("failed", "blocked"))
    warning_scans = sum(1 for r in filtered_runs if (r.get("overall_status") or "").lower() == "warning")

    total_vulns = 0
    total_secrets = 0
    severity_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    history_rows = []

    for r in filtered_runs:
        sev_counts, run_vulns = _run_vuln_counts(r)
        run_secrets = _run_secret_count(r)
        total_vulns += run_vulns
        total_secrets += run_secrets
        for key in severity_totals:
            severity_totals[key] += sev_counts[key]

        history_rows.append({
            "run_id": r.get("run_id"),
            "project_name": r.get("project_name") or f"Build #{r.get('run_id')}",
            "branch": r.get("branch", "main"),
            "timestamp": r.get("timestamp", ""),
            "status": (r.get("overall_status") or "pending").lower(),
            "vuln_count": run_vulns,
            "secret_count": run_secrets,
        })

    # Trend series in chronological order (oldest -> newest, up to 10 builds)
    trend_runs = list(reversed(filtered_runs[:10]))
    trend_chart = []
    for r in trend_runs:
        _, v_cnt = _run_vuln_counts(r)
        s_cnt = _run_secret_count(r)
        trend_chart.append({
            "label": f"#{r.get('run_id')}",
            "vulns": v_cnt,
            "secrets": s_cnt,
        })

    selected_run = None
    if run_id and filtered_runs:
        for candidate in filtered_runs:
            if str(candidate.get("run_id")) == str(run_id):
                selected_run = candidate
                break
    if selected_run is None and filtered_runs:
        selected_run = filtered_runs[0]

    vulnerabilities = _extract_vulnerabilities(selected_run) if selected_run else []
    if severity_filter and severity_filter != "all":
        vulnerabilities = [v for v in vulnerabilities if v["severity"] == severity_filter.lower()]
    secrets = _extract_secrets(selected_run) if selected_run else []
    policy = _extract_policy(selected_run) if selected_run else {
        "decision": "none",
        "rules": [],
        "passed_count": 0,
        "failed_count": 0,
        "total_rules": 0,
    }

    sbom_data = {"components": [], "total_count": 0, "direct_count": 0, "transitive_count": 0}
    if selected_run:
        sbom_data = sbom_service.enrich_sbom_view_data(
            sbom_service.get_sbom_data(selected_run.get("run_id")),
            run_id=selected_run.get("run_id"),
        )

    return {
        "overview": {
            "total_scans": total_scans,
            "passed_scans": passed_scans,
            "failed_scans": failed_scans,
            "warning_scans": warning_scans,
            "total_vulnerabilities": total_vulns,
            "total_secrets": total_secrets,
        },
        "severity_totals": severity_totals,
        "trend_chart": trend_chart,
        "projects": projects,
        "history": history_rows,
        "selected_run": selected_run,
        "vulnerabilities": vulnerabilities,
        "secrets": secrets,
        "sbom": sbom_data,
        "policy": policy,
        "filters": {
            "project": project_filter or "all",
            "status": status_filter or "all",
            "severity": severity_filter or "all",
            "date_from": date_from or "",
            "date_to": date_to or "",
            "q": search_query or "",
        },
    }


def generate_report_json(run):
    """Build a complete, redacted JSON security report for one scan run."""
    vulns = _extract_vulnerabilities(run)
    secrets = _extract_secrets(run)
    policy = _extract_policy(run)
    sbom_data = sbom_service.enrich_sbom_view_data(
        sbom_service.get_sbom_data(run.get("run_id")),
        run_id=run.get("run_id"),
    )
    return {
        "report_type": "SecureBuild Security Report",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "build": {
            "run_id": run.get("run_id"),
            "project_name": run.get("project_name") or f"Build #{run.get('run_id')}",
            "branch": run.get("branch", "main"),
            "commit": run.get("commit", "-"),
            "timestamp": run.get("timestamp", "-"),
            "overall_status": run.get("overall_status", "unknown"),
        },
        "vulnerabilities": vulns,
        "secrets": secrets,
        "policy": policy,
        "sbom_summary": {
            "total_components": sbom_data.get("total_count", 0),
            "direct_dependencies": sbom_data.get("direct_count", 0),
            "transitive_dependencies": sbom_data.get("transitive_count", 0),
        },
    }


def generate_report_csv(run):
    """Generate a CSV report of vulnerabilities, redacted secrets, and policy rules."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Category", "ID / Rule", "Target / Package", "Version / Line", "Severity / Status", "Remediation / Details"])

    for v in _extract_vulnerabilities(run):
        writer.writerow(["Vulnerability", v["cve"], v["package"], v["version"], v["severity"], v["remediation"]])

    for s in _extract_secrets(run):
        writer.writerow(["Secret (Redacted)", s["secret_type"], s["file"], s["line"], s["severity"], "Secret value redacted"])

    pol = _extract_policy(run)
    for rule in pol["rules"]:
        writer.writerow(["Policy Rule", rule["name"], "-", "-", rule["status"], rule["message"]])

    return buf.getvalue()


def _pdf_escape(text):
    return str(text).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def generate_report_pdf(run):
    """Generate a valid single-page PDF 1.4 security report without external libraries."""
    report = generate_report_json(run)
    build = report["build"]
    lines = [
        f"SecureBuild Security Report - Build #{build['run_id']}",
        f"Project: {build['project_name']}  |  Branch: {build['branch']}  |  Status: {str(build['overall_status']).upper()}",
        f"Timestamp: {build['timestamp']}",
        "",
        f"Summary: {len(report['vulnerabilities'])} Vulnerabilities, {len(report['secrets'])} Redacted Secrets, "
        f"{report['sbom_summary']['total_components']} SBOM Components",
        f"Policy Decision: {str(report['policy']['decision']).upper()} "
        f"({report['policy']['passed_count']} passed / {report['policy']['failed_count']} failed)",
        "",
        "Top Vulnerability Findings:",
    ]
    if report["vulnerabilities"]:
        for v in report["vulnerabilities"][:8]:
            lines.append(f"  - {v['cve']} | {v['package']} {v['version']} | {v['severity'].upper()} | Fix: {v['fixed_version']}")
    else:
        lines.append("  - No vulnerabilities detected.")

    lines.append("")
    lines.append("Secret Detection Findings (Redacted):")
    if report["secrets"]:
        for s in report["secrets"][:6]:
            lines.append(f"  - {s['secret_type']} | {s['file']}:{s['line']} | [REDACTED]")
    else:
        lines.append("  - No exposed secrets detected.")

    stream_cmds = ["BT", "/F1 13 Tf", "50 760 Td", "16 TL"]
    for idx, line in enumerate(lines):
        if idx == 1:
            stream_cmds.append("/F1 10 Tf")
        safe = _pdf_escape(line[:95])
        if idx == 0:
            stream_cmds.append(f"({safe}) Tj")
        else:
            stream_cmds.append(f"T* ({safe}) Tj")
    stream_cmds.append("ET")
    stream_data = "\n".join(stream_cmds).encode("latin-1", errors="replace")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        b"4 0 obj\n<< /Length " + str(len(stream_data)).encode("ascii") + b" >>\nstream\n" + stream_data + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)

    xref_offset = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    pdf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return bytes(pdf)
