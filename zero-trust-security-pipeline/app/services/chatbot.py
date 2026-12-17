"""AI Security Assistant service for SecureBuild.

Grounds all build, vulnerability, secret, SBOM, policy, and report answers
in live SecureBuild scan results while also answering general DevSecOps and
software supply chain security questions. Never exposes raw secret values.
"""

import re

from app.services import policy_engine, runs as run_service
from app.services import reports as reports_service
from app.services import sbom as sbom_service

_BUILD_RE = re.compile(r"(?:build|run|#)\s*#?\s*(\d{1,9})", re.IGNORECASE)
_CVE_RE = re.compile(r"(CVE-\d{4}-\d{4,7})", re.IGNORECASE)

_SECURITY_QA = [
    (
        ("supply chain", "software supply chain"),
        "Software supply chain security protects every step of building and delivering software—source code, "
        "third-party dependencies, CI/CD pipelines, and build artifacts—against exposed secrets, vulnerable packages (CVEs), "
        "and unauthorized changes. SecureBuild enforces this using Gitleaks, Trivy, CycloneDX/SPDX SBOMs, and automated policy gates.",
    ),
    (
        ("zero trust", "zero-trust", "fail closed", "fail-closed"),
        "Zero-trust in SecureBuild means never assuming code or dependencies are safe by default. Every upload or commit is "
        "scanned for secrets and CVEs, and if a required scanner fails or violates policy, the pipeline fails closed (Blocked).",
    ),
    (
        ("devsecops", "shift left", "shift-left"),
        "DevSecOps integrates automated security checks directly into the development workflow ('shift-left') so vulnerabilities "
        "and leaked credentials are caught before deployment rather than in production.",
    ),
    (
        ("what is gitleaks", "how does gitleaks", "about gitleaks"),
        "Gitleaks is a static secret-scanning tool that detects hardcoded passwords, API keys, tokens, and private keys "
        "in source files and commit history. SecureBuild redacts all detected values so raw secrets are never exposed in the UI.",
    ),
    (
        ("what is trivy", "how does trivy", "about trivy"),
        "Trivy is a vulnerability scanner that inspects dependency manifests (like requirements.txt or package.json) and project "
        "artifacts against known CVE databases, reporting severity levels (Critical, High, Medium, Low) and fixed versions.",
    ),
    (
        ("what is sbom", "what is cyclonedx", "what is spdx", "about sbom"),
        "An SBOM (Software Bill of Materials) is a formal inventory of all direct and transitive components, versions, and licenses "
        "in your application. Standard formats like CycloneDX and SPDX help teams track dependencies and respond quickly to new CVEs.",
    ),
    (
        ("severity", "cvss", "critical vs high", "severity level"),
        "Vulnerability severities indicate exploitability and potential impact: Critical (immediate risk, often remote code execution "
        "or auth bypass), High (serious data or access risk), Medium (moderate/conditional impact), and Low (minimal risk). "
        "Prioritize Critical and High findings with available fixed versions first.",
    ),
]


def _vuln_counts(run):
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
    return summary, findings


def _secret_info(run):
    sec = run.get("secrets") or {}
    findings = sec.get("findings") or []
    count = sec.get("count")
    if count is None:
        count = len(findings)
    return int(count), findings


def _resolve_target_run(text, all_runs):
    match = _BUILD_RE.search(text)
    if match:
        target_id = match.group(1)
        for r in all_runs:
            if str(r.get("run_id")) == target_id:
                return r, target_id
        return None, target_id
    return (all_runs[0] if all_runs else None), None


def answer_question(message):
    """Return (answer_text, suggested_followups) grounded in live scan & policy data."""
    text = (message or "").strip()
    lower = text.lower()
    all_runs = run_service.list_runs()
    target_run, requested_id = _resolve_target_run(lower, all_runs)

    if requested_id and target_run is None:
        return (
            f"Build #{requested_id} was not found in your scan history. "
            f"You currently have {len(all_runs)} recorded build(s).",
            ["Latest build status", "Summarize security reports", "Policy thresholds"],
        )

    # 1. Specific CVE lookup
    cve_match = _CVE_RE.search(text)
    if cve_match:
        cve_id = cve_match.group(1).upper()
        for r in ([target_run] if target_run else []) + all_runs:
            if not r:
                continue
            for f in (r.get("vulnerabilities") or {}).get("findings") or []:
                fid = (f.get("vuln_id") or f.get("cve") or "").upper()
                if fid == cve_id:
                    pkg = f.get("package") or "unknown"
                    ver = f.get("installed_version") or f.get("version") or "-"
                    sev = (f.get("severity") or "unknown").upper()
                    fix = f.get("fixed_version")
                    fix_msg = f"Upgrade {pkg} to {fix} or later." if fix else "No fixed version listed; review vendor advisory."
                    return (
                        f"{cve_id} ({sev} severity) affects {pkg} ({ver}) in Build #{r['run_id']}.\n"
                        f"- Impact: {f.get('title') or f.get('description') or 'Known dependency vulnerability.'}\n"
                        f"- Recommended Fix: {fix_msg}",
                        [f"Build #{r['run_id']} status", "How to fix findings", "Summarize security reports"],
                    )
        return (
            f"{cve_id} was not detected in any of your recorded builds.",
            ["Vulnerability analysis", "Latest build status"],
        )

    # 2. General Security & DevSecOps Q&A
    for keywords, explanation in _SECURITY_QA:
        if any(kw in lower for kw in keywords):
            return (
                explanation,
                ["Latest build status", "Vulnerability analysis", "SBOM summary", "Policy thresholds"],
            )

    # 3. Report Summary & Top Risks
    if any(k in lower for k in ("summarize", "summary", "report", "risk", "export", "pdf", "csv")):
        ctx = reports_service.build_reports_context(run_id=target_run.get("run_id") if target_run else None)
        ov = ctx["overview"]
        if ov["total_scans"] == 0:
            return (
                "No scan reports exist yet. Upload a project on the Dashboard to generate Gitleaks, Trivy, SBOM, and Policy reports.",
                ["How to start a scan", "What is supply chain security?"],
            )
        sev = ctx["severity_totals"]
        lines = [
            f"Security Report Summary ({ov['total_scans']} total scan(s): {ov['passed_scans']} passed, {ov['failed_scans']} failed/blocked):",
            f"- Vulnerabilities: {ov['total_vulnerabilities']} total ({sev['critical']} Critical, {sev['high']} High, {sev['medium']} Medium, {sev['low']} Low)",
            f"- Exposed Secrets: {ov['total_secrets']} redacted finding(s)",
        ]
        if ctx["selected_run"]:
            sr = ctx["selected_run"]
            lines.append(
                f"- Selected Build #{sr['run_id']} ({sr.get('project_name') or 'project'}): "
                f"Status '{sr.get('overall_status')}', SBOM {ctx['sbom'].get('total_count', 0)} components."
            )
        lines.append("Download PDF, JSON, CSV, CycloneDX, or SPDX reports from the Reports page.")
        return ("\n".join(lines), ["How to fix findings", "Why did the build fail?", "SBOM summary"])

    # 4. Scan History overview
    if any(k in lower for k in ("history", "all build", "all scan", "total scan", "how many build", "how many scan", "failed build")):
        if not all_runs:
            return (
                "No scans have been run yet. Upload a file or archive on the Dashboard to start your first scan.",
                ["How to start a scan", "Policy thresholds"],
            )
        passed = sum(1 for r in all_runs if (r.get("overall_status") or "").lower() == "passed")
        failed = sum(1 for r in all_runs if (r.get("overall_status") or "").lower() in ("failed", "blocked"))
        warn = sum(1 for r in all_runs if (r.get("overall_status") or "").lower() == "warning")
        latest = all_runs[0]
        return (
            f"You have {len(all_runs)} total scan(s): {passed} passed, {failed} failed/blocked, and {warn} warning. "
            f"Latest is Build #{latest['run_id']} ({latest.get('project_name') or 'project'}) with status '{latest['overall_status']}'.",
            ["Summarize security reports", "Vulnerability analysis", "Exposed secrets"],
        )

    # 5. Remediation / Fix guidance
    if any(k in lower for k in ("fix", "remediat", "mitigat", "upgrade", "resolve")):
        if not target_run:
            return (
                "Run a project scan first so I can list specific package upgrades and secret remediation steps.",
                ["How to start a scan", "Policy thresholds"],
            )
        _, findings = _vuln_counts(target_run)
        sec_count, sec_findings = _secret_info(target_run)
        steps = []
        if sec_count > 0:
            files = ", ".join(sorted({s.get("file", "-") for s in sec_findings})[:3])
            steps.append(
                f"1. Secrets ({sec_count} found in {files}): Rotate exposed credentials immediately, remove them from source/git history, and load them via environment variables or a secret manager."
            )
        fixable = [f for f in findings if f.get("fixed_version")]
        if fixable:
            upgrades = "; ".join(
                f"{f.get('package')} -> {f.get('fixed_version')} ({f.get('vuln_id') or f.get('cve')})"
                for f in fixable[:4]
            )
            steps.append(f"2. Dependencies: Upgrade vulnerable packages: {upgrades}.")
        if not steps:
            return (
                f"Build #{target_run['run_id']} has no actionable secret or fixable CVE findings right now.",
                ["SBOM summary", "Policy thresholds"],
            )
        return ("\n".join(steps), ["Vulnerability analysis", "Policy thresholds", "Summarize security reports"])

    # 6. SBOM & Component Assistance
    if any(k in lower for k in ("sbom", "cyclonedx", "spdx", "dependenc", "component", "license", "package")):
        run_id = target_run.get("run_id") if target_run else None
        sbom_data = sbom_service.enrich_sbom_view_data(sbom_service.get_sbom_data(run_id), run_id=run_id)
        comps = sbom_data.get("components", [])
        for c in comps:
            cname = c.get("name", "").lower()
            if cname and re.search(rf"\b{re.escape(cname)}\b", lower):
                return (
                    f"Package '{c['name']}' (v{c['version']}, {c['type']} dependency)\n"
                    f"- Ecosystem: {c.get('ecosystem', 'Python')} | License: {c['license']}\n"
                    f"- Vulnerability Status: {c.get('vulnerability_status', 'None')}",
                    ["SBOM summary", "Vulnerability analysis", "Summarize security reports"],
                )
        top_lics = ", ".join(f"{b['license']} ({b['count']})" for b in sbom_data.get("license_breakdown", [])[:3])
        vuln_pkgs = [c["name"] for c in comps if c.get("vulnerability_count", 0) > 0]
        vuln_note = f" Vulnerable components: {', '.join(vuln_pkgs[:4])}." if vuln_pkgs else " No vulnerable SBOM components flagged."
        return (
            f"SBOM for Build #{sbom_data.get('run_id') or '-'} tracks {sbom_data['total_count']} components "
            f"({sbom_data['direct_count']} direct, {sbom_data['transitive_count']} transitive).\n"
            f"- Top Licenses: {top_lics or 'N/A'}.{vuln_note}\n"
            f"- Export CycloneDX (.json) or SPDX (.spdx.json) from the SBOM or Reports page.",
            ["Vulnerability analysis", "Summarize security reports", "Policy thresholds"],
        )

    # 7. Vulnerability Analysis
    if "vulner" in lower or "cve" in lower or "trivy" in lower:
        if not target_run:
            return ("Run a project scan first, then vulnerability findings will appear here.", ["How to start a scan"])
        counts, findings = _vuln_counts(target_run)
        total = sum(counts.values())
        if total == 0:
            return (
                f"Build #{target_run['run_id']} has 0 vulnerabilities detected by Trivy.",
                ["Exposed secrets", "SBOM summary", "Policy thresholds"],
            )
        top_lines = [
            f"- {f.get('vuln_id') or f.get('cve') or 'CVE'} | {f.get('package')} {f.get('installed_version') or f.get('version') or ''} "
            f"({(f.get('severity') or 'low').upper()}) -> Fix: {f.get('fixed_version') or 'Check advisory'}"
            for f in findings[:3] if f.get("package")
        ]
        detail = ("\n" + "\n".join(top_lines)) if top_lines else ""
        return (
            f"Build #{target_run['run_id']} has {total} vulnerabilities "
            f"({counts['critical']} Critical, {counts['high']} High, {counts['medium']} Medium, {counts['low']} Low):{detail}",
            ["How to fix findings", "SBOM summary", "Summarize security reports"],
        )

    # 8. Secret Detection Help (strictly redacted)
    if "secret" in lower or "gitleaks" in lower or "credential" in lower or "api key" in lower or "password" in lower:
        if not target_run:
            return ("Run a project scan first, then secret findings will appear here.", ["How to start a scan"])
        count, findings = _secret_info(target_run)
        if count == 0:
            return (
                f"Build #{target_run['run_id']} detected 0 potential secrets in Gitleaks.",
                ["Vulnerability analysis", "Latest build status"],
            )
        locs = "\n".join(
            f"- {f.get('rule', 'Secret')} in {f.get('file', '-')}:{f.get('line', '-')} [REDACTED]"
            for f in findings[:4]
        )
        return (
            f"Build #{target_run['run_id']} detected {count} potential secret{'s' if count != 1 else ''} "
            f"(raw values are redacted for security):\n{locs}\n"
            f"Recommended action: Rotate the exposed credential(s), remove them from source/git history, and use environment variables.",
            ["How to fix findings", "Policy thresholds"],
        )

    # 9. Policy Assistance & Why a pipeline passed/failed
    if "policy" in lower or "rule" in lower or "gate" in lower or "fail" in lower or "block" in lower or "why" in lower:
        policy_data = policy_engine.load_policy()
        msg = (
            f"Active Policy Thresholds: max {policy_data['max_allowed_secrets']} secrets, "
            f"max {policy_data['vulnerabilities']['max_critical']} Critical, "
            f"max {policy_data['vulnerabilities']['max_high']} High, and "
            f"max {policy_data['vulnerabilities']['max_medium_warnings']} Medium warnings."
        )
        if target_run:
            pol = target_run.get("policy") or {}
            failed_rules = [
                f"{r.get('name')} ({r.get('message') or 'threshold exceeded'})"
                for r in pol.get("rules") or []
                if (r.get("status") or "").lower() in ("failed", "blocked")
            ]
            if failed_rules:
                msg += f"\nBuild #{target_run['run_id']} failed/blocked due to: {'; '.join(failed_rules)}."
            else:
                msg += f"\nBuild #{target_run['run_id']} status is '{target_run.get('overall_status')}' (policy: {pol.get('result') or 'evaluated'})."
        return (msg, ["How to fix findings", "Latest build status", "Summarize security reports"])

    # 10. Latest / build / status / scan assistance
    if any(word in lower for word in ("latest", "build", "status")):
        if not target_run:
            return (
                "You have no builds yet. Upload a project on the Dashboard to start the first scan.",
                ["How to start a scan", "What is supply chain security?"],
            )
        counts, _ = _vuln_counts(target_run)
        sec_count, _ = _secret_info(target_run)
        return (
            f"Build #{target_run['run_id']} ({target_run.get('project_name') or 'project'}) has status '{target_run['overall_status']}'.\n"
            f"- Policy Result: {(target_run.get('policy') or {}).get('result', 'unknown')}\n"
            f"- Findings: {sum(counts.values())} vulnerabilities, {sec_count} redacted secret(s).",
            ["Vulnerability analysis", "Exposed secrets", "How to fix findings"],
        )

    # 11. Upload / start scan
    if any(word in lower for word in ("upload", "start", "scan", "how")):
        return (
            "To run a scan: open the Dashboard, drag and drop your source files, manifest (requirements.txt, package.json), "
            "or ZIP archive, enter an optional project name and branch, and click 'Upload & Start Security Scan'.",
            ["Latest build status", "Policy thresholds", "What is Trivy?"],
        )

    return (
        "I am your SecureBuild AI Security Assistant. Ask me about:\n"
        "- Build & Scan Status (e.g., 'build #42 status' or 'why did the build fail?')\n"
        "- Vulnerability Analysis & CVEs (e.g., 'vulnerability analysis' or 'CVE-2023-...')\n"
        "- Secret Detection & Remediation (redacted Gitleaks findings)\n"
        "- SBOM Components & Licenses (CycloneDX / SPDX)\n"
        "- Policy Rules, Report Summaries, or DevSecOps concepts.",
        ["Latest build status", "Vulnerability analysis", "SBOM summary", "Summarize security reports"],
    )
