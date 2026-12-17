"""Security Policy Evaluation Engine & Database Policy Center Service.

Stores configurable policies and evaluation history in the database while
maintaining full compatibility with security/policies/security-policy.yaml.
Evaluates Gitleaks (secrets), Trivy (vulnerabilities/dependencies), and SBOM
findings to produce PASS, FAIL, or REVIEW decisions with clear reasons.
"""

import copy
import json
from pathlib import Path
from flask import has_app_context
import yaml

from app.extensions import db
from app.models.policy import PolicyEvaluation, SecurityPolicy

POLICY_FILE = Path(__file__).resolve().parents[2] / "security" / "policies" / "security-policy.yaml"

DEFAULT_POLICY = {
    "fail_on_secrets": True,
    "max_allowed_secrets": 0,
    "vulnerabilities": {
        "fail_on_critical": True,
        "max_critical": 0,
        "fail_on_high": True,
        "max_high": 0,
        "warn_on_medium": True,
        "max_medium_warnings": 5,
    },
}

DEFAULT_DB_POLICIES = [
    {
        "name": "Block Exposed Secrets",
        "category": "secret",
        "rule_key": "secret_detection",
        "action": "block",
        "threshold": 0,
        "config": {},
        "description": "Block pipeline when Gitleaks detects exposed credentials or API keys.",
        "enabled": True,
        "is_system": True,
    },
    {
        "name": "Critical Vulnerabilities Gate",
        "category": "vulnerability",
        "rule_key": "vuln_critical",
        "action": "block",
        "threshold": 0,
        "config": {},
        "description": "Block builds exceeding allowed Critical CVE findings.",
        "enabled": True,
        "is_system": True,
    },
    {
        "name": "High Vulnerabilities Gate",
        "category": "vulnerability",
        "rule_key": "vuln_high",
        "action": "block",
        "threshold": 0,
        "config": {},
        "description": "Block builds exceeding allowed High CVE findings.",
        "enabled": True,
        "is_system": True,
    },
    {
        "name": "Medium Vulnerabilities Review",
        "category": "vulnerability",
        "rule_key": "vuln_medium",
        "action": "warn",
        "threshold": 5,
        "config": {},
        "description": "Flag builds for review when Medium CVE findings exceed threshold.",
        "enabled": True,
        "is_system": True,
    },
    {
        "name": "Low Vulnerabilities Monitor",
        "category": "vulnerability",
        "rule_key": "vuln_low",
        "action": "allow",
        "threshold": 25,
        "config": {},
        "description": "Track Low severity vulnerabilities without blocking delivery.",
        "enabled": True,
        "is_system": True,
    },
    {
        "name": "Flag Vulnerable & Unapproved Packages",
        "category": "dependency",
        "rule_key": "dependency_check",
        "action": "warn",
        "threshold": 0,
        "config": {"blocked_packages": []},
        "description": "Flag vulnerable, outdated (fix available), or unapproved dependencies.",
        "enabled": True,
        "is_system": True,
    },
    {
        "name": "Require SBOM & License Compliance",
        "category": "sbom",
        "rule_key": "sbom_compliance",
        "action": "warn",
        "threshold": 0,
        "config": {"disallowed_licenses": ["AGPL-3.0", "GPL-3.0"]},
        "description": "Verify SBOM generation and check components against disallowed licenses.",
        "enabled": True,
        "is_system": True,
    },
]


def _db_ready():
    if not has_app_context():
        return False
    try:
        db.create_all()
        return True
    except Exception:
        return False


def ensure_default_policies():
    """Ensure default policy rules exist in the database."""
    if not _db_ready():
        return []
    existing = SecurityPolicy.query.order_by(SecurityPolicy.id.asc()).all()
    if existing:
        return existing

    yaml_policy = load_policy()
    vuln = yaml_policy.get("vulnerabilities", {})
    overrides = {
        "secret_detection": (
            "block" if yaml_policy.get("fail_on_secrets", True) else "allow",
            int(yaml_policy.get("max_allowed_secrets", 0)),
            bool(yaml_policy.get("fail_on_secrets", True)),
        ),
        "vuln_critical": (
            "block" if vuln.get("fail_on_critical", True) else "allow",
            int(vuln.get("max_critical", 0)),
            bool(vuln.get("fail_on_critical", True)),
        ),
        "vuln_high": (
            "block" if vuln.get("fail_on_high", True) else "allow",
            int(vuln.get("max_high", 0)),
            bool(vuln.get("fail_on_high", True)),
        ),
        "vuln_medium": (
            "warn" if vuln.get("warn_on_medium", True) else "allow",
            int(vuln.get("max_medium_warnings", 5)),
            bool(vuln.get("warn_on_medium", True)),
        ),
    }

    created = []
    for item in DEFAULT_DB_POLICIES:
        action, threshold, enabled = overrides.get(
            item["rule_key"],
            (item["action"], item["threshold"], item["enabled"]),
        )
        row = SecurityPolicy(
            name=item["name"],
            category=item["category"],
            rule_key=item["rule_key"],
            action=action,
            threshold=threshold,
            description=item["description"],
            enabled=enabled,
            is_system=item["is_system"],
        )
        row.set_config(item["config"])
        db.session.add(row)
        created.append(row)
    db.session.commit()
    return created


def list_policies():
    if not _db_ready():
        return []
    return ensure_default_policies()


def create_policy(name, category, rule_key, action, threshold=0, description="", config=None, enabled=True):
    ensure_default_policies()
    row = SecurityPolicy(
        name=name.strip(),
        category=category.strip().lower(),
        rule_key=rule_key.strip().lower(),
        action=action.strip().lower(),
        threshold=max(0, int(threshold or 0)),
        description=(description or "").strip(),
        enabled=bool(enabled),
        is_system=False,
    )
    row.set_config(config or {})
    db.session.add(row)
    db.session.commit()
    return row


def update_policy(policy_id, name, category, rule_key, action, threshold=0, description="", config=None, enabled=True):
    row = db.session.get(SecurityPolicy, int(policy_id))
    if not row:
        return None
    row.name = name.strip()
    row.category = category.strip().lower()
    row.rule_key = rule_key.strip().lower()
    row.action = action.strip().lower()
    row.threshold = max(0, int(threshold or 0))
    row.description = (description or "").strip()
    row.enabled = bool(enabled)
    if config is not None:
        row.set_config(config)
    db.session.commit()
    return row


def toggle_policy(policy_id):
    row = db.session.get(SecurityPolicy, int(policy_id))
    if not row:
        return None
    row.enabled = not row.enabled
    db.session.commit()
    return row


def delete_policy(policy_id):
    row = db.session.get(SecurityPolicy, int(policy_id))
    if not row:
        return False
    db.session.delete(row)
    db.session.commit()
    return True


def reset_policies_to_defaults():
    save_policy(copy.deepcopy(DEFAULT_POLICY))
    if _db_ready():
        SecurityPolicy.query.delete()
        db.session.commit()
        return ensure_default_policies()
    return []


def list_evaluations(limit=25):
    if not _db_ready():
        return []
    return (
        PolicyEvaluation.query.order_by(PolicyEvaluation.created_at.desc(), PolicyEvaluation.id.desc())
        .limit(limit)
        .all()
    )


def load_policy():
    """Load security policy configuration from YAML file or default fallback."""
    if POLICY_FILE.is_file():
        try:
            with open(POLICY_FILE, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
                if isinstance(data, dict) and "policy" in data:
                    policy = copy.deepcopy(DEFAULT_POLICY)
                    policy.update(data["policy"])
                    policy["vulnerabilities"] = {
                        **DEFAULT_POLICY["vulnerabilities"],
                        **data["policy"].get("vulnerabilities", {}),
                    }
                    return policy
        except Exception:
            pass
    return copy.deepcopy(DEFAULT_POLICY)


def save_policy(policy):
    """Persist validated policy settings to YAML and sync matching DB rules."""
    document = {"version": "1.0", "policy": policy}
    POLICY_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary_file = POLICY_FILE.with_suffix(POLICY_FILE.suffix + ".tmp")
    with open(temporary_file, "w", encoding="utf-8") as policy_file:
        yaml.safe_dump(document, policy_file, sort_keys=False)
    temporary_file.replace(POLICY_FILE)

    if _db_ready():
        ensure_default_policies()
        vuln = policy.get("vulnerabilities", {})
        sync_map = {
            "secret_detection": (
                bool(policy.get("fail_on_secrets", True)),
                int(policy.get("max_allowed_secrets", 0)),
                "block" if policy.get("fail_on_secrets", True) else "allow",
            ),
            "vuln_critical": (
                bool(vuln.get("fail_on_critical", True)),
                int(vuln.get("max_critical", 0)),
                "block" if vuln.get("fail_on_critical", True) else "allow",
            ),
            "vuln_high": (
                bool(vuln.get("fail_on_high", True)),
                int(vuln.get("max_high", 0)),
                "block" if vuln.get("fail_on_high", True) else "allow",
            ),
            "vuln_medium": (
                bool(vuln.get("warn_on_medium", True)),
                int(vuln.get("max_medium_warnings", 5)),
                "warn" if vuln.get("warn_on_medium", True) else "allow",
            ),
        }
        for key, (enabled, threshold, action) in sync_map.items():
            row = SecurityPolicy.query.filter_by(rule_key=key).first()
            if row:
                row.enabled = enabled
                row.threshold = threshold
                row.action = action
        db.session.commit()


def _apply_action(action, exceeded, rule_name, category, ok_detail, fail_detail, logs):
    if action == "allow":
        logs.append(f"[policy] ALLOWED: Rule '{rule_name}' ({ok_detail}).")
        return {"name": rule_name, "category": category, "action": action, "result": "passed", "detail": ok_detail}
    if not exceeded:
        logs.append(f"[policy] PASSED: Rule '{rule_name}'.")
        return {"name": rule_name, "category": category, "action": action, "result": "passed", "detail": ok_detail}
    if action == "warn":
        logs.append(f"[policy] WARNING: Rule '{rule_name}' ({fail_detail}).")
        return {"name": rule_name, "category": category, "action": action, "result": "warning", "detail": fail_detail}
    logs.append(f"[policy] VIOLATION: Rule '{rule_name}' failed ({fail_detail}).")
    return {"name": rule_name, "category": category, "action": action, "result": "failed", "detail": fail_detail}


def _evaluate_single_rule(rule_obj, secrets_result, trivy_result, sbom_components, logs):
    key = rule_obj["rule_key"]
    name = rule_obj["name"]
    category = rule_obj["category"]
    action = rule_obj["action"]
    threshold = int(rule_obj.get("threshold", 0) or 0)
    config = rule_obj.get("config") or {}

    if not rule_obj.get("enabled", True):
        return {"name": name, "category": category, "action": action, "result": "skipped", "detail": "Rule disabled in Policy Center"}

    secrets_count = int(secrets_result.get("count") or 0)
    trivy_counts = trivy_result.get("counts") or {"critical": 0, "high": 0, "medium": 0, "low": 0}
    trivy_findings = trivy_result.get("findings") or []
    is_trivy_applicable = trivy_result.get("is_applicable", True)

    if category == "secret" or key == "secret_detection":
        exceeded = secrets_count > threshold
        return _apply_action(
            action,
            exceeded,
            name,
            category,
            "No secrets found" if secrets_count == 0 else f"{secrets_count} secret(s) within limit ({threshold})",
            f"{secrets_count} potential secret{'s' if secrets_count != 1 else ''} found (max allowed: {threshold})",
            logs,
        )

    if category == "vulnerability" or key.startswith("vuln_"):
        if not is_trivy_applicable:
            return {
                "name": name,
                "category": category,
                "action": action,
                "result": "passed",
                "detail": "Not applicable (no package manifest in upload)",
            }
        sev = key.replace("vuln_", "") if key.startswith("vuln_") else "critical"
        if sev not in ("critical", "high", "medium", "low"):
            sev = "critical"
        count = int(trivy_counts.get(sev, 0) or 0)
        return _apply_action(
            action,
            count > threshold,
            name,
            category,
            f"{count} {sev} finding(s) (max allowed: {threshold})",
            f"{count} {sev} vulnerabilit{'ies' if count != 1 else 'y'} found (max allowed: {threshold})",
            logs,
        )

    if category == "dependency" or key == "dependency_check":
        blocked_pkgs = {p.strip().lower() for p in config.get("blocked_packages", []) if p and p.strip()}
        flagged = []
        for f in trivy_findings:
            pkg = (f.get("package") or "").strip().lower()
            if f.get("fixed_version") or (pkg and pkg in blocked_pkgs):
                flagged.append(f.get("package") or "unknown")
        for c in sbom_components or []:
            cname = (c.get("name") or "").strip().lower()
            if cname and cname in blocked_pkgs:
                flagged.append(c.get("name"))
        unique_flagged = sorted(set(flagged))
        return _apply_action(
            action,
            len(unique_flagged) > threshold,
            name,
            category,
            "All dependencies within policy limits",
            f"{len(unique_flagged)} flagged/outdated package(s): {', '.join(unique_flagged[:5])}",
            logs,
        )

    if category == "sbom" or key == "sbom_compliance":
        comps = sbom_components or []
        disallowed = {lic.strip().upper() for lic in config.get("disallowed_licenses", []) if lic and lic.strip()}
        bad_lics = [
            f"{c.get('name')} ({c.get('license')})"
            for c in comps
            if (c.get("license") or "").strip().upper() in disallowed
        ]
        if not comps and is_trivy_applicable:
            return _apply_action(
                action,
                True,
                name,
                category,
                "SBOM verified",
                "SBOM components missing for dependency manifest",
                logs,
            )
        return _apply_action(
            action,
            len(bad_lics) > threshold,
            name,
            category,
            f"SBOM verified ({len(comps)} component(s))",
            f"Disallowed license(s) detected: {', '.join(bad_lics[:4])}",
            logs,
        )

    return {"name": name, "category": category, "action": action, "result": "passed", "detail": "Evaluated"}


def evaluate_policy(secrets_result, trivy_result, sbom_components=None, run_id=None, project_name=None, persist=True):
    """Evaluate pipeline scan findings against database/YAML security policies."""
    logs = ["[policy] Loading security policy rules..."]

    if _db_ready():
        db_rows = ensure_default_policies()
        rule_defs = [
            {
                "name": r.name,
                "category": r.category,
                "rule_key": r.rule_key,
                "action": r.action,
                "threshold": r.threshold,
                "config": r.get_config(),
                "enabled": r.enabled,
            }
            for r in db_rows
        ]
    else:
        policy = load_policy()
        vuln = policy.get("vulnerabilities", {})
        rule_defs = [
            {
                "name": "Block secrets detected",
                "category": "secret",
                "rule_key": "secret_detection",
                "action": "block",
                "threshold": policy.get("max_allowed_secrets", 0),
                "config": {},
                "enabled": policy.get("fail_on_secrets", True),
            },
            {
                "name": "Block critical vulnerabilities",
                "category": "vulnerability",
                "rule_key": "vuln_critical",
                "action": "block",
                "threshold": vuln.get("max_critical", 0),
                "config": {},
                "enabled": vuln.get("fail_on_critical", True),
            },
            {
                "name": "Block high vulnerabilities",
                "category": "vulnerability",
                "rule_key": "vuln_high",
                "action": "block",
                "threshold": vuln.get("max_high", 0),
                "config": {},
                "enabled": vuln.get("fail_on_high", True),
            },
            {
                "name": "Warn on medium vulnerabilities",
                "category": "vulnerability",
                "rule_key": "vuln_medium",
                "action": "warn",
                "threshold": vuln.get("max_medium_warnings", 5),
                "config": {},
                "enabled": vuln.get("warn_on_medium", True),
            },
        ]

    rules = [
        _evaluate_single_rule(rule_def, secrets_result or {}, trivy_result or {}, sbom_components, logs)
        for rule_def in rule_defs
    ]

    violations_count = sum(1 for r in rules if r["result"] == "failed")
    warnings_count = sum(1 for r in rules if r["result"] == "warning")
    passed_count = sum(1 for r in rules if r["result"] == "passed")

    if violations_count > 0:
        overall = "failed"
        decision = "FAIL"
        reasons = [f"{r['name']}: {r['detail']}" for r in rules if r["result"] == "failed"]
    elif warnings_count > 0:
        overall = "warning"
        decision = "REVIEW"
        reasons = [f"{r['name']}: {r['detail']}" for r in rules if r["result"] == "warning"]
    else:
        overall = "passed"
        decision = "PASS"
        reasons = ["All enabled security policies passed."]

    logs.append(f"[policy] Final decision: {decision} ({overall.upper()}) — {violations_count} violation(s), {warnings_count} warning(s).")

    if persist and _db_ready():
        try:
            eval_row = PolicyEvaluation(
                scan_id=int(run_id) if run_id is not None and str(run_id).isdigit() else None,
                project_name=(project_name or (f"Build #{run_id}" if run_id else "Pipeline Scan"))[:120],
                decision=decision,
                pipeline_result=overall,
                violations_count=violations_count,
                warnings_count=warnings_count,
                passed_count=passed_count,
                reasons_json=json.dumps(reasons),
                rules_json=json.dumps(rules),
            )
            db.session.add(eval_row)
            db.session.commit()
        except Exception:
            db.session.rollback()

    return {
        "result": overall,
        "decision": decision,
        "reasons": reasons,
        "rules": rules,
        "violations_count": violations_count,
        "passed_count": passed_count,
        "warnings_count": warnings_count,
        "logs": logs,
    }


def evaluate_scan_run(run_id):
    """Evaluate an existing ScanRun/sample run against current database policies."""
    from app.services import runs as run_service

    run = run_service.get_run(run_id)
    if not run:
        return None

    secrets_res = run.get("secrets") or {"count": 0, "findings": []}
    vuln_data = run.get("vulnerabilities") or {}
    counts = vuln_data.get("counts")
    trivy_res = {
        "counts": counts or {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "findings": vuln_data.get("findings") or [],
        "is_applicable": counts is not None or bool(vuln_data.get("findings")),
    }
    sbom_components = run.get("sbom_components") or []

    return evaluate_policy(
        secrets_result=secrets_res,
        trivy_result=trivy_res,
        sbom_components=sbom_components,
        run_id=run.get("run_id"),
        project_name=run.get("project_name") or f"Build #{run.get('run_id')}",
        persist=True,
    )
