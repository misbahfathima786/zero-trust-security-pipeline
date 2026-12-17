"""Database models for Policy Center rules and evaluation history."""

from datetime import datetime, timezone
import json

from app.extensions import db


class SecurityPolicy(db.Model):
    __tablename__ = "security_policies"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    category = db.Column(db.String(40), nullable=False, index=True)  # vulnerability, secret, dependency, sbom
    rule_key = db.Column(db.String(60), nullable=False, index=True)
    action = db.Column(db.String(20), nullable=False, default="block")  # block, warn, allow
    threshold = db.Column(db.Integer, nullable=False, default=0)
    config_json = db.Column(db.Text, nullable=False, default="{}")
    description = db.Column(db.String(255), nullable=False, default="")
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    is_system = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def get_config(self):
        try:
            data = json.loads(self.config_json or "{}")
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def set_config(self, config):
        self.config_json = json.dumps(config or {})


class PolicyEvaluation(db.Model):
    __tablename__ = "policy_evaluations"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, nullable=True, index=True)
    project_name = db.Column(db.String(120), nullable=False, default="Project")
    decision = db.Column(db.String(20), nullable=False, default="PASS")  # PASS, FAIL, REVIEW
    pipeline_result = db.Column(db.String(20), nullable=False, default="passed")  # passed, failed, warning
    violations_count = db.Column(db.Integer, nullable=False, default=0)
    warnings_count = db.Column(db.Integer, nullable=False, default=0)
    passed_count = db.Column(db.Integer, nullable=False, default=0)
    reasons_json = db.Column(db.Text, nullable=False, default="[]")
    rules_json = db.Column(db.Text, nullable=False, default="[]")
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def get_reasons(self):
        try:
            return json.loads(self.reasons_json or "[]")
        except Exception:
            return []

    def get_rules(self):
        try:
            return json.loads(self.rules_json or "[]")
        except Exception:
            return []
