from datetime import datetime, timezone

from app.extensions import db


class ScanJob(db.Model):
    __tablename__ = "scan_jobs"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    status = db.Column(db.String(20), nullable=False, default="queued", index=True)
    payload_json = db.Column(db.Text, nullable=False)
    result_json = db.Column(db.Text, nullable=True)
    error = db.Column(db.Text, nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    started_at = db.Column(db.DateTime(timezone=True), nullable=True)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    user = db.relationship("User", backref=db.backref("scan_jobs", lazy="dynamic"))

    def __repr__(self):
        return f"<ScanJob #{self.scan_id} status={self.status}>"
