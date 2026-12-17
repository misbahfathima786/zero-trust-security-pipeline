"""Database-backed background scan queue and worker."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
import time

from flask import current_app
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

from app.extensions import db
from app.models.scan import ScanRun
from app.models.scan_job import ScanJob
from app.services import pipeline_runner
from app.services.result_schema import normalize_run


class ScanQueueError(Exception):
    pass


def _timestamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _placeholder_run(scan_id, project_name, branch, timestamp):
    stages = [
        {"key": "file_validation", "status": "pending", "started_at": timestamp, "duration_s": 0},
        {"key": "project_extraction", "status": "pending", "started_at": timestamp, "duration_s": 0},
        {"key": "gitleaks", "status": "pending", "started_at": timestamp, "duration_s": 0},
        {"key": "trivy", "status": "pending", "started_at": timestamp, "duration_s": 0},
        {"key": "sbom", "status": "pending", "started_at": timestamp, "duration_s": 0},
        {"key": "policy", "status": "pending", "started_at": timestamp, "duration_s": 0},
        {"key": "final_assessment", "status": "pending", "started_at": timestamp, "duration_s": 0},
    ]
    run_data = {
        "run_id": scan_id,
        "commit": "queued",
        "branch": branch,
        "trigger": "manual_upload",
        "timestamp": timestamp,
        "overall_status": "pending",
        "duration_s": 0,
        "stages": stages,
        "secrets": {"count": None, "findings": []},
        "vulnerabilities": {"counts": None, "findings": []},
        "policy": {"result": None, "rules": []},
        "sbom_artifact": None,
        "artifacts": [],
        "logs": {
            "build": [{"time": timestamp[11:19], "level": "info", "message": "Scan queued for background processing."}],
            "scans": [],
        },
        "timeline": [],
        "user_id": None,
        "project_name": project_name,
    }
    run_data["normalized"] = normalize_run(run_data)
    return run_data


def _next_scan_id():
    return (db.session.query(db.func.max(ScanRun.run_id)).scalar() or 100) + 1


def enqueue_scan(user_id, uploaded_files, project_name, branch="main"):
    """Persist uploads and enqueue a scan without running scanners inline."""
    if not uploaded_files:
        raise ScanQueueError("Please select at least one file or project archive.")

    scan_id = _next_scan_id()
    timestamp = _timestamp()
    instance_dir = Path(__file__).resolve().parents[2] / "instance"
    storage_root = instance_dir / "uploads" / f"user_{user_id}" / f"run_{scan_id}"
    workspace = storage_root / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)

    saved_paths = []
    try:
        for uploaded_file in uploaded_files:
            filename = secure_filename(uploaded_file.filename)
            if not filename:
                raise ScanQueueError("An uploaded file has an invalid filename.")
            destination = workspace / filename
            uploaded_file.save(destination)
            saved_paths.append(str(destination))

        placeholder = _placeholder_run(scan_id, project_name, branch, timestamp)
        placeholder["user_id"] = user_id
        scan_record = ScanRun(
            run_id=scan_id,
            user_id=user_id,
            commit="queued",
            branch=branch,
            trigger="manual_upload",
            overall_status="pending",
            duration_s=0,
            timestamp=timestamp,
            data_json=json.dumps(placeholder),
        )
        db.session.add(scan_record)
        db.session.flush()

        payload = {
            "scan_id": scan_id,
            "user_id": user_id,
            "project_name": project_name,
            "branch": branch,
            "files": [
                {"path": path, "filename": Path(path).name}
                for path in saved_paths
            ],
        }
        job = ScanJob(
            scan_id=scan_id,
            user_id=user_id,
            status="queued",
            payload_json=json.dumps(payload),
        )
        db.session.add(job)
        db.session.commit()
        return scan_id, job.id
    except Exception:
        db.session.rollback()
        for path in saved_paths:
            try:
                os.remove(path)
            except OSError:
                pass
        raise


def _mark_failed(scan_id, error):
    scan = ScanRun.query.filter_by(run_id=scan_id).first()
    if scan:
        run_data = scan.get_data()
        run_data["overall_status"] = "blocked"
        run_data["duration_s"] = run_data.get("duration_s", 0)
        run_data["logs"]["build"].append({
            "time": _timestamp()[11:19],
            "level": "error",
            "message": f"Background scan failed: {error}",
        })
        run_data["normalized"] = normalize_run(run_data)
        scan.overall_status = "blocked"
        scan.set_data(run_data)


def process_scan_job(scan_id):
    """Process one queued scan. Intended for the worker thread or tests."""
    job = ScanJob.query.filter_by(scan_id=scan_id).first()
    if not job:
        raise ScanQueueError(f"Scan job #{scan_id} was not found.")

    job.status = "running"
    job.started_at = datetime.now(timezone.utc)
    db.session.commit()

    streams = []
    try:
        payload = json.loads(job.payload_json)
        uploaded_files = []
        for item in payload["files"]:
            stream = open(item["path"], "rb")
            streams.append(stream)
            uploaded_files.append(FileStorage(stream=stream, filename=item["filename"]))

        success, run_id, message = pipeline_runner.run_pipeline(
            user_id=payload["user_id"],
            uploaded_files=uploaded_files,
            project_name=payload["project_name"],
            custom_branch=payload["branch"],
            run_id=payload["scan_id"],
        )
        scan = ScanRun.query.filter_by(run_id=run_id).first()
        normalized = scan.get_data().get("normalized") if scan else None

        job.status = "completed"
        job.result_json = json.dumps(normalized or normalize_run({
            "run_id": run_id,
            "overall_status": "blocked",
            "timestamp": _timestamp(),
            "duration_s": 0,
        }))
        job.error = None if success else message
        job.completed_at = datetime.now(timezone.utc)
        db.session.commit()
        return success, run_id, message
    except Exception as error:
        db.session.rollback()
        job = ScanJob.query.filter_by(scan_id=scan_id).first()
        job.status = "failed"
        job.error = str(error)
        job.completed_at = datetime.now(timezone.utc)
        _mark_failed(scan_id, str(error))
        db.session.commit()
        current_app.logger.exception("Background scan job #%s failed", scan_id)
        return False, scan_id, str(error)
    finally:
        for stream in streams:
            stream.close()


def get_scan_job_status(scan_id, user_id):
    job = ScanJob.query.filter_by(scan_id=scan_id, user_id=user_id).first()
    if not job:
        return None

    scan = ScanRun.query.filter_by(run_id=scan_id, user_id=user_id).first()
    response = {
        "scan_id": scan_id,
        "status": job.status,
        "pipeline_status": scan.overall_status if scan else None,
        "error": job.error,
    }
    if job.result_json:
        response["result"] = json.loads(job.result_json)
    return response


def _worker_loop(app):
    poll_seconds = app.config.get("SCAN_QUEUE_POLL_SECONDS", 1)
    while True:
        try:
            with app.app_context():
                job = (
                    ScanJob.query.filter_by(status="queued")
                    .order_by(ScanJob.created_at.asc())
                    .first()
                )
                if job:
                    process_scan_job(job.scan_id)
        except Exception:
            app.logger.exception("Scan queue worker iteration failed")
        time.sleep(poll_seconds)


def start_scan_worker(app):
    if not app.config.get("SCAN_WORKER_ENABLED", False):
        return
    if app.extensions.get("securebuild_scan_worker"):
        return

    worker = threading.Thread(
        target=_worker_loop,
        args=(app,),
        name="securebuild-scan-worker",
        daemon=True,
    )
    app.extensions["securebuild_scan_worker"] = worker
    worker.start()
