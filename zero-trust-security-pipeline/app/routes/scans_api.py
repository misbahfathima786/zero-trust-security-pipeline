from flask import Blueprint, current_app, jsonify, request, url_for
from flask_login import login_required, current_user

from app.services.scan_queue import (
    ScanQueueError,
    enqueue_scan,
    get_scan_job_status,
)


api_bp = Blueprint("scans_api", __name__)


def _request_files():
    uploaded_files = request.files.getlist("files")
    if not uploaded_files or (len(uploaded_files) == 1 and not uploaded_files[0].filename):
        single_file = request.files.get("file")
        if single_file and single_file.filename:
            uploaded_files = [single_file]
    return [item for item in uploaded_files if item and item.filename]


@api_bp.route("/api/v1/scans", methods=["POST"])
@login_required
def create_scan():
    uploaded_files = _request_files()
    if not uploaded_files:
        return jsonify({
            "error": {
                "code": "missing_files",
                "message": "Please select at least one file or project archive.",
            }
        }), 400

    project_name = request.form.get("project_name", "").strip()
    if not project_name:
        project_name = (
            uploaded_files[0].filename
            if len(uploaded_files) == 1
            else f"Batch ({len(uploaded_files)} files)"
        )
    branch = request.form.get("branch", "main").strip() or "main"

    try:
        scan_id, job_id = enqueue_scan(
            user_id=current_user.id,
            uploaded_files=uploaded_files,
            project_name=project_name,
            branch=branch,
        )
    except ScanQueueError as error:
        return jsonify({
            "error": {"code": "invalid_request", "message": str(error)}
        }), 400
    except Exception as error:
        current_app.logger.exception("Unable to enqueue scan")
        return jsonify({
            "error": {
                "code": "queue_unavailable",
                "message": "The scan could not be queued. Please try again.",
            }
        }), 503

    return jsonify({
        "scan_id": scan_id,
        "job_id": job_id,
        "status": "queued",
        "status_url": url_for("scans_api.scan_status", scan_id=scan_id),
        "redirect_url": url_for("pipeline.detail", run_id=scan_id),
    }), 202


@api_bp.route("/api/v1/scans/<int:scan_id>", methods=["GET"])
@login_required
def scan_status(scan_id):
    status = get_scan_job_status(scan_id, current_user.id)
    if status is None:
        return jsonify({
            "error": {
                "code": "scan_not_found",
                "message": "The requested scan does not exist.",
            }
        }), 404

    response = dict(status)
    response["status_url"] = url_for("scans_api.scan_status", scan_id=scan_id)
    response["redirect_url"] = url_for("pipeline.detail", run_id=scan_id)
    return jsonify(response)
