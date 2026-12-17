from flask import Blueprint, current_app, render_template, request, redirect, url_for, flash, jsonify
from flask_login import login_required, current_user

from app.services import runs as run_service
from app.services.scan_queue import (
    ScanQueueError,
    enqueue_scan,
    get_scan_job_status,
)

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
@login_required
def index():
    runs = run_service.list_runs()
    total_scans = len(runs)
    passed_scans = sum(1 for r in runs if r.get("overall_status") == "passed")
    failed_scans = sum(1 for r in runs if r.get("overall_status") == "failed")
    warning_scans = sum(1 for r in runs if r.get("overall_status") == "warning")
    latest_scan = runs[0] if runs else None

    # Calculate detected secrets and vulnerabilities count for latest scan
    latest_secrets = latest_scan["secrets"]["count"] if latest_scan and latest_scan.get("secrets") else None
    latest_vulns = None
    if latest_scan and latest_scan.get("vulnerabilities") and latest_scan["vulnerabilities"].get("counts"):
        latest_vulns = sum(latest_scan["vulnerabilities"]["counts"].values())

    return render_template(
        "dashboard/index.html",
        user=current_user,
        runs=runs,
        total_scans=total_scans,
        passed_scans=passed_scans,
        failed_scans=failed_scans,
        warning_scans=warning_scans,
        latest_scan=latest_scan,
        latest_secrets=latest_secrets,
        latest_vulns=latest_vulns,
        is_sample=run_service.is_sample_data(),
    )


@dashboard_bp.route("/upload", methods=["POST"])
@login_required
def upload():
    """Handle project file or archive upload and trigger security pipeline."""
    uploaded_files = request.files.getlist("files")
    # Also support single 'file' input if submitted that way
    if not uploaded_files or (len(uploaded_files) == 1 and not uploaded_files[0].filename):
        single_file = request.files.get("file")
        if single_file and single_file.filename:
            uploaded_files = [single_file]

    # Filter out empty entries
    uploaded_files = [f for f in uploaded_files if f and f.filename]

    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json

    if not uploaded_files:
        msg = "Please select at least one file or project archive to upload and scan."
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "warning")
        return redirect(url_for("dashboard.index"))

    project_name = request.form.get("project_name", "").strip()
    if not project_name:
        first_name = uploaded_files[0].filename
        project_name = first_name if len(uploaded_files) == 1 else f"Batch ({len(uploaded_files)} files)"

    branch = request.form.get("branch", "main").strip() or "main"

    try:
        run_id, job_id = enqueue_scan(
            user_id=current_user.id,
            uploaded_files=uploaded_files,
            project_name=project_name,
            branch=branch,
        )
    except ScanQueueError as error:
        if is_ajax:
            return jsonify({"success": False, "error": str(error)}), 400
        flash(str(error), "warning")
        return redirect(url_for("dashboard.index"))
    except Exception:
        current_app.logger.exception("Unable to enqueue dashboard scan")
        msg = "The scan could not be queued. Please try again."
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 503
        flash(msg, "danger")
        return redirect(url_for("dashboard.index"))

    if is_ajax:
        return jsonify({
            "success": True,
            "run_id": run_id,
            "scan_id": run_id,
            "job_id": job_id,
            "status": "queued",
            "message": "Scan queued for background processing.",
            "status_url": url_for("scans_api.scan_status", scan_id=run_id),
            "redirect_url": url_for("pipeline.detail", run_id=run_id),
        }), 202

    flash(f"Scan #{run_id} queued for background processing.", "success")
    return redirect(url_for("pipeline.detail", run_id=run_id))


@dashboard_bp.route("/jobs/<int:scan_id>", methods=["GET"])
@login_required
def job_status(scan_id):
    status = get_scan_job_status(scan_id, current_user.id)
    if status is None:
        return jsonify({
            "error": {
                "code": "scan_not_found",
                "message": "The requested scan does not exist.",
            }
        }), 404
    status["status_url"] = url_for("dashboard.job_status", scan_id=scan_id)
    status["redirect_url"] = url_for("pipeline.detail", run_id=scan_id)
    return jsonify(status)
