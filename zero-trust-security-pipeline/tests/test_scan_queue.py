import io
import shutil
from pathlib import Path

from app.models.scan import ScanRun
from app.models.scan_job import ScanJob
from app.services.scan_queue import process_scan_job


def test_dashboard_upload_returns_queued_scan(logged_in):
    response = logged_in.post(
        "/dashboard/upload",
        headers={"X-Requested-With": "XMLHttpRequest"},
        data={
            "files": (io.BytesIO(b"print('hello')\n"), "upload.py"),
            "project_name": "Queue Test",
        },
    )

    assert response.status_code == 202
    payload = response.get_json()
    assert payload["success"] is True
    assert payload["status"] == "queued"
    assert payload["scan_id"] == payload["run_id"]
    assert payload["status_url"].endswith(f"/api/v1/scans/{payload['scan_id']}")

    job = ScanJob.query.filter_by(scan_id=payload["scan_id"]).first()
    assert job is not None
    assert job.status == "queued"


def test_api_scan_processes_to_normalized_result(logged_in, app):
    response = logged_in.post(
        "/api/v1/scans",
        data={
            "files": (io.BytesIO(b"print('hello')\n"), "upload.py"),
            "project_name": "API Queue Test",
        },
    )

    assert response.status_code == 202
    scan_id = response.get_json()["scan_id"]

    with app.app_context():
        success, processed_id, _ = process_scan_job(scan_id)
        assert success is True
        assert processed_id == scan_id

        job = ScanJob.query.filter_by(scan_id=scan_id).first()
        scan = ScanRun.query.filter_by(run_id=scan_id).first()
        run_data = scan.get_data()
        assert job.status == "completed"
        assert job.result_json
        assert run_data["normalized"]["schema_version"] == "1.0"
        assert run_data["normalized"]["scan_id"] == scan_id
        assert run_data["normalized"]["summary"]["total"] == 0

        status_response = logged_in.get(f"/api/v1/scans/{scan_id}")
        assert status_response.status_code == 200
        status = status_response.get_json()
        assert status["status"] == "completed"
        assert status["pipeline_status"] == "passed"
        assert status["result"]["schema_version"] == "1.0"

    storage_root = Path(app.instance_path) / "uploads" / "user_1" / f"run_{scan_id}"
    if storage_root.exists():
        shutil.rmtree(storage_root)
