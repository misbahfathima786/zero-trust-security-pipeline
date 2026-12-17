import json
from flask import Blueprint, render_template, request, jsonify, Response, redirect, url_for, flash
from flask_login import login_required

from app.services import sbom as sbom_service

sbom_bp = Blueprint("sbom", __name__)


@sbom_bp.route("/")
@login_required
def index():
    """Page 6: Software Bill of Materials (SBOM)."""
    run_id = request.args.get("run_id")
    data = sbom_service.enrich_sbom_view_data(
        sbom_service.get_sbom_data(run_id),
        run_id=run_id,
    )
    return render_template(
        "sbom/index.html",
        sbom=data,
        components=data.get("components", []),
    )


@sbom_bp.route("/export")
@login_required
def export_sbom():
    """Download standard CycloneDX 1.5 JSON or SPDX 2.3 JSON SBOM file."""
    run_id = request.args.get("run_id")
    export_format = (request.args.get("format") or "cyclonedx").strip().lower()

    if export_format == "spdx":
        spdx_dict = sbom_service.generate_spdx_sbom(run_id)
        filename = f"securebuild-sbom-build-{run_id or 42}.spdx.json"
        return Response(
            json.dumps(spdx_dict, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": f"attachment;filename={filename}"},
        )

    cyclonedx_dict = sbom_service.generate_cyclonedx_sbom(run_id)
    filename = f"securebuild-sbom-build-{run_id or 42}.cdx.json"

    return Response(
        json.dumps(cyclonedx_dict, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment;filename={filename}"},
    )


@sbom_bp.route("/export/spdx")
@login_required
def export_spdx_sbom():
    """Download standard SPDX 2.3 JSON SBOM file."""
    run_id = request.args.get("run_id")
    spdx_dict = sbom_service.generate_spdx_sbom(run_id)
    filename = f"securebuild-sbom-build-{run_id or 42}.spdx.json"

    return Response(
        json.dumps(spdx_dict, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment;filename={filename}"},
    )


@sbom_bp.route("/generate", methods=["POST"])
@login_required
def generate():
    """Generate or refresh SBOM artifact for the project."""
    run_id = request.form.get("run_id", 42)
    saved_path = sbom_service.save_generated_sbom(run_id)
    flash("SBOM successfully generated in CycloneDX 1.5 format.", "success")
    return redirect(url_for("sbom.index", run_id=run_id))


@sbom_bp.route("/api/components")
@login_required
def api_components():
    """API endpoint to retrieve SBOM components inventory."""
    run_id = request.args.get("run_id")
    dep_type = request.args.get("type", "all").capitalize()
    license_filter = request.args.get("license", "all")
    status_filter = (request.args.get("status") or "all").strip().lower()
    search_query = (request.args.get("q") or "").strip().lower()

    data = sbom_service.enrich_sbom_view_data(
        sbom_service.get_sbom_data(run_id),
        run_id=run_id,
    )
    comps = data.get("components", [])

    if dep_type in ("Direct", "Transitive"):
        comps = [c for c in comps if c["type"] == dep_type]
    if license_filter != "all":
        comps = [c for c in comps if c["license"] == license_filter]
    if status_filter == "vulnerable":
        comps = [c for c in comps if c.get("vulnerability_count", 0) > 0]
    elif status_filter in ("critical", "high", "medium", "low", "none"):
        comps = [c for c in comps if c.get("vulnerability_severity") == status_filter]
    if search_query:
        comps = [c for c in comps if search_query in c.get("name", "").lower()]

    return jsonify({
        "total": len(comps),
        "direct_count": sum(1 for c in comps if c["type"] == "Direct"),
        "transitive_count": sum(1 for c in comps if c["type"] == "Transitive"),
        "vulnerability_count": data.get("vulnerability_count", 0),
        "security_insights": data.get("security_insights", {}),
        "components": comps,
    })
