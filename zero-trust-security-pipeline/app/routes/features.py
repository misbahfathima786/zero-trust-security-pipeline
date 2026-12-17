import json

from flask import Blueprint, Response, flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.services import policy_engine, runs as run_service
from app.services import chatbot as chatbot_service
from app.services import reports as reports_service
from app.services import sbom as sbom_service
from app.services import vulnerabilities as vuln_service


features_bp = Blueprint("features", __name__)


def _policy_form_data(policy):
    return {
        "fail_on_secrets": bool(policy.get("fail_on_secrets", True)),
        "max_allowed_secrets": int(policy.get("max_allowed_secrets", 0)),
        "fail_on_critical": bool(policy["vulnerabilities"].get("fail_on_critical", True)),
        "max_critical": int(policy["vulnerabilities"].get("max_critical", 0)),
        "fail_on_high": bool(policy["vulnerabilities"].get("fail_on_high", True)),
        "max_high": int(policy["vulnerabilities"].get("max_high", 0)),
        "warn_on_medium": bool(policy["vulnerabilities"].get("warn_on_medium", True)),
        "max_medium_warnings": int(policy["vulnerabilities"].get("max_medium_warnings", 5)),
    }


@features_bp.route("/policy", methods=["GET", "POST"])
@login_required
def policy():
    if request.method == "POST":
        try:
            limits = {
                "fail_on_secrets": "fail_on_secrets" in request.form,
                "max_allowed_secrets": max(0, int(request.form.get("max_allowed_secrets", 0))),
                "vulnerabilities": {
                    "fail_on_critical": "fail_on_critical" in request.form,
                    "max_critical": max(0, int(request.form.get("max_critical", 0))),
                    "fail_on_high": "fail_on_high" in request.form,
                    "max_high": max(0, int(request.form.get("max_high", 0))),
                    "warn_on_medium": "warn_on_medium" in request.form,
                    "max_medium_warnings": max(0, int(request.form.get("max_medium_warnings", 0))),
                },
            }
            policy_engine.save_policy(limits)
            flash("Security policy thresholds saved and synced.", "success")
            return redirect(url_for("features.policy"))
        except (TypeError, ValueError):
            flash("Policy limits must be whole numbers zero or greater.", "danger")

    policy_data = policy_engine.load_policy()
    db_policies = policy_engine.list_policies()
    evaluations = policy_engine.list_evaluations(limit=20)
    runs = run_service.list_runs()[:15]

    return render_template(
        "features/policy.html",
        policy=_policy_form_data(policy_data),
        policies=db_policies,
        evaluations=evaluations,
        runs=runs,
        latest_eval=evaluations[0] if evaluations else None,
    )


@features_bp.route("/policy/create", methods=["POST"])
@login_required
def create_policy_rule():
    name = (request.form.get("name") or "").strip()
    category = (request.form.get("category") or "vulnerability").strip().lower()
    rule_key = (request.form.get("rule_key") or "vuln_critical").strip().lower()
    action = (request.form.get("action") or "block").strip().lower()
    description = (request.form.get("description") or "").strip()
    extra_list = [x.strip() for x in (request.form.get("extra_items") or "").split(",") if x.strip()]

    if len(name) < 2:
        flash("Policy name must be at least 2 characters.", "danger")
        return redirect(url_for("features.policy"))

    try:
        threshold = max(0, int(request.form.get("threshold", 0)))
    except (TypeError, ValueError):
        threshold = 0

    config = {}
    if category == "dependency" and extra_list:
        config["blocked_packages"] = extra_list
    elif category == "sbom" and extra_list:
        config["disallowed_licenses"] = extra_list

    policy_engine.create_policy(
        name=name,
        category=category,
        rule_key=rule_key,
        action=action if action in ("block", "warn", "allow") else "block",
        threshold=threshold,
        description=description,
        config=config,
        enabled="enabled" in request.form,
    )
    flash(f"Policy '{name}' created.", "success")
    return redirect(url_for("features.policy"))


@features_bp.route("/policy/<int:policy_id>/update", methods=["POST"])
@login_required
def update_policy_rule(policy_id):
    name = (request.form.get("name") or "").strip()
    category = (request.form.get("category") or "vulnerability").strip().lower()
    rule_key = (request.form.get("rule_key") or "vuln_critical").strip().lower()
    action = (request.form.get("action") or "block").strip().lower()
    description = (request.form.get("description") or "").strip()
    extra_list = [x.strip() for x in (request.form.get("extra_items") or "").split(",") if x.strip()]

    if len(name) < 2:
        flash("Policy name must be at least 2 characters.", "danger")
        return redirect(url_for("features.policy"))

    try:
        threshold = max(0, int(request.form.get("threshold", 0)))
    except (TypeError, ValueError):
        threshold = 0

    config = None
    if category == "dependency":
        config = {"blocked_packages": extra_list}
    elif category == "sbom":
        config = {"disallowed_licenses": extra_list}

    updated = policy_engine.update_policy(
        policy_id=policy_id,
        name=name,
        category=category,
        rule_key=rule_key,
        action=action if action in ("block", "warn", "allow") else "block",
        threshold=threshold,
        description=description,
        config=config,
        enabled="enabled" in request.form,
    )
    if updated:
        flash(f"Policy '{updated.name}' updated.", "success")
    else:
        flash("Policy rule not found.", "warning")
    return redirect(url_for("features.policy"))


@features_bp.route("/policy/<int:policy_id>/toggle", methods=["POST"])
@login_required
def toggle_policy_rule(policy_id):
    row = policy_engine.toggle_policy(policy_id)
    if row:
        state = "enabled" if row.enabled else "disabled"
        flash(f"Policy '{row.name}' {state}.", "success")
    else:
        flash("Policy rule not found.", "warning")
    return redirect(url_for("features.policy"))


@features_bp.route("/policy/<int:policy_id>/delete", methods=["POST"])
@login_required
def delete_policy_rule(policy_id):
    if policy_engine.delete_policy(policy_id):
        flash("Policy rule deleted.", "success")
    else:
        flash("Policy rule not found.", "warning")
    return redirect(url_for("features.policy"))


@features_bp.route("/policy/evaluate", methods=["POST"])
@login_required
def evaluate_policy_run():
    run_id = request.form.get("run_id")
    if not run_id:
        flash("Select a build to evaluate.", "warning")
        return redirect(url_for("features.policy"))

    result = policy_engine.evaluate_scan_run(run_id)
    if not result:
        flash(f"Build #{run_id} was not found.", "danger")
        return redirect(url_for("features.policy"))

    flash(
        f"Build #{run_id} evaluated: {result['decision']} "
        f"({result['violations_count']} violation(s), {result['warnings_count']} warning(s)).",
        "success" if result["decision"] == "PASS" else ("warning" if result["decision"] == "REVIEW" else "danger"),
    )
    return redirect(url_for("features.policy"))


@features_bp.route("/policy/reset", methods=["POST"])
@login_required
def reset_policy():
    policy_engine.reset_policies_to_defaults()
    flash("Security policy rules restored to defaults.", "success")
    return redirect(url_for("features.policy"))


@features_bp.route("/reports")
@login_required
def reports():
    context = reports_service.build_reports_context(
        run_id=request.args.get("run_id"),
        project_filter=request.args.get("project", "all"),
        status_filter=request.args.get("status", "all"),
        severity_filter=request.args.get("severity", "all"),
        date_from=request.args.get("date_from", ""),
        date_to=request.args.get("date_to", ""),
        search_query=request.args.get("q", ""),
    )
    return render_template("features/reports.html", report=context, runs=context["history"])


@features_bp.route("/reports/download/<run_id>/<kind>")
@login_required
def download_report(run_id, kind):
    run = run_service.get_run(run_id)
    if not run:
        return Response("Build not found", status=404, mimetype="text/plain")

    if kind == "pdf":
        pdf_bytes = reports_service.generate_report_pdf(run)
        filename = f"securebuild-report-build-{run_id}.pdf"
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )
    if kind == "csv":
        csv_text = reports_service.generate_report_csv(run)
        filename = f"securebuild-report-build-{run_id}.csv"
        return Response(
            csv_text,
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )

    if kind == "summary":
        payload = reports_service.generate_report_json(run)
        filename = f"securebuild-summary-build-{run_id}.json"
    elif kind == "trivy":
        payload = vuln_service.export_trivy_report_dict(run_id)
        filename = f"trivy-report-build-{run_id}.json"
    elif kind in ("sbom", "cyclonedx"):
        payload = sbom_service.generate_cyclonedx_sbom(run_id)
        filename = f"securebuild-sbom-build-{run_id}.cdx.json"
    elif kind == "spdx":
        payload = sbom_service.generate_spdx_sbom(run_id)
        filename = f"securebuild-sbom-build-{run_id}.spdx.json"
    elif kind == "policy":
        payload = {"policy": policy_engine.load_policy(), "evaluation": run.get("policy", {})}
        filename = f"securebuild-policy-build-{run_id}.json"
    else:
        return Response("Unknown report type", status=404, mimetype="text/plain")

    return Response(
        json.dumps(payload, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@features_bp.route("/chatbot", methods=["GET", "POST"])
@login_required
def chatbot():
    history = session.get("chatbot_history", [])
    default_suggestions = [
        "Latest build status",
        "Vulnerability analysis",
        "Exposed secrets",
        "SBOM summary",
        "Policy thresholds",
        "Summarize security reports",
    ]

    if request.method == "POST":
        payload = request.get_json(silent=True) if request.is_json else {}
        raw_message = payload.get("message") if payload else request.form.get("message", "")
        message = str(raw_message or "").strip()
        if not message:
            answer = "Enter a question about builds, scans, policy, or reports."
            suggestions = default_suggestions[:3]
        else:
            answer, suggestions = chatbot_service.answer_question(message)
            history.append({"role": "user", "text": message})
            history.append({"role": "assistant", "text": answer})
            history = history[-30:]
            session["chatbot_history"] = history

        if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
            return jsonify({"answer": answer, "suggestions": suggestions, "history": history})

        return render_template(
            "features/chatbot.html",
            answer=answer,
            message=message,
            suggestions=suggestions,
            history=history,
        )

    return render_template(
        "features/chatbot.html",
        answer=None,
        message="",
        suggestions=default_suggestions,
        history=history,
    )


@features_bp.route("/chatbot/clear", methods=["POST"])
@login_required
def clear_chatbot_history():
    session.pop("chatbot_history", None)
    if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return jsonify({"cleared": True})
    return redirect(url_for("features.chatbot"))


def _chatbot_answer(message):
    answer, _ = chatbot_service.answer_question(message)
    return answer


@features_bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        display_name = request.form.get("display_name", "").strip()
        theme = request.form.get("theme", "light").strip().lower()
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(display_name) < 2:
            flash("Display name must contain at least 2 characters.", "danger")
        else:
            current_user.display_name = display_name

            if theme not in ("light", "dark"):
                theme = "light"
            session["theme"] = theme

            password_requested = any((current_password, new_password, confirm_password))
            if password_requested:
                if not current_user.check_password(current_password):
                    flash("Current password is incorrect.", "danger")
                    db.session.rollback()
                    return redirect(url_for("features.settings"))
                if len(new_password) < 10:
                    flash("New password must contain at least 10 characters.", "danger")
                    db.session.rollback()
                    return redirect(url_for("features.settings"))
                if new_password != confirm_password:
                    flash("New passwords do not match.", "danger")
                    db.session.rollback()
                    return redirect(url_for("features.settings"))
                current_user.set_password(new_password)

            db.session.commit()
            flash("Settings saved.", "success")
            return redirect(url_for("features.settings"))

    return render_template(
        "features/settings.html",
        theme=session.get("theme", "light"),
    )
