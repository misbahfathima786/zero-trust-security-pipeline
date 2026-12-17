
import secrets
from urllib.parse import urlparse

from flask import (
    Blueprint,
    render_template,
    redirect,
    url_for,
    flash,
    request,
    current_app
)
from flask_login import (
    login_user,
    logout_user,
    current_user
)

from app.extensions import db
from app.extensions import oauth
from app.models.user import User
from app.forms import LoginForm, SignupForm, ForgotPasswordForm


auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    form = LoginForm()

    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = User.query.filter_by(email=email).first()

        if user and user.check_password(form.password.data):
            login_user(user, remember=form.remember.data)
            flash("Login successful!", "success")

            next_page = request.args.get("next")

            # Only allow safe, local redirects.
            if next_page:
                parsed_url = urlparse(next_page)
                if not parsed_url.scheme and not parsed_url.netloc:
                    return redirect(next_page)

            return redirect(url_for("dashboard.index"))

        flash("Invalid email or password.", "danger")

    return render_template("auth/login.html", form=form)


@auth_bp.route("/signup", methods=["GET", "POST"])
def signup():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    form = SignupForm()

    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        if User.query.filter_by(email=email).first():
            flash("An account with this email already exists.", "warning")

        else:
            user = User(
                display_name=form.display_name.data.strip(),
                email=email
            )
            user.set_password(form.password.data)

            db.session.add(user)
            db.session.commit()

            flash("Account created successfully. You can now log in.", "success")
            return redirect(url_for("auth.login"))

    return render_template("auth/signup.html", form=form)


@auth_bp.route("/oauth/<provider>")
def oauth_login(provider):
    if provider not in ("google", "github"):
        flash("Unsupported login provider.", "danger")
        return redirect(url_for("auth.login"))

    if not getattr(oauth, provider, None):
        flash(
            f"{provider.capitalize()} login is not configured yet.",
            "warning",
        )
        return redirect(url_for("auth.login"))

    return getattr(oauth, provider).authorize_redirect(
        url_for("auth.oauth_callback", provider=provider, _external=True)
    )


@auth_bp.route("/oauth/<provider>/callback")
def oauth_callback(provider):
    if provider not in ("google", "github") or not getattr(oauth, provider, None):
        flash("Unsupported login provider.", "danger")
        return redirect(url_for("auth.login"))

    client = getattr(oauth, provider)

    try:
        token = client.authorize_access_token()

        if provider == "google":
            profile = client.get("userinfo").json()
            email = profile.get("email")
            display_name = profile.get("name") or profile.get("given_name") or "Google User"
        else:
            profile = client.get("user").json()
            email = profile.get("email")
            display_name = profile.get("name") or profile.get("login") or "GitHub User"

            if not email:
                emails = client.get("user/emails").json()
                email = next(
                    (
                        item["email"]
                        for item in emails
                        if item.get("primary") and item.get("verified")
                    ),
                    None,
                )

        if not email:
            raise ValueError("The provider did not return a verified email address.")

        email = email.strip().lower()
        user = User.query.filter_by(email=email).first()

        if not user:
            user = User(display_name=display_name.strip()[:80], email=email)
            user.set_password(secrets.token_urlsafe(32))
            db.session.add(user)
            db.session.commit()

        login_user(user)
        flash("Login successful!", "success")
        return redirect(url_for("dashboard.index"))

    except Exception as error:
        current_app.logger.warning("OAuth login failed for %s: %s", provider, error)
        flash("Social login failed. Please try another login method.", "danger")
        return redirect(url_for("auth.login"))


@auth_bp.route("/logout", methods=["POST"])
def logout():
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    form = ForgotPasswordForm()

    if form.validate_on_submit():
        # Email-based password reset will be implemented later.
        flash(
            "Password reset by email is not available yet. "
            "Please contact your project administrator.",
            "info"
        )

    return render_template("auth/forgot_password.html", form=form)
