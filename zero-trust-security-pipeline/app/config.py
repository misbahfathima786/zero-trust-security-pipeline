
import os


class Config:
    # Application security
    SECRET_KEY = os.environ.get("SECRET_KEY")

    # Database configuration
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        "sqlite:///securebuild.db"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # OAuth providers
    GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID")
    GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET")
    GITHUB_CLIENT_ID = os.environ.get("GITHUB_CLIENT_ID")
    GITHUB_CLIENT_SECRET = os.environ.get("GITHUB_CLIENT_SECRET")

    # Session security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False  # Enable True when deployed with HTTPS

    # CSRF protection
    WTF_CSRF_ENABLED = True

    # Background scan queue
    SCAN_WORKER_ENABLED = os.environ.get(
        "SCAN_WORKER_ENABLED", "true"
    ).lower() in ("1", "true", "yes")
    SCAN_QUEUE_POLL_SECONDS = float(
        os.environ.get("SCAN_QUEUE_POLL_SECONDS", "1")
    )
