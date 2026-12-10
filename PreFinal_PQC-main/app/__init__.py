"""
Flask Application Factory for QUANT Post-Quantum Secure Communication Platform.
Security controls:
- `ProxyFix` with explicit `TRUSTED_PROXY_COUNT` so rate limiting keys off real client IP
- Strict CORS allow-lists shared across HTTP & Socket.IO (`cors_allowed_origins=allowed_origins`)
- Per-request cryptographic CSP nonce (`script-src 'self' 'nonce-...'` — no `'unsafe-inline'`, no CDN)
- COOP / CORP / XFO / nosniff / Referrer-Policy / Permissions-Policy / HSTS headers
- Non-destructive SQLite auto-migrations for versioned custody, soft-delete, and replay state
"""

from __future__ import annotations

import secrets
from flask import Flask, g, jsonify, render_template, request, session
from flask_socketio import SocketIO
from sqlalchemy import text
from werkzeug.middleware.proxy_fix import ProxyFix

from app.config import Config
from app.models import db

# Initialize and integrity-verify OQS library paths BEFORE importing cryptographic modules
Config.init_oqs_path()

socketio = SocketIO(async_mode="threading")


def _auto_migrate_sqlite(app: Flask) -> None:
    """Safely adds new schema columns to existing SQLite tables without data loss."""
    col_text = "TEXT"
    migrations = {
        "users": {
            "display_name": "VARCHAR(80)",
            "role": "VARCHAR(20) DEFAULT 'user'",
            "mlkem_private_b64": col_text,
            "mlkem_public_b64": col_text,
            "ecdsa_private_pem": col_text,
            "ecdsa_public_pem": col_text,
            "active_key_version": "INTEGER DEFAULT 1",
            "key_salt_b64": "VARCHAR(64)",
            "e2ee_public_bundle_json": col_text,
            "mfa_enabled": "BOOLEAN DEFAULT 0",
            "mfa_secret_wrapped": col_text,
            "last_totp_step": "INTEGER DEFAULT 0",
            "failed_logins": "INTEGER DEFAULT 0",
            "locked_until": "DATETIME",
        },
        "messages": {
            "expires_at": "DATETIME",
            "ratchet_epoch": "INTEGER DEFAULT 0",
            "is_e2ee": "BOOLEAN DEFAULT 0",
            "deleted_by_sender": "BOOLEAN DEFAULT 0",
            "deleted_by_receiver": "BOOLEAN DEFAULT 0",
        },
        "emails": {
            "encrypted_subject": "TEXT",
            "envelope_version": "VARCHAR(20) DEFAULT 'v1'",
            "sender_key_version": "INTEGER DEFAULT 1",
            "recipient_key_version": "INTEGER DEFAULT 1",
        },
        "attachments": {
            "owner_id": "INTEGER",
            "key_version": "INTEGER DEFAULT 1",
        },
        "group_chats": {
            "group_key_wrapped": "TEXT",
        },
        "audit_logs": {
            "prev_hash": "VARCHAR(64)",
            "entry_hash": "VARCHAR(64)",
            "entry_sig": "VARCHAR(128)",
        },
        "user_chat_preferences": {
            "disappearing_days": "FLOAT DEFAULT 0",
        },
    }

    try:
        with db.engine.connect() as conn:
            for table, cols in migrations.items():
                res = conn.execute(text(f"PRAGMA table_info({table})")).fetchall()
                existing = {r[1] for r in res}
                if not existing:
                    continue
                for col_name, col_def in cols.items():
                    if col_name not in existing:
                        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}"))
                        conn.commit()
    except Exception as exc:
        app.logger.warning(f"Database schema auto-migration check: {exc}")


def is_allowed_origin(origin: str | None, allowed_origins: list[str], host_origin: str | None = None) -> bool:
    if not origin:
        return False
    if origin in allowed_origins:
        return True
    if host_origin and origin == host_origin:
        return True
    try:
        dyn_host = request.host_url.rstrip("/")
        return origin == dyn_host
    except Exception:
        return False


def create_app(test_config: dict | str | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    if isinstance(test_config, dict):
        app.config.update(test_config)
    elif isinstance(test_config, str) and test_config.strip():
        app.config["ENV"] = test_config.strip().lower()

    proxy_count = int(app.config.get("TRUSTED_PROXY_COUNT", 0) or 0)
    if proxy_count > 0:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=proxy_count,
            x_proto=proxy_count,
            x_host=proxy_count,
            x_port=proxy_count,
        )

    db.init_app(app)

    allowed_origins = list(app.config.get("ALLOWED_ORIGINS", ["http://127.0.0.1:5000", "http://localhost:5000"]))
    redis_url = app.config.get("REDIS_URL") or None
    socketio.init_app(
        app,
        cors_allowed_origins=allowed_origins,
        message_queue=redis_url if redis_url and not app.config.get("TESTING") else None,
    )

    @app.context_processor
    def inject_csp_nonce():
        return {"csp_nonce": getattr(g, "csp_nonce", "")}

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.before_request
    def enforce_csp_csrf_and_origin():
        from app.security import is_ip_quarantined, record_security_anomaly
        from app.waf import inspect_incoming_request
        g.csp_nonce = secrets.token_urlsafe(16)

        if is_ip_quarantined(request.remote_addr):
            return jsonify({"error": "Access temporarily blocked by active intrusion defense."}), 403

        trusted_hosts = app.config.get("TRUSTED_HOSTS")
        if trusted_hosts:
            req_host = (request.host or "").split(":")[0].lower()
            if req_host not in {h.lower() for h in trusted_hosts}:
                return jsonify({"error": "Untrusted Host header rejected."}), 400

        if request.method in ("POST", "PUT", "PATCH") and request.is_json:
            parsed_json = request.get_json(silent=True)
            if parsed_json is not None and not isinstance(parsed_json, dict):
                return jsonify({"error": "JSON request body must be a JSON object."}), 400

        waf_ok, waf_reason, waf_weight = inspect_incoming_request(request)
        if not waf_ok:
            record_security_anomaly(request.remote_addr, f"waf_{waf_reason}", weight=waf_weight)
            return jsonify({"error": f"Request blocked at security perimeter ({waf_reason})."}), 403

        if app.config.get("WTF_CSRF_ENABLED", True) is False:
            return None
        if app.config.get("TESTING") and not app.config.get("TEST_CSRF_ENABLED", False):
            return None

        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            origin = request.headers.get("Origin")
            if origin and not is_allowed_origin(origin, allowed_origins):
                return jsonify({"error": "Cross-origin state-changing request blocked."}), 403

            if request.path in ("/auth/login", "/auth/register"):
                return None

            # Allow unauthenticated pre-login sandbox/benchmark demos only when no session user exists
            if "user_id" not in session and (
                request.path.startswith("/api/attack/")
                or request.path in ("/api/crypto/test_primitive", "/api/benchmarks/run")
            ):
                return None

            token = request.headers.get("X-CSRF-Token")
            expected = session.get("csrf_token")
            if "user_id" in session:
                if not expected or not token or not secrets.compare_digest(str(token), str(expected)):
                    return jsonify({"error": "CSRF validation failed."}), 403
            elif expected and (not token or not secrets.compare_digest(str(token), str(expected))):
                return jsonify({"error": "CSRF validation failed."}), 403
        return None

    @app.after_request
    def apply_security_headers(response):
        from app.security import record_security_anomaly
        if response.status_code in (401, 403, 429):
            record_security_anomaly(request.remote_addr, f"http_{response.status_code}", weight=2 if response.status_code == 429 else 1)

        origin = request.headers.get("Origin")
        if is_allowed_origin(origin, allowed_origins):
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type,X-CSRF-Token,X-Requested-With"
            response.headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,DELETE,OPTIONS"

        nonce = getattr(g, "csp_nonce", "")
        nonce_token = f" 'nonce-{nonce}'" if nonce else ""
        # Strict CSP: zero 'unsafe-inline' scripts, zero third-party script CDNs
        if "Content-Security-Policy" not in response.headers:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                f"script-src 'self'{nonce_token}; "
                "style-src 'self' 'unsafe-inline'; "
                "font-src 'self' data:; "
                "img-src 'self' data: blob:; "
                "connect-src 'self' ws: wss:; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "object-src 'none';"
            )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if app.config.get("SESSION_COOKIE_SECURE"):
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
        return response

    with app.app_context():
        from app import models  # noqa: F401
        db.create_all()
        _auto_migrate_sqlite(app)

    from app.auth.routes import auth_bp
    from app.api.routes import api_bp
    from app.mail.mail_routes import mail_bp
    from app.files.file_routes import files_bp
    from app.keys.key_routes import key_bp
    from app.audit.audit_routes import audit_bp

    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(api_bp, url_prefix="/api")
    app.register_blueprint(mail_bp, url_prefix="/api/mail")
    app.register_blueprint(files_bp, url_prefix="/api/files")
    app.register_blueprint(key_bp, url_prefix="/api/keys")
    app.register_blueprint(audit_bp, url_prefix="/api/audit")

    from app.chat import events  # noqa: F401
    return app
