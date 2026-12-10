"""Production WSGI entrypoint for QUANT Post-Quantum Secure Communication Platform.

Use behind a TLS-terminating reverse proxy (e.g., Nginx, Caddy, or Envoy), or bind
directly inside an isolated container where `FLASK_ENV=production`.
"""
import os
from app import create_app, socketio  # noqa: F401

app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    host = os.environ.get("HOST", "127.0.0.1")
    default_werkzeug = "false" if os.environ.get("FLASK_ENV", "production").lower() == "production" else "true"
    allow_werkzeug = os.environ.get("ALLOW_WERKZEUG_WSGI", default_werkzeug).strip().lower() == "true"
    socketio.run(
        app,
        host=host,
        port=port,
        debug=False,
        allow_unsafe_werkzeug=allow_werkzeug,
    )
