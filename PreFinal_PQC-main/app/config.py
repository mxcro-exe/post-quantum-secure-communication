"""
Secure-by-Design Application Configuration.
- Fails closed in production if SECRET_KEY is missing or insecure.
- Verifies native liboqs DLL integrity via SHA-256 before loading.
- Configures strict cookie flags (HttpOnly, SameSite=Strict, Secure), trusted proxy count,
  CORS allow-lists, Redis TLS state store URL, and PQC security policy.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent

# Known-good SHA-256 hashes for bundled Windows liboqs binaries (v0.16.0)
PINNED_OQS_DLL_SHA256 = {
    "liboqs.dll": "1E4F8A3006D3090AF880ED18ADD7FEFEBDA17100DA488273D7179FA4FFC2E424",
    "liboqs-9.dll": "1E4F8A3006D3090AF880ED18ADD7FEFEBDA17100DA488273D7179FA4FFC2E424",
    "oqs.dll": "1E4F8A3006D3090AF880ED18ADD7FEFEBDA17100DA488273D7179FA4FFC2E424",
}

_KNOWN_WEAK_SECRETS = {
    "",
    "default-secure-chat-key",
    "pqc-secure-chat-super-secret-key-12345",
    "changeme",
    "secret",
}


def _resolve_dev_secret(base_dir: Path, filename: str = ".dev_secret_key") -> str:
    """Loads or generates a persistent high-entropy development key inside gitignored instance/."""
    key_file = base_dir / "instance" / filename
    try:
        if key_file.is_file():
            existing = key_file.read_text(encoding="utf-8").strip()
            if existing and existing not in _KNOWN_WEAK_SECRETS and len(existing) >= 32:
                return existing
        key_file.parent.mkdir(parents=True, exist_ok=True)
        generated = secrets.token_hex(32)
        key_file.write_text(generated, encoding="utf-8")
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return generated
    except OSError:
        return secrets.token_hex(32)


class Config:
    ENV = os.environ.get("FLASK_ENV", "development").lower()
    _env_secret = os.environ.get("SECRET_KEY", "").strip()
    _env_kms = os.environ.get("QUANT_KMS_MASTER_KEY", "").strip()
    _env_audit = os.environ.get("QUANT_AUDIT_HMAC_KEY", "").strip()
    _env_pepper = os.environ.get("QUANT_PASSWORD_PEPPER", "").strip()

    if ENV == "production" and (_env_secret in _KNOWN_WEAK_SECRETS or len(_env_secret) < 32):
        raise RuntimeError(
            "FATAL: In production, SECRET_KEY must be set via environment/KMS with at least 32 characters."
        )

    # Persist local dev secret inside gitignored instance/.dev_secret_key so ARGON2P/KMS survive restarts
    SECRET_KEY = (
        _env_secret
        if (_env_secret and _env_secret not in _KNOWN_WEAK_SECRETS)
        else _resolve_dev_secret(BASE_DIR, ".dev_secret_key")
    )

    if ENV == "production" and (
        not _env_kms or _env_kms in _KNOWN_WEAK_SECRETS or len(_env_kms) < 32 or _env_kms == SECRET_KEY
    ):
        raise RuntimeError(
            "FATAL: In production, QUANT_KMS_MASTER_KEY must be set (>= 32 chars) and distinct from SECRET_KEY."
        )

    QUANT_KMS_MASTER_KEY = (
        _env_kms
        if (_env_kms and _env_kms not in _KNOWN_WEAK_SECRETS and len(_env_kms) >= 32)
        else _resolve_dev_secret(BASE_DIR, ".dev_kms_key")
    )
    QUANT_AUDIT_HMAC_KEY = (
        _env_audit
        if (_env_audit and _env_audit not in _KNOWN_WEAK_SECRETS and len(_env_audit) >= 32)
        else _resolve_dev_secret(BASE_DIR, ".dev_audit_key")
    )
    QUANT_PASSWORD_PEPPER = (
        _env_pepper
        if (_env_pepper and _env_pepper not in _KNOWN_WEAK_SECRETS and len(_env_pepper) >= 32)
        else _resolve_dev_secret(BASE_DIR, ".dev_pepper_key")
    )

    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///pqc_chat.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Enforce upload ceiling at Flask/Werkzeug level before reading into memory (100 MB default)
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", 100 * 1024 * 1024))

    # Session cookie hardening: SameSite=Strict prevents cross-site cookie delivery (incl. CSWSH)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = os.environ.get("SESSION_COOKIE_SAMESITE", "Strict")
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "true" if ENV == "production" else "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = int(os.environ.get("SESSION_TTL_SECONDS", 3600 * 8))

    # Explicit reverse proxy trust count for ProxyFix & optional Host header allowlist
    TRUSTED_PROXY_COUNT = int(os.environ.get("TRUSTED_PROXY_COUNT", 0))
    TRUSTED_HOSTS = [
        h.strip()
        for h in os.environ.get("TRUSTED_HOSTS", "").split(",")
        if h.strip()
    ] or None

    # Optional Redis (TLS rediss:// with password/ACL) for distributed sessions, rate limiting, & replay windows
    REDIS_URL = os.environ.get("REDIS_URL", "").strip()
    KEY_CACHE_TTL_SECONDS = int(os.environ.get("KEY_CACHE_TTL_SECONDS", 1800))

    # Strict CORS allowlist for HTTP & Socket.IO (same-host dynamic match also allowed unless disabled)
    ALLOWED_ORIGINS = [
        o.strip()
        for o in os.environ.get(
            "ALLOWED_ORIGINS",
            "http://127.0.0.1:5000,http://localhost:5000,https://127.0.0.1:5000,https://localhost:5000",
        ).split(",")
        if o.strip()
    ]

    # Downgrade defense policy: STRICT_PQC forbids Classical/RSA/X25519-only handshakes
    SECURITY_POLICY = os.environ.get("SECURITY_POLICY", "STRICT_PQC").upper()
    ALLOW_LEGACY_DEMO = os.environ.get("ALLOW_LEGACY_DEMO", "false").lower() == "true"

    # Side-channel defense: disable non-constant-time pure-Python Ascon fallback in production
    ALLOW_PYTHON_ASCON_FALLBACK = os.environ.get(
        "ALLOW_PYTHON_ASCON_FALLBACK",
        "false" if ENV == "production" else "true",
    ).lower() == "true"

    # Optional separate sandboxed download origin + confidential computing attestation mode
    UPLOAD_SANDBOX_DOMAIN = os.environ.get("UPLOAD_SANDBOX_DOMAIN", "").strip()
    ATTESTATION_PROVIDER = os.environ.get("ATTESTATION_PROVIDER", "software").strip().lower()

    OQS_BIN_DIR = os.path.join(BASE_DIR, "app", "crypto", "bin")

    @classmethod
    def verify_oqs_dll_integrity(cls) -> dict[str, str]:
        """Verifies SHA-256 hashes of bundled Windows liboqs DLLs to prevent binary tampering."""
        results: dict[str, str] = {}
        if not os.path.isdir(cls.OQS_BIN_DIR):
            return results
        skip_check = os.environ.get("SKIP_OQS_HASH_CHECK", "false").lower() == "true"
        for filename, expected_hash in PINNED_OQS_DLL_SHA256.items():
            full_path = os.path.join(cls.OQS_BIN_DIR, filename)
            if os.path.isfile(full_path):
                actual = hashlib.sha256(Path(full_path).read_bytes()).hexdigest().upper()
                results[filename] = actual
                if not skip_check and actual != expected_hash:
                    raise RuntimeError(
                        f"Integrity failure: {filename} SHA-256 ({actual}) does not match pinned hash ({expected_hash})."
                    )
        return results

    @classmethod
    def init_oqs_path(cls) -> None:
        """
        Configures OQS_INSTALL_PATH before importing `oqs` so liboqs-python loads
        the verified local binary instead of attempting runtime git-clone builds.
        """
        if os.path.isdir(cls.OQS_BIN_DIR):
            cls.verify_oqs_dll_integrity()
            os.environ["OQS_INSTALL_PATH"] = cls.OQS_BIN_DIR
            current_path = os.environ.get("PATH", "")
            if cls.OQS_BIN_DIR not in current_path:
                os.environ["PATH"] = cls.OQS_BIN_DIR + os.pathsep + current_path
