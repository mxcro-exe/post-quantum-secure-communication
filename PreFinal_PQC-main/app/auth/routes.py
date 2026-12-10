"""
Authentication & Cryptographic Identity Lifecycle Routes:
- Strict username/password validation & sliding-window rate limiting / account lockout
- Generates Category 5 PQC + Hybrid identity suite:
  ML-KEM-1024, ML-DSA-87, SLH-DSA, X25519, ECDSA-P384, and legacy RSA-2048
- Strictly wraps ALL private keys as `ENC:v2:dual:` (KMS KEK + per-user Argon2id KEK)
- Records version 1 in `UserKeyVersion` archive
- Enforces POST-only CSRF-protected `/auth/logout` and issues single-use WS auth tickets (`/auth/ws_ticket`)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta
import bcrypt
import pyotp
from flask import Blueprint, current_app, jsonify, request, session

from app.crypto.classical import generate_ecdsa_p384_keys, generate_rsa_keys
from app.crypto.entropy import secure_random_bytes
from app.crypto.key_derivation import (
    derive_argon2id_key,
    hash_password_hybrid,
    verify_password_hybrid,
)
from app.crypto.pqc import (
    generate_pqc_kem_keypair,
    generate_pqc_sig_keypair,
    generate_slh_dsa_keypair,
)
from app.crypto.x25519_curve import generate_x25519_keypair
from app.models import User, UserKeyVersion, db
from app.security import (
    cache_unlocked_user_keys,
    check_rate_limit,
    clear_unlocked_user_keys,
    get_custody_provider,
    record_audit_event,
    record_security_anomaly,
    validate_password,
    validate_username,
    wrap_user_secrets_dual,
)
from app.state_store import issue_ws_ticket

auth_bp = Blueprint("auth", __name__)

# Pre-computed dummy hashes eliminate user-enumeration timing side channels during login
_DUMMY_ARGON2_HASH = hash_password_hybrid("quant-timing-dummy-2026!", b"quant-dummy-pepper-32bytes-min!!")


def _password_pepper() -> bytes:
    sec_raw = current_app.config.get("QUANT_PASSWORD_PEPPER") or current_app.config["SECRET_KEY"]
    sec = sec_raw.encode("utf-8") if isinstance(sec_raw, str) else sec_raw
    return hashlib.sha3_512(b"quant-auth-pepper-v3|" + sec).digest()


def _derive_user_kek(password: str, salt_b64: str) -> bytes:
    """Derives per-user 256-bit KEK using Argon2id (16 MiB balanced interactive profile)."""
    salt = base64.b64decode(salt_b64)
    return derive_argon2id_key(password, salt, length=32, iterations=2, memory_cost=16384, lanes=2)


@auth_bp.route("/csrf", methods=["GET"])
def get_csrf_token():
    """Returns or mints a per-session CSRF token."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify({"csrf_token": session["csrf_token"]}), 200


@auth_bp.route("/ws_ticket", methods=["GET"])
def get_ws_ticket():
    """Issues a short-lived (60s), single-use HMAC-signed WebSocket authentication ticket."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    origin = request.headers.get("Origin") or request.host_url.rstrip("/")
    ticket = issue_ws_ticket(int(session["user_id"]), origin=origin)
    return jsonify({"ws_ticket": ticket, "expires_in": 60}), 200


@auth_bp.route("/register", methods=["POST"])
def register():
    if not check_rate_limit("auth_register", "15/minute"):
        return jsonify({"error": "Too many registration attempts. Please slow down."}), 429

    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip().lower()
    password = str(data.get("password", ""))
    e2ee_bundle = data.get("e2ee_public_bundle")

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400
    if not validate_username(username):
        return jsonify({"error": "Username must be 2-32 chars using lowercase letters, digits, '.', '_', or '-'."}), 400

    pw_err = validate_password(password)
    if pw_err:
        return jsonify({"error": pw_err}), 400

    if User.query.filter_by(username=username).first():
        return jsonify({"error": "Username is already taken."}), 400

    email = f"{username}@pqc.local"
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Email already registered."}), 400

    password_hash = hash_password_hybrid(password, _password_pepper())
    salt_b64 = base64.b64encode(secure_random_bytes(16, context=b"user-argon2-salt")).decode("ascii")
    user_kek = _derive_user_kek(password, salt_b64)

    try:
        rsa_priv, rsa_pub = generate_rsa_keys()
        ecdsa_priv, ecdsa_pub = generate_ecdsa_p384_keys()
        mldsa_pub, mldsa_priv = generate_pqc_sig_keypair(alg="ML-DSA-87")
        mlkem_pub, mlkem_priv = generate_pqc_kem_keypair(alg="ML-KEM-1024")
        slhdsa_pub, slhdsa_priv = generate_slh_dsa_keypair()
        x25519_priv, x25519_pub = generate_x25519_keypair()
    except Exception:
        current_app.logger.exception("Cryptographic identity suite generation failed during registration.")
        return jsonify({"error": "Failed to generate cryptographic identity key suite."}), 500

    new_user = User(
        username=username,
        email=email,
        display_name=username,
        role="user",
        password_hash=password_hash,
        rsa_private_pem="PENDING",
        rsa_public_pem=rsa_pub.decode("utf-8"),
        mldsa_private_b64="PENDING",
        mldsa_public_b64=base64.b64encode(mldsa_pub).decode("utf-8"),
        slhdsa_private_b64="PENDING",
        slhdsa_public_b64=base64.b64encode(slhdsa_pub).decode("utf-8"),
        x25519_private_b64="PENDING",
        x25519_public_b64=base64.b64encode(x25519_pub).decode("utf-8"),
        mlkem_private_b64="PENDING",
        mlkem_public_b64=base64.b64encode(mlkem_pub).decode("utf-8"),
        ecdsa_private_pem="PENDING",
        ecdsa_public_pem=ecdsa_pub.decode("utf-8"),
        active_key_version=1,
        key_salt_b64=salt_b64,
        e2ee_public_bundle_json=e2ee_bundle if isinstance(e2ee_bundle, str) else None,
    )
    db.session.add(new_user)
    db.session.flush()

    # Strictly dual-wrap ALL private keys (`ENC:v2:dual:` KMS + Argon2id user_kek)
    wrapped = wrap_user_secrets_dual(
        {
            "rsa": rsa_priv,
            "ecdsa": ecdsa_priv,
            "mldsa": mldsa_priv,
            "mlkem": mlkem_priv,
            "slhdsa": slhdsa_priv,
            "x25519": x25519_priv,
        },
        new_user.id,
        user_kek=user_kek,
    )
    new_user.rsa_private_pem = wrapped["rsa"]
    new_user.ecdsa_private_pem = wrapped["ecdsa"]
    new_user.mldsa_private_b64 = wrapped["mldsa"]
    new_user.mlkem_private_b64 = wrapped["mlkem"]
    new_user.slhdsa_private_b64 = wrapped["slhdsa"]
    new_user.x25519_private_b64 = wrapped["x25519"]

    kv1 = UserKeyVersion(
        user_id=new_user.id,
        key_version=1,
        key_id=f"kv1-{uuid.uuid4().hex[:12]}",
        rsa_private_pem=wrapped["rsa"],
        rsa_public_pem=new_user.rsa_public_pem,
        mldsa_private_b64=wrapped["mldsa"],
        mldsa_public_b64=new_user.mldsa_public_b64,
        x25519_private_b64=wrapped["x25519"],
        x25519_public_b64=new_user.x25519_public_b64,
        slhdsa_private_b64=wrapped["slhdsa"],
        slhdsa_public_b64=new_user.slhdsa_public_b64,
        mlkem_private_b64=wrapped["mlkem"],
        mlkem_public_b64=new_user.mlkem_public_b64,
        ecdsa_private_pem=wrapped["ecdsa"],
        ecdsa_public_pem=new_user.ecdsa_public_pem,
        custody_mode="dual",
        is_active=True,
    )
    db.session.add(kv1)

    try:
        record_audit_event(
            user_id=new_user.id,
            action="USER_REGISTRATION",
            algorithm="ML-KEM-1024 / ML-DSA-87 / SLH-DSA / ECDSA-P384 / X25519",
            mode="HYBRID-L5",
            result="SUCCESS",
            risk_level="LOW",
            details=f"User {username} registered with ENC:v2:dual Category 5 identity suite (v1).",
            ip_address=request.remote_addr,
            commit=False,
        )
        db.session.commit()
        return jsonify({"message": f"Registration successful! Your PQC email is {email}."}), 201
    except Exception:
        db.session.rollback()
        current_app.logger.exception("Database error occurred during registration for user '%s'.", username)
        return jsonify({"error": "Database error occurred during registration."}), 500


@auth_bp.route("/login", methods=["POST"])
def login():
    if not check_rate_limit("auth_login", "25/minute"):
        return jsonify({"error": "Too many login attempts. Please try again shortly."}), 429

    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip().lower()
    password = str(data.get("password", ""))

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    # Per-(username, IP) rate shield prevents targeted remote lockout DoS against legitimate users
    if not check_rate_limit("auth_login_acct_ip", "8/5minutes", key_suffix=f"{username}:{request.remote_addr}"):
        record_security_anomaly(request.remote_addr, "targeted_login_bruteforce", weight=3)
        return jsonify({"error": "Too many failed attempts from this network address. Try again later."}), 429

    user = User.query.filter_by(username=username).first()
    if user and user.locked_until and user.locked_until > datetime.utcnow():
        return jsonify({"error": "Account temporarily locked due to repeated failed attempts."}), 429

    # Constant-time password check (Argon2id+HMAC-SHA3-512 pepper, with legacy bcrypt migration)
    pepper = _password_pepper()
    if not user:
        _ = verify_password_hybrid(password, _DUMMY_ARGON2_HASH, pepper)
        password_ok = False
    elif user.password_hash.startswith("ARGON2P$"):
        password_ok = verify_password_hybrid(password, user.password_hash, pepper)
    else:
        password_ok = bcrypt.checkpw(password.encode("utf-8"), user.password_hash.encode("utf-8"))
        if password_ok:
            user.password_hash = hash_password_hybrid(password, pepper)

    if not user or not password_ok:
        record_security_anomaly(request.remote_addr, "login_fail", weight=2)
        if user:
            user.failed_logins = (user.failed_logins or 0) + 1
            if user.failed_logins >= 15:
                user.locked_until = datetime.utcnow() + timedelta(minutes=5)
        record_audit_event(
            user_id=user.id if user else None,
            action="USER_LOGIN_FAILED",
            algorithm="Argon2id + HMAC-SHA3-512",
            mode="SYSTEM",
            result="FAILED",
            risk_level="HIGH",
            details=f"Failed login attempt for username '{username}'.",
            ip_address=request.remote_addr,
        )
        return jsonify({"error": "Invalid username or password."}), 401

    if user.mfa_enabled and user.mfa_secret_wrapped:
        mfa_code = str(data.get("mfa_code", "")).strip()
        if not mfa_code:
            return jsonify({"error": "MFA verification code required.", "mfa_required": True}), 403
        totp_secret = get_custody_provider().unwrap_secret(user.mfa_secret_wrapped, user.id).decode("utf-8")
        totp = pyotp.TOTP(totp_secret)
        cur_step = int(time.time() // 30)
        matched_step = None
        for offset in (0, -1, 1):
            candidate = cur_step + offset
            if hmac.compare_digest(totp.at(candidate * 30), mfa_code):
                matched_step = candidate
                break
        if matched_step is None or matched_step <= int(user.last_totp_step or 0):
            record_security_anomaly(request.remote_addr, "mfa_fail", weight=3)
            user.failed_logins = (user.failed_logins or 0) + 1
            if user.failed_logins >= 10:
                user.locked_until = datetime.utcnow() + timedelta(minutes=5)
            record_audit_event(
                user_id=user.id,
                action="USER_LOGIN_MFA_FAILED",
                algorithm="TOTP-RFC6238",
                mode="SYSTEM",
                result="FAILED",
                risk_level="HIGH",
                details=f"Invalid or replayed MFA TOTP code for '{username}'.",
                ip_address=request.remote_addr,
            )
            return jsonify({"error": "Invalid or already-used MFA verification code."}), 401
        user.last_totp_step = matched_step

    user.failed_logins = 0
    user.locked_until = None

    if not user.key_salt_b64:
        user.key_salt_b64 = base64.b64encode(secure_random_bytes(16, context=b"user-argon2-salt")).decode("ascii")
        db.session.commit()

    session.clear()
    session.permanent = True
    session["user_id"] = user.id
    session["username"] = user.username
    session["email"] = user.email
    session["role"] = user.role or "user"
    session["csrf_token"] = secrets.token_urlsafe(32)
    session["unlocked_chats"] = []

    user_kek = _derive_user_kek(password, user.key_salt_b64)
    unwrapped = cache_unlocked_user_keys(user, user_kek=user_kek)

    # Upgrade legacy single-KMS/unencrypted keys seamlessly to ENC:v2:dual on successful login
    needs_dual_upgrade = any(
        not (val or "").startswith("ENC:v2:dual:")
        for val in (
            user.rsa_private_pem,
            user.mldsa_private_b64,
            user.x25519_private_b64,
            user.slhdsa_private_b64,
            user.mlkem_private_b64,
            user.ecdsa_private_pem,
        )
        if val
    )
    if needs_dual_upgrade:
        upgrade_map = {}
        for field_key, priv_key in (
            ("rsa", "rsa_priv"),
            ("ecdsa", "ecdsa_priv"),
            ("mldsa", "mldsa_priv"),
            ("mlkem", "mlkem_priv"),
            ("slhdsa", "slhdsa_priv"),
            ("x25519", "x25519_priv"),
        ):
            if priv_key in unwrapped:
                upgrade_map[field_key] = unwrapped[priv_key]
        if upgrade_map:
            dual = wrap_user_secrets_dual(upgrade_map, user.id, user_kek=user_kek)
            if "rsa" in dual:
                user.rsa_private_pem = dual["rsa"]
            if "ecdsa" in dual:
                user.ecdsa_private_pem = dual["ecdsa"]
            if "mldsa" in dual:
                user.mldsa_private_b64 = dual["mldsa"]
            if "mlkem" in dual:
                user.mlkem_private_b64 = dual["mlkem"]
            if "slhdsa" in dual:
                user.slhdsa_private_b64 = dual["slhdsa"]
            if "x25519" in dual:
                user.x25519_private_b64 = dual["x25519"]
            db.session.commit()

    record_audit_event(
        user_id=user.id,
        action="USER_LOGIN_SUCCESS",
        algorithm="Bcrypt + Argon2id",
        mode="SYSTEM",
        result="SUCCESS",
        risk_level="LOW",
        details=f"User {user.username} authenticated.",
        ip_address=request.remote_addr,
    )

    origin = request.headers.get("Origin") or request.host_url.rstrip("/")
    ws_ticket = issue_ws_ticket(user.id, origin=origin)

    return jsonify({
        "message": "Login successful.",
        "csrf_token": session["csrf_token"],
        "ws_ticket": ws_ticket,
        "user": {
            "id": user.id,
            "username": user.username,
            "display_name": user.display_name or user.username,
            "email": user.email,
            "role": user.role or "user",
            "active_key_version": user.active_key_version or 1,
        },
    }), 200


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """POST-only CSRF-protected logout handler."""
    user_id = session.get("user_id")
    if user_id:
        clear_unlocked_user_keys(int(user_id))
        record_audit_event(
            user_id=user_id,
            action="USER_LOGOUT",
            algorithm="N/A",
            mode="SYSTEM",
            result="SUCCESS",
            risk_level="LOW",
            details=f"User {session.get('username')} logged out.",
            ip_address=request.remote_addr,
        )
    session.clear()
    return jsonify({"message": "Logged out successfully."}), 200


@auth_bp.route("/me", methods=["GET"])
def get_me():
    if "user_id" not in session:
        return jsonify({"authenticated": False}), 401

    user = db.session.get(User, session["user_id"])
    if not user:
        session.clear()
        return jsonify({"authenticated": False}), 401

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    mldsa_pub_preview = (user.mldsa_public_b64[:32] + "...") if user.mldsa_public_b64 else "ML-DSA-87-READY"
    x25519_pub_preview = (user.x25519_public_b64[:32] + "...") if user.x25519_public_b64 else "X25519-READY"

    origin = request.headers.get("Origin") or request.host_url.rstrip("/")
    ws_ticket = issue_ws_ticket(user.id, origin=origin)

    return jsonify({
        "authenticated": True,
        "csrf_token": session["csrf_token"],
        "ws_ticket": ws_ticket,
        "user": {
            "id": user.id,
            "username": user.username,
            "display_name": user.display_name or user.username,
            "email": user.email,
            "role": user.role or "user",
            "active_key_version": user.active_key_version or 1,
            "created_at": user.created_at.strftime("%B %Y") if user.created_at else "Active",
            "mldsa_public_b64": user.mldsa_public_b64,
            "mldsa_fingerprint": mldsa_pub_preview,
            "mlkem_public_b64": user.mlkem_public_b64,
            "x25519_public_b64": user.x25519_public_b64,
            "x25519_fingerprint": x25519_pub_preview,
            "slhdsa_public_b64": user.slhdsa_public_b64,
            "ecdsa_public_pem": user.ecdsa_public_pem,
        },
    }), 200


@auth_bp.route("/profile", methods=["POST"])
def update_profile():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    user = db.session.get(User, session["user_id"])
    if not user:
        return jsonify({"error": "User not found"}), 404

    data = request.get_json(silent=True) or {}
    new_display = str(data.get("display_name", "")).strip()
    new_email = str(data.get("email", "")).strip().lower()

    if new_display:
        if len(new_display) > 80:
            return jsonify({"error": "Display name too long (max 80 chars)."}), 400
        user.display_name = new_display

    if new_email:
        if len(new_email) > 120 or not re.fullmatch(r"^[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}$", new_email):
            return jsonify({"error": "Invalid email address format."}), 400
        existing = User.query.filter(User.email == new_email, User.id != user.id).first()
        if existing:
            return jsonify({"error": "Email address is already in use."}), 409
        user.email = new_email
        session["email"] = user.email

    db.session.commit()
    return jsonify({
        "message": "Profile synchronized successfully.",
        "user": {
            "id": user.id,
            "username": user.username,
            "display_name": user.display_name or user.username,
            "email": user.email,
        },
    }), 200


@auth_bp.route("/mfa/setup", methods=["POST"])
def mfa_setup():
    """Generates a KMS-wrapped TOTP (RFC 6238) MFA secret and provisioning URI."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    user = db.session.get(User, session["user_id"])
    if not user:
        return jsonify({"error": "User not found."}), 404

    if user.mfa_enabled and user.mfa_secret_wrapped:
        data = request.get_json(silent=True) or {}
        password = str(data.get("password", ""))
        mfa_code = str(data.get("mfa_code", "")).strip()
        pepper = _password_pepper()
        pw_ok = (
            verify_password_hybrid(password, user.password_hash, pepper)
            if user.password_hash.startswith("ARGON2P$")
            else bool(password and bcrypt.checkpw(password.encode("utf-8"), user.password_hash.encode("utf-8")))
        )
        if not pw_ok:
            return jsonify({"error": "Current password and MFA code required to reset active MFA."}), 401
        existing_secret = get_custody_provider().unwrap_secret(user.mfa_secret_wrapped, user.id).decode("utf-8")
        if not pyotp.TOTP(existing_secret).verify(mfa_code, valid_window=1):
            return jsonify({"error": "Invalid current MFA verification code."}), 401

    secret = pyotp.random_base32()
    user.mfa_secret_wrapped = get_custody_provider().wrap_secret(secret.encode("utf-8"), user.id)
    user.mfa_enabled = False
    db.session.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="QUANT PQC Platform")
    return jsonify({"secret": secret, "provisioning_uri": uri}), 200


@auth_bp.route("/mfa/enable", methods=["POST"])
def mfa_enable():
    """Verifies initial TOTP code and activates MFA enforcement for the account."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    user = db.session.get(User, session["user_id"])
    if not user or not user.mfa_secret_wrapped:
        return jsonify({"error": "Run /auth/mfa/setup first."}), 400
    data = request.get_json(silent=True) or {}
    code = str(data.get("mfa_code", "")).strip()
    secret = get_custody_provider().unwrap_secret(user.mfa_secret_wrapped, user.id).decode("utf-8")
    if not pyotp.TOTP(secret).verify(code, valid_window=1):
        return jsonify({"error": "Invalid TOTP verification code."}), 400
    user.mfa_enabled = True
    record_audit_event(
        user_id=user.id,
        action="MFA_ENABLED",
        algorithm="TOTP-RFC6238",
        mode="SYSTEM",
        result="SUCCESS",
        risk_level="LOW",
        details=f"MFA TOTP enabled for {user.username}.",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()
    return jsonify({"mfa_enabled": True, "message": "Multi-Factor Authentication enabled."}), 200


@auth_bp.route("/mfa/disable", methods=["POST"])
def mfa_disable():
    """Disables MFA after verifying current password and TOTP code."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    user = db.session.get(User, session["user_id"])
    if not user:
        return jsonify({"error": "User not found."}), 404
    data = request.get_json(silent=True) or {}
    password = str(data.get("password", ""))
    code = str(data.get("mfa_code", "")).strip()

    pepper = _password_pepper()
    pw_ok = verify_password_hybrid(password, user.password_hash, pepper) if user.password_hash.startswith("ARGON2P$") else bcrypt.checkpw(password.encode("utf-8"), user.password_hash.encode("utf-8"))
    if not pw_ok:
        return jsonify({"error": "Invalid password."}), 401
    if user.mfa_enabled and user.mfa_secret_wrapped:
        secret = get_custody_provider().unwrap_secret(user.mfa_secret_wrapped, user.id).decode("utf-8")
        if not pyotp.TOTP(secret).verify(code, valid_window=1):
            return jsonify({"error": "Invalid MFA code."}), 401

    user.mfa_enabled = False
    user.mfa_secret_wrapped = None
    record_audit_event(
        user_id=user.id,
        action="MFA_DISABLED",
        algorithm="TOTP-RFC6238",
        mode="SYSTEM",
        result="SUCCESS",
        risk_level="MEDIUM",
        details=f"MFA TOTP disabled for {user.username}.",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()
    return jsonify({"mfa_enabled": False, "message": "MFA disabled."}), 200
