"""
Cryptographic Key Management, Versioned Rotation Archive, E2EE Prekey Directory, Shamir Recovery & ZKP Routes.
Security properties:
- Key rotation archives old keypairs inside `UserKeyVersion` instead of overwriting them,
  preserving decryptability of historical `hybrid-mail-v2` and `hybrid-file-v2` data.
- Strictly requires `user_kek` (`ENC:v2:dual:` KMS + Argon2id); never emits single-layer `ENC:v2:kms:`.
- Supports lazy re-encryption of historical emails/vault items to the active key version on read/access.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from datetime import datetime
from flask import Blueprint, current_app, jsonify, request, session

from app.crypto.advanced import (
    reconstruct_secret_shamir,
    split_secret_shamir,
    zkp_prove_key_possession,
    zkp_verify_key_possession,
)
from app.crypto.classical import generate_ecdsa_p384_keys, generate_rsa_keys
from app.crypto.pqc import (
    generate_pqc_kem_keypair,
    generate_pqc_sig_keypair,
    generate_slh_dsa_keypair,
)
from app.crypto.x25519_curve import generate_x25519_keypair
from app.models import User, UserKeyVersion, UserSessionKey, db
from app.security import (
    cache_unlocked_user_keys,
    get_cached_user_kek,
    get_user_private_keys,
    record_audit_event,
    wrap_user_secrets_dual,
)

key_bp = Blueprint("keys", __name__)


def _safety_number(u: User) -> str:
    """Computes a Signal-style SHA3-256 fingerprint over all active user public keys."""
    material = "|".join([
        u.username or "",
        u.mldsa_public_b64 or "",
        u.mlkem_public_b64 or "",
        u.x25519_public_b64 or "",
        u.ecdsa_public_pem or "",
    ]).encode("utf-8")
    digest = hashlib.sha3_256(material).hexdigest().upper()
    return " ".join(digest[i:i + 4] for i in range(0, 32, 4))


@key_bp.route("/directory", methods=["GET"])
def get_key_directory():
    """Returns paginated directory of public keys, key versions, safety numbers, and masked handles."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    from app.api.routes import _mask_external_email
    limit = min(max(request.args.get("limit", default=200, type=int) or 200, 1), 500)
    offset = max(request.args.get("offset", default=0, type=int) or 0, 0)
    users = User.query.order_by(User.id.asc()).limit(limit).offset(offset).all()
    key_list = []
    for u in users:
        key_list.append({
            "user_id": u.id,
            "username": u.username,
            "email": _mask_external_email(u.email),
            "active_key_version": u.active_key_version or 1,
            "safety_number": _safety_number(u),
            "rsa_public_preview": (u.rsa_public_pem[:60] + "...") if u.rsa_public_pem else "N/A",
            "mldsa_public_preview": (u.mldsa_public_b64[:40] + "...") if u.mldsa_public_b64 else "N/A",
            "mlkem_public_preview": (u.mlkem_public_b64[:40] + "...") if u.mlkem_public_b64 else "N/A",
            "slhdsa_public_preview": (u.slhdsa_public_b64[:40] + "...") if u.slhdsa_public_b64 else "N/A",
            "x25519_public_preview": (u.x25519_public_b64[:40] + "...") if u.x25519_public_b64 else "N/A",
            "has_e2ee_bundle": bool(u.e2ee_public_bundle_json),
            "created_at": u.created_at.isoformat(),
        })
    return jsonify(key_list), 200


@key_bp.route("/versions", methods=["GET"])
def get_my_key_versions():
    """Lists active and archived cryptographic key versions for the current user."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    versions = (
        UserKeyVersion.query.filter_by(user_id=session["user_id"])
        .order_by(UserKeyVersion.key_version.desc())
        .all()
    )
    return jsonify([
        {
            "key_version": v.key_version,
            "key_id": v.key_id,
            "custody_mode": v.custody_mode,
            "is_active": v.is_active,
            "created_at": v.created_at.isoformat() if v.created_at else None,
            "retired_at": v.retired_at.isoformat() if v.retired_at else None,
        }
        for v in versions
    ]), 200


@key_bp.route("/rotate", methods=["POST"])
def rotate_keys():
    """
    Rotates identity key suite without losing access to older encrypted data:
    1. Archives current active keypair in `UserKeyVersion` (never overwrites).
    2. Strictly requires unlocked Argon2id `user_kek` so new keys remain `ENC:v2:dual:`.
    3. Increments `active_key_version` and records `UserKeyVersion` entry.
    """
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    user_id = session["user_id"]
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found."}), 404

    user_kek = get_cached_user_kek(user_id)
    if not user_kek:
        return jsonify({"error": "Dual-custody KEK locked. Please re-authenticate before rotating keys."}), 403

    try:
        current_ver = int(user.active_key_version or 1)
        existing_v = UserKeyVersion.query.filter_by(user_id=user.id, key_version=current_ver).first()
        if not existing_v:
            # Snapshot pre-rotation active keys before creating next version
            existing_v = UserKeyVersion(
                user_id=user.id,
                key_version=current_ver,
                key_id=f"kv{current_ver}-{uuid.uuid4().hex[:12]}",
                rsa_private_pem=user.rsa_private_pem,
                rsa_public_pem=user.rsa_public_pem,
                mldsa_private_b64=user.mldsa_private_b64,
                mldsa_public_b64=user.mldsa_public_b64,
                x25519_private_b64=user.x25519_private_b64,
                x25519_public_b64=user.x25519_public_b64,
                slhdsa_private_b64=user.slhdsa_private_b64,
                slhdsa_public_b64=user.slhdsa_public_b64,
                mlkem_private_b64=user.mlkem_private_b64,
                mlkem_public_b64=user.mlkem_public_b64,
                ecdsa_private_pem=user.ecdsa_private_pem,
                ecdsa_public_pem=user.ecdsa_public_pem,
                custody_mode="dual" if (user.mlkem_private_b64 or "").startswith("ENC:v2:dual:") else "kms",
                is_active=False,
                retired_at=datetime.utcnow(),
            )
            db.session.add(existing_v)
        else:
            existing_v.is_active = False
            existing_v.retired_at = datetime.utcnow()

        rsa_priv, rsa_pub = generate_rsa_keys()
        ecdsa_priv, ecdsa_pub = generate_ecdsa_p384_keys()
        mldsa_pub, mldsa_priv = generate_pqc_sig_keypair(alg="ML-DSA-87")
        mlkem_pub, mlkem_priv = generate_pqc_kem_keypair(alg="ML-KEM-1024")
        slhdsa_pub, slhdsa_priv = generate_slh_dsa_keypair()
        x25519_priv, x25519_pub = generate_x25519_keypair()

        wrapped = wrap_user_secrets_dual(
            {
                "rsa": rsa_priv,
                "ecdsa": ecdsa_priv,
                "mldsa": mldsa_priv,
                "mlkem": mlkem_priv,
                "slhdsa": slhdsa_priv,
                "x25519": x25519_priv,
            },
            user.id,
            user_kek=user_kek,
        )

        new_ver = current_ver + 1
        new_key_id = f"kv{new_ver}-{uuid.uuid4().hex[:12]}"

        user.rsa_private_pem = wrapped["rsa"]
        user.rsa_public_pem = rsa_pub.decode("utf-8")
        user.ecdsa_private_pem = wrapped["ecdsa"]
        user.ecdsa_public_pem = ecdsa_pub.decode("utf-8")
        user.mldsa_private_b64 = wrapped["mldsa"]
        user.mldsa_public_b64 = base64.b64encode(mldsa_pub).decode("utf-8")
        user.mlkem_private_b64 = wrapped["mlkem"]
        user.mlkem_public_b64 = base64.b64encode(mlkem_pub).decode("utf-8")
        user.slhdsa_private_b64 = wrapped["slhdsa"]
        user.slhdsa_public_b64 = base64.b64encode(slhdsa_pub).decode("utf-8")
        user.x25519_private_b64 = wrapped["x25519"]
        user.x25519_public_b64 = base64.b64encode(x25519_pub).decode("utf-8")
        user.active_key_version = new_ver

        db.session.add(UserKeyVersion(
            user_id=user.id,
            key_version=new_ver,
            key_id=new_key_id,
            rsa_private_pem=user.rsa_private_pem,
            rsa_public_pem=user.rsa_public_pem,
            mldsa_private_b64=user.mldsa_private_b64,
            mldsa_public_b64=user.mldsa_public_b64,
            x25519_private_b64=user.x25519_private_b64,
            x25519_public_b64=user.x25519_public_b64,
            slhdsa_private_b64=user.slhdsa_private_b64,
            slhdsa_public_b64=user.slhdsa_public_b64,
            mlkem_private_b64=user.mlkem_private_b64,
            mlkem_public_b64=user.mlkem_public_b64,
            ecdsa_private_pem=user.ecdsa_private_pem,
            ecdsa_public_pem=user.ecdsa_public_pem,
            custody_mode="dual",
            is_active=True,
        ))

        UserSessionKey.query.filter_by(user_id=user_id).update({"status": "REVOKED"})
        record_audit_event(
            user_id=user_id,
            action="KEY_ROTATION",
            algorithm="ML-KEM-1024 / ML-DSA-87 / SLH-DSA / ECDSA-P384 / X25519",
            mode="SYSTEM",
            result="SUCCESS",
            risk_level="MEDIUM",
            details=f"User {user.username} rotated keys to v{new_ver} ({new_key_id}) under ENC:v2:dual; v{current_ver} archived.",
            ip_address=request.remote_addr,
            commit=False,
        )
        db.session.commit()
        cache_unlocked_user_keys(user, user_kek=user_kek)
        return jsonify({
            "message": f"Identity key suite rotated to version {new_ver}. Older versions archived for seamless historical decryption.",
            "key_version": new_ver,
            "key_id": new_key_id,
            "custody_mode": "ENC:v2:dual",
            "safety_number": _safety_number(user),
        }), 200
    except Exception:
        db.session.rollback()
        current_app.logger.exception("Key rotation failed for user %s.", user.id)
        return jsonify({"error": "Key rotation failed. Verify credentials and try again."}), 500


@key_bp.route("/sessions", methods=["GET"])
def get_sessions():
    """Lists recorded active and revoked session keys for the current user."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    sessions_list = (
        UserSessionKey.query.filter_by(user_id=session["user_id"])
        .order_by(UserSessionKey.created_at.desc())
        .all()
    )
    return jsonify([
        {
            "id": s.id,
            "peer": s.peer.username if s.peer else "Unknown",
            "mode": s.mode,
            "shared_secret_hash": s.shared_secret_hash,
            "status": s.status,
            "created_at": s.created_at.isoformat(),
        }
        for s in sessions_list
    ]), 200


@key_bp.route("/e2ee_bundle", methods=["GET", "POST"])
def manage_e2ee_bundle():
    """
    Zero-Knowledge Browser E2EE Prekey Bundle Endpoint:
    Clients upload browser-generated public keys (ML-KEM-1024 + ML-DSA-87 + X25519/P-384)
    while private keys stay strictly inside browser IndexedDB.
    """
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    if request.method == "GET":
        target_id = request.args.get("user_id", type=int) or session["user_id"]
        target = db.session.get(User, target_id)
        if not target:
            return jsonify({"error": "User not found."}), 404
        return jsonify({
            "user_id": target.id,
            "username": target.username,
            "active_key_version": target.active_key_version or 1,
            "safety_number": _safety_number(target),
            "e2ee_public_bundle": json.loads(target.e2ee_public_bundle_json) if target.e2ee_public_bundle_json else None,
        }), 200

    user = db.session.get(User, session["user_id"])
    data = request.get_json(silent=True) or {}
    bundle = data.get("e2ee_public_bundle")
    if not isinstance(bundle, dict) or not bundle:
        return jsonify({"error": "Valid e2ee_public_bundle object required."}), 400
    forbidden = {"private", "privateKey", "priv", "secret", "secretKey", "d"}
    if any(k in forbidden for k in bundle.keys()):
        return jsonify({"error": "Private key material must never be uploaded to server."}), 400

    serialized = json.dumps(bundle)
    if len(serialized) > 32768:
        return jsonify({"error": "E2EE public bundle exceeds 32KB limit."}), 400
    user.e2ee_public_bundle_json = serialized
    db.session.commit()
    return jsonify({"message": "Browser zero-knowledge E2EE public key bundle published."}), 200


@key_bp.route("/shamir_backup", methods=["POST"])
def shamir_recovery_split():
    """Splits a user's recovery key seed into t-of-n Shamir threshold shares."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    data = request.get_json(silent=True) or {}
    user = db.session.get(User, session["user_id"])
    privs = get_user_private_keys(user)
    seed_material = privs.get("x25519_priv") or b"ephemeral-recovery-seed"
    try:
        threshold = int(data.get("threshold", 3))
        total = int(data.get("total", 5))
        shares = split_secret_shamir(seed_material[:32], threshold=threshold, total_shares=total)
        reconstructed = reconstruct_secret_shamir(shares[:threshold])
        verified = reconstructed == seed_material[:32]
        return jsonify({
            "threshold": threshold,
            "total_shares": total,
            "shares_preview": [s[:24] + "..." for s in shares],
            "reconstruction_verified": verified,
        }), 200
    except Exception:
        current_app.logger.warning("Shamir secret split failed for user %s.", user.id if user else "unknown")
        return jsonify({"error": "Invalid Shamir threshold parameters."}), 400


@key_bp.route("/zkp_verify", methods=["POST"])
def verify_zkp_identity():
    """Demonstrates Zero-Knowledge Proof of P-384 identity key possession without revealing private scalar."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    user = db.session.get(User, session["user_id"])
    if not user or not user.ecdsa_public_pem:
        return jsonify({"error": "ECDSA P-384 key missing for user."}), 400

    privs = get_user_private_keys(user)
    proof = zkp_prove_key_possession(privs["ecdsa_priv"], challenge_context=user.username.encode("utf-8"))
    verified = zkp_verify_key_possession(
        user.ecdsa_public_pem.encode("utf-8"),
        proof,
        challenge_context=user.username.encode("utf-8"),
    )
    return jsonify({"verified": verified, "curve": "NIST P-384", "proof_R": proof["R_b64"][:32] + "..."}), 200
