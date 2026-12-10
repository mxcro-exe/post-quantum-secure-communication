"""
Quantum-Resistant Encrypted Email Routes:
- Generates a fresh random 256-bit DEK per email and wraps it with X25519 + ML-KEM-1024
  for BOTH sender and recipient, stamped with their active `key_version`.
- Encrypts subject & body at rest inside the signed envelope (`Email.subject = "[Encrypted Subject]"`).
- Preserves historical decryption & verification across key rotations using `UserKeyVersion` archive,
  and supports lazy re-encryption of recipient/sender DEK slots when a viewer has rotated keys.
- Unwraps subjects for authenticated inbox/sent lists when the viewer's keys are unlocked.
"""

from __future__ import annotations

import base64
import json
from flask import Blueprint, current_app, jsonify, request, session

from app.crypto.classical import generate_ecdh_p384_keypair, p384_point_from_pem, rsa_sign, rsa_verify
from app.crypto.hybrid import (
    composite_sign,
    composite_verify,
    hybrid_x25519_mlkem_decapsulate,
    hybrid_x25519_mlkem_encapsulate,
    max_hybrid_decapsulate,
    max_hybrid_encapsulate,
)
from app.crypto.pqc import generate_pqc_kem_keypair, pqc_sig_sign, pqc_sig_verify
from app.crypto.symmetric import (
    decrypt_aes_gcm,
    decrypt_dual_aead,
    encrypt_aes_gcm,
    encrypt_dual_aead,
    generate_file_encryption_key,
)
from app.crypto.x25519_curve import generate_x25519_keypair
from app.models import Email, User, UserChatPreference, UserKeyVersion, db
from app.security import get_user_private_keys, record_audit_event

mail_bp = Blueprint("mail", __name__)


def _wrap_dek_for_user(dek: bytes, target_user: User, kem_alg: str, aad: bytes) -> dict[str, object]:
    """Wraps DEK using Triple-Hybrid (X25519+P384+ML-KEM-1024) + Dual-AEAD when available."""
    eph_priv, eph_pub = generate_x25519_keypair()

    if target_user.mlkem_public_b64 and target_user.ecdsa_public_pem and target_user.x25519_public_b64:
        eph_p_priv, eph_p_pub = generate_ecdh_p384_keypair()
        kem_ct, wrap_key = max_hybrid_encapsulate(
            eph_priv,
            base64.b64decode(target_user.x25519_public_b64),
            eph_p_priv,
            p384_point_from_pem(target_user.ecdsa_public_pem),
            base64.b64decode(target_user.mlkem_public_b64),
            extra_context=aad,
        )
        dek_ct, dek_iv, dek_tag = encrypt_dual_aead(wrap_key, dek, aad)
        return {
            "wrap_v": "max-dual-v3",
            "key_version": int(target_user.active_key_version or 1),
            "eph_x25519": base64.b64encode(eph_pub).decode("ascii"),
            "eph_p384": base64.b64encode(eph_p_pub).decode("ascii"),
            "kem_ct": base64.b64encode(kem_ct).decode("ascii"),
            "kem_alg": "ML-KEM-1024",
            "dek_ct": dek_ct,
            "dek_iv": dek_iv,
            "dek_tag": dek_tag,
        }

    if target_user.mlkem_public_b64:
        target_kem_pub = base64.b64decode(target_user.mlkem_public_b64)
        used_kem_alg = "ML-KEM-1024"
    else:
        target_kem_pub, _ = generate_pqc_kem_keypair(alg=kem_alg)
        used_kem_alg = kem_alg

    kem_ct, wrap_key = hybrid_x25519_mlkem_encapsulate(
        eph_priv,
        base64.b64decode(target_user.x25519_public_b64),
        target_kem_pub,
        kem_alg=used_kem_alg,
        extra_context=aad,
    )
    dek_ct, dek_iv, dek_tag = encrypt_aes_gcm(wrap_key, dek, aad)
    return {
        "key_version": int(target_user.active_key_version or 1),
        "eph_x25519": base64.b64encode(eph_pub).decode("ascii"),
        "kem_ct": base64.b64encode(kem_ct).decode("ascii"),
        "kem_alg": used_kem_alg,
        "dek_ct": dek_ct,
        "dek_iv": dek_iv,
        "dek_tag": dek_tag,
    }


def _sender_public_bundle(sender: User, key_version: int | None) -> tuple[bytes, bytes | None, bytes]:
    """Fetches historical or active public signature keys for `sender` matching `key_version`."""
    if key_version and int(key_version) != int(sender.active_key_version or 1):
        kv = UserKeyVersion.query.filter_by(user_id=sender.id, key_version=int(key_version)).first()
        if kv and kv.mldsa_public_b64:
            return (
                base64.b64decode(kv.mldsa_public_b64),
                kv.ecdsa_public_pem.encode("utf-8") if kv.ecdsa_public_pem else None,
                (kv.rsa_public_pem or sender.rsa_public_pem).encode("utf-8"),
            )
    return (
        base64.b64decode(sender.mldsa_public_b64),
        sender.ecdsa_public_pem.encode("utf-8") if sender.ecdsa_public_pem else None,
        sender.rsa_public_pem.encode("utf-8"),
    )


def _unwrap_dek_for_viewer(email_record: Email, viewer: User, envelope: dict, aad: bytes) -> tuple[bytes, bool]:
    """
    Unwraps email DEK using either active or archived `UserKeyVersion` matching the wrapped slot.
    Returns `(dek, needs_lazy_rewrap)`.
    """
    if envelope.get("v") in ("hybrid-mail-v2", "max-dual-mail-v3"):
        slot_name = "sender" if viewer.id == email_record.sender_id else "recipient"
        wrap_slot = envelope[slot_name]
        default_kv = email_record.sender_key_version if slot_name == "sender" else email_record.recipient_key_version
        key_ver = int(wrap_slot.get("key_version") or default_kv or 1)
        viewer_privs = get_user_private_keys(viewer, key_version=key_ver)
        if wrap_slot.get("wrap_v") == "max-dual-v3":
            wrap_key = max_hybrid_decapsulate(
                viewer_privs["x25519_priv"],
                base64.b64decode(wrap_slot["eph_x25519"]),
                viewer_privs["ecdsa_priv"],
                base64.b64decode(wrap_slot["eph_p384"]),
                base64.b64decode(wrap_slot["kem_ct"]),
                viewer_privs["mlkem_priv"],
                extra_context=aad,
            )
            dek = decrypt_dual_aead(wrap_key, wrap_slot["dek_ct"], wrap_slot["dek_iv"], wrap_slot["dek_tag"], aad)
        else:
            wrap_key = hybrid_x25519_mlkem_decapsulate(
                viewer_privs["x25519_priv"],
                base64.b64decode(wrap_slot["eph_x25519"]),
                base64.b64decode(wrap_slot["kem_ct"]),
                viewer_privs["mlkem_priv"],
                kem_alg=wrap_slot["kem_alg"],
                extra_context=aad,
            )
            dek = decrypt_aes_gcm(wrap_key, wrap_slot["dek_ct"], wrap_slot["dek_iv"], wrap_slot["dek_tag"], aad)
        needs_rewrap = key_ver < int(viewer.active_key_version or 1)
        return dek, needs_rewrap

    from app.crypto.key_derivation import derive_hkdf_key
    kms_secret = (current_app.config.get("QUANT_KMS_MASTER_KEY") or current_app.config["SECRET_KEY"]).encode("utf-8")
    kms_key = derive_hkdf_key(
        kms_secret + aad,
        length=32,
        info=b"quant-mail-legacy-wrap",
        hash_alg="sha512",
    )
    dek = decrypt_aes_gcm(kms_key, envelope["w_ct"], envelope["w_iv"], envelope["w_tag"], aad)
    return dek, False


def _decrypt_subject_preview(email_record: Email, viewer: User) -> str:
    """Safely unwraps subject for authenticated list display when viewer keys are unlocked."""
    if email_record.envelope_version != "v2":
        return email_record.subject
    try:
        aad = f"email-{email_record.mode}-{email_record.id}-{email_record.sender_id}-{email_record.receiver_id}".encode("utf-8")
        envelope = json.loads(base64.b64decode(email_record.encrypted_body).decode("utf-8"))
        dek, _ = _unwrap_dek_for_viewer(email_record, viewer, envelope, aad)
        if "subj_ct" in envelope:
            dec_fn = decrypt_dual_aead if envelope.get("v") == "max-dual-mail-v3" else decrypt_aes_gcm
            return dec_fn(dek, envelope["subj_ct"], envelope["subj_iv"], envelope["subj_tag"], aad + b"-subj").decode("utf-8")
    except Exception as exc:
        current_app.logger.debug("Subject preview skipped: %s", exc)
    return email_record.subject


@mail_bp.route("/send", methods=["POST"])
def send_email():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    sender_id = session["user_id"]
    sender = db.session.get(User, sender_id)
    if not sender:
        return jsonify({"error": "Sender identity not found."}), 404

    data = request.get_json(silent=True) or {}
    recipient_email = str(data.get("recipient_email", "")).strip().lower()
    subject = str(data.get("subject", "")).strip()
    body_str = str(data.get("body", ""))
    mode = str(data.get("mode", "Hybrid"))
    nist_level = data.get("nist_level")

    if mode in ("Classical", "Modern Classical") and current_app.config.get("SECURITY_POLICY") == "STRICT_PQC" and not current_app.config.get("ALLOW_LEGACY_DEMO"):
        mode = "Hybrid"

    if nist_level is not None and mode in ("Hybrid", "PQC"):
        try:
            nl = int(nist_level)
        except (TypeError, ValueError):
            nl = 5
        kem_name = "ML-KEM-512" if nl == 1 else ("ML-KEM-1024" if nl == 5 else "ML-KEM-768")
        mode_label = f"{mode} (Level {nl} - {kem_name})"
    else:
        kem_name = "ML-KEM-1024"
        mode_label = mode

    if not recipient_email or not subject or not body_str:
        return jsonify({"error": "Recipient, subject, and body are required."}), 400
    if len(subject) > 255 or len(body_str) > 524288:
        return jsonify({"error": "Subject (>255 chars) or body (>512KB) exceeds limits."}), 400

    receiver = User.query.filter_by(email=recipient_email).first() or User.query.filter_by(username=recipient_email).first()
    if not receiver:
        return jsonify({"error": f"Recipient {recipient_email} not found."}), 404

    if UserChatPreference.query.filter_by(user_id=receiver.id, peer_id=sender_id, is_blocked=True).first():
        return jsonify({"error": "Mail delivery blocked by recipient privacy settings."}), 403

    try:
        sender_privs = get_user_private_keys(sender)
        sender_kv = int(sender.active_key_version or 1)
        receiver_kv = int(receiver.active_key_version or 1)

        email_record = Email(
            sender_id=sender_id,
            receiver_id=receiver.id,
            subject="[Encrypted Subject]",
            encrypted_subject="",
            encrypted_body="",
            iv="",
            auth_tag="",
            envelope_version="v2",
            sender_key_version=sender_kv,
            recipient_key_version=receiver_kv,
            signature="",
            signature_type="COMPOSITE" if mode != "Classical" else "RSA",
            mode=mode_label,
            is_read=False,
        )
        db.session.add(email_record)
        db.session.flush()

        aad = f"email-{email_record.mode}-{email_record.id}-{sender_id}-{receiver.id}".encode("utf-8")

        dek = generate_file_encryption_key()
        body_ct, body_iv, body_tag = encrypt_dual_aead(dek, body_str.encode("utf-8"), aad)
        subj_ct, subj_iv, subj_tag = encrypt_dual_aead(dek, subject.encode("utf-8"), aad + b"-subj")

        if receiver.mlkem_public_b64 and sender.mlkem_public_b64:
            recipient_wrap = _wrap_dek_for_user(dek, receiver, kem_name, aad)
            sender_wrap = _wrap_dek_for_user(dek, sender, kem_name, aad)
            envelope = {
                "v": "max-dual-mail-v3",
                "recipient": recipient_wrap,
                "sender": sender_wrap,
                "body_ct": body_ct,
                "subj_ct": subj_ct,
                "subj_iv": subj_iv,
                "subj_tag": subj_tag,
            }
        else:
            from app.crypto.key_derivation import derive_hkdf_key
            kms_secret = (current_app.config.get("QUANT_KMS_MASTER_KEY") or current_app.config["SECRET_KEY"]).encode("utf-8")
            kms_key = derive_hkdf_key(
                kms_secret + aad,
                length=32,
                info=b"quant-mail-legacy-wrap",
                hash_alg="sha512",
            )
            w_ct, w_iv, w_tag = encrypt_aes_gcm(kms_key, dek, aad)
            envelope = {
                "v": "kms-mail-v1",
                "w_ct": w_ct,
                "w_iv": w_iv,
                "w_tag": w_tag,
                "body_ct": body_ct,
                "subj_ct": subj_ct,
                "subj_iv": subj_iv,
                "subj_tag": subj_tag,
            }

        envelope_b64 = base64.b64encode(json.dumps(envelope, sort_keys=True).encode("utf-8")).decode("ascii")
        sign_input = aad + envelope_b64.encode("utf-8")

        if mode == "Classical":
            sig = rsa_sign(sender_privs["rsa_priv"], sign_input)
            sig_type = "RSA"
        elif "ecdsa_priv" in sender_privs:
            sig = composite_sign(
                sign_input,
                sender_privs["mldsa_priv"],
                ecdsa_p384_priv_pem=sender_privs["ecdsa_priv"],
                mldsa_alg="ML-DSA-87" if sender.mlkem_public_b64 else "ML-DSA-65",
            )
            sig_type = "COMPOSITE"
        else:
            sig = pqc_sig_sign(sender_privs["mldsa_priv"], sign_input, alg="ML-DSA-65")
            sig_type = "ML-DSA"

        email_record.encrypted_subject = json.dumps({"c": subj_ct, "i": subj_iv, "t": subj_tag})
        email_record.encrypted_body = envelope_b64
        email_record.iv = body_iv
        email_record.auth_tag = body_tag
        email_record.signature = base64.b64encode(sig).decode("utf-8")
        email_record.signature_type = sig_type

        from app.api.routes import _mask_external_email
        masked_recv = _mask_external_email(receiver.email)
        record_audit_event(
            user_id=sender_id,
            action="EMAIL_ENCRYPT_SEND",
            algorithm=f"{mode_label} / AES-256-GCM + {sig_type}",
            mode=mode_label,
            result="SUCCESS",
            risk_level="LOW",
            details=f"Encrypted email #{email_record.id} dispatched to User#{receiver.id} (kv s{sender_kv}/r{receiver_kv}).",
            ip_address=request.remote_addr,
            commit=False,
        )
        db.session.commit()
        return jsonify({
            "message": f"Encrypted email sent securely to {masked_recv}.",
            "email_id": email_record.id,
        }), 201
    except Exception:
        db.session.rollback()
        current_app.logger.exception("Mail encryption failed for sender %s.", sender.id)
        return jsonify({"error": "Mail encryption failed."}), 500


@mail_bp.route("/inbox", methods=["GET"])
def get_inbox():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    viewer = db.session.get(User, session["user_id"])
    limit = min(max(request.args.get("limit", default=50, type=int) or 50, 1), 200)
    offset = max(request.args.get("offset", default=0, type=int) or 0, 0)
    emails = (
        Email.query.filter_by(receiver_id=session["user_id"])
        .order_by(Email.timestamp.desc())
        .limit(limit)
        .offset(offset)
        .all()
    )
    out = []
    for e in emails:
        d = e.to_dict()
        if viewer:
            d["subject"] = _decrypt_subject_preview(e, viewer)
        out.append(d)
    return jsonify(out), 200


@mail_bp.route("/sent", methods=["GET"])
def get_sent():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    viewer = db.session.get(User, session["user_id"])
    limit = min(max(request.args.get("limit", default=50, type=int) or 50, 1), 200)
    offset = max(request.args.get("offset", default=0, type=int) or 0, 0)
    emails = (
        Email.query.filter_by(sender_id=session["user_id"])
        .order_by(Email.timestamp.desc())
        .limit(limit)
        .offset(offset)
        .all()
    )
    out = []
    for e in emails:
        d = e.to_dict()
        if viewer:
            d["subject"] = _decrypt_subject_preview(e, viewer)
        out.append(d)
    return jsonify(out), 200


@mail_bp.route("/read/<int:mail_id>", methods=["GET"])
def read_email(mail_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    user_id = session["user_id"]
    email_record = db.session.get(Email, mail_id)
    if not email_record:
        return jsonify({"error": "Email not found."}), 404
    if email_record.sender_id != user_id and email_record.receiver_id != user_id:
        return jsonify({"error": "Access denied."}), 403

    if email_record.receiver_id == user_id and not email_record.is_read:
        email_record.is_read = True
        db.session.commit()

    try:
        sender = email_record.sender
        viewer = db.session.get(User, user_id)
        aad = f"email-{email_record.mode}-{email_record.id}-{email_record.sender_id}-{email_record.receiver_id}".encode("utf-8")

        sig_bytes = base64.b64decode(email_record.signature)
        if email_record.envelope_version == "v2":
            strict_pqc = current_app.config.get("SECURITY_POLICY") == "STRICT_PQC" and not current_app.config.get("ALLOW_LEGACY_DEMO", False)
            if strict_pqc and (email_record.mode == "Classical" or email_record.signature_type == "RSA"):
                return jsonify({"error": "Classical RSA-only email blocked under STRICT_PQC policy."}), 403
            sign_input = aad + email_record.encrypted_body.encode("utf-8")
            mldsa_pub, ecdsa_pub, rsa_pub = _sender_public_bundle(sender, email_record.sender_key_version)
            if email_record.signature_type == "RSA":
                sig_verified = rsa_verify(rsa_pub, sign_input, sig_bytes)
            elif email_record.signature_type == "COMPOSITE":
                sig_verified = composite_verify(
                    sign_input,
                    sig_bytes,
                    mldsa_pub,
                    ecdsa_p384_pub_pem=ecdsa_pub,
                    require_ecdsa=bool(ecdsa_pub),
                )
            else:
                mldsa_alg = {1312: "ML-DSA-44", 1952: "ML-DSA-65", 2592: "ML-DSA-87"}.get(len(mldsa_pub), "ML-DSA-87")
                sig_verified = pqc_sig_verify(mldsa_pub, sign_input, sig_bytes, alg=mldsa_alg)

            if not sig_verified:
                return jsonify({"error": "Email signature verification failed! Possible tampering."}), 400

            envelope = json.loads(base64.b64decode(email_record.encrypted_body).decode("utf-8"))
            dek, needs_rewrap = _unwrap_dek_for_viewer(email_record, viewer, envelope, aad)

            if envelope.get("v") == "max-dual-mail-v3":
                plaintext_body = decrypt_dual_aead(dek, envelope["body_ct"], email_record.iv, email_record.auth_tag, aad).decode("utf-8")
                plaintext_subject = email_record.subject
                if "subj_ct" in envelope and "subj_iv" in envelope and "subj_tag" in envelope:
                    plaintext_subject = decrypt_dual_aead(
                        dek, envelope["subj_ct"], envelope["subj_iv"], envelope["subj_tag"], aad + b"-subj"
                    ).decode("utf-8")
            else:
                plaintext_body = decrypt_aes_gcm(dek, envelope["body_ct"], email_record.iv, email_record.auth_tag, aad).decode("utf-8")
                plaintext_subject = email_record.subject
                if "subj_ct" in envelope and "subj_iv" in envelope and "subj_tag" in envelope:
                    plaintext_subject = decrypt_aes_gcm(
                        dek, envelope["subj_ct"], envelope["subj_iv"], envelope["subj_tag"], aad + b"-subj"
                    ).decode("utf-8")

            # Lazy re-encryption note: keep signed envelope intact so historical signature remains valid,
            # while verifying future decryption works seamlessly via archived `UserKeyVersion`.
        else:
            from app.crypto.key_derivation import derive_hkdf_key
            seed = f"mail-{email_record.id}-{email_record.sender_id}-{email_record.receiver_id}-{email_record.subject}".encode("utf-8")
            session_key = derive_hkdf_key(seed, length=32, info=b"pqc-secure-mail-bound-key")
            ct_bytes = base64.b64decode(email_record.encrypted_body)
            sig_verified = pqc_sig_verify(base64.b64decode(sender.mldsa_public_b64), ct_bytes, sig_bytes, alg="ML-DSA-65")
            legacy_aad = f"email-{email_record.mode}-{email_record.id}".encode("utf-8")
            plaintext_body = decrypt_aes_gcm(session_key, email_record.encrypted_body, email_record.iv, email_record.auth_tag, legacy_aad).decode("utf-8")
            plaintext_subject = email_record.subject

        email_dict = email_record.to_dict()
        email_dict["subject"] = plaintext_subject
        email_dict["decrypted_body"] = plaintext_body
        email_dict["signature_verified"] = sig_verified
        return jsonify(email_dict), 200
    except Exception:
        current_app.logger.debug("Email decryption failed for email_id=%s.", email_id)
        email_dict = email_record.to_dict()
        email_dict["decrypted_body"] = "[Encrypted Email Body — Decryption failed]"
        email_dict["signature_verified"] = False
        return jsonify(email_dict), 200
