"""
Encrypted File Vault Routes:
- Per-user ownership enforcement (`owner_id` ACL on list, download, delete)
- Strict file-extension ALLOWLIST (blocks .html, .svg, .js, .exe, .sh, etc.) + sanitized MIME type
- Unique `uuid4` blob storage inside `current_app.instance_path/uploads` with atomic write (`os.replace`)
  so identical filenames/contents never collide, overwrite, or cross-delete
- Versioned Hybrid KEM wrapping (`key_version`) with archived `UserKeyVersion` decryption & lazy re-wrap
- In-memory streaming downloads via io.BytesIO with strict CSP sandbox headers
"""

from __future__ import annotations

import base64
import io
import json
import os
import tempfile
import uuid
from flask import Blueprint, current_app, jsonify, request, send_file, session
from werkzeug.utils import secure_filename

from app.crypto.classical import generate_ecdh_p384_keypair, p384_point_from_pem
from app.crypto.entropy import constant_time_compare
from app.crypto.hybrid import (
    hybrid_x25519_mlkem_decapsulate,
    hybrid_x25519_mlkem_encapsulate,
    max_hybrid_decapsulate,
    max_hybrid_encapsulate,
)
from app.crypto.key_derivation import derive_hkdf_key
from app.crypto.symmetric import (
    decrypt_aes_gcm,
    decrypt_dual_aead,
    encrypt_aes_gcm,
    encrypt_dual_aead,
    generate_file_encryption_key,
    sha3_256_hash,
    sha3_512_hash,
    shake_256_hash,
)
from app.crypto.x25519_curve import generate_x25519_keypair
from app.models import Attachment, User, db
from app.security import get_user_private_keys, record_audit_event, record_security_anomaly
from app.waf import scan_upload_for_malware

files_bp = Blueprint("files", __name__)

MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB

# Explicit extension ALLOWLIST (blocks HTML, SVG, JS, executables, scripts by default)
ALLOWED_EXTENSIONS = {
    "txt", "md", "csv", "json", "pdf", "png", "jpg", "jpeg", "webp",
    "docx", "xlsx", "pptx", "zip", "bin", "dat", "tar", "gz", "log",
}

_SAFE_MIME_BY_EXT = {
    "txt": "text/plain; charset=utf-8",
    "md": "text/markdown; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "json": "application/json",
    "pdf": "application/pdf",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "webp": "image/webp",
    "zip": "application/zip",
}


def allowed_file(filename: str) -> bool:
    if not filename or "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def sanitize_mime_type(filename: str) -> str:
    ext = filename.rsplit(".", 1)[1].lower() if "." in filename else ""
    return _SAFE_MIME_BY_EXT.get(ext, "application/octet-stream")


def _derive_user_vault_kek(owner_id: int) -> bytes:
    secret = current_app.config["SECRET_KEY"]
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    return derive_hkdf_key(
        secret_bytes + f":vault-owner:{owner_id}".encode("utf-8"),
        length=32,
        info=b"quant-user-file-kek-v2",
        hash_alg="sha512",
    )


def _legacy_vault_master() -> bytes:
    secret = current_app.config.get("SECRET_KEY", "")
    vault_seed = f"platform-vault-{secret}".encode("utf-8")
    return derive_hkdf_key(vault_seed, length=32, info=b"pqc-file-key-wrap")


def _wrap_file_dek(user: User, file_key: bytes, assoc_data: bytes) -> tuple[str, int]:
    key_ver = int(user.active_key_version or 1)
    if user.mlkem_public_b64 and user.x25519_public_b64 and user.ecdsa_public_pem:
        eph_x_priv, eph_x_pub = generate_x25519_keypair()
        eph_p_priv, eph_p_pub = generate_ecdh_p384_keypair()
        kem_ct, wrap_key = max_hybrid_encapsulate(
            eph_x_priv,
            base64.b64decode(user.x25519_public_b64),
            eph_p_priv,
            p384_point_from_pem(user.ecdsa_public_pem),
            base64.b64decode(user.mlkem_public_b64),
            extra_context=assoc_data,
        )
        fk_ct, fk_iv, fk_tag = encrypt_dual_aead(wrap_key, file_key, b"file-key-wrap-v3")
        wrapped = json.dumps({
            "v": "max-dual-file-v3",
            "key_version": key_ver,
            "eph_x25519": base64.b64encode(eph_x_pub).decode("ascii"),
            "eph_p384": base64.b64encode(eph_p_pub).decode("ascii"),
            "kem_ct": base64.b64encode(kem_ct).decode("ascii"),
            "fk_ct": fk_ct,
            "fk_iv": fk_iv,
            "fk_tag": fk_tag,
        })
        return wrapped, key_ver
    if user.mlkem_public_b64 and user.x25519_public_b64:
        eph_priv, eph_pub = generate_x25519_keypair()
        kem_ct, wrap_key = hybrid_x25519_mlkem_encapsulate(
            eph_priv,
            base64.b64decode(user.x25519_public_b64),
            base64.b64decode(user.mlkem_public_b64),
            kem_alg="ML-KEM-1024",
            extra_context=assoc_data,
        )
        fk_ct, fk_iv, fk_tag = encrypt_aes_gcm(wrap_key, file_key, b"file-key-wrap-v2")
        wrapped = json.dumps({
            "v": "hybrid-file-v2",
            "key_version": key_ver,
            "eph_x25519": base64.b64encode(eph_pub).decode("ascii"),
            "kem_ct": base64.b64encode(kem_ct).decode("ascii"),
            "fk_ct": fk_ct,
            "fk_iv": fk_iv,
            "fk_tag": fk_tag,
        })
        return wrapped, key_ver

    user_kek = _derive_user_vault_kek(user.id)
    fk_enc, fk_iv, fk_tag = encrypt_aes_gcm(user_kek, file_key, b"file-key-wrap")
    return f"{fk_enc}:{fk_iv}:{fk_tag}", key_ver


def _atomic_write_blob(uploads_dir: str, blob_bytes: bytes) -> str:
    """Writes encrypted ciphertext atomically under a unique UUID4 filename."""
    os.makedirs(uploads_dir, exist_ok=True)
    final_path = os.path.join(uploads_dir, f"{uuid.uuid4().hex}.enc")
    fd, tmp_path = tempfile.mkstemp(dir=uploads_dir, prefix=".tmp_", suffix=".enc")
    try:
        with os.fdopen(fd, "wb") as tmp_f:
            tmp_f.write(blob_bytes)
            tmp_f.flush()
            os.fsync(tmp_f.fileno())
        os.replace(tmp_path, final_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise
    return final_path


@files_bp.route("/upload", methods=["POST"])
def upload_file():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    user_id = session["user_id"]
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found."}), 404

    if "file" not in request.files:
        return jsonify({"error": "No file provided in request."}), 400

    file = request.files["file"]
    if not file.filename:
        return jsonify({"error": "No file selected."}), 400

    filename = secure_filename(file.filename)
    if not filename or not allowed_file(filename):
        ext = file.filename.rsplit(".", 1)[-1].upper() if "." in file.filename else "UNKNOWN"
        return jsonify({"error": f'File type ".{ext}" is not in the security allowlist.'}), 400

    raw_bytes = file.read(MAX_FILE_SIZE + 1)
    if len(raw_bytes) > MAX_FILE_SIZE:
        return jsonify({"error": f"File exceeds maximum size limit of {MAX_FILE_SIZE // (1024 * 1024)} MB."}), 400

    strict_magic = bool(current_app.config.get("STRICT_MAGIC_HEADERS", True))
    malware_err = scan_upload_for_malware(filename, raw_bytes, strict_magic=strict_magic)
    if malware_err:
        record_security_anomaly(request.remote_addr, "malware_upload", weight=10)
        record_audit_event(
            user_id=user_id,
            action="MALWARE_UPLOAD_BLOCKED",
            algorithm="Magic-Byte + Polyglot Scanner",
            mode="WAF-SHIELD",
            result="BLOCKED",
            risk_level="CRITICAL",
            details=f"Blocked upload '{filename}': {malware_err}",
            ip_address=request.remote_addr,
        )
        return jsonify({"error": malware_err}), 400

    file_key = generate_file_encryption_key()
    hash_algo = request.form.get("hash_algo", "sha3_512").lower().strip()

    if hash_algo in ("sha3_256", "sha3-256", "256"):
        sha3_digest = sha3_256_hash(raw_bytes)
        algo_name = "Dual-AEAD (ChaCha20+AES-256-GCM) / SHA3-256"
    elif hash_algo in ("shake_256", "shake-256", "shake"):
        sha3_digest = f"SHAKE-256:{shake_256_hash(raw_bytes, 64)}"
        algo_name = "Dual-AEAD (ChaCha20+AES-256-GCM) / SHAKE-256"
    else:
        sha3_digest = f"SHA3-512:{sha3_512_hash(raw_bytes)}"
        algo_name = "Dual-AEAD (ChaCha20+AES-256-GCM) / SHA3-512"

    assoc_data = f"file-{user_id}-{filename}-{sha3_digest[:16]}".encode("utf-8")
    ciphertext_b64, iv_b64, tag_b64 = encrypt_dual_aead(file_key, raw_bytes, assoc_data)

    uploads_dir = os.path.join(current_app.instance_path, "uploads")
    storage_path = _atomic_write_blob(uploads_dir, base64.b64decode(ciphertext_b64))
    wrapped_file_key, key_ver = _wrap_file_dek(user, file_key, assoc_data)

    try:
        attachment = Attachment(
            owner_id=user_id,
            filename=filename,
            file_type=sanitize_mime_type(filename),
            file_size=len(raw_bytes),
            storage_path=storage_path,
            encrypted_file_key=wrapped_file_key,
            key_version=key_ver,
            iv=iv_b64,
            auth_tag=tag_b64,
            sha3_digest=sha3_digest,
        )
        db.session.add(attachment)
        db.session.flush()

        record_audit_event(
            user_id=user_id,
            action="FILE_ENCRYPT_UPLOAD",
            algorithm=algo_name,
            mode="HYBRID-VAULT",
            result="SUCCESS",
            risk_level="LOW",
            details=f"File '{filename}' ({len(raw_bytes)} bytes, kv{key_ver}) encrypted and stored atomically.",
            ip_address=request.remote_addr,
            commit=False,
        )
        db.session.commit()
    except Exception:
        db.session.rollback()
        if os.path.exists(storage_path):
            try:
                os.remove(storage_path)
            except OSError:
                pass
        current_app.logger.exception("Vault file metadata persistence failed; orphan blob cleaned.")
        return jsonify({"error": "Failed to persist encrypted file metadata."}), 500

    return jsonify({
        "message": "File uploaded and encrypted successfully.",
        "attachment": attachment.to_dict(),
    }), 201


@files_bp.route("/list", methods=["GET"])
def list_files():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    user_id = session["user_id"]
    limit = min(max(request.args.get("limit", default=100, type=int) or 100, 1), 200)
    offset = max(request.args.get("offset", default=0, type=int) or 0, 0)
    query = Attachment.query if session.get("role") == "admin" else Attachment.query.filter_by(owner_id=user_id)
    files = query.order_by(Attachment.timestamp.desc()).limit(limit).offset(offset).all()
    return jsonify([f.to_dict() for f in files]), 200


def _verified_vault_blob_path(storage_path: str) -> str:
    """Strictly validates vault blob path stays inside `instance/uploads` (blocks path/symlink traversal)."""
    uploads_dir = os.path.realpath(os.path.join(current_app.instance_path, "uploads"))
    target = os.path.realpath(storage_path or "")
    if os.path.commonpath([uploads_dir, target]) != uploads_dir or not target.endswith(".enc"):
        raise PermissionError("Vault storage path escaped authorized directory.")
    return target


@files_bp.route("/download/<int:file_id>", methods=["GET"])
def download_file(file_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    user_id = session["user_id"]
    attachment = db.session.get(Attachment, file_id)
    if not attachment:
        return jsonify({"error": "File not found."}), 404

    if attachment.owner_id != user_id and session.get("role") != "admin":
        return jsonify({"error": "Access denied: You do not own this file."}), 403

    try:
        safe_path = _verified_vault_blob_path(attachment.storage_path)
    except PermissionError:
        return jsonify({"error": "Invalid storage path reference blocked."}), 403

    if not os.path.exists(safe_path):
        return jsonify({"error": "Encrypted file blob missing on storage."}), 404

    try:
        with open(safe_path, "rb") as f:
            ciphertext_b64 = base64.b64encode(f.read()).decode("utf-8")

        owner_id = attachment.owner_id or user_id
        assoc_data = f"file-{owner_id}-{attachment.filename}-{attachment.sha3_digest[:16]}".encode("utf-8")
        legacy_assoc = f"file-{attachment.filename}-{attachment.sha3_digest[:16]}".encode("utf-8")

        file_key = None
        is_dual_payload = False
        if attachment.encrypted_file_key.startswith("{"):
            wrap_obj = json.loads(attachment.encrypted_file_key)
            owner = db.session.get(User, owner_id)
            wrap_kv = int(wrap_obj.get("key_version") or attachment.key_version or 1)
            owner_privs = get_user_private_keys(owner, key_version=wrap_kv)
            if wrap_obj.get("v") == "max-dual-file-v3":
                is_dual_payload = True
                wrap_key = max_hybrid_decapsulate(
                    owner_privs["x25519_priv"],
                    base64.b64decode(wrap_obj["eph_x25519"]),
                    owner_privs["ecdsa_priv"],
                    base64.b64decode(wrap_obj["eph_p384"]),
                    base64.b64decode(wrap_obj["kem_ct"]),
                    owner_privs["mlkem_priv"],
                    extra_context=assoc_data,
                )
                file_key = decrypt_dual_aead(wrap_key, wrap_obj["fk_ct"], wrap_obj["fk_iv"], wrap_obj["fk_tag"], b"file-key-wrap-v3")
            else:
                wrap_key = hybrid_x25519_mlkem_decapsulate(
                    owner_privs["x25519_priv"],
                    base64.b64decode(wrap_obj["eph_x25519"]),
                    base64.b64decode(wrap_obj["kem_ct"]),
                    owner_privs["mlkem_priv"],
                    kem_alg="ML-KEM-1024",
                    extra_context=assoc_data,
                )
                file_key = decrypt_aes_gcm(wrap_key, wrap_obj["fk_ct"], wrap_obj["fk_iv"], wrap_obj["fk_tag"], b"file-key-wrap-v2")

            # Lazy re-encrypt DEK to active key version if owner rotated keys
            if owner and wrap_kv < int(owner.active_key_version or 1):
                new_wrap, new_ver = _wrap_file_dek(owner, file_key, assoc_data)
                attachment.encrypted_file_key = new_wrap
                attachment.key_version = new_ver
                db.session.commit()
        else:
            fk_enc, fk_iv, fk_tag = attachment.encrypted_file_key.split(":")
            for candidate_kek in (_derive_user_vault_kek(owner_id), _legacy_vault_master()):
                try:
                    file_key = decrypt_aes_gcm(candidate_kek, fk_enc, fk_iv, fk_tag, b"file-key-wrap")
                    break
                except Exception as unwrap_exc:
                    current_app.logger.debug("Candidate vault KEK skipped: %s", unwrap_exc)

        if not file_key:
            return jsonify({"error": "Failed to unwrap file encryption key."}), 500

        if is_dual_payload:
            decrypted_raw = decrypt_dual_aead(file_key, ciphertext_b64, attachment.iv, attachment.auth_tag, assoc_data)
        else:
            try:
                decrypted_raw = decrypt_aes_gcm(file_key, ciphertext_b64, attachment.iv, attachment.auth_tag, assoc_data)
            except Exception:
                decrypted_raw = decrypt_aes_gcm(file_key, ciphertext_b64, attachment.iv, attachment.auth_tag, legacy_assoc)

        if attachment.sha3_digest.startswith("SHA3-512:"):
            expected = attachment.sha3_digest.split(":", 1)[1]
            if not constant_time_compare(sha3_512_hash(decrypted_raw), expected):
                return jsonify({"error": "SHA3-512 integrity check failed!"}), 400
        elif attachment.sha3_digest.startswith("SHAKE-256:"):
            expected = attachment.sha3_digest.split(":", 1)[1]
            if not constant_time_compare(shake_256_hash(decrypted_raw, 64), expected):
                return jsonify({"error": "SHAKE-256 integrity check failed!"}), 400
        else:
            if not constant_time_compare(sha3_256_hash(decrypted_raw), attachment.sha3_digest):
                return jsonify({"error": "SHA3-256 integrity check failed!"}), 400

        resp = send_file(
            io.BytesIO(decrypted_raw),
            mimetype=sanitize_mime_type(attachment.filename),
            as_attachment=True,
            download_name=attachment.filename,
        )
        # Neutralize active content execution even if saved/opened cleanly
        resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        return resp
    except Exception:
        current_app.logger.exception("Vault file decrypt/download failed for file_id=%s.", file_id)
        return jsonify({"error": "Failed to decrypt and download file."}), 500


@files_bp.route("/delete/<int:file_id>", methods=["DELETE", "POST"])
def delete_file(file_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    attachment = db.session.get(Attachment, file_id)
    if not attachment:
        return jsonify({"error": "File not found."}), 404

    if attachment.owner_id != session["user_id"] and session.get("role") != "admin":
        return jsonify({"error": "Access denied: You do not own this file."}), 403

    try:
        safe_path = _verified_vault_blob_path(attachment.storage_path)
        if os.path.exists(safe_path):
            os.remove(safe_path)
    except Exception as exc:
        current_app.logger.debug("Vault file cleanup note: %s", exc)

    db.session.delete(attachment)
    db.session.commit()
    return jsonify({"message": "File deleted successfully."}), 200
