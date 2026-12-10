"""
SQLAlchemy Database Models for QUANT Platform.
Security architecture:
- Encrypted-at-rest user private keys (`ENC:v2:dual:` via KMS + Argon2id)
- Key versioning archive (`UserKeyVersion`) so rotation never breaks historical mail/vault decryption
- Persistent KMS-encrypted session/ratchet state & sliding-window replay bitmaps (`PersistedChatSession`, `ReplayWindowState`)
- Per-user message deletion flags (`deleted_by_sender`, `deleted_by_receiver`) so recipients cannot unsend sender copies
- Tamper-evident SHA3-256 hash-chained & HMAC-signed `AuditLog` entries
"""

from __future__ import annotations

from datetime import datetime
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    display_name = db.Column(db.String(80), nullable=True)
    role = db.Column(db.String(20), default="user", nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    # Active Identity & Key Exchange Key Pairs (Private keys always ENC:v2:dual: in new accounts)
    rsa_private_pem = db.Column(db.Text, nullable=False)
    rsa_public_pem = db.Column(db.Text, nullable=False)
    mldsa_private_b64 = db.Column(db.Text, nullable=False)
    mldsa_public_b64 = db.Column(db.Text, nullable=False)

    x25519_private_b64 = db.Column(db.Text, nullable=True)
    x25519_public_b64 = db.Column(db.Text, nullable=True)

    slhdsa_private_b64 = db.Column(db.Text, nullable=True)
    slhdsa_public_b64 = db.Column(db.Text, nullable=True)

    # Maximum-strength PQC KEM & Modern Classical ECDSA P-384
    mlkem_private_b64 = db.Column(db.Text, nullable=True)
    mlkem_public_b64 = db.Column(db.Text, nullable=True)
    ecdsa_private_pem = db.Column(db.Text, nullable=True)
    ecdsa_public_pem = db.Column(db.Text, nullable=True)

    # Key versioning counter + Argon2id per-user salt + Client-Side E2EE public bundle
    active_key_version = db.Column(db.Integer, default=1)
    key_salt_b64 = db.Column(db.String(64), nullable=True)
    e2ee_public_bundle_json = db.Column(db.Text, nullable=True)

    # Brute-force lockout tracking & TOTP MFA
    mfa_enabled = db.Column(db.Boolean, default=False)
    mfa_secret_wrapped = db.Column(db.Text, nullable=True)
    last_totp_step = db.Column(db.Integer, default=0)
    failed_logins = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self) -> str:
        return f"<User {self.username} ({self.email})>"


class UserKeyVersion(db.Model):
    """
    Immutable archive of versioned cryptographic keypairs per user.
    Preserves historical private keys wrapped as `ENC:v2:dual:` across rotations so old
    `hybrid-mail-v2` emails and `hybrid-file-v2` vault attachments remain decryptable.
    """

    __tablename__ = "user_key_versions"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    key_version = db.Column(db.Integer, nullable=False)
    key_id = db.Column(db.String(64), nullable=False)

    rsa_private_pem = db.Column(db.Text, nullable=True)
    rsa_public_pem = db.Column(db.Text, nullable=True)
    mldsa_private_b64 = db.Column(db.Text, nullable=True)
    mldsa_public_b64 = db.Column(db.Text, nullable=True)
    x25519_private_b64 = db.Column(db.Text, nullable=True)
    x25519_public_b64 = db.Column(db.Text, nullable=True)
    slhdsa_private_b64 = db.Column(db.Text, nullable=True)
    slhdsa_public_b64 = db.Column(db.Text, nullable=True)
    mlkem_private_b64 = db.Column(db.Text, nullable=True)
    mlkem_public_b64 = db.Column(db.Text, nullable=True)
    ecdsa_private_pem = db.Column(db.Text, nullable=True)
    ecdsa_public_pem = db.Column(db.Text, nullable=True)

    custody_mode = db.Column(db.String(24), default="dual", nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    retired_at = db.Column(db.DateTime, nullable=True)


class Message(db.Model):
    __tablename__ = "messages"

    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    receiver_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    group_id = db.Column(db.Integer, db.ForeignKey("group_chats.id"), nullable=True)

    # Ciphertext only — never plaintext
    encrypted_payload = db.Column(db.Text, nullable=False)
    iv = db.Column(db.String(100), nullable=False)
    auth_tag = db.Column(db.String(100), nullable=False)

    signature = db.Column(db.Text, nullable=False)
    signature_type = db.Column(db.String(40), nullable=False)

    mode = db.Column(db.String(50), nullable=False)
    sequence_number = db.Column(db.Integer, nullable=False)
    ratchet_epoch = db.Column(db.Integer, default=0)
    is_e2ee = db.Column(db.Boolean, default=False)
    deleted_by_sender = db.Column(db.Boolean, default=False)
    deleted_by_receiver = db.Column(db.Boolean, default=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=True)

    sender = db.relationship("User", foreign_keys=[sender_id])
    receiver = db.relationship("User", foreign_keys=[receiver_id])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "sender": self.sender.username if self.sender else "System",
            "receiver": self.receiver.username if self.receiver else None,
            "group_id": self.group_id,
            "encrypted_payload": self.encrypted_payload,
            "iv": self.iv,
            "auth_tag": self.auth_tag,
            "signature": self.signature,
            "signature_type": self.signature_type,
            "mode": self.mode,
            "sequence_number": self.sequence_number,
            "ratchet_epoch": self.ratchet_epoch or 0,
            "is_e2ee": bool(self.is_e2ee),
            "timestamp": self.timestamp.isoformat(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
        }


class Email(db.Model):
    __tablename__ = "emails"

    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    receiver_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)

    subject = db.Column(db.String(255), nullable=False)
    encrypted_subject = db.Column(db.Text, nullable=True)
    encrypted_body = db.Column(db.Text, nullable=False)
    iv = db.Column(db.String(100), nullable=False)
    auth_tag = db.Column(db.String(100), nullable=False)
    envelope_version = db.Column(db.String(20), default="v2")
    sender_key_version = db.Column(db.Integer, default=1)
    recipient_key_version = db.Column(db.Integer, default=1)

    signature = db.Column(db.Text, nullable=False)
    signature_type = db.Column(db.String(40), nullable=False)
    mode = db.Column(db.String(60), nullable=False)

    is_draft = db.Column(db.Boolean, default=False)
    is_read = db.Column(db.Boolean, default=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    sender = db.relationship("User", foreign_keys=[sender_id])
    receiver = db.relationship("User", foreign_keys=[receiver_id])
    attachments = db.relationship("Attachment", backref="email", lazy=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "sender": self.sender.username,
            "sender_email": self.sender.email,
            "receiver": self.receiver.username,
            "receiver_email": self.receiver.email,
            "subject": self.subject,
            "encrypted_body": self.encrypted_body,
            "iv": self.iv,
            "auth_tag": self.auth_tag,
            "envelope_version": self.envelope_version or "v1",
            "sender_key_version": self.sender_key_version or 1,
            "recipient_key_version": self.recipient_key_version or 1,
            "signature": self.signature,
            "signature_type": self.signature_type,
            "mode": self.mode,
            "is_draft": self.is_draft,
            "is_read": self.is_read,
            "timestamp": self.timestamp.isoformat(),
            "attachments": [a.to_dict() for a in self.attachments],
        }


class Attachment(db.Model):
    __tablename__ = "attachments"

    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    email_id = db.Column(db.Integer, db.ForeignKey("emails.id"), nullable=True)
    message_id = db.Column(db.Integer, db.ForeignKey("messages.id"), nullable=True)

    filename = db.Column(db.String(255), nullable=False)
    file_type = db.Column(db.String(100), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)

    storage_path = db.Column(db.String(500), nullable=False)
    encrypted_file_key = db.Column(db.Text, nullable=False)
    key_version = db.Column(db.Integer, default=1)
    iv = db.Column(db.String(100), nullable=False)
    auth_tag = db.Column(db.String(100), nullable=False)

    sha3_digest = db.Column(db.String(255), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    owner = db.relationship("User", foreign_keys=[owner_id])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "owner_id": self.owner_id,
            "filename": self.filename,
            "file_type": self.file_type,
            "file_size": self.file_size,
            "key_version": self.key_version or 1,
            "iv": self.iv,
            "auth_tag": self.auth_tag,
            "sha3_digest": self.sha3_digest,
            "timestamp": self.timestamp.isoformat(),
        }


class GroupChat(db.Model):
    __tablename__ = "group_chats"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    admin_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    group_key_wrapped = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    admin = db.relationship("User", foreign_keys=[admin_id])
    members = db.relationship("GroupMember", backref="group", lazy=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "admin": self.admin.username,
            "member_count": len(self.members),
            "created_at": self.created_at.isoformat(),
        }


class GroupMember(db.Model):
    __tablename__ = "group_members"

    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, db.ForeignKey("group_chats.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    joined_at = db.Column(db.DateTime, default=datetime.utcnow)

    user = db.relationship("User", foreign_keys=[user_id])


class PersistedChatSession(db.Model):
    """
    Encrypted persistence for Double-Ratchet session state across server restarts & workers.
    Root/chain keys are NEVER persisted in plaintext — always KMS-wrapped via KeyCustodyProvider.
    """

    __tablename__ = "persisted_chat_sessions"

    id = db.Column(db.Integer, primary_key=True)
    pair_key = db.Column(db.String(64), unique=True, nullable=False, index=True)
    wrapped_root_key = db.Column(db.Text, nullable=False)
    wrapped_history_json = db.Column(db.Text, nullable=True)
    ratchet_epoch = db.Column(db.Integer, default=1, nullable=False)
    mode = db.Column(db.String(50), nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)


class ReplayWindowState(db.Model):
    """
    Persistent 1024-bit sliding-window anti-replay bitmap keyed by `(scope_key)`.
    Survives process restarts without resetting sequence protection.
    """

    __tablename__ = "replay_window_states"

    id = db.Column(db.Integer, primary_key=True)
    scope_key = db.Column(db.String(120), unique=True, nullable=False, index=True)
    highest_seq = db.Column(db.Integer, default=0, nullable=False)
    bitmap_hex = db.Column(db.String(260), default="0", nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    algorithm = db.Column(db.String(80), nullable=False)
    mode = db.Column(db.String(50), nullable=False)
    result = db.Column(db.String(20), nullable=False)
    risk_level = db.Column(db.String(20), nullable=False)
    details = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(50), nullable=True)
    prev_hash = db.Column(db.String(64), nullable=True)
    entry_hash = db.Column(db.String(64), nullable=True)
    entry_sig = db.Column(db.String(128), nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    user = db.relationship("User", foreign_keys=[user_id])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "user": self.user.username if self.user else "Anonymous/System",
            "action": self.action,
            "algorithm": self.algorithm,
            "mode": self.mode,
            "result": self.result,
            "risk_level": self.risk_level,
            "details": self.details,
            "ip_address": self.ip_address,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "entry_sig": self.entry_sig,
            "timestamp": self.timestamp.isoformat(),
        }


class BenchmarkResult(db.Model):
    __tablename__ = "benchmark_results"

    id = db.Column(db.Integer, primary_key=True)
    mode = db.Column(db.String(40), nullable=False)
    operation = db.Column(db.String(60), nullable=False)
    time_taken_ms = db.Column(db.Float, nullable=False)
    size_bytes = db.Column(db.Integer, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "mode": self.mode,
            "operation": self.operation,
            "time_taken_ms": self.time_taken_ms,
            "size_bytes": self.size_bytes,
            "timestamp": self.timestamp.isoformat(),
        }


class UserSessionKey(db.Model):
    __tablename__ = "user_session_keys"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    session_peer_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)

    mode = db.Column(db.String(50), nullable=False)
    shared_secret_hash = db.Column(db.String(64), nullable=False)
    status = db.Column(db.String(20), default="ACTIVE")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    user = db.relationship("User", foreign_keys=[user_id])
    peer = db.relationship("User", foreign_keys=[session_peer_id])


class UserChatPreference(db.Model):
    __tablename__ = "user_chat_preferences"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    peer_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    group_id = db.Column(db.Integer, db.ForeignKey("group_chats.id"), nullable=True)

    is_pinned = db.Column(db.Boolean, default=False)
    is_archived = db.Column(db.Boolean, default=False)
    is_blocked = db.Column(db.Boolean, default=False)
    is_locked = db.Column(db.Boolean, default=False)
    lock_pin_hash = db.Column(db.String(255), nullable=True)
    disappearing_days = db.Column(db.Float, default=0.0)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)

    user = db.relationship("User", foreign_keys=[user_id])
    peer = db.relationship("User", foreign_keys=[peer_id])
    group = db.relationship("GroupChat", foreign_keys=[group_id])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "peer_id": self.peer_id,
            "group_id": self.group_id,
            "is_pinned": self.is_pinned,
            "is_archived": self.is_archived,
            "is_blocked": self.is_blocked,
            "is_locked": self.is_locked,
            "has_pin": bool(self.lock_pin_hash),
            "disappearing_days": self.disappearing_days or 0.0,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class UserReport(db.Model):
    __tablename__ = "user_reports"

    id = db.Column(db.Integer, primary_key=True)
    reporter_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    reported_user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    message_id = db.Column(db.Integer, db.ForeignKey("messages.id"), nullable=True)
    reason = db.Column(db.String(100), nullable=False)
    details = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(30), default="PENDING")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    reporter = db.relationship("User", foreign_keys=[reporter_id])
    reported_user = db.relationship("User", foreign_keys=[reported_user_id])
    message = db.relationship("Message", foreign_keys=[message_id])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "reporter_id": self.reporter_id,
            "reporter_username": self.reporter.username if self.reporter else "Unknown",
            "reported_user_id": self.reported_user_id,
            "reported_username": self.reported_user.username if self.reported_user else "Unknown",
            "message_id": self.message_id,
            "reason": self.reason,
            "details": self.details,
            "status": self.status,
            "created_at": self.created_at.isoformat(),
        }
