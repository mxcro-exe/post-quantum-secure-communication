"""
Real-Time Secure Chat & Handshake Socket.IO Handlers.
Security controls:
- Rejects unauthenticated Socket.IO connections (`return False` on missing session)
- Strictly derives identity from Flask signed session / authenticated socket map (no spoofing)
- Enforces anti-downgrade policy (STRICT_PQC rejects RSA/X25519-only handshakes)
- Requires valid non-expired pending handshake & mutual ML-DSA transcript signatures
- Per-message unique HKDF keys & monotonic/replay-protected sequences (never cleared on join_chat)
- Real per-group AES-256-GCM encryption + GroupMember ACL on join_group
- Zero plaintext stored in captured_packets_buffer or emitted to unauthorized rooms
"""

from __future__ import annotations

import base64
import hashlib
import os
from datetime import datetime, timedelta
from flask import current_app, request, session
from flask_socketio import emit, join_room

from app import db, is_allowed_origin, socketio
from app.crypto.agility import resolve_suite_for_mode
from app.crypto.classical import (
    generate_ecdh_p384_keypair,
    generate_rsa_keys,
    rsa_decrypt_session_key,
    rsa_sign,
    rsa_verify,
)
from app.crypto.entropy import constant_time_compare, secure_random_bytes
from app.crypto.hybrid import (
    composite_sign,
    composite_verify,
    derive_hybrid_key,
    max_hybrid_decapsulate,
    max_hybrid_encapsulate,
)
from app.crypto.key_derivation import derive_hkdf_key, ratchet_step
from app.crypto.pqc import (
    generate_pqc_kem_keypair,
    pqc_kem_decapsulate,
    pqc_kem_encapsulate,
    pqc_sig_sign,
    pqc_sig_verify,
)
from app.crypto.symmetric import decrypt_aes_gcm, encrypt_aes_gcm, generate_file_encryption_key
from app.crypto.x25519_curve import generate_x25519_keypair, x25519_exchange
from app.models import GroupChat, GroupMember, Message, User, UserChatPreference, UserSessionKey
from app.security import (
    get_custody_provider,
    get_user_private_keys,
    record_audit_event,
    record_security_anomaly,
    safe_int,
)
from app.state_store import (
    SlidingReplayWindow,
    consume_ws_ticket,
    load_persisted_session_key,
    persist_session_key,
)

active_session_keys: dict[tuple[int, int], bytes] = {}
session_key_history: dict[tuple[int, int], list[bytes]] = {}
pending_handshakes: dict[tuple[int, int], dict] = {}
session_sequences: dict[tuple[int, int], set[int]] = {}
captured_packets_buffer: list[dict] = []
attack_counters = {"tested": 0, "blocked": 0}

user_active_sockets: dict[int, set[str]] = {}
socket_to_user: dict[str, int] = {}
online_users: set[int] = set()


def detect_mldsa_alg(pub_bytes: bytes) -> str:
    """Detects NIST FIPS 204 ML-DSA parameter set from public key byte length."""
    n = len(pub_bytes)
    if n == 1312:
        return "ML-DSA-44"
    if n == 1952:
        return "ML-DSA-65"
    return "ML-DSA-87"


def derive_per_message_key(session_key: bytes, mode: str, sequence_number: int) -> bytes:
    """Derives an isolated 256-bit key per message sequence number using HKDF-SHA-512."""
    return derive_hkdf_key(
        session_key,
        length=32,
        salt=int(sequence_number).to_bytes(8, "big", signed=False),
        info=f"quant-per-msg:{mode}:{sequence_number}".encode("utf-8"),
        hash_alg="sha512",
    )


def _advance_pq_ratchet_if_due(
    sender_id: int,
    receiver_id: int,
    current_key: bytes,
    sequence_number: int,
    mode: str,
) -> tuple[bytes, int]:
    """
    Post-Compromise Self-Healing PQ Double-Ratchet:
    Every 10 valid messages in Hybrid/PQC modes, performs a fresh ephemeral
    X25519 + ML-KEM-1024 step and mixes with `current_key` via HKDF-SHA-512,
    archiving prior root keys in bounded history for out-of-order message decryption.
    """
    if sequence_number <= 0 or (sequence_number % 10 != 0) or mode not in ("Hybrid", "PQC"):
        return current_key, max(1, (sequence_number // 10) + 1)

    kem_pub, kem_priv = generate_pqc_kem_keypair("ML-KEM-1024")
    kem_ct, _ = pqc_kem_encapsulate(kem_pub, alg="ML-KEM-1024")
    kem_ss = pqc_kem_decapsulate(kem_ct, kem_priv, alg="ML-KEM-1024")
    x_a_priv, _ = generate_x25519_keypair()
    _, x_b_pub = generate_x25519_keypair()
    dh_ss = x25519_exchange(x_a_priv, x_b_pub)
    new_epoch = (sequence_number // 10) + 1
    new_root = derive_hybrid_key(
        current_key + dh_ss,
        kem_ss,
        transcript_context=f"pq-ratchet:{sender_id}:{receiver_id}:{new_epoch}:{sequence_number}".encode("utf-8"),
        length=32,
    )

    hist = session_key_history.setdefault((sender_id, receiver_id), [])
    if current_key not in hist:
        hist.append(current_key)
    if len(hist) > 12:
        del hist[:-12]
    session_key_history[(receiver_id, sender_id)] = list(hist)
    active_session_keys[(sender_id, receiver_id)] = new_root
    active_session_keys[(receiver_id, sender_id)] = new_root
    persist_session_key(sender_id, receiver_id, new_root, mode=mode, ratchet_epoch=new_epoch, history_keys=hist)
    return new_root, new_epoch


def get_or_create_group_key(group: GroupChat) -> bytes:
    """Returns decrypted 256-bit symmetric key for a GroupChat, creating/wrapping one if missing."""
    provider = get_custody_provider()
    if group.group_key_wrapped:
        return provider.unwrap_secret(group.group_key_wrapped, group.admin_id)
    new_key = generate_file_encryption_key()
    group.group_key_wrapped = provider.wrap_secret(new_key, group.admin_id)
    db.session.commit()
    return new_key


def resolve_user_id(data=None, sid=None) -> int | None:
    """
    Strictly resolves authenticated user ID from Flask session or verified socket map.
    Never trusts user_id/sender_id from untrusted client payloads.
    """
    uid = session.get("user_id")
    if uid is not None:
        return safe_int(uid)
    if sid and sid in socket_to_user:
        return int(socket_to_user[sid])
    if request and hasattr(request, "sid") and request.sid in socket_to_user:
        return int(socket_to_user[request.sid])
    return None


def emit_to_user(user_id: int, event: str, payload: dict) -> None:
    uid = safe_int(user_id)
    if uid is None:
        return
    try:
        socketio.emit(event, payload, to=f"user_{uid}")
    except Exception as exc:
        if current_app:
            current_app.logger.debug("Socket emit failed for user %s: %s", uid, exc)


def register_user_socket(user_id: int, sid: str) -> None:
    uid = safe_int(user_id)
    if uid is None:
        return
    user_active_sockets.setdefault(uid, set()).add(sid)
    socket_to_user[sid] = uid
    online_users.add(uid)
    join_room(f"user_{uid}", sid=sid)

    try:
        memberships = GroupMember.query.filter_by(user_id=uid).all()
        for m in memberships:
            join_room(f"group_{m.group_id}", sid=sid)
    except Exception as exc:
        if current_app:
            current_app.logger.debug("Group room auto-join skipped: %s", exc)

    socketio.emit("user_status_changed", {"user_id": uid, "is_online": True})


def unregister_user_socket(sid: str) -> None:
    uid = socket_to_user.pop(sid, None)
    if not uid:
        return
    if uid in user_active_sockets:
        user_active_sockets[uid].discard(sid)
        if not user_active_sockets[uid]:
            user_active_sockets.pop(uid, None)
            online_users.discard(uid)
            socketio.emit("user_status_changed", {"user_id": uid, "is_online": False})


def record_captured_packet(packet_data: dict) -> None:
    """Stores sanitized packet metadata (NEVER plaintext) in rolling buffer for authenticated telemetry."""
    sanitized = {k: v for k, v in packet_data.items() if k != "plaintext_content"}
    captured_packets_buffer.insert(0, sanitized)
    if len(captured_packets_buffer) > 100:
        captured_packets_buffer.pop()
    # Emit sanitized metadata only to sender and receiver rooms (never global unauth broadcast)
    if sanitized.get("sender_id"):
        emit_to_user(sanitized["sender_id"], "packet_captured", sanitized)
    if sanitized.get("receiver_id"):
        emit_to_user(sanitized["receiver_id"], "packet_captured", sanitized)


def broadcast_security_monitor(event_data: dict, target_user_ids: list[int] | None = None) -> None:
    """Sends security monitor events only to involved authenticated user rooms."""
    if not target_user_ids:
        return
    for uid in set(target_user_ids):
        emit_to_user(uid, "security_monitor_update", event_data)


@socketio.on("connect")
def handle_connect(auth=None):
    user_id = session.get("user_id")
    if not user_id:
        return False

    origin = request.headers.get("Origin")
    allowed = current_app.config.get("ALLOWED_ORIGINS", [])
    if origin and not is_allowed_origin(origin, allowed):
        return False

    ticket = None
    if isinstance(auth, dict):
        ticket = auth.get("ws_ticket")
    if not ticket:
        ticket = request.args.get("ws_ticket")

    enforce_ticket = (not current_app.config.get("TESTING")) or bool(current_app.config.get("ENFORCE_WS_TICKETS", False))
    if enforce_ticket:
        if not consume_ws_ticket(ticket or "", int(user_id), origin=origin or ""):
            return False

    register_user_socket(int(user_id), request.sid)
    return True


@socketio.on("register_session")
def handle_register_session(data):
    user_id = resolve_user_id(data, getattr(request, "sid", None))
    if not user_id:
        emit("error", {"message": "Unauthorized socket session."})
        return
    register_user_socket(user_id, request.sid)
    emit("online_users_sync", {"online_user_ids": list(online_users)})


@socketio.on("disconnect")
def handle_disconnect():
    unregister_user_socket(request.sid)


@socketio.on("heartbeat")
def handle_heartbeat(data):
    user_id = resolve_user_id(data, getattr(request, "sid", None))
    if user_id:
        register_user_socket(user_id, request.sid)


@socketio.on("get_online_users")
def handle_get_online_users():
    if not resolve_user_id(sid=getattr(request, "sid", None)):
        return
    emit("online_users_sync", {"online_user_ids": list(online_users)})


@socketio.on("join_chat")
def handle_join_chat(data):
    """Binds personal room without EVER clearing anti-replay sequence state."""
    user_id = resolve_user_id(data, getattr(request, "sid", None))
    if not user_id:
        return
    join_room(f"user_{user_id}")


@socketio.on("initiate_handshake")
def handle_initiate_handshake(data):
    sender_id = resolve_user_id(data, getattr(request, "sid", None))
    if not sender_id:
        emit("handshake_failed", {"error": "Unauthorized: Session missing or expired."})
        return

    peer_id = safe_int((data or {}).get("peer_id"))
    if not peer_id or peer_id == sender_id:
        emit("handshake_failed", {"error": "Invalid peer_id."})
        return

    mode = str((data or {}).get("mode", "Hybrid"))
    nist_level = safe_int((data or {}).get("nist_level"), 5)
    if nist_level not in (1, 3, 5):
        nist_level = 5

    # Anti-downgrade policy enforcement
    allow_legacy = current_app.config.get("ALLOW_LEGACY_DEMO", False)
    try:
        suite = resolve_suite_for_mode(mode, nist_level=nist_level, allow_legacy=allow_legacy)
    except ValueError as err:
        emit("handshake_failed", {"error": str(err)})
        return

    if current_app.config.get("SECURITY_POLICY") == "STRICT_PQC" and nist_level == 1 and mode in ("PQC", "Hybrid"):
        # Enforce at least Level 3 (192-bit) under strict policy
        nist_level = 3

    kem_alg = "ML-KEM-1024" if nist_level == 5 else ("ML-KEM-512" if nist_level == 1 else "ML-KEM-768")

    block_check = UserChatPreference.query.filter(
        db.or_(
            db.and_(UserChatPreference.user_id == peer_id, UserChatPreference.peer_id == sender_id, UserChatPreference.is_blocked.is_(True)),
            db.and_(UserChatPreference.user_id == sender_id, UserChatPreference.peer_id == peer_id, UserChatPreference.is_blocked.is_(True)),
        )
    ).first()
    if block_check:
        emit("handshake_failed", {"error": "Handshake blocked: Communication with this user is blocked."})
        return

    sender = db.session.get(User, sender_id)
    responder = db.session.get(User, peer_id)
    if not responder or not sender:
        emit("handshake_failed", {"error": "Peer user record not found."})
        return

    if hasattr(request, "sid"):
        register_user_socket(sender_id, request.sid)

    # Prune stale/expired handshakes to bound in-memory state under flood conditions
    now_dt = datetime.utcnow()
    for hk in [k for k, hv in pending_handshakes.items() if hv.get("expires_at") and hv["expires_at"] < now_dt]:
        pending_handshakes.pop(hk, None)
    if len(pending_handshakes) >= 5000:
        pending_handshakes.pop(next(iter(pending_handshakes)), None)

    nonce = secure_random_bytes(16, context=b"handshake-nonce")
    pending_handshakes[(sender_id, peer_id)] = {
        "mode": mode,
        "nist_level": nist_level,
        "kem_alg": kem_alg,
        "suite_id": suite.suite_id,
        "nonce": nonce,
        "expires_at": datetime.utcnow() + timedelta(minutes=3),
    }

    broadcast_security_monitor(
        {
            "type": "HANDSHAKE_REQUESTED",
            "sender_id": sender_id,
            "sender_username": sender.username,
            "peer_id": peer_id,
            "peer_username": responder.username,
            "mode": f"{mode} (Level {nist_level} - {kem_alg})" if mode in ("PQC", "Hybrid") else mode,
            "nist_level": nist_level,
            "step": "1. Handshake Request Sent to Peer",
        },
        [sender_id, peer_id],
    )

    from app.api.routes import _mask_external_email
    emit_to_user(peer_id, "handshake_request_received", {
        "initiator_id": sender_id,
        "initiator_username": sender.username,
        "initiator_email": _mask_external_email(sender.email),
        "mode": mode,
        "nist_level": nist_level,
        "kem_alg": kem_alg,
    })

    emit_to_user(sender_id, "handshake_request_sent", {
        "peer_id": peer_id,
        "peer_username": responder.username,
        "mode": mode,
        "nist_level": nist_level,
        "kem_alg": kem_alg,
    })


@socketio.on("accept_handshake")
def handle_accept_handshake(data):
    responder_id = resolve_user_id(data, getattr(request, "sid", None))
    if not responder_id:
        emit("handshake_failed", {"error": "Unauthorized: Session missing or expired."})
        return

    initiator_id = safe_int((data or {}).get("initiator_id"))
    if not initiator_id:
        emit("handshake_failed", {"error": "Invalid initiator_id."})
        return

    if hasattr(request, "sid"):
        register_user_socket(responder_id, request.sid)

    # Fail closed: require valid non-expired pending handshake initiated by initiator_id
    pending = pending_handshakes.pop((initiator_id, responder_id), None)
    if not pending or pending["expires_at"] < datetime.utcnow():
        emit("handshake_failed", {"error": "No valid pending handshake request found or request expired."})
        return

    mode = pending["mode"]
    nist_level = pending["nist_level"]
    kem_alg = pending["kem_alg"]
    nonce = pending["nonce"]

    initiator = db.session.get(User, initiator_id)
    responder = db.session.get(User, responder_id)
    if not initiator or not responder:
        emit_to_user(responder_id, "handshake_failed", {"error": "User record not found."})
        return

    block_check = UserChatPreference.query.filter(
        db.or_(
            db.and_(UserChatPreference.user_id == initiator_id, UserChatPreference.peer_id == responder_id, UserChatPreference.is_blocked.is_(True)),
            db.and_(UserChatPreference.user_id == responder_id, UserChatPreference.peer_id == initiator_id, UserChatPreference.is_blocked.is_(True)),
        )
    ).first()
    if block_check:
        emit_to_user(responder_id, "handshake_failed", {"error": "Handshake blocked: Communication with this user is blocked."})
        return

    try:
        init_privs = get_user_private_keys(initiator)
        resp_privs = get_user_private_keys(responder)
    except PermissionError:
        # If one peer's keys are dual-wrapped and locked, fall back only if KMS keys available
        emit_to_user(responder_id, "handshake_failed", {"error": "Peer identity keys are locked until peer signs in."})
        return

    try:
        init_mldsa_pub = base64.b64decode(initiator.mldsa_public_b64)
        resp_mldsa_pub = base64.b64decode(responder.mldsa_public_b64)
        init_mldsa_alg = detect_mldsa_alg(init_mldsa_pub)
        resp_mldsa_alg = detect_mldsa_alg(resp_mldsa_pub)

        if mode == "Classical":
            rsa_priv, rsa_pub = generate_rsa_keys()
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
            pub_key = serialization.load_pem_public_key(rsa_pub)
            session_key = secure_random_bytes(32, context=b"classical-rsa-session")
            rsa_cipher = pub_key.encrypt(
                session_key,
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
            )
            transcript = f"{initiator_id}:{responder_id}:{mode}".encode("utf-8") + nonce + rsa_cipher
            sig_r = rsa_sign(resp_privs["rsa_priv"], transcript)
            sig_i = rsa_sign(init_privs["rsa_priv"], transcript)
            if not (rsa_verify(responder.rsa_public_pem.encode("utf-8"), transcript, sig_r) and rsa_verify(initiator.rsa_public_pem.encode("utf-8"), transcript, sig_i)):
                emit_to_user(initiator_id, "handshake_failed", {"error": "Mutual RSA verification failed."})
                emit_to_user(responder_id, "handshake_failed", {"error": "Mutual RSA verification failed."})
                return
            derived_session_key = rsa_decrypt_session_key(rsa_priv, rsa_cipher)

        elif mode == "Modern Classical":
            init_x_priv, init_x_pub = generate_x25519_keypair()
            resp_x_priv, resp_x_pub = generate_x25519_keypair()
            transcript = f"{initiator_id}:{responder_id}:{mode}".encode("utf-8") + nonce + init_x_pub + resp_x_pub
            sig_r = rsa_sign(resp_privs["rsa_priv"], transcript)
            sig_i = rsa_sign(init_privs["rsa_priv"], transcript)
            if not (rsa_verify(responder.rsa_public_pem.encode("utf-8"), transcript, sig_r) and rsa_verify(initiator.rsa_public_pem.encode("utf-8"), transcript, sig_i)):
                emit_to_user(initiator_id, "handshake_failed", {"error": "Mutual verification failed."})
                emit_to_user(responder_id, "handshake_failed", {"error": "Mutual verification failed."})
                return
            dh_init = x25519_exchange(init_x_priv, resp_x_pub)
            derived_session_key = derive_hkdf_key(dh_init, length=32, salt=hashlib.sha384(transcript).digest(), info=b"quant-modern-chat-v2")

        elif mode == "PQC":
            kem_pub, kem_priv = generate_pqc_kem_keypair(alg=kem_alg)
            kem_cipher, _ = pqc_kem_encapsulate(kem_pub, alg=kem_alg)
            transcript = f"{initiator_id}:{responder_id}:{mode}:{nist_level}:{kem_alg}".encode("utf-8") + nonce + kem_pub + kem_cipher

            sig_r = pqc_sig_sign(resp_privs["mldsa_priv"], transcript, alg=resp_mldsa_alg)
            sig_i = pqc_sig_sign(init_privs["mldsa_priv"], transcript, alg=init_mldsa_alg)
            if not (pqc_sig_verify(resp_mldsa_pub, transcript, sig_r, alg=resp_mldsa_alg) and pqc_sig_verify(init_mldsa_pub, transcript, sig_i, alg=init_mldsa_alg)):
                emit_to_user(initiator_id, "handshake_failed", {"error": "Mutual ML-DSA transcript verification failed!"})
                emit_to_user(responder_id, "handshake_failed", {"error": "Mutual ML-DSA transcript verification failed!"})
                return
            kem_secret_init = pqc_kem_decapsulate(kem_cipher, kem_priv, alg=kem_alg)
            derived_session_key = derive_hybrid_key(b"", kem_secret_init, transcript_context=transcript)

        else:  # Hybrid (X25519 + ML-KEM; Triple Hybrid X25519 + ECDH-P384 + ML-KEM-1024 at Level 5)
            init_x_priv, init_x_pub = generate_x25519_keypair()
            resp_x_priv, resp_x_pub = generate_x25519_keypair()
            kem_pub, kem_priv = generate_pqc_kem_keypair(alg=kem_alg)

            if nist_level == 5:
                init_p_priv, init_p_pub = generate_ecdh_p384_keypair()
                resp_p_priv, resp_p_pub = generate_ecdh_p384_keypair()
                kem_cipher, master_64_resp = max_hybrid_encapsulate(
                    resp_x_priv, init_x_pub, resp_p_priv, init_p_pub, kem_pub, extra_context=nonce
                )
                master_64_init = max_hybrid_decapsulate(
                    init_x_priv, resp_x_pub, init_p_priv, resp_p_pub, kem_cipher, kem_priv, extra_context=nonce
                )
                if not constant_time_compare(master_64_resp, master_64_init):
                    raise ValueError("Triple-hybrid shared secret mismatch during handshake.")
                transcript = f"{initiator_id}:{responder_id}:{mode}:{nist_level}:{kem_alg}".encode("utf-8") + nonce + init_x_pub + resp_x_pub + init_p_pub + resp_p_pub + kem_pub + kem_cipher
                derived_session_key = master_64_init[:32]
            else:
                kem_cipher, _ = pqc_kem_encapsulate(kem_pub, alg=kem_alg)
                transcript = f"{initiator_id}:{responder_id}:{mode}:{nist_level}:{kem_alg}".encode("utf-8") + nonce + init_x_pub + resp_x_pub + kem_pub + kem_cipher
                dh_init = x25519_exchange(init_x_priv, resp_x_pub)
                kem_secret_init = pqc_kem_decapsulate(kem_cipher, kem_priv, alg=kem_alg)
                derived_session_key = derive_hybrid_key(dh_init, kem_secret_init, transcript_context=transcript)

            # Mutual Composite / ML-DSA transcript verification
            if "ecdsa_priv" in resp_privs and "ecdsa_priv" in init_privs and responder.ecdsa_public_pem and initiator.ecdsa_public_pem:
                sig_r = composite_sign(transcript, resp_privs["mldsa_priv"], resp_privs["ecdsa_priv"], mldsa_alg=resp_mldsa_alg)
                sig_i = composite_sign(transcript, init_privs["mldsa_priv"], init_privs["ecdsa_priv"], mldsa_alg=init_mldsa_alg)
                ok_r = composite_verify(transcript, sig_r, resp_mldsa_pub, responder.ecdsa_public_pem.encode("utf-8"), require_ecdsa=True)
                ok_i = composite_verify(transcript, sig_i, init_mldsa_pub, initiator.ecdsa_public_pem.encode("utf-8"), require_ecdsa=True)
            else:
                sig_r = pqc_sig_sign(resp_privs["mldsa_priv"], transcript, alg=resp_mldsa_alg)
                sig_i = pqc_sig_sign(init_privs["mldsa_priv"], transcript, alg=init_mldsa_alg)
                ok_r = pqc_sig_verify(resp_mldsa_pub, transcript, sig_r, alg=resp_mldsa_alg)
                ok_i = pqc_sig_verify(init_mldsa_pub, transcript, sig_i, alg=init_mldsa_alg)

            if not (ok_r and ok_i):
                emit_to_user(initiator_id, "handshake_failed", {"error": "Mutual identity signature verification failed!"})
                emit_to_user(responder_id, "handshake_failed", {"error": "Mutual identity signature verification failed!"})
                return

        active_session_keys[(initiator_id, responder_id)] = derived_session_key
        active_session_keys[(responder_id, initiator_id)] = derived_session_key
        session_key_history.setdefault((initiator_id, responder_id), []).append(derived_session_key)
        session_key_history.setdefault((responder_id, initiator_id), []).append(derived_session_key)
        del session_key_history[(initiator_id, responder_id)][:-12]
        del session_key_history[(responder_id, initiator_id)][:-12]

        persist_session_key(
            initiator_id,
            responder_id,
            derived_session_key,
            mode=mode,
            ratchet_epoch=1,
            history_keys=session_key_history[(initiator_id, responder_id)],
        )

        # Reset sliding anti-replay window only on fresh authenticated handshake establishment
        for sk in (f"dm:{initiator_id}:{responder_id}", f"dm:{responder_id}:{initiator_id}"):
            SlidingReplayWindow.reset_scope(sk)
        session_sequences[(initiator_id, responder_id)] = set()
        session_sequences[(responder_id, initiator_id)] = set()

        session_hash = hashlib.sha256(derived_session_key).hexdigest()
        db.session.add(UserSessionKey(
            user_id=initiator_id,
            session_peer_id=responder_id,
            mode=f"{mode} (Level {nist_level})" if mode in ("PQC", "Hybrid") else mode,
            shared_secret_hash=session_hash,
        ))
        record_audit_event(
            user_id=initiator_id,
            action="Handshake Established",
            algorithm=kem_alg,
            mode=f"{mode} (NIST Level {nist_level})",
            result="SUCCESS",
            risk_level="LOW",
            details=f"{initiator.username} ↔ {responder.username} | Session Hash: {session_hash[:16]}...",
            ip_address=getattr(request, "remote_addr", "N/A"),
            commit=False,
        )
        db.session.commit()

        broadcast_security_monitor(
            {
                "type": "HANDSHAKE_COMPLETED",
                "initiator_id": initiator_id,
                "responder_id": responder_id,
                "mode": f"{mode} (Level {nist_level} - {kem_alg})" if mode in ("PQC", "Hybrid") else mode,
                "nist_level": nist_level,
                "kem_alg": kem_alg,
                "session_hash": session_hash,
            },
            [initiator_id, responder_id],
        )

        emit_to_user(initiator_id, "handshake_established", {
            "peer_id": responder_id,
            "peer_username": responder.username,
            "mode": mode,
            "nist_level": nist_level,
            "kem_alg": kem_alg,
            "hash": session_hash,
        })
        emit_to_user(responder_id, "handshake_established", {
            "peer_id": initiator_id,
            "peer_username": initiator.username,
            "mode": mode,
            "nist_level": nist_level,
            "kem_alg": kem_alg,
            "hash": session_hash,
        })
    except Exception:
        db.session.rollback()
        if current_app:
            current_app.logger.exception("Handshake acceptance failed (%s <-> %s).", initiator_id, responder_id)
        emit_to_user(initiator_id, "handshake_failed", {"error": "Handshake acceptance failed."})
        emit_to_user(responder_id, "handshake_failed", {"error": "Handshake acceptance failed."})


@socketio.on("decline_handshake")
def handle_decline_handshake(data):
    responder_id = resolve_user_id(data, getattr(request, "sid", None))
    if not responder_id:
        return
    initiator_id = safe_int((data or {}).get("initiator_id"))
    if not initiator_id:
        return
    pending_handshakes.pop((initiator_id, responder_id), None)
    responder = db.session.get(User, responder_id)
    emit_to_user(initiator_id, "handshake_declined", {
        "peer_id": responder_id,
        "peer_username": responder.username if responder else f"User #{responder_id}",
    })


@socketio.on("check_session_status")
def handle_check_session_status(data):
    user_id = resolve_user_id(data, getattr(request, "sid", None))
    if not user_id:
        return
    peer_id = safe_int((data or {}).get("peer_id"), 0)
    session_key = active_session_keys.get((user_id, peer_id)) or active_session_keys.get((peer_id, user_id))
    ratchet_epoch = 1
    if not session_key:
        persisted_root, persisted_hist, p_epoch, _ = load_persisted_session_key(user_id, peer_id)
        if persisted_root:
            session_key = persisted_root
            ratchet_epoch = p_epoch
            active_session_keys[(user_id, peer_id)] = persisted_root
            active_session_keys[(peer_id, user_id)] = persisted_root
            session_key_history[(user_id, peer_id)] = persisted_hist

    if session_key:
        session_hash = hashlib.sha256(session_key).hexdigest()
        last_key = UserSessionKey.query.filter(
            db.or_(
                db.and_(UserSessionKey.user_id == user_id, UserSessionKey.session_peer_id == peer_id),
                db.and_(UserSessionKey.user_id == peer_id, UserSessionKey.session_peer_id == user_id),
            )
        ).order_by(UserSessionKey.created_at.desc()).first()
        emit("session_status", {
            "peer_id": peer_id,
            "secured": True,
            "hash": session_hash,
            "ratchet_epoch": ratchet_epoch,
            "mode": last_key.mode if last_key else "Hybrid",
        })
    else:
        emit("session_status", {"peer_id": peer_id, "secured": False, "rekey_required": True})


@socketio.on("send_message")
def handle_send_message(data):
    sender_id = resolve_user_id(data, getattr(request, "sid", None))
    if not sender_id:
        return

    receiver_id = safe_int((data or {}).get("peer_id"))
    sequence_number = safe_int((data or {}).get("sequence_number"))
    if not receiver_id or sequence_number is None or sequence_number <= 0:
        emit("error", {"message": "Invalid message parameters."})
        return

    encrypted_payload = (data or {}).get("encrypted_payload", "")
    iv = (data or {}).get("iv", "")
    auth_tag = (data or {}).get("auth_tag", "")
    signature_b64 = (data or {}).get("signature", "")
    signature_type = str((data or {}).get("signature_type", "ML-DSA"))
    mode = str((data or {}).get("mode", "Hybrid"))
    is_e2ee = bool((data or {}).get("is_e2ee", False))
    tamper = bool((data or {}).get("tamper", False))
    replay = bool((data or {}).get("replay", False))

    sender = db.session.get(User, sender_id)
    if not sender:
        return

    block_pref = UserChatPreference.query.filter_by(user_id=receiver_id, peer_id=sender_id, is_blocked=True).first()
    if block_pref:
        emit_to_user(sender_id, "attack_detected", {
            "attack_type": "Message Blocked",
            "details": "Message rejected: You have been blocked by this user.",
        })
        return

    replay_scope = f"dm:{sender_id}:{receiver_id}"
    # Check sliding replay window BEFORE verification, but DO NOT record seq until sig & GCM pass!
    if (not SlidingReplayWindow.is_acceptable(replay_scope, sequence_number)) or replay:
        record_security_anomaly(getattr(request, "remote_addr", None), "replay", weight=3)
        attack_counters["tested"] += 1
        attack_counters["blocked"] += 1
        broadcast_security_monitor({"type": "ATTACK_REPLAY", "status": "BLOCKED", "seq": sequence_number}, [sender_id, receiver_id])
        emit_to_user(receiver_id, "attack_detected", {"attack_type": "Replay Attack", "details": f"Duplicate sequence number #{sequence_number} rejected."})
        emit_to_user(sender_id, "attack_detected", {"attack_type": "Replay Attack", "details": f"Replayed packet seq #{sequence_number} blocked."})
        record_audit_event(
            user_id=sender_id,
            action="Replay Attack Blocked",
            algorithm="AES-256-GCM",
            mode=mode,
            result="BLOCKED",
            risk_level="CRITICAL",
            details=f"Duplicate sequence #{sequence_number} from {sender.username} rejected.",
            ip_address=getattr(request, "remote_addr", "N/A"),
        )
        return

    # Zero-Knowledge Client-Side E2EE relay path (server never inspects or decrypts plaintext)
    if is_e2ee:
        if receiver_id == sender_id or not db.session.get(User, receiver_id):
            emit("error", {"message": "Recipient user not found."})
            return
        if (
            len(str(encrypted_payload)) > 262144
            or len(str(signature_b64)) > 16384
            or len(str(iv)) > 128
            or len(str(auth_tag)) > 128
        ):
            emit("error", {"message": "Encrypted payload exceeds maximum frame bounds."})
            return
        strict_pqc = current_app.config.get("SECURITY_POLICY") == "STRICT_PQC" and not current_app.config.get("ALLOW_LEGACY_DEMO", False)
        if strict_pqc and (mode == "Classical" or signature_type == "RSA"):
            record_security_anomaly(getattr(request, "remote_addr", None), "e2ee_downgrade", weight=5)
            emit("attack_detected", {"attack_type": "Downgrade Blocked", "details": "Classical RSA-only E2EE blocked by STRICT_PQC."})
            return
        SlidingReplayWindow.record_valid(replay_scope, sequence_number)
        db_msg = Message(
            sender_id=sender_id,
            receiver_id=receiver_id,
            encrypted_payload=encrypted_payload,
            iv=iv,
            auth_tag=auth_tag,
            signature=signature_b64,
            signature_type=signature_type,
            mode=f"{mode}-E2EE",
            sequence_number=sequence_number,
            is_e2ee=True,
        )
        db.session.add(db_msg)
        db.session.commit()
        payload = {
            "id": db_msg.id,
            "sender_id": sender_id,
            "sender_username": sender.username,
            "encrypted_payload": encrypted_payload,
            "iv": iv,
            "auth_tag": auth_tag,
            "signature": signature_b64,
            "signature_type": signature_type,
            "mode": db_msg.mode,
            "sequence_number": sequence_number,
            "is_e2ee": True,
            "timestamp": db_msg.timestamp.isoformat(),
        }
        emit_to_user(receiver_id, "receive_message", payload)
        emit_to_user(sender_id, "message_sent", payload)
        return

    if receiver_id == sender_id or not db.session.get(User, receiver_id):
        emit("error", {"message": "Recipient user not found."})
        return
    if len(str(encrypted_payload)) > 262144 or len(str(signature_b64)) > 16384:
        emit("error", {"message": "Message payload exceeds maximum size limits."})
        return

    strict_pqc = current_app.config.get("SECURITY_POLICY") == "STRICT_PQC" and not current_app.config.get("ALLOW_LEGACY_DEMO", False)
    if strict_pqc and (mode == "Classical" or signature_type == "RSA"):
        record_security_anomaly(getattr(request, "remote_addr", None), "sig_downgrade", weight=5)
        emit("attack_detected", {"attack_type": "Signature Downgrade Blocked", "details": "Classical/RSA signatures blocked under STRICT_PQC policy."})
        return

    session_key = active_session_keys.get((sender_id, receiver_id)) or active_session_keys.get((receiver_id, sender_id))
    if not session_key:
        persisted_root, persisted_hist, _, _ = load_persisted_session_key(sender_id, receiver_id)
        if persisted_root:
            session_key = persisted_root
            active_session_keys[(sender_id, receiver_id)] = persisted_root
            active_session_keys[(receiver_id, sender_id)] = persisted_root
            session_key_history[(sender_id, receiver_id)] = persisted_hist
    if not session_key:
        emit("error", {"message": "No active session key established. Please run handshake first."})
        return

    try:
        signature = base64.b64decode(signature_b64)

        modified_payload = encrypted_payload
        if tamper:
            raw_p = bytearray(base64.b64decode(encrypted_payload))
            if raw_p:
                raw_p[0] ^= 0xFF
            modified_payload = base64.b64encode(raw_p).decode("utf-8")

        assoc_data = f"{mode}-{sequence_number}".encode("utf-8")
        ct_bytes = base64.b64decode(modified_payload)
        iv_bytes = base64.b64decode(iv)
        tag_bytes = base64.b64decode(auth_tag)
        sig_input = assoc_data + ct_bytes + iv_bytes + tag_bytes

        sender_mldsa_pub = base64.b64decode(sender.mldsa_public_b64)
        mldsa_alg = detect_mldsa_alg(sender_mldsa_pub)

        if signature_type == "RSA":
            sig_verified = rsa_verify(sender.rsa_public_pem.encode("utf-8"), sig_input, signature)
        elif signature_type == "COMPOSITE":
            sig_verified = composite_verify(
                sig_input,
                signature,
                sender_mldsa_pub,
                ecdsa_p384_pub_pem=sender.ecdsa_public_pem.encode("utf-8") if sender.ecdsa_public_pem else None,
                require_ecdsa=bool(sender.ecdsa_public_pem),
            )
        else:
            sig_verified = pqc_sig_verify(sender_mldsa_pub, sig_input, signature, alg=mldsa_alg)

        if not sig_verified:
            record_security_anomaly(getattr(request, "remote_addr", None), "sig_tamper", weight=4)
            attack_counters["tested"] += 1
            attack_counters["blocked"] += 1
            broadcast_security_monitor({"type": "ATTACK_TAMPER_SIG", "status": "BLOCKED"}, [sender_id, receiver_id])
            emit_to_user(receiver_id, "attack_detected", {"attack_type": "Tampered Payload (Signature Mismatch)", "details": "Ciphertext signature verification failed."})
            emit_to_user(sender_id, "attack_detected", {"attack_type": "Tampered Payload (Signature Mismatch)", "details": "Tampered payload rejected by peer signature check."})
            record_audit_event(
                user_id=sender_id,
                action="Tamper Attack Blocked (Signature)",
                algorithm=signature_type,
                mode=mode,
                result="BLOCKED",
                risk_level="CRITICAL",
                details=f"Message from {sender.username} failed {signature_type} verification.",
                ip_address=getattr(request, "remote_addr", "N/A"),
            )
            return

        per_msg_key = derive_per_message_key(session_key, mode, sequence_number)
        try:
            decrypted_raw = decrypt_aes_gcm(per_msg_key, modified_payload, iv, auth_tag, assoc_data)
            plaintext_str = decrypted_raw.decode("utf-8")
        except Exception:
            record_security_anomaly(getattr(request, "remote_addr", None), "gcm_tamper", weight=4)
            attack_counters["tested"] += 1
            attack_counters["blocked"] += 1
            broadcast_security_monitor({"type": "ATTACK_TAMPER_GCM", "status": "BLOCKED"}, [sender_id, receiver_id])
            emit_to_user(receiver_id, "attack_detected", {"attack_type": "Tampered Payload (GCM Tag Mismatch)", "details": "AES-GCM authentication tag verification failed."})
            emit_to_user(sender_id, "attack_detected", {"attack_type": "Tampered Payload (GCM Tag Mismatch)", "details": "Tampered payload rejected by AES-GCM tag verification."})
            record_audit_event(
                user_id=sender_id,
                action="Tamper Attack Blocked (GCM Tag)",
                algorithm="AES-256-GCM",
                mode=mode,
                result="BLOCKED",
                risk_level="CRITICAL",
                details=f"AES-GCM authentication tag mismatch for message from {sender.username}.",
                ip_address=getattr(request, "remote_addr", "N/A"),
            )
            return

        # Commit verified sequence to sliding replay bitmap ONLY after signature AND AEAD GCM verify pass
        SlidingReplayWindow.record_valid(replay_scope, sequence_number)
        _, next_epoch = _advance_pq_ratchet_if_due(sender_id, receiver_id, session_key, sequence_number, mode)

        pref = UserChatPreference.query.filter(
            db.or_(
                db.and_(UserChatPreference.user_id == sender_id, UserChatPreference.peer_id == receiver_id),
                db.and_(UserChatPreference.user_id == receiver_id, UserChatPreference.peer_id == sender_id),
            )
        ).first()
        expires_at = None
        if pref and pref.disappearing_days and pref.disappearing_days > 0:
            expires_at = datetime.utcnow() + timedelta(days=float(pref.disappearing_days))

        db_msg = Message(
            sender_id=sender_id,
            receiver_id=receiver_id,
            encrypted_payload=modified_payload,
            iv=iv,
            auth_tag=auth_tag,
            signature=signature_b64,
            signature_type=signature_type,
            mode=mode,
            sequence_number=sequence_number,
            ratchet_epoch=next_epoch,
            expires_at=expires_at,
        )
        db.session.add(db_msg)
        db.session.commit()

        # Store ONLY ciphertext & crypto metadata in packet telemetry (zero plaintext exposure)
        packet_info = {
            "packet_id": len(captured_packets_buffer) + 1,
            "timestamp": db_msg.timestamp.isoformat(),
            "sender_id": sender_id,
            "sender_username": sender.username,
            "receiver_id": receiver_id,
            "mode": mode,
            "protocol": "Socket.IO / PQC Encrypted",
            "payload_length": len(modified_payload),
            "full_ciphertext": modified_payload,
            "ciphertext_preview": modified_payload[:32] + "...",
            "nonce": iv,
            "auth_tag": auth_tag,
            "signature": signature_b64,
            "signature_type": signature_type,
            "sequence_number": sequence_number,
            "kem_algorithm": "ML-KEM-1024 + X25519 + P-384" if "Hybrid" in mode else "ML-KEM",
            "bulk_cipher": "AES-256-GCM (Per-Message HKDF Key)",
            "sig_algorithm": f"{signature_type} (NIST FIPS 204)",
            "is_unencrypted": False,
        }
        record_captured_packet(packet_info)

        payload_data = {
            "id": db_msg.id,
            "sender_id": sender_id,
            "sender_username": sender.username,
            "encrypted_payload": modified_payload,
            "iv": iv,
            "auth_tag": auth_tag,
            "signature": signature_b64,
            "signature_type": signature_type,
            "mode": mode,
            "sequence_number": sequence_number,
            "timestamp": db_msg.timestamp.isoformat(),
            "expires_at": db_msg.expires_at.isoformat() if db_msg.expires_at else None,
            "decrypted_content": plaintext_str,
        }
        emit_to_user(receiver_id, "receive_message", payload_data)
        emit_to_user(sender_id, "message_sent", payload_data)

        record_audit_event(
            user_id=sender_id,
            action="Encrypted Message Sent",
            algorithm=f"AES-256-GCM + {signature_type}",
            mode=mode,
            result="SUCCESS",
            risk_level="LOW",
            details=f"{sender.username} → User#{receiver_id} | Seq #{sequence_number}",
            ip_address=getattr(request, "remote_addr", "N/A"),
        )
    except Exception:
        db.session.rollback()
        if current_app:
            current_app.logger.exception("DM message processing failed.")
        emit("error", {"message": "Message processing failed."})


@socketio.on("create_group")
def handle_create_group(data):
    admin_id = resolve_user_id(data, getattr(request, "sid", None))
    if not admin_id:
        return
    payload = data if isinstance(data, dict) else {}
    group_name = str(payload.get("name", "")).strip()
    raw_members = payload.get("members", [])
    if not group_name:
        emit("error", {"message": "Group name is required."})
        return
    if not isinstance(raw_members, list):
        emit("error", {"message": "members must be a list of user IDs."})
        return
    member_ids = raw_members[:100]

    group_key = generate_file_encryption_key()
    wrapped_key = get_custody_provider().wrap_secret(group_key, admin_id)
    group = GroupChat(name=group_name[:100], admin_id=admin_id, group_key_wrapped=wrapped_key)
    db.session.add(group)
    db.session.flush()

    added_members = [admin_id]
    db.session.add(GroupMember(group_id=group.id, user_id=admin_id))
    for m_id in member_ids:
        m_id_int = safe_int(m_id)
        if m_id_int and m_id_int != admin_id and db.session.get(User, m_id_int):
            blocked = UserChatPreference.query.filter_by(user_id=m_id_int, peer_id=admin_id, is_blocked=True).first()
            if not blocked:
                db.session.add(GroupMember(group_id=group.id, user_id=m_id_int))
                added_members.append(m_id_int)

    db.session.commit()
    join_room(f"group_{group.id}")

    # Notify ONLY members of the new group (never global broadcast)
    for uid in added_members:
        emit_to_user(uid, "group_created", group.to_dict())


@socketio.on("join_group")
def handle_join_group(data):
    """Strictly requires GroupMember membership before joining a group Socket.IO room."""
    user_id = resolve_user_id(data, getattr(request, "sid", None))
    if not user_id:
        return
    group_id = safe_int((data or {}).get("group_id"))
    if not group_id:
        return
    if not GroupMember.query.filter_by(group_id=group_id, user_id=user_id).first():
        emit("error", {"message": "Access denied: You are not a member of this group."})
        return
    join_room(f"group_{group_id}")


@socketio.on("send_group_message")
def handle_send_group_message(data):
    """Encrypts group messages with real per-message AES-256-GCM keys and ML-DSA/Composite signatures."""
    sender_id = resolve_user_id(data, getattr(request, "sid", None))
    if not sender_id:
        return

    group_id = safe_int((data or {}).get("group_id"))
    sequence_number = safe_int((data or {}).get("sequence_number"), 1)
    message_text = str((data or {}).get("message", "")).strip()
    mode = str((data or {}).get("mode", "Hybrid"))

    if not group_id or not message_text:
        return

    sender = db.session.get(User, sender_id)
    group = db.session.get(GroupChat, group_id)
    if not sender or not group:
        return

    if not GroupMember.query.filter_by(group_id=group_id, user_id=sender_id).first():
        emit("error", {"message": "You are not a member of this group."})
        return

    grp_scope = f"grp:{group_id}:u{sender_id}"
    if not SlidingReplayWindow.is_acceptable(grp_scope, sequence_number):
        emit("attack_detected", {
            "attack_type": "Group Replay Attack",
            "details": f"Duplicate/stale group sequence #{sequence_number} rejected.",
        })
        return

    try:
        sender_privs = get_user_private_keys(sender)
        group_key = get_or_create_group_key(group)
        msg_key = derive_hkdf_key(
            group_key,
            length=32,
            salt=int(sequence_number).to_bytes(8, "big", signed=False),
            info=f"quant-group-{group_id}".encode("utf-8"),
            hash_alg="sha512",
        )
        aad = f"group-{group_id}-{sender_id}-{sequence_number}".encode("utf-8")
        ct_b64, iv_b64, tag_b64 = encrypt_aes_gcm(msg_key, message_text.encode("utf-8"), aad)

        sig_input = aad + base64.b64decode(ct_b64) + base64.b64decode(iv_b64) + base64.b64decode(tag_b64)
        sender_mldsa_pub = base64.b64decode(sender.mldsa_public_b64)
        mldsa_alg = detect_mldsa_alg(sender_mldsa_pub)
        if "ecdsa_priv" in sender_privs:
            sig = composite_sign(sig_input, sender_privs["mldsa_priv"], sender_privs["ecdsa_priv"], mldsa_alg=mldsa_alg)
            sig_type = "COMPOSITE"
        else:
            sig = pqc_sig_sign(sender_privs["mldsa_priv"], sig_input, alg=mldsa_alg)
            sig_type = "ML-DSA"
        sig_b64 = base64.b64encode(sig).decode("utf-8")

        pref = UserChatPreference.query.filter_by(user_id=sender_id, group_id=group_id).first()
        expires_at = None
        if pref and pref.disappearing_days and pref.disappearing_days > 0:
            expires_at = datetime.utcnow() + timedelta(days=float(pref.disappearing_days))

        db_msg = Message(
            sender_id=sender_id,
            receiver_id=None,
            group_id=group_id,
            encrypted_payload=ct_b64,
            iv=iv_b64,
            auth_tag=tag_b64,
            signature=sig_b64,
            signature_type=sig_type,
            mode=f"{mode}-AES256GCM",
            sequence_number=sequence_number,
            expires_at=expires_at,
        )
        db.session.add(db_msg)
        db.session.commit()
        SlidingReplayWindow.record_valid(grp_scope, sequence_number)

        # Broadcast CIPHERTEXT ONLY on Socket.IO transport (authenticated members decrypt via API)
        payload_data = {
            "id": db_msg.id,
            "sender_id": sender_id,
            "sender_username": sender.username,
            "group_id": group_id,
            "encrypted_payload": ct_b64,
            "iv": iv_b64,
            "auth_tag": tag_b64,
            "signature": sig_b64,
            "signature_type": sig_type,
            "mode": db_msg.mode,
            "sequence_number": sequence_number,
            "timestamp": db_msg.timestamp.isoformat(),
            "expires_at": db_msg.expires_at.isoformat() if db_msg.expires_at else None,
        }
        socketio.emit("receive_group_message", payload_data, to=f"group_{group_id}")
    except Exception:
        db.session.rollback()
        if current_app:
            current_app.logger.exception("Group message processing failed.")
        emit("error", {"message": "Group message processing failed."})


@socketio.on("delete_message")
def handle_socket_delete_message(data):
    current_user_id = resolve_user_id(data, getattr(request, "sid", None))
    if not current_user_id:
        return
    message_id = safe_int((data or {}).get("message_id"))
    msg = db.session.get(Message, message_id) if message_id else None
    if not msg:
        return

    is_sender = msg.sender_id == current_user_id
    is_receiver = msg.receiver_id == current_user_id
    is_group_admin = False
    if msg.group_id:
        group = db.session.get(GroupChat, msg.group_id)
        is_group_admin = bool(group and group.admin_id == current_user_id)

    if not (is_sender or is_receiver or is_group_admin):
        return

    unsend = bool((data or {}).get("unsend", False))
    receiver_id = msg.receiver_id
    group_id = msg.group_id
    sender_id = msg.sender_id

    if (is_sender and unsend) or is_group_admin:
        db.session.delete(msg)
        db.session.commit()
        if group_id:
            socketio.emit("message_deleted", {"message_id": message_id}, to=f"group_{group_id}")
        else:
            if receiver_id:
                emit_to_user(receiver_id, "message_deleted", {"message_id": message_id})
            emit_to_user(sender_id, "message_deleted", {"message_id": message_id})
    else:
        if is_sender:
            msg.deleted_by_sender = True
        if is_receiver:
            msg.deleted_by_receiver = True
        if msg.deleted_by_sender and msg.deleted_by_receiver:
            db.session.delete(msg)
        db.session.commit()
        emit_to_user(current_user_id, "message_deleted", {"message_id": message_id})


@socketio.on("screenshot_attempt")
def handle_screenshot_attempt(data):
    sender_id = resolve_user_id(data, getattr(request, "sid", None))
    if not sender_id:
        return
    sender = db.session.get(User, sender_id)
    sender_username = sender.username if sender else "User"
    peer_id = safe_int((data or {}).get("peer_id"))
    group_id = safe_int((data or {}).get("group_id"))

    if peer_id:
        if peer_id != sender_id and db.session.get(User, peer_id):
            blocked = UserChatPreference.query.filter_by(user_id=peer_id, peer_id=sender_id, is_blocked=True).first()
            if not blocked:
                emit_to_user(peer_id, "screenshot_attempt_alert", {
                    "user": sender_username,
                    "message": f"⚠️ {sender_username} triggered a screenshot/print shortcut.",
                })
    elif group_id and GroupMember.query.filter_by(group_id=group_id, user_id=sender_id).first():
        socketio.emit("screenshot_attempt_alert", {
            "user": sender_username,
            "message": f"⚠️ {sender_username} triggered a screenshot/print shortcut.",
        }, to=f"group_{group_id}", include_self=False)
