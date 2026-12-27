<div align="center">

<img src="assets/banner.svg" alt="QUANT: Post-Quantum Secure Communication Platform" width="100%">

<br>

**Quantum-safe real-time chat, encrypted email, and a hardened file vault built with NIST FIPS 203/204/205 post-quantum + classical hybrid cryptography.**

![Python](https://img.shields.io/badge/Python-3.11-2563EB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1_%2B_SocketIO-0F766E?style=for-the-badge&logo=flask&logoColor=white)
![NIST PQC](https://img.shields.io/badge/NIST_PQC-ML--KEM--1024_%7C_ML--DSA--87_%7C_SLH--DSA-7C3AED?style=for-the-badge)
![Dual AEAD](https://img.shields.io/badge/AEAD-ChaCha20_%2B_AES--256--GCM_%2B_Ascon-D97706?style=for-the-badge)
![CI](https://img.shields.io/badge/CI-Pytest_%7C_CodeQL_%7C_Bandit_%7C_Trivy-0284C7?style=for-the-badge)

[**🚀 Quick Start**](#-quick-start) &nbsp;•&nbsp; [**✨ Features**](#-features) &nbsp;•&nbsp; [**🔐 Crypto Stack**](#-cryptographic-layers) &nbsp;•&nbsp; [**🧩 Architecture**](#-architecture)

</div>

---

## 💡 Overview

**QUANT** (`post-quantum-secure-communication`) protects messaging, mail, and file storage against **Harvest Now, Decrypt Later** threats by combining proven classical primitives (`X25519`, `ECDH/ECDSA P-384`) with NIST-standardized post-quantum algorithms (`ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA`) powered by `liboqs 0.16.0` on the backend and `@noble/post-quantum` in the browser.

> [!TIP]
> All application code, Docker manifests, Windows setup scripts, and automated tests live inside [`PreFinal_PQC-main/`](PreFinal_PQC-main/).

---

## 🧭 Security Perimeter & Encryption Flow

```mermaid
flowchart LR
    U(["🖥️ Browser Client<br/>WebCrypto + @noble/pq"]) -->|"1. HTTPS + CSRF + WS Ticket"| WAF{"🛡️ Entry Gate WAF<br/>SQLi, XSS, SSTI, UA & Magic-Byte"}
    WAF -->|"Blocked / Quarantined"| BLK(["🚫 403 Reject &<br/>IDS Auto-Ban"])
    WAF -->|"Clean Request"| AUTH(["🔐 Identity & Replay<br/>Argon2id, TOTP & Bitmap"])
    AUTH -->|"Verified"| HYB(["⚛️ Triple-Hybrid Engine<br/>X25519 + P-384 + ML-KEM-1024"])
    HYB -->|"Signed ML-DSA-87 + ECDSA"| AEAD(["🔒 Cascade Dual-AEAD<br/>ChaCha20 inside AES-256-GCM"])
    AEAD -->|"Hash-Chained AuditLog"| VAULT(["🗄️ Ciphertext Storage<br/>SQLite / PostgreSQL"])
    classDef blue fill:#2563eb,stroke:#93c5fd,color:#fff
    classDef amber fill:#d97706,stroke:#fcd34d,color:#fff
    classDef red fill:#dc2626,stroke:#fca5a5,color:#fff
    classDef violet fill:#7c3aed,stroke:#c4b5fd,color:#fff
    classDef teal fill:#0f766e,stroke:#5eead4,color:#fff
    class U blue
    class WAF,AUTH amber
    class BLK red
    class HYB,AEAD violet
    class VAULT teal
```

---

## ✨ Features

### ⚛️ Core Platform Capabilities

<table>
<tr>
<td width="50%" valign="top">

#### 💬 Quantum-Safe 1-to-1 & Group Chat
Real-time Socket.IO messaging authenticated with single-use HMAC WebSocket tickets (`/auth/ws_ticket`), `X25519 + P-384 + ML-KEM-1024` handshakes, composite `ML-DSA-87 + ECDSA-P384` transcript signatures, and PQ double-ratchet key refreshes.

</td>
<td width="50%" valign="top">

#### 📧 Hybrid-Wrapped Encrypted Mail
Confidential inbox and sent mail (`app/mail/mail_routes.py`) with encrypted subjects and fresh per-message 256-bit keys wrapped for both sender and recipient via Dual-AEAD.

</td>
</tr>
<tr>
<td width="50%" valign="top">

#### 📁 Malware-Screened File Vault
Uploads pass `scan_upload_for_malware()` (`app/waf.py`) to block disguised `MZ`/PE, `ELF`, Mach-O, shebang scripts, disallowed archive entries, and script polyglots before dual-AEAD encryption and UUID storage.

</td>
<td width="50%" valign="top">

#### 🔑 Dual Key Custody & Rotation
User private keys are wrapped under `ENC:v2:dual:` (KMS master key + per-user Argon2id KEK). Key rotation (`POST /api/keys/rotate`) archives retired keys in `user_key_versions` without breaking past mail/files.

</td>
</tr>
<tr>
<td width="50%" valign="top">

#### 🧪 Live Attack Lab & Benchmarks
Interactive simulator (`/api/attack/*`, `/api/benchmarks/run`) demonstrating Replay, Tamper, MITM, and Wrong-Key rejection alongside performance measurements across NIST Levels 1, 3, and 5.

</td>
<td width="50%" valign="top">

#### 📜 Hash-Chained Audit & Shamir Backup
Every security event is serialized into a `SHA3-256` hash chain with `HMAC-SHA3-512` row signatures and Merkle root verification (`/api/audit/verify`), plus `GF(256)` Shamir `t-of-n` key splitting and `P-384` Schnorr NIZKPs.

</td>
</tr>
</table>

---

## 🔐 Cryptographic Layers

| Layer | Verified Implementation (`PreFinal_PQC-main/app/crypto/`) | Details |
| :--- | :--- | :--- |
| **Key Exchange** | `X25519 + ECDH P-384 + ML-KEM-1024` (`hybrid.py`, `pqc.py`) | Transcript-bound `HKDF-SHA-512` combiner (`max_hybrid_encapsulate`); supports NIST Levels 1/3/5 |
| **Signatures** | `ML-DSA-87 + ECDSA P-384 + SLH-DSA` (`pqc.py`, `classical.py`) | Composite lattice + ECC verification with stateless hash-based `SLH_DSA_PURE_SHA2_256F` backup |
| **Symmetric AEAD** | `ChaCha20-Poly1305` inside `AES-256-GCM` + `Ascon-128a` (`symmetric.py`, `ascon_engine.py`) | Domain-separated split keys via HKDF-SHA-512; pure-Python Ascon-128a fallback available |
| **Passwords & MFA** | `Argon2id` / `bcrypt` + `HMAC-SHA3-512` pepper + `PyOTP` (`auth/routes.py`) | Constant-time dummy hashing on unknown users, lockout tracking, and TOTP step anti-replay |
| **Browser Hybrid E2EE** | `@noble/post-quantum` (`ML-KEM-1024`, `ML-DSA-87`) + WebCrypto `P-384` (`e2ee_client.js`) | Private keys generated in-browser and wrapped in IndexedDB under non-extractable `AES-GCM` keys |

> [!NOTE]
> **Honest Scope:** Default server-mediated handshakes cache unlocked keys briefly in volatile RAM (`_UNLOCKED_USER_KEYS` with zeroization on logout/expiry) unless browser-side `QuantE2EE` (`app/static/js/e2ee_client.js`) is used end-to-end.

---

## 🚀 Quick Start

All runnable entrypoints reside inside **`PreFinal_PQC-main/`**.

### 🪟 Windows One-Click Batch Scripts
1. Double-click **`PreFinal_PQC-main\INSTALL_DEPENDENCIES.bat`** to install pinned packages.
2. Double-click **`PreFinal_PQC-main\START_SERVER.bat`**.
3. Open **`http://127.0.0.1:5000`**.

### 🐧 🍎 PowerShell / Terminal

```powershell
cd PreFinal_PQC-main
python -m pip install -r requirements.txt
$env:FLASK_ENV = "development"
$env:FLASK_DEBUG = "false"
python run.py
```

<details>
<summary><b>🐳 Production Docker Compose Stack & Automated Verification</b></summary>

<br>

**1. Launch the 4-Container Production Stack (`quant_nginx`, `quant_app`, `quant_postgres`, `quant_redis`)**

```bash
cd PreFinal_PQC-main
cp .env.example .env
# Populate SECRET_KEY, QUANT_KMS_MASTER_KEY, POSTGRES_PASSWORD, REDIS_PASSWORD, ALLOWED_ORIGINS, TRUSTED_HOSTS
# Update TLS cert paths and domain in deploy/nginx.conf
docker compose -f docker-compose.prod.yml up -d --build
```

**2. Local Test Suite (`PreFinal_PQC-main/tests/`)**

```bash
cd PreFinal_PQC-main
python -m pip install -r requirements-dev.txt
python -m pytest tests -v
```

CI workflow (`.github/workflows/security-ci.yml`) additionally configures `pytest`, `CodeQL`, `Bandit`, `Semgrep`, `pip-audit`, `CycloneDX` SBOM generation, `Gitleaks`, and `Trivy` container scanning.

</details>

---

## 🧩 Architecture

```mermaid
flowchart LR
    CLIENT["🌐 Web App & Socket.IO<br/>Nonce CSP + QuantE2EE"] <-->|"TLS 1.3 / ProxyFix"| NGINX["🛡️ Nginx Reverse Proxy<br/>deploy/nginx.conf"]
    NGINX <--> APP["⚡ Flask + SocketIO<br/>WAF, Auth, Chat, Mail, Files"]
    APP <--> CRYPTO["⚛️ Crypto Core<br/>liboqs 0.16.0 + Cryptography"]
    APP <--> STATE["⏱️ State & Rate Store<br/>Redis TLS / Replay Bitmap"]
    APP <--> DB["🗄️ Persistent DB<br/>PostgreSQL 16 / SQLite"]
    classDef blue fill:#2563eb,stroke:#93c5fd,color:#fff
    classDef amber fill:#d97706,stroke:#fcd34d,color:#fff
    classDef violet fill:#7c3aed,stroke:#c4b5fd,color:#fff
    classDef teal fill:#0f766e,stroke:#5eead4,color:#fff
    class CLIENT blue
    class NGINX,APP amber
    class CRYPTO violet
    class STATE,DB teal
```

<details>
<summary><b>📁 Project Structure</b></summary>

<br>

```text
post-quantum-secure-communication/
├── assets/
│   └── banner.svg                 # Custom 1200x360 QUANT PQC Suite SVG banner
├── PreFinal_PQC-main/
│   ├── .github/workflows/
│   │   └── security-ci.yml        # Pytest + liboqs build, CodeQL, Bandit, Semgrep, pip-audit, Gitleaks, Trivy
│   ├── app/
│   │   ├── __init__.py            # App factory, ProxyFix, nonce CSP, origin/CSRF checks
│   │   ├── config.py              # Config loader & native liboqs DLL path/hash check
│   │   ├── models.py              # Users, UserKeyVersion, Message, Email, Attachment, Group, AuditLog
│   │   ├── security.py            # ENC:v2:dual custody, rate limits, IDS quarantine, hash-chained audit
│   │   ├── state_store.py         # Replay bitmap, single-use WS tickets, Redis/SQLite store
│   │   ├── waf.py                 # Entry-gate WAF & magic-byte malware scanner
│   │   ├── crypto/                # ML-KEM, ML-DSA, SLH-DSA, X25519, P-384, Dual-AEAD, Ascon, Shamir, ZKP + bin/*.dll
│   │   ├── auth/routes.py         # Argon2id login, TOTP MFA, CSRF, POST logout, ws_ticket
│   │   ├── api/routes.py          # Chat history, soft-delete, attack lab, benchmarks, groups
│   │   ├── chat/events.py         # Authenticated Socket.IO handshakes & PQ double-ratchet
│   │   ├── mail/mail_routes.py    # Hybrid-wrapped Dual-AEAD encrypted mail
│   │   ├── files/file_routes.py   # Safe vault upload & sandboxed download
│   │   ├── keys/key_routes.py     # Key rotation, prekey bundles, Shamir backup, ZKP verification
│   │   ├── audit/audit_routes.py  # Audit logs, chain verification, Merkle anchor
│   │   ├── templates/index.html   # Nonce-protected single-page dashboard
│   │   └── static/                # CSS, Lucide, Chart.js, Three.js, Socket.IO, @noble/pq, e2ee_client.js
│   ├── deploy/nginx.conf          # TLS 1.3 Nginx reverse proxy configuration
│   ├── docs/reports/              # Technical PDFs & report generator scripts
│   ├── tests/                     # 7 test suites (crypto, integration, handshake, attacks, Hypothesis fuzzing)
│   ├── Dockerfile                 # Multi-stage hardened non-root container (liboqs 0.16.0)
│   ├── docker-compose.prod.yml    # Production stack: Nginx + Flask App + PostgreSQL 16 + Redis 7.4
│   ├── INSTALL_DEPENDENCIES.bat / START_SERVER.bat
│   ├── run.py / wsgi.py
│   ├── requirements.txt / requirements-dev.txt
│   ├── DEPLOYMENT_GUIDE.md / SECURITY.md / CHANGELOG.md
│   └── README.md                  # Nested module README (left untouched)
└── README.md                      # Root documentation
```

</details>

---

<div align="center">

**QUANT — Hybrid Classical + Post-Quantum Security** ⚛️

</div>
