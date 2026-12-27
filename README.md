<div align="center">

<img src="assets/banner.svg" alt="QUANT Post-Quantum Secure Communication Platform orbital lattice banner" width="100%">

<br><br>

**Quantum-Safe Messaging, Encrypted Email & File Vault** — Hybrid **`ML-KEM-1024 + X25519 + P-384`** Key Exchange, **`ML-DSA-87 + SLH-DSA`** Composite Signatures, **`Dual-AEAD` / `Ascon-128a`**, and **4-Container Hardened Docker Stack**

[![Pytest Suite](https://img.shields.io/badge/Pytest-44%2F44_Passing-10B981?style=for-the-badge&logo=pytest&logoColor=white)](PreFinal_PQC-main/tests/)
[![Bandit SAST](https://img.shields.io/badge/Bandit_SAST-0_Issues_(7,115_LOC)-06B6D4?style=for-the-badge)](PreFinal_PQC-main/.github/workflows/security-ci.yml)
[![pip-audit](https://img.shields.io/badge/pip--audit-0_Known_CVEs-8B5CF6?style=for-the-badge)](PreFinal_PQC-main/requirements.txt)
[![Security CI](https://img.shields.io/badge/CI-CodeQL_%7C_Semgrep_%7C_Gitleaks_%7C_Trivy-0EA5E9?style=for-the-badge&logo=githubactions&logoColor=white)](PreFinal_PQC-main/.github/workflows/security-ci.yml)
[![liboqs](https://img.shields.io/badge/liboqs-0.16.0_Pinned-34D399?style=for-the-badge)](PreFinal_PQC-main/Dockerfile)

[**🛡️ Security Posture**](#-flagship-posture--verified-security-profile) &nbsp;•&nbsp; [**🤝 PQC Handshake**](#-hybrid-post-quantum-handshake--dual-cipher-delivery) &nbsp;•&nbsp; [**🧰 Crypto & Docker**](#-4-container-docker-stack--cryptographic-matrix) &nbsp;•&nbsp; [**🚀 Setup & Tests**](#-setup-tests--docker-deployment)

</div>

---

## 🛡️ Flagship Posture & Verified Security Profile

**QUANT** (`post-quantum-secure-communication`) is a production-hardened hybrid post-quantum messaging, email, and encrypted file vault platform located in [`PreFinal_PQC-main/`](PreFinal_PQC-main/). Under `SECURITY_POLICY=STRICT_PQC`, classical-only downgrades are blocked at protocol level while combining **NIST FIPS 203/204/205** lattice & hash-based primitives with battle-tested elliptic curves.

| 🔍 Verification Gate | ✅ Verified Result (`PreFinal_PQC-main/`) | 🧪 Scope Covered |
| :--- | :--- | :--- |
| **🧪 Pytest & Fuzz Suite** | **44 / 44 passing** (`python -m pytest tests -v`) | Crypto primitives, handshakes, WAF/malware gates, MFA, replay bitmaps, key rotation, Hypothesis fuzzing |
| **🔎 Bandit SAST** | **0 High / 0 Medium / 0 Low** (`bandit -r app`) | Audited across **7,115 lines** of Python (`CodeQL` & `Semgrep` configured in `.github/workflows/security-ci.yml`) |
| **📦 Supply-Chain & SBOM** | **0 known CVEs** (`pip-audit`) | Pinned `liboqs 0.16.0` SHA-256 verification + `CycloneDX` SBOM + `Gitleaks` + `Trivy` CI gates |
| **⚛️ Quantum Resistance** | `ML-KEM-1024` (**256-bit** quantum, Core-SVP $> 2^{240}$) | Benchmarked against `RSA-2048` (Shor ~10–30s) & `AES-256-GCM` (Grover **128-bit** PQ security) in `QUANTUM_EFFORT_PROFILES` |

---

## 🤝 Hybrid Post-Quantum Handshake & Dual-Cipher Delivery

```mermaid
sequenceDiagram
    autonumber
    participant Browser as 🌐 Browser (@noble/post-quantum + WebCrypto P-384)
    participant Edge as 🛡️ Nginx TLS 1.3 (X25519MLKEM768) + WAF
    participant App as ⚛️ Flask 3.1 + SocketIO + liboqs 0.16.0
    participant Store as 🔐 Dual-AEAD / Ascon-128a + Redis & PostgreSQL

    Browser->>Edge: Login (Argon2id + HMAC-SHA3-512 pepper + PyOTP) & request /auth/ws_ticket
    Edge->>Edge: Perimeter WAF (SQLi / XSS / SSTI / JNDI / magic-byte scan)
    Edge->>App: Forward clean request + ProxyFix real IP
    App-->>Browser: Single-use 60s HMAC WebSocket ticket

    Browser->>App: Connect Socket.IO (Origin check + ticket) & initiate Level 5 handshake
    App->>App: max_hybrid_encapsulate() -> X25519 + ECDH-P384 + ML-KEM-1024 -> HKDF-SHA-512 (64B)
    App->>App: composite_sign() -> ML-DSA-87 + ECDSA-P384 (+ optional SLH-DSA)
    App-->>Browser: Signed handshake transcript + per-message HKDF keys (PQ Double-Ratchet every 10 msgs)

    Browser->>App: Send chat / mail / file payload (optional QuantE2EE client-side IndexedDB wrap)
    App->>Store: encrypt_dual_aead() (ChaCha20-Poly1305 inside AES-256-GCM) or Ascon-128a
    Store->>Store: Update 1024-bit SlidingReplayWindow + SHA3-256 / HMAC-SHA3-512 AuditLog
```

> [!NOTE]
> **Transparent E2EE Boundary:** Server-mediated sessions keep unlocked user private keys transiently in volatile RAM (`_UNLOCKED_USER_KEYS` zeroized on logout/TTL), while end-to-end browser-only mode (`QuantE2EE` in [`e2ee_client.js`](PreFinal_PQC-main/app/static/js/e2ee_client.js)) stores `ML-KEM-1024` / `ML-DSA-87` / `P-384` keys wrapped inside local `IndexedDB` under non-extractable `AES-GCM` keys.

---

## 🧰 4-Container Docker Stack & Cryptographic Matrix

### 🐳 Production Container Topology (`PreFinal_PQC-main/docker-compose.prod.yml`)

| Container | Base Runtime | Hardening & Network Isolation |
| :--- | :--- | :--- |
| **`quant_nginx`** | `nginx:1.27-alpine` | TLS 1.3 (`X25519MLKEM768:X25519:secp384r1`), HSTS preload, strict `/auth/` & API rate limits; bridges `quant_public` ↔ `quant_internal` |
| **`quant_app`** | `python:3.11-slim-bookworm` + `liboqs 0.16.0` | Non-root user `quant`, `read_only: true`, `noexec` 64MB `/tmp` tmpfs, `cap_drop: ALL`, `no-new-privileges:true`, `STRICT_PQC` |
| **`quant_postgres`** | `postgres:16-alpine` | Encrypted vault records, `ENC:v2:dual:` envelopes, `UserKeyVersion` rotation archive, hash-chained `AuditLog` (`quant_internal` only) |
| **`quant_redis`** | `redis:7.4-alpine` | Authenticated AOF store for rate limits, single-use WS tickets & 1024-bit sliding replay windows (`internal: true`) |

### 🔐 Crypto-Agility Suites & Primitives (`PreFinal_PQC-main/app/crypto/`)

| Suite / Engine | Primitives & Parameters | Cryptographic Role |
| :--- | :--- | :--- |
| **`QUANT-MAX-L5-HYBRID`** *(Default)* | `X25519 + ECDH-P384 + ML-KEM-1024` · `ML-DSA-87 + ECDSA-P384 + SLH-DSA` | Category 5 triple-hybrid key establishment & composite signatures (`hybrid.py`, `agility.py`) |
| **`QUANT-STD-L3-HYBRID`** | `X25519 + ML-KEM-768` · `ML-DSA-65 + ECDSA-P384` · `HKDF-SHA-384` | Standard Category 3 enterprise hybrid suite (`192-bit` quantum security) |
| **`QUANT-PQC-L5`** | `ML-KEM-1024` · `ML-DSA-87` · `SLH_DSA_PURE_SHA2_256F` | Pure NIST post-quantum suite without classical curve dependencies |
| **Dual-AEAD & `Ascon-128a`** | `ChaCha20-Poly1305` inside `AES-256-GCM` · NIST SP 800-232 `Ascon-128a` | Defense-in-depth bulk encryption + lightweight AEAD (`symmetric.py`, `ascon_engine.py`) |
| **Threshold & ZKP Custody** | `GF(256)` Shamir $t$-of-$n$ · P-384 Schnorr Fiat-Shamir NIZKP | Split master recovery shares & zero-knowledge key possession proofs (`advanced.py`) |

---

## 🚀 Setup, Tests & Docker Deployment

<details open>
<summary><b>🪟 Windows 1-Click, Local Python, Pytest & Production Compose (`PreFinal_PQC-main/`)</b></summary>

```powershell
# Windows 1-Click Scripts
.\PreFinal_PQC-main\INSTALL_DEPENDENCIES.bat
.\PreFinal_PQC-main\START_SERVER.bat

# Manual Local Launch (http://127.0.0.1:5000)
cd PreFinal_PQC-main
python -m pip install -r requirements.txt
$env:FLASK_ENV = "development"
$env:FLASK_DEBUG = "false"
python run.py
```

```bash
cd PreFinal_PQC-main

# Run all 44 automated & Hypothesis fuzz tests
python -m pip install -r requirements-dev.txt
python -m pytest tests -v

# Launch 4-container hardened production stack
cp .env.example .env
docker compose -f docker-compose.prod.yml up -d --build
```

</details>
