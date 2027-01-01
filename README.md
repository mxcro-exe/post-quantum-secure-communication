<div align="center">

<img src="./assets/live-banner.svg" alt="QUANT Post-Quantum Cryptography Seal" width="100%"/>

<br/>

[![Bundle](https://img.shields.io/badge/IN_REPO_BUNDLE-PQC--main_final.zip_(19.17_MB)-38BDF8?style=for-the-badge&logo=github)](./PQC-main%20final.zip)
![NIST PQC](https://img.shields.io/badge/NIST_PQC-ML--KEM--1024_%7C_ML--DSA--87-818CF8?style=for-the-badge)
![Flask](https://img.shields.io/badge/Flask-3.1.3_%2B_Socket.IO-0F172A?style=for-the-badge&logo=flask&logoColor=white)
![Pytest](https://img.shields.io/badge/Tests-73_Passing-10B981?style=for-the-badge)

[![Author](https://img.shields.io/badge/BUILT_BY-mxcro--exe-0F172A?style=for-the-badge&logo=github)](https://github.com/mxcro-exe)
[![License](https://img.shields.io/badge/LICENSE-PROPRIETARY_%C2%A9_mxcro-EF4444?style=for-the-badge)](./LICENSE)

</div>

---

## Abstract — Defeating "Harvest Now, Decrypt Later"

Classical messaging relies on RSA and Elliptic-Curve cryptography, vulnerable to future fault-tolerant quantum computers running Shor's algorithm. **QUANT** pairs battle-tested classical primitives with **NIST-standardized Post-Quantum Cryptography (PQC)** inside a single zero-knowledge web & Windows desktop suite (`pywebview` + Edge WebView2 + System Tray).

<div align="center">
<img src="./assets/showcase.svg" alt="QUANT Client-Side Hybrid Handshake" width="100%"/>
</div>

---

## Cryptographic Specification Matrix

| Security Layer | Algorithms Implemented | Guarantee |
| :--- | :--- | :--- |
| **Hybrid Key Encapsulation** | `X25519` + `ML-KEM-1024` / `ML-KEM-768` (`HKDF` combiner) | Remains secure unless *both* classical and lattice schemes break |
| **Digital Signatures** | `ML-DSA-87`, `ML-DSA-65`, `SLH-DSA`, `ECDSA-P384` | Every handshake, message & profile edit is signed before transmit and verified before decrypt |
| **Symmetric Payload Cipher** | `AES-256-GCM` (random 96-bit nonce) + `Ascon` dependency | Authenticated confidentiality; tampering triggers instant block alert |
| **Ratcheting & Privacy** | X3DH Pre-Key Bundles (`OTPks`), Double Ratchet, Sealed Sender | Asynchronous offline delivery, forward secrecy & metadata protection |
| **Session Lifecycle** | **15-Minute Session TTL** + mandatory re-handshake | Limits key exposure windows automatically |
| **Client Execution** | `@noble/post-quantum` + Web Crypto API + `IndexedDB` | Relay server only sees opaque ciphertext — zero-knowledge storage |
| **Server Defense** | `app/waf.py`, `app/phishing_firewall.py`, `bcrypt`, `PyOTP` 2FA, `limits` | Rate limiting, WAF filtering & phishing inspection |

---

## The Four Integrated Communication Modules

1. **Encrypted 1:1 Chat** — Client-side E2EE with read receipts, live `user_online`/`user_offline` presence, tamper alerts & automatic 15-min TTL re-handshake.
2. **Multi-Party Group Channels** — Synchronized group PQC handshake (`Execute Handshake`), per-message sender avatar/`@username`, unread badges & creator-only group image control (`403 Forbidden` server-side for non-creators).
3. **Secure Mail** — Quantum-resistant encrypted email threads and attachments.
4. **Zero-Knowledge File Vault / Wallet** — Encrypts files client-side before upload; server never holds decryption keys.

---

## Installation, Running & Desktop Packaging

```powershell
cd "PQC-main final/PQC-main"

# Option 1: Automated Windows scripts
INSTALL_DEPENDENCIES.bat
START_SERVER.bat

# Option 2: Manual Python setup (Python 3.11.9 + liboqs-python 0.16.0)
pip install -r requirements.txt
npm install
node scripts/build_prod_assets.mjs
python run.py

# Build standalone Windows Desktop App (.exe with System Tray + WebView2)
BUILD_EXE.bat

# Run production Docker stack (with Nginx TLS proxy)
docker compose -f docker-compose.prod.yml up --build
```

### Verification Test Suite (`PQC-main/tests/`)
15 dedicated test files covering real crypto attacks, fuzzing, phishing firewall, client E2EE, interactive handshake, group permissions, avatar/wallet, and presence TTL:
```powershell
pytest
```
Includes: `test_crypto.py`, `test_real_crypto_attacks.py`, `test_security_and_fuzz.py`, `test_client_e2ee.py`, `test_interactive_handshake.py`, `test_group_and_delete.py`, `test_mail_chat_vault_v14.py`, `test_phishing_firewall.py`, `test_v10..v12*.py`.

---

## Package Structure & Hygiene

- **`PQC-main final/PQC-main/`** — Primary production codebase (`app/`, `scripts/`, `deploy/nginx.conf`, `docs/`, `tests/`, `SECURITY.md`, `DEPLOYMENT_GUIDE.md`, `CHANGELOG.md`)
- **`PreFinal_PQC-main/`** — Prior milestone snapshot retained in repo
- **[`PQC-main final.zip` (19.17 MB)](./PQC-main%20final.zip)** — Bundled directly inside repo root
- **Hygiene:** Local `instance/.dev_secret_key` is excluded from both Git and the zip — copy `.env.example` and generate fresh keys before deployment.

---

## License & Author

**Built & Maintained by [mxcro (`mxcro-exe`)](https://github.com/mxcro-exe)**  
**Copyright © 2026–2027 mxcro (mxcro-exe). All Rights Reserved.**

This project (*QUANT — Post-Quantum Encrypted Communication Suite*) is distributed under a **Proprietary Software License — All Rights Reserved**. See [`LICENSE`](./LICENSE) for full terms, third-party exclusions, and authorization contact details.

<div align="center">
<br/>
<img src="./assets/footer-wave.svg" alt="QUANT Lattice Footer" width="100%"/>
</div>
