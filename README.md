    <div align="center">

    <img src="./assets/live-banner.svg" alt="QUANT PQC Live Animated Banner" width="100%"/>

    <br/>

    [![Download](https://img.shields.io/badge/PACKAGE-DOWNLOAD-38BDF8?style=for-the-badge&logo=github)](./PQC-main%20final.zip)
    [![Owner](https://img.shields.io/badge/MAINTAINER-mxcro--exe-0F172A?style=for-the-badge&logo=github)](https://github.com/mxcro-exe)
    [![Status](https://img.shields.io/badge/STATUS-QUANTUM_SAFE-10B981?style=for-the-badge)]()

    </div>

    ---

    ## Overview

    **End-to-end post-quantum encrypted communication suite** featuring 1:1 chat, multi-party group channels, secure mail, and a zero-knowledge file wallet — powered by **Flask + Socket.IO + liboqs** implementing NIST PQC standards (**ML-KEM-1024, ML-DSA-87, SLH-DSA**).

    > **Package Download:** [Download `PQC-main final.zip` (19.8 MB)](./PQC-main%20final.zip)

    ## Key Highlights

    - **NIST Post-Quantum Cryptography** — Hybrid quantum-resistant key encapsulation & digital signatures.
- **4 Modules in One Suite** — Chat, Group Channels, Encrypted Mail & Zero-Knowledge File Wallet.
- **Hardened Transport** — HTTPS TLS 1.3 + Socket.IO real-time messaging + automated Pytest suite.
- **Production-Style Packaging** — Ready-to-deploy source tree and bundled `PQC-main final.zip`.

    ## Architecture

    ```mermaid
    flowchart LR
  C1["Client A"] --> KEM["ML-KEM-1024 + ML-DSA-87"]
  KEM --> SRV["Flask + Socket.IO (TLS 1.3)"]
  SRV --> C2["Client B / Group / Vault"]
    ```

    ## Structure

    | Component | Details |
    |---|---|
    | **Contents** | `PQC-main final/`, `PQC-main final.zip`, `assets/live-banner.svg` |
    | **Visuals** | `assets/live-banner.svg` & `assets/footer-wave.svg` |
    | **Release Package** | [Download `PQC-main final.zip` (19.8 MB)](./PQC-main%20final.zip) |

    ## Quick Start

    ```powershell
cd "PQC-main final/PQC-main"
pip install -r requirements.txt
python run.py
```

    ## Notes

    > Local instance secret keys are excluded — generate fresh keys on deployment.

    <div align="center">
    <br/>
    <img src="./assets/footer-wave.svg" alt="QUANT PQC Footer" width="100%"/>
    </div>
