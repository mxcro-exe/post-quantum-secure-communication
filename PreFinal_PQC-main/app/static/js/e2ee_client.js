/**
 * QUANT Zero-Knowledge Browser Hybrid Post-Quantum E2EE Module
 * - Combines FIPS 203 ML-KEM-1024 + ECDH P-384 (hybrid KEM via HKDF-SHA-512)
 * - Combines FIPS 204 ML-DSA-87 + ECDSA P-384 (composite signatures)
 * - Private keys are generated inside the browser and stored locally in IndexedDB.
 * - Private keys NEVER leave the browser or touch the Flask server.
 */

const QuantE2EE = (() => {
    const DB_NAME = 'quant_e2ee_keystore_v2';
    const STORE_NAME = 'identity_keys';

    function openKeyDB() {
        return new Promise((resolve, reject) => {
            if (!window.indexedDB) {
                reject(new Error('IndexedDB unavailable'));
                return;
            }
            const req = indexedDB.open(DB_NAME, 1);
            req.onupgradeneeded = () => {
                const db = req.result;
                if (!db.objectStoreNames.contains(STORE_NAME)) {
                    db.createObjectStore(STORE_NAME, { keyPath: 'username' });
                }
            };
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error);
        });
    }

    function bufToB64(buf) {
        const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
        let bin = '';
        for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        return btoa(bin);
    }

    function b64ToBuf(b64) {
        const bin = atob(b64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        return bytes;
    }

    function concatBytes(...arrays) {
        const total = arrays.reduce((acc, a) => acc + a.length, 0);
        const out = new Uint8Array(total);
        let offset = 0;
        for (const a of arrays) {
            out.set(a, offset);
            offset += a.length;
        }
        return out;
    }

    async function getOrCreateLocalIdentity(username) {
        if (!window.crypto || !window.crypto.subtle) return null;
        const db = await openKeyDB();
        const existing = await new Promise((resolve) => {
            const tx = db.transaction(STORE_NAME, 'readonly');
            const req = tx.objectStore(STORE_NAME).get(username);
            req.onsuccess = () => resolve(req.result || null);
            req.onerror = () => resolve(null);
        });
        if (existing && existing.mlkemPublicB64) return existing;

        // WebCrypto Classical Non-Extractable EC P-384 keys + AES-GCM device key for wrapping PQC secrets
        const ecdhPair = await crypto.subtle.generateKey(
            { name: 'ECDH', namedCurve: 'P-384' },
            false,
            ['deriveBits']
        );
        const ecdsaPair = await crypto.subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-384' },
            false,
            ['sign', 'verify']
        );
        const localWrapKey = await crypto.subtle.generateKey(
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
        const ecdhPubJwk = await crypto.subtle.exportKey('jwk', ecdhPair.publicKey);
        const ecdsaPubJwk = await crypto.subtle.exportKey('jwk', ecdsaPair.publicKey);

        // Post-Quantum ML-KEM-1024 + ML-DSA-87 in browser (@noble/post-quantum), wrapped at rest under non-extractable AES-GCM CryptoKey
        let mlkemPublicB64 = null;
        let mlkemWrapped = null;
        let mldsaPublicB64 = null;
        let mldsaWrapped = null;
        if (window.NoblePQ && window.NoblePQ.ml_kem1024 && window.NoblePQ.ml_dsa87) {
            const kem = window.NoblePQ.ml_kem1024.keygen();
            const dsa = window.NoblePQ.ml_dsa87.keygen();
            mlkemPublicB64 = bufToB64(kem.publicKey);
            const ivKem = crypto.getRandomValues(new Uint8Array(12));
            const ctKem = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: ivKem }, localWrapKey, kem.secretKey));
            mlkemWrapped = { iv: ivKem, ct: ctKem };
            kem.secretKey.fill(0);

            mldsaPublicB64 = bufToB64(dsa.publicKey);
            const ivDsa = crypto.getRandomValues(new Uint8Array(12));
            const ctDsa = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: ivDsa }, localWrapKey, dsa.secretKey));
            mldsaWrapped = { iv: ivDsa, ct: ctDsa };
            dsa.secretKey.fill(0);
        }

        const record = {
            username,
            ecdhPrivate: ecdhPair.privateKey,
            ecdhPublicJwk: ecdhPubJwk,
            ecdsaPrivate: ecdsaPair.privateKey,
            ecdsaPublicJwk: ecdsaPubJwk,
            localWrapKey,
            mlkemPublicB64,
            mlkemWrapped,
            mldsaPublicB64,
            mldsaWrapped,
            createdAt: new Date().toISOString(),
        };

        await new Promise((resolve, reject) => {
            const tx = db.transaction(STORE_NAME, 'readwrite');
            tx.objectStore(STORE_NAME).put(record);
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error);
        });
        return record;
    }

    async function unwrapPqSecret(record, wrappedField, legacyField) {
        if (record[wrappedField] && record.localWrapKey) {
            const { iv, ct } = record[wrappedField];
            const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, record.localWrapKey, ct);
            return new Uint8Array(plain);
        }
        return record[legacyField] || null;
    }

    async function publishPublicBundle(username) {
        try {
            const id = await getOrCreateLocalIdentity(username);
            if (!id) return false;
            const hasPQ = Boolean(id.mlkemPublicB64 && id.mldsaPublicB64);
            const headers = { 'Content-Type': 'application/json' };
            if (window.__QUANT_CSRF_TOKEN) {
                headers['X-CSRF-Token'] = window.__QUANT_CSRF_TOKEN;
            }
            const res = await fetch('/api/keys/e2ee_bundle', {
                method: 'POST',
                headers,
                body: JSON.stringify({
                    e2ee_public_bundle: {
                        suite: hasPQ
                            ? 'Browser-Hybrid-MLKEM1024+P384+MLDSA87+AES256GCM'
                            : 'WebCrypto-ECDH-P384+ECDSA-P384+AES-256-GCM',
                        ecdh_public_jwk: id.ecdhPublicJwk,
                        ecdsa_public_jwk: id.ecdsaPublicJwk,
                        mlkem1024_public_b64: id.mlkemPublicB64,
                        mldsa87_public_b64: id.mldsaPublicB64,
                        published_at: new Date().toISOString(),
                    },
                }),
            });
            return res.ok;
        } catch (err) {
            console.warn('E2EE bundle publish skipped:', err);
            return false;
        }
    }

    async function deriveHybridAesKey(localPrivateKey, peerEcdhPublicJwk, pqSecretBytes, transcriptBytes, contextStr) {
        const peerPubKey = await crypto.subtle.importKey(
            'jwk',
            peerEcdhPublicJwk,
            { name: 'ECDH', namedCurve: 'P-384' },
            false,
            []
        );
        const classicalBits = new Uint8Array(
            await crypto.subtle.deriveBits({ name: 'ECDH', public: peerPubKey }, localPrivateKey, 384)
        );
        const ikm = pqSecretBytes
            ? concatBytes(pqSecretBytes, classicalBits, transcriptBytes)
            : concatBytes(classicalBits, transcriptBytes);
        const hkdfKey = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
        const saltDigest = new Uint8Array(await crypto.subtle.digest('SHA-512', transcriptBytes));
        const info = new TextEncoder().encode(`quant-browser-hybrid-e2ee-v2:${contextStr}`);
        return crypto.subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-512', salt: saltDigest, info },
            hkdfKey,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
    }

    async function encryptForPeer(username, peerBundle, plaintext, aadStr) {
        const id = await getOrCreateLocalIdentity(username);
        const peerEcdhJwk = peerBundle.ecdh_public_jwk || peerBundle;

        let kemCipherB64 = null;
        let pqSecret = null;
        let kemCtBytes = new Uint8Array(0);
        if (window.NoblePQ && peerBundle.mlkem1024_public_b64) {
            const peerKemPub = b64ToBuf(peerBundle.mlkem1024_public_b64);
            const enc = window.NoblePQ.ml_kem1024.encapsulate(peerKemPub);
            kemCtBytes = enc.cipherText;
            pqSecret = enc.sharedSecret;
            kemCipherB64 = bufToB64(enc.cipherText);
        }

        const transcriptBytes = concatBytes(new TextEncoder().encode(aadStr), kemCtBytes);
        const aesKey = await deriveHybridAesKey(id.ecdhPrivate, peerEcdhJwk, pqSecret, transcriptBytes, aadStr);

        const iv = crypto.getRandomValues(new Uint8Array(12));
        const aad = new TextEncoder().encode(aadStr);
        const pt = new TextEncoder().encode(plaintext);
        const ctWithTag = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, pt);
        const bytes = new Uint8Array(ctWithTag);
        const ct = bytes.slice(0, bytes.length - 16);
        const tag = bytes.slice(bytes.length - 16);

        const sigInput = concatBytes(aad, bytes, kemCtBytes);
        const ecdsaSig = new Uint8Array(
            await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, id.ecdsaPrivate, sigInput)
        );

        let compositeSigObj = { ecdsa: bufToB64(ecdsaSig) };
        let sigType = 'ECDSA-P384-E2EE';
        const mldsaSecretBytes = await unwrapPqSecret(id, 'mldsaWrapped', 'mldsaSecret');
        if (window.NoblePQ && mldsaSecretBytes) {
            const pqSig = window.NoblePQ.ml_dsa87.sign(sigInput, mldsaSecretBytes);
            mldsaSecretBytes.fill(0);
            compositeSigObj.mldsa87 = bufToB64(pqSig);
            sigType = 'COMPOSITE-MLDSA87+P384-E2EE';
        }

        return {
            encrypted_payload: bufToB64(ct),
            kem_ciphertext_b64: kemCipherB64,
            iv: bufToB64(iv),
            auth_tag: bufToB64(tag),
            signature: btoa(JSON.stringify(compositeSigObj)),
            signature_type: sigType,
            is_e2ee: true,
        };
    }

    async function decryptFromPeer(username, peerBundle, pkg, aadStr) {
        const id = await getOrCreateLocalIdentity(username);
        const peerEcdhJwk = peerBundle.ecdh_public_jwk || peerBundle;
        const kemCtBytes = pkg.kem_ciphertext_b64 ? b64ToBuf(pkg.kem_ciphertext_b64) : new Uint8Array(0);
        let pqSecret = null;

        if (peerBundle.mlkem1024_public_b64 && kemCtBytes.length === 0) {
            throw new Error('E2EE Downgrade Blocked: Missing required ML-KEM-1024 ciphertext.');
        }
        const mlkemSecretBytes = await unwrapPqSecret(id, 'mlkemWrapped', 'mlkemSecret');
        if (kemCtBytes.length > 0 && window.NoblePQ && mlkemSecretBytes) {
            pqSecret = window.NoblePQ.ml_kem1024.decapsulate(kemCtBytes, mlkemSecretBytes);
            mlkemSecretBytes.fill(0);
        } else if (kemCtBytes.length > 0) {
            throw new Error('ML-KEM-1024 secret key unavailable for E2EE decryption.');
        }

        const ct = b64ToBuf(pkg.encrypted_payload);
        const tag = b64ToBuf(pkg.auth_tag);
        const iv = b64ToBuf(pkg.iv);
        const combined = concatBytes(ct, tag);
        const aad = new TextEncoder().encode(aadStr);

        // Verify composite signature strictly (fail closed on missing or stripped ML-DSA-87 layer)
        if (!peerBundle.ecdsa_public_jwk || !pkg.signature) {
            throw new Error('E2EE signature or peer public key missing.');
        }
        const sigInput = concatBytes(aad, combined, kemCtBytes);
        const sigEnv = JSON.parse(atob(pkg.signature));
        const ecdsaPubKey = await crypto.subtle.importKey(
            'jwk',
            peerBundle.ecdsa_public_jwk,
            { name: 'ECDSA', namedCurve: 'P-384' },
            false,
            ['verify']
        );
        const okEc = await crypto.subtle.verify(
            { name: 'ECDSA', hash: 'SHA-384' },
            ecdsaPubKey,
            b64ToBuf(sigEnv.ecdsa),
            sigInput
        );
        if (!okEc) throw new Error('E2EE ECDSA-P384 signature invalid');
        if (peerBundle.mldsa87_public_b64) {
            if (!sigEnv.mldsa87 || !window.NoblePQ) {
                throw new Error('E2EE Signature Downgrade Blocked: Missing ML-DSA-87 layer.');
            }
            const okPq = window.NoblePQ.ml_dsa87.verify(
                b64ToBuf(sigEnv.mldsa87),
                sigInput,
                b64ToBuf(peerBundle.mldsa87_public_b64)
            );
            if (!okPq) throw new Error('E2EE ML-DSA-87 signature invalid');
        }

        const transcriptBytes = concatBytes(aad, kemCtBytes);
        const aesKey = await deriveHybridAesKey(id.ecdhPrivate, peerEcdhJwk, pqSecret, transcriptBytes, aadStr);
        const ptBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, combined);
        return new TextDecoder().decode(ptBuf);
    }

    return {
        getOrCreateLocalIdentity,
        publishPublicBundle,
        encryptForPeer,
        decryptFromPeer,
    };
})();

window.QuantE2EE = QuantE2EE;
