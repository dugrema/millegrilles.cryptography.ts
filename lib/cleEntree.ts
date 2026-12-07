/**
 * Canonical V2 key-entry primitives (docs/pqc_design.md §4, §9, §16).
 *
 * A `CleEntreeV2` is a flat JSON dict — no binary blob packing, no multibase
 * markers. All binary fields are base64url (RFC 4648, no padding). The `keyId`
 * IS the Ed25519 signature over `blake2s-256("mg-key-" || json(domaines) || ephPub)`,
 * so it serves as both signature and key identifier (domain non-repudiation, §4.4).
 *
 * This mirrors `millegrilles_cryptographie::cle_entree` (Rust) byte-for-byte.
 * See docs/decisions.md D-001..D-009.
 *
 * === Algorithm support matrix ===
 *
 * | Feature             | TS (Node) | TS (Browser) | Python (server) | Rust (KeyMaster) |
 * |---------------------|-----------|--------------|-----------------|------------------|
 * | Classical X25519    | ✓         | ✓            | ✓               | ✓                |
 * | Classical X448      | ✗ (libsodium no X448) | ✗ | ✓          | ✓                |
 * | ML-KEM (PQC)        | ✗ (no client KEM) | ✗     | ✗ (no client KEM)| ✓ (OpenSSL FFI) |
 * | Hybrid V2 (X+PQC)   | ✗         | ✗            | ✗               | ✓                |
 *
 * X448 requires `crypto_scalarmult_curve25519x448` which is not exposed in
 * libsodium-wrappers. Browser X25519 uses `crypto_scalarmult` (X25519 only).
 * ML-KEM requires a native module or WASM build (known limitation for all
 * client-side implementations).
 */
import _sodium from 'libsodium-wrappers';
import { digest } from './digest';
import { encodeBase64Url, decodeBase64Url } from './multiencoding';
import { encryptChacha20Poly1305, decryptChacha20Poly1305, concatBuffers } from './encryption';
import { getRandom } from './random';

export const CLE_ENTREE_VERSION = 2;
export const SIGNATURE_PREFIX = 'mg-key-';
export const TAILLE_CLE_SECRETE = 32;
export const TAILLE_NONCE = 12;
export const TAILLE_KEYID = 64;

/**
 * Unified V2 key entry, classical or hybrid. Field names match the Rust wire
 * format exactly (`millegrilles_cryptographie::cle_entree::CleEntreeV2` serde
 * field names): `encPub` / `encAlgo` / `pqcEncPub` / `pqcEncAlgo`. The V2
 * registration command (`CommandeAjouterCleDomaineV2`, camelCase) carries the
 * same fields plus `version`.
 */
export type CleEntreeV2 = {
    keyId: string;       // base64url 64-byte Ed25519 signature (also the key identifier)
    version: number;
    domaines: string[];
    encPub: string;      // base64url classical ephemeral public key (32B X25519, 56B X448)
    encAlgo: string;     // "x25519" | "x448"
    nonce: string;       // base64url 12-byte ChaCha20-Poly1305 nonce (random, CSPRNG, D-004)
    ct: string;          // base64url ChaCha20-Poly1305 ciphertext + tag
    pqcEncPub?: string;  // hybrid only: base64url ML-KEM ciphertext
    pqcEncAlgo?: string; // hybrid only: "mlkem-512" | "mlkem-768" | "mlkem-1024"
};

export function estHybride(entry: CleEntreeV2): boolean {
    return entry.pqcEncPub !== undefined && entry.pqcEncAlgo !== undefined;
}

// ---------------------------------------------------------------------------
// Signature (keyId) — §4.4
// ---------------------------------------------------------------------------

/**
 * Reconstruct the signed payload (identical on signer and verifier side):
 * `"mg-key-" || compact_json(domaines) || ephPub_raw`.
 * `JSON.stringify` produces the compact form matching serde_json (no whitespace).
 */
export function construireInputSigne(domaines: string[], ephPub: Uint8Array): Uint8Array {
    const json = new TextEncoder().encode(SIGNATURE_PREFIX + JSON.stringify(domaines));
    return concatBuffers([json, ephPub]);
}

/** `blake2s-256("mg-key-" || json(domaines) || ephPub)` */
export async function hacherInputSigne(domaines: string[], ephPub: Uint8Array): Promise<Uint8Array> {
    const input = construireInputSigne(domaines, ephPub);
    const h = await digest(input, { digestName: 'blake2s-256', encoding: 'bytes' });
    if (!ArrayBuffer.isView(h)) throw new Error('cleEntree: digest wrong type');
    return h as Uint8Array;
}

/** Compute the `keyId`: Ed25519 signature over `blake2s-256(signed_input)` (§4.4). */
export async function calculerKeyId(
    cleEd25519PriveeSeed: Uint8Array,   // 32-byte Ed25519 private seed
    domaines: string[],
    ephPub: Uint8Array,
): Promise<Uint8Array> {
    await _sodium.ready;
    const sodium = _sodium;
    const h = await hacherInputSigne(domaines, ephPub);
    const sk = sodium.crypto_sign_seed_keypair(cleEd25519PriveeSeed);
    return new Uint8Array(sodium.crypto_sign_detached(h, sk.privateKey));
}

/** Verify the `keyId` signature (base64url) against the reconstructed payload (§4.4). */
export async function verifierKeyId(
    cleEd25519Publique: Uint8Array,
    keyidB64url: string,
    domaines: string[],
    ephPub: Uint8Array,
): Promise<void> {
    await _sodium.ready;
    const sodium = _sodium;
    const sig = decodeBase64Url(keyidB64url);
    if (sig.length !== TAILLE_KEYID) throw new Error('cleEntree: taille keyId invalide (64 octets attendus)');
    const h = await hacherInputSigne(domaines, ephPub);
    if (!sodium.crypto_sign_verify_detached(sig, h, cleEd25519Publique)) {
        throw new Error('cleEntree: signature keyId invalide');
    }
}

// ---------------------------------------------------------------------------
// KDF (§9.1, D-004)
// ---------------------------------------------------------------------------

/** Classical KDF: `blake2s-256(shared || ephPub)` -> key (nonce is random, D-004). */
export async function kdfClassique(shared: Uint8Array, ephPub: Uint8Array):
    Promise<Uint8Array> {
    const buf = concatBuffers([shared, ephPub]);
    const h = await digest(buf, { digestName: 'blake2s-256', encoding: 'bytes' }) as Uint8Array;
    return h;
}

// ---------------------------------------------------------------------------
// Encryption (§9.1 classical)
// ---------------------------------------------------------------------------

/**
 * Encrypt a 32-byte secret to a recipient's independent X25519 public key.
 * `recipientXPub` is the raw 32-byte key extracted from certificate extension
 * OID 1.2.3.4.7 (X-Key, §7.2). Produces a classical-only entry (no pqcEncPub).
 */
export async function chiffrerCleSecreteV2(
    cleSecrete: Uint8Array,
    recipientXPub: Uint8Array,
    senderEd25519PrivSeed: Uint8Array,
    domaines: string[],
): Promise<CleEntreeV2> {
    await _sodium.ready;
    const sodium = _sodium;

    if (cleSecrete.length !== TAILLE_CLE_SECRETE) throw new Error('cleSecrete must be 32 bytes');
    if (recipientXPub.length !== 32) throw new Error('recipientXPub must be 32 bytes (X25519)');

    // 1-2. Ephemeral X25519 keypair.
    const eph = sodium.crypto_kx_keypair();
    const ephPubRaw = new Uint8Array(eph.publicKey);

    // 3. ECDH shared secret.
    const shared = new Uint8Array(sodium.crypto_scalarmult(eph.privateKey, recipientXPub));

    // 4. Sign the payload -> keyId.
    const keyid = await calculerKeyId(senderEd25519PrivSeed, domaines, ephPubRaw);

    // 5. KDF (key only) + 6. Random nonce + 7. Encrypt.
    const key = await kdfClassique(shared, ephPubRaw);
    const nonce = getRandom(TAILLE_NONCE); // Random nonce (D-004)
    const ct = await encryptChacha20Poly1305(cleSecrete, nonce, key);

    // 7. Entry dict.
    return {
        keyId: encodeBase64Url(keyid),
        version: CLE_ENTREE_VERSION,
        domaines: [...domaines],
        encPub: encodeBase64Url(ephPubRaw),
        encAlgo: 'x25519',
        nonce: encodeBase64Url(nonce),
        ct: encodeBase64Url(ct),
    };
}

// ---------------------------------------------------------------------------
// Decryption (§9.3)
// ---------------------------------------------------------------------------

/** Decrypt a classical-only V2 entry with the recipient's X25519 private key. */
export async function dechiffrerCleSecreteV2(
    entry: CleEntreeV2,
    recipientXPriv: Uint8Array,
    senderEd25519Pub: Uint8Array,
): Promise<Uint8Array> {
    await _sodium.ready;
    const sodium = _sodium;

    if (entry.version !== CLE_ENTREE_VERSION) throw new Error('cleEntree: version d\'entree de cle inattendue');
    if (estHybride(entry)) throw new Error('cleEntree: entree hybride — dechiffrerCleSecreteV2 n\'est pas supporte');
    if (entry.encAlgo !== 'x25519') throw new Error('cleEntree: algorithme ephemere inconnu');

    const ephPubRaw = decodeBase64Url(entry.encPub);
    const nonce = decodeBase64Url(entry.nonce);
    const ct = decodeBase64Url(entry.ct);

    // 1. Verify the keyId signature against the reconstructed payload.
    await verifierKeyId(senderEd25519Pub, entry.keyId, entry.domaines, ephPubRaw);

    if (nonce.length !== TAILLE_NONCE) throw new Error('cleEntree: taille nonce invalide (12 octets attendus)');

    // 2. ECDH + KDF (key only — nonce is random, used as-is from entry, D-004).
    const shared = new Uint8Array(sodium.crypto_scalarmult(recipientXPriv, ephPubRaw));
    const key = await kdfClassique(shared, ephPubRaw);

    // 3. Decrypt.
    const plaintext = await decryptChacha20Poly1305(ct, nonce, key);
    if (plaintext.length !== TAILLE_CLE_SECRETE) throw new Error('cleEntree: cle secrete dechiffree de taille inattendue');
    return plaintext;
}

// ---------------------------------------------------------------------------
// backupKeyId (§6.2.6, §11.6.2, D-008)
// ---------------------------------------------------------------------------

/** `backupKeyId = base64url(first 16 bytes of BLAKE2s-256(pub_key_bytes))` — 22 chars. */
export async function calculerBackupKeyId(pubKeyBytes: Uint8Array): Promise<string> {
    const h = await digest(pubKeyBytes, { digestName: 'blake2s-256', encoding: 'bytes' }) as Uint8Array;
    return encodeBase64Url(h.slice(0, 16));
}
