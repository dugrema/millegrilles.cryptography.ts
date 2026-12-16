/**
 * Canonical V2 key-entry primitives (docs/pqc_design.md §4, §9, §16;
 * spec transverse: docs/encryption_algos_docs/key_handling.md §3).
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
 * | Feature             | TS (Phase 1)                | Python (server) | Rust (KeyMaster) |
 * |---------------------|-----------------------------|-----------------|------------------|
 * | Classical X25519    | ✓ (Subtle/noble provider)   | ✓               | ✓                |
 * | Classical X448      | ✓ (noble; Subtle expérimental)| ✓             | ✓                |
 * | Classical P-384     | ✓ (Subtle/noble provider)   | ✓               | ✓                |
 * | Classical P-521     | ✓ (Subtle/noble provider)   | ✓               | ✓                |
 * | Hybrid V2 (X+ML-KEM)| ✗ (rejet franc + log)       | ✓               | ✓                |
 *
 * Les opérations d'échange de clés passent par `cryptoProvider` (SubtleCrypto
 * quand disponible, repli `@noble/curves`). Le symétrique (ChaCha20Poly1305)
 * et le hash (blake2s) restent libsodium/hash-wasm jusqu'à une release
 * ultérieure (hors périmètre — cf. docs/task.md §6).
 *
 * ML-KEM: une entrée hybride adressée au destinataire est **refusée
 * explicitement** (erreur + log), jamais ignorée silencieusement (décision
 * 2026-12-11, identique au port Python — key_handling.md §7).
 */
import { digest } from './digest';
import { encodeBase64Url, decodeBase64Url } from './multiencoding';
import { encryptChacha20Poly1305, decryptChacha20Poly1305, concatBuffers } from './encryption';
import { getRandom } from './random';
import {
    EncAlgo,
    XKeyInput,
    encAlgoDepuisNom,
    estCleCryptoKey,
    longueurClePrivee,
    normaliserXKeyInput,
} from './cryptoAlgos';
import {
    calculerSecretPartage,
    calculerSecretPartageAvecCle,
    ed25519Signer,
    ed25519Verifier,
    genererPairEphemere,
} from './cryptoProvider';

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
    encPub: string;      // base64url classical ephemeral public key (wire format: 32B x25519, 56B x448, 96B/132B EC X‖Y)
    encAlgo: string;     // "x25519" | "x448" | "secp384r1" | "secp521r1"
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

/** Compute the `keyId`: Ed25519 signature over `blake2s-256(signed_input)` (§4.4).
 *  Backend: SubtleCrypto si disponible, repli noble (cryptoProvider) — signature
 *  binaire-identique à libsodium (vecteurs Rust inchangés). */
export async function calculerKeyId(
    cleEd25519PriveeSeed: Uint8Array,   // 32-byte Ed25519 private seed
    domaines: string[],
    ephPub: Uint8Array,
): Promise<Uint8Array> {
    const h = await hacherInputSigne(domaines, ephPub);
    return await ed25519Signer(cleEd25519PriveeSeed, h);
}

/** Verify the `keyId` signature (base64url) against the reconstructed payload (§4.4). */
export async function verifierKeyId(
    cleEd25519Publique: Uint8Array,
    keyidB64url: string,
    domaines: string[],
    ephPub: Uint8Array,
): Promise<void> {
    const sig = decodeBase64Url(keyidB64url);
    if (sig.length !== TAILLE_KEYID) throw new Error('cleEntree: taille keyId invalide (64 octets attendus)');
    const h = await hacherInputSigne(domaines, ephPub);
    const ok = await ed25519Verifier(cleEd25519Publique, h, sig);
    if (!ok) {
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
 * Encrypt a 32-byte secret to a recipient's independent classical public key
 * (certificate X-Key extension, OID 1.2.3.4.7 — all algorithms: x25519, x448,
 * secp384r1, secp521r1).
 *
 * @param recipientXKey X-Key of the recipient: `{algo, publicKey}` or a raw
 *        key alone (algorithm inferred from length: 32/56/96/132 bytes).
 * Produces a classical-only entry (no pqcEncPub). The ephemeral keypair is
 * generated on the recipient's curve (§3.3 step 1-2); ECDH + wrap dispatch
 * go through `cryptoProvider` (Subtle when available, noble fallback).
 */
export async function chiffrerCleSecreteV2(
    cleSecrete: Uint8Array,
    recipientXKey: XKeyInput,
    senderEd25519PrivSeed: Uint8Array,
    domaines: string[],
): Promise<CleEntreeV2> {
    if (cleSecrete.length !== TAILLE_CLE_SECRETE) throw new Error('cleSecrete must be 32 bytes');

    const destinataire = normaliserXKeyInput(recipientXKey);
    const algo: EncAlgo = destinataire.algo;

    // 1-2. Ephemeral keypair on the recipient's curve (wire formats).
    const eph = await genererPairEphemere(algo);
    const ephPubRaw = eph.publicKey;

    // 3. ECDH shared secret (raw, non-hashed — §3.3).
    const shared = await calculerSecretPartage(algo, eph.secretKey, destinataire.publicKey);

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
        encAlgo: algo,
        nonce: encodeBase64Url(nonce),
        ct: encodeBase64Url(ct),
    };
}

// ---------------------------------------------------------------------------
// Decryption (§9.3)
// ---------------------------------------------------------------------------

/**
 * Decrypt a classical V2 entry with the recipient's private key.
 * The algorithm is taken from `entry.encAlgo`; `recipientXPriv` must be the
 * matching private key in one of two forms:
 * - `CryptoKey` non-extractable (Subtle ECDH, `deriveBits` only — curve
 *   validated against `entry.encAlgo`, cross-algo decryption refused);
 * - raw private key (seed 32/56 o for x25519/x448, scalar 48/66 o for
 *   secp384r1/secp521r1).
 *
 * Hybrid entries (ML-KEM) are **refused explicitly** (error + log) — never
 * silently dropped (decision 2026-12-11, key_handling.md §7).
 */
export async function dechiffrerCleSecreteV2(
    entry: CleEntreeV2,
    recipientXPriv: CryptoKey | Uint8Array,
    senderEd25519Pub: Uint8Array,
): Promise<Uint8Array> {
    if (entry.version !== CLE_ENTREE_VERSION) throw new Error('cleEntree: version d\'entree de cle inattendue');
    if (estHybride(entry)) {
        const msg = `cleEntree: entrée hybride (${entry.pqcEncAlgo}) reçue — le déchiffrement ML-KEM n'est pas implémenté côté TypeScript (rejet franc, décision key_handling.md §7)`;
        console.warn(msg);
        throw new Error(msg);
    }

    const algo = encAlgoDepuisNom(entry.encAlgo);
    if (!algo) throw new Error('cleEntree: algorithme ephemere inconnu');

    if (!estCleCryptoKey(recipientXPriv)) {
        const privAtt = longueurClePrivee(algo);
        if (recipientXPriv.length !== privAtt) {
            throw new Error(
                `cleEntree: clé privée ${algo} de ${recipientXPriv.length} octets au lieu de ${privAtt}`,
            );
        }
    }

    const ephPubRaw = decodeBase64Url(entry.encPub);
    const nonce = decodeBase64Url(entry.nonce);
    const ct = decodeBase64Url(entry.ct);

    // 1. Verify the keyId signature against the reconstructed payload.
    await verifierKeyId(senderEd25519Pub, entry.keyId, entry.domaines, ephPubRaw);

    if (nonce.length !== TAILLE_NONCE) throw new Error('cleEntree: taille nonce invalide (12 octets attendus)');

    // 2. ECDH + KDF (key only — nonce is random, used as-is from entry, D-004).
    //    CryptoKey (non-extractable) ou octets bruts — le curve-matching est
    //    validé par calculerSecretPartageAvecCle (refus du déchiffrement croisé).
    const shared = await calculerSecretPartageAvecCle(algo, recipientXPriv, ephPubRaw);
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
