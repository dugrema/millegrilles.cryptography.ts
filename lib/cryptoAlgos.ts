/**
 * Algorithmes d'échange de clés MilleGrilles V2 — métadonnées et codecs fil.
 *
 * Spécification canonique: `docs/encryption_algos_docs/key_handling.md` §3
 * (workspace `typescript_crypto_refact2026`). Implémentation de référence:
 * `millegrilles_cryptographie::cle_x` (Rust, branche `keymaster_ksym_pqc`).
 *
 * Formats bruts (wire):
 * - X25519: clé Curve25519 brute, 32 o.
 * - X448: clé Curve448 brute, 56 o.
 * - secp384r1 / secp521r1: point EC SEC1 **uncompressed sans le préfixe 0x04**,
 *   soit `X‖Y` avec X et Y paddés à la taille du champ (96 o / 132 o).
 * - Secret ECDH brut (non hashé): 32 / 56 / 48 / 66 o — coordonnée X pour EC.
 */

/** Algorithmes d'échange de clés classiques (extensions X-Key, OID 1.2.3.4.7). */
export type EncAlgo = 'x25519' | 'x448' | 'secp384r1' | 'secp521r1';

/** Algorithmes PQC (extensions X-PQC-Key, OID 1.2.3.4.8) — analyse seule en TS
 *  (le chiffrement hybride ML-KEM n'est pas implémenté côté client). */
export type PqcEncAlgo = 'mlkem-512' | 'mlkem-768' | 'mlkem-1024';

/** Clé classique de certificat: algo + clé publique brute (format wire). */
export type XKeyInfo = {
    algo: EncAlgo;
    publicKey: Uint8Array;
};

/**
 * Clé privée de chiffrement d'un destinataire V2 — forme « au choix »:
 * - `CryptoKey` non-extractable (ECDH, `deriveBits` seulement) lorsque le
 *   backend Subtle est disponible — la clé ne peut pas être exportée
 *   (usage « encryption only », décision tâche cryptoupdate2026 D-Q1);
 * - `Uint8Array` brut (seed/scalaire wire) en repli noble — la clé est alors
 *   nécessairement présente en clair en mémoire JS.
 */
export type CleChiffrementPrivee = {
    algo: EncAlgo;
    privateKey: CryptoKey | Uint8Array;
};

/** Vrai si la valeur est une `CryptoKey` (détection runtime, Node inclus). */
export function estCleCryptoKey(v: unknown): v is CryptoKey {
    return typeof CryptoKey !== 'undefined' && v instanceof CryptoKey;
}

/** Clé PQC de certificat: algo + clé publique brute (représentation interne
 *  FIPS 203, pas de DER SPKI). */
export type PqcKeyInfo = {
    algo: PqcEncAlgo;
    publicKey: Uint8Array;
};

/** Entrée X-Key acceptée par les primitives V2: explicite ou clé brute seule
 *  (l'algo est alors inféré de la longueur — 32/56/96/132 o, sans ambiguïté). */
export type XKeyInput = XKeyInfo | Uint8Array;

/** OID de l'extension X-Key (clé classique de chiffrement). */
export const OID_X_KEY = '1.2.3.4.7';

/** OID de l'extension X-PQC-Key (clé ML-KEM, optionnelle). */
export const OID_PQC_KEY = '1.2.3.4.8';

const X_KEY_CODES: Record<EncAlgo, number> = {
    x25519: 0x01,
    x448: 0x02,
    secp384r1: 0x03,
    secp521r1: 0x04,
};

const X_KEY_NAMES: EncAlgo[] = ['x25519', 'x448', 'secp384r1', 'secp521r1'];

const PQC_KEY_CODES: Record<PqcEncAlgo, number> = {
    'mlkem-512': 0x01,
    'mlkem-768': 0x02,
    'mlkem-1024': 0x03,
};

const PQC_KEY_NAMES: PqcEncAlgo[] = ['mlkem-512', 'mlkem-768', 'mlkem-1024'];

/** Longueur de la clé publique brute (format wire) par algo. */
const PUB_LENGTHS: Record<EncAlgo, number> = {
    x25519: 32,
    x448: 56,
    secp384r1: 96,
    secp521r1: 132,
};

/** Longueur de la clé privée par algo (seed Curve25519/448 ou scalaire EC). */
const SECRET_LENGTHS: Record<EncAlgo, number> = {
    x25519: 32,
    x448: 56,
    secp384r1: 48,
    secp521r1: 66,
};

/** Longueur du secret ECDH brut — taille de l'élément du corps, coordonnée X
 *  pour EC (≠ `EVP_PKEY_size`). */
const ECDH_SECRET_LENGTHS: Record<EncAlgo, number> = {
    x25519: 32,
    x448: 56,
    secp384r1: 48,
    secp521r1: 66,
};

/** Longueur de la clé publique ML-KEM brute (représentation interne FIPS 203). */
const PQC_PUB_LENGTHS: Record<PqcEncAlgo, number> = {
    'mlkem-512': 800,
    'mlkem-768': 1184,
    'mlkem-1024': 1568,
};

/** Code d'extension (1 octet) d'un algo classique. */
export function encAlgoCode(algo: EncAlgo): number {
    return X_KEY_CODES[algo];
}

/** Algo classique depuis son code d'extension; `undefined` si inconnu. */
export function encAlgoDepuisCode(code: number): EncAlgo | undefined {
    return X_KEY_NAMES.find((algo) => X_KEY_CODES[algo] === code);
}

/** Algo classique depuis son nom sur le fil (`encAlgo`); `undefined` si inconnu. */
export function encAlgoDepuisNom(nom: string): EncAlgo | undefined {
    return (X_KEY_NAMES as string[]).includes(nom) ? (nom as EncAlgo) : undefined;
}

/**
 * Valeur de l'extension X-Key (OID 1.2.3.4.7): `[algo: 1 octet][clé publique
 * brute wire]` — miroir du parse générique (`readXKey`) et du writer Rust
 * `cle_x::construire_valeur_extension_x_key`. Codes: 0x01 x25519 (32 o),
 * 0x02 x448 (56 o), 0x03 secp384r1 (96 o = X‖Y), 0x04 secp521r1 (132 o).
 * @throws Error si la clé publique a une longueur invalide pour l'algo.
 */
export function construireValeurExtensionXKey(algo: EncAlgo, publicKey: Uint8Array): Uint8Array {
    const attendu = PUB_LENGTHS[algo];
    if (!attendu) throw new Error(`cryptoAlgos: algo inconnu ${(algo as string)}`);
    if (publicKey.length !== attendu) {
        throw new Error(
            `cryptoAlgos: clé ${algo} de ${publicKey.length} octets au lieu de ${attendu}`,
        );
    }
    const valeur = new Uint8Array(1 + attendu);
    valeur[0] = X_KEY_CODES[algo];
    valeur.set(publicKey, 1);
    return valeur;
}

/** Code d'extension (1 octet) d'un algo PQC. */
export function pqcAlgoCode(algo: PqcEncAlgo): number {
    return PQC_KEY_CODES[algo];
}

/** Algo PQC depuis son code d'extension; `undefined` si inconnu. */
export function pqcAlgoDepuisCode(code: number): PqcEncAlgo | undefined {
    return PQC_KEY_NAMES.find((algo) => PQC_KEY_CODES[algo] === code);
}

/** Algo PQC depuis son nom sur le fil (`pqcEncAlgo`); `undefined` si inconnu. */
export function pqcAlgoDepuisNom(nom: string): PqcEncAlgo | undefined {
    return (PQC_KEY_NAMES as string[]).includes(nom) ? (nom as PqcEncAlgo) : undefined;
}

/** Longueur de la clé publique brute pour un algo classique. */
export function longueurClePublique(algo: EncAlgo): number {
    return PUB_LENGTHS[algo];
}

/** Longueur de la clé privée pour un algo classique. */
export function longueurClePrivee(algo: EncAlgo): number {
    return SECRET_LENGTHS[algo];
}

/** Longueur du secret ECDH brut pour un algo classique. */
export function longueurSecretEcdh(algo: EncAlgo): number {
    return ECDH_SECRET_LENGTHS[algo];
}

/** Vrai pour les courbes NIST (P-384/P-521). */
export function estEncAlgoEC(algo: EncAlgo): boolean {
    return algo === 'secp384r1' || algo === 'secp521r1';
}

/** Longueur de la clé publique ML-KEM brute. */
export function longueurClePubliquePqc(algo: PqcEncAlgo): number {
    return PQC_PUB_LENGTHS[algo];
}

/** Algo classique inféré d'une clé publique brute par sa longueur.
 *  Les longueurs 32/56/96/132 sont sans ambiguïté. `undefined` si inconnue. */
export function encAlgoDepuisLongueur(pub: Uint8Array): EncAlgo | undefined {
    return X_KEY_NAMES.find((algo) => PUB_LENGTHS[algo] === pub.length);
}

/**
 * Normalise une entrée X-Key (objet explicite ou clé brute seule — l'algo est
 * alors inféré de la longueur) et valide la longueur de la clé.
 * @throws Error si la clé a une longueur inconnue/invalide.
 */
export function normaliserXKeyInput(input: XKeyInput): XKeyInfo {
    if (input instanceof Uint8Array) {
        const algo = encAlgoDepuisLongueur(input);
        if (!algo) {
            throw new Error(
                `cryptoAlgos: impossible d'inférer l'algo d'une clé de ${input.length} octets (attendu 32/56/96/132)`,
            );
        }
        return { algo, publicKey: input };
    }
    const attendu = PUB_LENGTHS[input.algo];
    if (!attendu) throw new Error(`cryptoAlgos: algo inconnu ${(input as { algo: string }).algo}`);
    if (input.publicKey.length !== attendu) {
        throw new Error(
            `cryptoAlgos: clé ${input.algo} de ${input.publicKey.length} octets au lieu de ${attendu}`,
        );
    }
    return { algo: input.algo, publicKey: input.publicKey };
}

/**
 * Point SEC1 uncompressed (0x04‖X‖Y) à partir du format wire `X‖Y`.
 * Pour les algo non-EC, renvoie la clé telle quelle (les deux formats
 * coïncident pour X25519/X448 — pas de préfixe).
 */
export function pointSEC1Uncompressed(algo: EncAlgo, raw: Uint8Array): Uint8Array {
    if (!estEncAlgoEC(algo)) return raw;
    const attendu = PUB_LENGTHS[algo];
    if (raw.length !== attendu) {
        throw new Error(
            `cryptoAlgos: point EC ${algo} de ${raw.length} octets au lieu de ${attendu}`,
        );
    }
    const point = new Uint8Array(1 + raw.length);
    point[0] = 0x04;
    point.set(raw, 1);
    return point;
}

/**
 * Format wire `X‖Y` (sans préfixe 0x04) à partir d'un point SEC1 uncompressed.
 * Accepte aussi un point compressé (préfixe 0x02/0x03) — dans ce cas le point
 * doit être décompressé par l'appelant (non possible ici sans la courbe); on
 * exige donc le format uncompressed pour EC.
 */
export function rawDepuisPointSEC1(algo: EncAlgo, point: Uint8Array): Uint8Array {
    if (!estEncAlgoEC(algo)) return point;
    const attendu = PUB_LENGTHS[algo];
    if (point.length !== 1 + attendu) {
        throw new Error(
            `cryptoAlgos: point EC ${algo} de ${point.length} octets au lieu de ${1 + attendu} (uncompressed attendu)`,
        );
    }
    if (point[0] !== 0x04) {
        throw new Error(`cryptoAlgos: point EC ${algo} non uncompressed (préfixe 0x${point[0].toString(16)})`);
    }
    return point.slice(1);
}