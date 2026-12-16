/**
 * Couche fournisseur cryptographique pour l'échange de clés MilleGrilles.
 *
 * Principe: **SubtleCrypto (WebCrypto natif) lorsque disponible, repli sur
 * `@noble/curves` sinon** (décision tâche 2026-12-12, `docs/task.md` §6).
 *
 * Les deux backends produisent des résultats **binary-identiques** (vérifié
 * par tests croisés: ECDH P-384/P-521 = coordonnée X, X25519/X448 = secret
 * brut, signatures Ed25519). La disponibilité est sondée une fois par
 * capacité puis mise en cache; un échec Subtle à l'exécution déclenche un
 * repli noble avec avertissement (jamais d'échec silencieux).
 *
 * Formats de clés (wire, cf. `cryptoAlgos.ts`):
 * - Les clés privé/publique circulent en **octets bruts** (X25519 32 o,
 *   X448 56 o, EC = scalaire 48/66 o, clé publique EC = `X‖Y` sans préfixe).
 * - L'import Subtle reconstruit le DER (PKCS#8 pour les privées, SPKI pour
 *   les publiques) avec des constructeurs minimaux vérifiés contre noble.
 *
 * Typage: les types WebCrypto DOM de TypeScript ne couvrent pas
 * X25519/X448/Ed25519 (extensions récentes des runtime) et `@noble/curves`
 * exige `Uint8Array<ArrayBuffer>` (génériques TS ≥ 5.7). Les frontières
 * Subtle/noble passent donc par des adaptateurs de typage local (`bsOctets`,
 * `importerCle`, `deriverBits`) — le reste de la bibliothèque continue
 * d'utiliser des `Uint8Array` simples.
 *
 * Limitation connue: Subtle ne couvre pas X448 de façon fiable selon les
 * runtime (expérimental sous Node), ni ChaCha20Poly1305/blake2s (hors de
 * cette couche — le symétrique reste libsodium/hash-wasm jusqu'à une release
 * ultérieure).
 */
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { x448 } from '@noble/curves/ed448.js';
import { p384, p521 } from '@noble/curves/nist.js';
import {
    EncAlgo,
    encAlgoDepuisNom,
    estCleCryptoKey,
    estEncAlgoEC,
    longueurClePrivee,
    longueurClePublique,
    longueurSecretEcdh,
    pointSEC1Uncompressed,
    rawDepuisPointSEC1,
} from './cryptoAlgos';

// ---------------------------------------------------------------------------
// Adaptateurs de typage (frontières Subtle / noble)
// ---------------------------------------------------------------------------

/** `Uint8Array` accepté par Subtle (`BufferSource`) et noble (`Uint8Array<ArrayBuffer>`). */
type Octets = Uint8Array<ArrayBuffer>;

/** Narrowing non-vérifié: tous nos tampons sont alloués via `new Uint8Array(n)`. */
function bsOctets(b: Uint8Array): Octets {
    return b as Octets;
}

function subtleCrypto(): SubtleCrypto | undefined {
    const g = globalThis as { crypto?: Crypto };
    return g.crypto?.subtle;
}

/**
 * NB: les méthodes Subtle ont un contrôle de marque (`this` doit être un
 * `SubtleCrypto`) — les adaptateurs ci-dessous appellent **toujours** via
 * `.call(subtle, …)`; une fonction détachée lève « Value of "this" must be of
 * type SubtleCrypto » et ferait échouer toutes les sondes Subtle.
 */

/** importKey à typage souple (X25519/X448/Ed25519 absents des types DOM). */
function importerCle(
    format: 'pkcs8' | 'spki' | 'jwk',
    data: Uint8Array | JsonWebKey,
    algorithm: object,
    extractable: boolean,
    usages: string[],
): Promise<CryptoKey> {
    const subtle = subtleCrypto();
    if (!subtle) throw new Error('cryptoProvider: SubtleCrypto indisponible');
    const fn = subtle.importKey as unknown as (
        this: SubtleCrypto, f: string, d: Uint8Array | JsonWebKey, a: object, e: boolean, u: string[],
    ) => Promise<CryptoKey>;
    return fn.call(subtle, format, data, algorithm, extractable, usages);
}

/** deriveBits à typage souple (idem). */
function deriverBits(algorithm: object, cle: CryptoKey, bits: number): Promise<ArrayBuffer> {
    const subtle = subtleCrypto();
    if (!subtle) throw new Error('cryptoProvider: SubtleCrypto indisponible');
    const fn = subtle.deriveBits as unknown as (
        this: SubtleCrypto, a: object, k: CryptoKey, l?: number,
    ) => Promise<ArrayBuffer>;
    return fn.call(subtle, algorithm, cle, bits);
}

/** sign à typage souple (Ed25519 absent des types DOM). */
function signerSubtle(algorithm: object, cle: CryptoKey, message: Uint8Array): Promise<ArrayBuffer> {
    const subtle = subtleCrypto();
    if (!subtle) throw new Error('cryptoProvider: SubtleCrypto indisponible');
    const fn = subtle.sign as unknown as (
        this: SubtleCrypto, a: object, k: CryptoKey, m: Uint8Array,
    ) => Promise<ArrayBuffer>;
    return fn.call(subtle, algorithm, cle, bsOctets(message));
}

/** verify à typage souple (Ed25519 absent des types DOM). */
function verifierSubtle(algorithm: object, cle: CryptoKey, signature: Uint8Array, message: Uint8Array): Promise<boolean> {
    const subtle = subtleCrypto();
    if (!subtle) throw new Error('cryptoProvider: SubtleCrypto indisponible');
    const fn = subtle.verify as unknown as (
        this: SubtleCrypto, a: object, k: CryptoKey, s: Uint8Array, m: Uint8Array,
    ) => Promise<boolean>;
    return fn.call(subtle, algorithm, cle, bsOctets(signature), bsOctets(message));
}

// ---------------------------------------------------------------------------
// Constructeurs DER minimaux (import Subtle des clés brutes)
// ---------------------------------------------------------------------------

function derLongueur(len: number): number[] {
    if (len < 128) return [len];
    if (len < 256) return [0x81, len];
    return [0x82, len >> 8, len & 0xff];
}

function concatBuffersLocal(arrays: Uint8Array[]): Uint8Array {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let pos = 0;
    for (const a of arrays) {
        out.set(a, pos);
        pos += a.length;
    }
    return out;
}

function derSeq(...parts: Uint8Array[]): Uint8Array {
    let total = 0;
    for (const p of parts) total += p.length;
    return concatBuffersLocal([new Uint8Array([0x30, ...derLongueur(total)]), ...parts]);
}

function derEntierZero(): Uint8Array {
    return new Uint8Array([0x02, 0x01, 0x00]);
}

function derOctetString(b: Uint8Array): Uint8Array {
    return concatBuffersLocal([new Uint8Array([0x04, ...derLongueur(b.length)]), b]);
}

function derOid(bytes: number[]): Uint8Array {
    return concatBuffersLocal([new Uint8Array([0x06, bytes.length]), Uint8Array.from(bytes)]);
}

function derBitString(b: Uint8Array): Uint8Array {
    // Préfixe 0x00 = nombre de bits non utilisés (encodage octet-aligné).
    return concatBuffersLocal([new Uint8Array([0x03, ...derLongueur(b.length + 1), 0x00]), b]);
}

// OIDs (octets de contenu, sans tag/longueur)
const OID_ED25519 = [0x2b, 0x65, 0x70]; // 1.3.101.112
const OID_X25519 = [0x2b, 0x65, 0x6e]; // 1.3.101.110
const OID_X448 = [0x2b, 0x65, 0x6f]; // 1.3.101.111
const OID_EC_PUBLIQUE = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_SECP384R1 = [0x2b, 0x81, 0x04, 0x00, 0x22]; // 1.3.132.0.34
const OID_SECP521R1 = [0x2b, 0x81, 0x04, 0x00, 0x23]; // 1.3.132.0.35

function oidCurve(algo: EncAlgo): number[] {
    switch (algo) {
        case 'secp384r1': return OID_SECP384R1;
        case 'secp521r1': return OID_SECP521R1;
        default: throw new Error(`cryptoProvider: ${algo} n'est pas une courbe EC`);
    }
}

function oidAlgo(algo: EncAlgo | 'ed25519'): number[] {
    switch (algo) {
        case 'ed25519': return OID_ED25519;
        case 'x25519': return OID_X25519;
        case 'x448': return OID_X448;
        default: return OID_EC_PUBLIQUE;
    }
}

/** PKCS#8 pour clé « brute » (Ed25519/X25519/X448): OCTET STRING{OCTET STRING{seed}}. */
function pkcs8Brut(algo: EncAlgo | 'ed25519', seed: Uint8Array): Uint8Array {
    return derSeq(derEntierZero(), derSeq(derOid(oidAlgo(algo))), derOctetString(derOctetString(seed)));
}

/** SPKI pour clé « brute » (Ed25519/X25519/X448): BIT STRING{clé brute}. */
function spkiBrut(algo: EncAlgo | 'ed25519', pub: Uint8Array): Uint8Array {
    return derSeq(derSeq(derOid(oidAlgo(algo))), derBitString(pub));
}

/** PKCS#8 EC: OCTET STRING contient un ECPrivateKey SEC1 {INTEGER 1, OCTET STRING{scalaire}}. */
function pkcs8Ec(algo: EncAlgo, scalaire: Uint8Array): Uint8Array {
    const sec1 = derSeq(
        new Uint8Array([0x02, 0x01, 0x01]), // INTEGER 1 (version)
        derOctetString(scalaire),
    );
    return derSeq(
        derEntierZero(),
        derSeq(derOid(OID_EC_PUBLIQUE), derOid(oidCurve(algo))),
        derOctetString(sec1),
    );
}

/** SPKI EC: BIT STRING{0x04‖X‖Y}. `pointUncompressed` inclut le préfixe 0x04. */
function spkiEc(algo: EncAlgo, pointUncompressed: Uint8Array): Uint8Array {
    return derSeq(
        derSeq(derOid(OID_EC_PUBLIQUE), derOid(oidCurve(algo))),
        derBitString(pointUncompressed),
    );
}

// ---------------------------------------------------------------------------
// Accès Subtle + sondes de capacités (cacheées)
// ---------------------------------------------------------------------------

/** Capacité sondée: une entrée par backend crypto nécessaire. */
export type Capacite = 'ed25519' | 'x25519' | 'x448' | 'secp384r1' | 'secp521r1';

export type Backend = 'subtle' | 'noble';

const sondes = new Map<Capacite, Promise<boolean>>();
const overrides = new Map<Capacite, Backend | 'auto'>();

/** Graine fixe pour les sondes (valeur 0x01 en tête: scalaire EC valide ≠ 0). */
const SONDE_SEED = Uint8Array.from(
    Array.from({ length: 66 }, (_, i) => (i === 0 ? 0x01 : 0x11)),
);

function seedPour(algo: EncAlgo | 'ed25519'): Uint8Array {
    return SONDE_SEED.slice(0, algo === 'ed25519' ? 32 : longueurClePrivee(algo));
}

/** Clé publique noble correspondante à une graine (format wire). */
function publiqueNoble(algo: EncAlgo | 'ed25519', seed: Uint8Array): Uint8Array {
    switch (algo) {
        case 'ed25519': return ed25519.getPublicKey(bsOctets(seed));
        case 'x25519': return x25519.getPublicKey(bsOctets(seed));
        case 'x448': return x448.getPublicKey(bsOctets(seed));
        // `false` = point **décompressé** (0x04‖X‖Y) exigé par rawDepuisPointSEC1
        // (le défaut noble est compressé — 1 + taille du champ).
        case 'secp384r1': return rawDepuisPointSEC1('secp384r1', p384.getPublicKey(bsOctets(seed), false));
        case 'secp521r1': return rawDepuisPointSEC1('secp521r1', p521.getPublicKey(bsOctets(seed), false));
    }
}

function nomSubtleCurve(algo: EncAlgo): string {
    switch (algo) {
        case 'secp384r1': return 'P-384';
        case 'secp521r1': return 'P-521';
        case 'x25519': return 'X25519';
        case 'x448': return 'X448';
    }
}

/**
 * Sonde unique: la capacité Subtle existe-t-elle pour cet algo? Teste
 * l'import DER (privée + publique) et une opération minimale. Le résultat est
 * mis en cache. Un override manuel (`fixerBackend`) court-circuite la sonde.
 */
async function sonderSubtle(cap: Capacite): Promise<boolean> {
    const subtle = subtleCrypto();
    if (!subtle) return false;

    try {
        if (cap === 'ed25519') {
            const seed = seedPour('ed25519');
            const priv = await importerCle('pkcs8', pkcs8Brut('ed25519', seed), { name: 'Ed25519' }, true, ['sign']);
            await signerSubtle({ name: 'Ed25519' }, priv, new Uint8Array(32));
            return true;
        }

        const algo = cap as EncAlgo;
        const seed = seedPour(algo);
        const pub = publiqueNoble(algo, seed);
        const nomSubtle = nomSubtleCurve(algo);

        const privDer = estEncAlgoEC(algo) ? pkcs8Ec(algo, seed) : pkcs8Brut(algo, seed);
        const pubDer = estEncAlgoEC(algo) ? spkiEc(algo, pointSEC1Uncompressed(algo, pub)) : spkiBrut(algo, pub);

        const priv = await importerCle('pkcs8', privDer, { name: 'ECDH', namedCurve: nomSubtle }, true, ['deriveBits']);
        const pubKey = await importerCle('spki', pubDer, { name: 'ECDH', namedCurve: nomSubtle }, true, []);
        await deriverBits({ name: 'ECDH', namedCurve: nomSubtle, public: pubKey }, priv, 8 * longueurSecretEcdh(algo));
        return true;
    } catch (err) {
        if (process.env.MG_DEBUG_SONDE) console.error(`sonderSubtle(${cap}) ERREUR:`, err);
        return false;
    }
}

/**
 * Backend effectivement utilisé pour une capacité: sonde Subtle (cacheée) ou
 * override manuel. `auto` = sonde; résultat mis en cache.
 */
export async function backendPour(cap: Capacite): Promise<Backend> {
    const override = overrides.get(cap);
    if (override && override !== 'auto') return override;

    let ok = sondes.get(cap);
    if (!ok) {
        ok = sonderSubtle(cap);
        sondes.set(cap, ok);
    }
    return (await ok) ? 'subtle' : 'noble';
}

/** Force le backend d'une capacité (tests/diagnostic). `auto` rétablit la sonde. */
export function fixerBackend(cap: Capacite, backend: Backend | 'auto'): void {
    if (backend === 'auto') {
        overrides.delete(cap);
    } else {
        overrides.set(cap, backend);
    }
}

/** Vide le cache des sondes et les overrides (tests). */
export function reinitialiserSondes(): void {
    sondes.clear();
    overrides.clear();
}

// ---------------------------------------------------------------------------
// Opérations d'échange de clés
// ---------------------------------------------------------------------------

/** Paire éphémère en formats bruts (wire). */
export type PairEphemere = {
    secretKey: Uint8Array; // clé privée (seed ou scalaire)
    publicKey: Uint8Array; // clé publique au format wire (X25519/X448 brute, EC X‖Y)
};

function validerLongueurs(algo: EncAlgo, secretKey: Uint8Array, publicKey: Uint8Array): void {
    const privAtt = longueurClePrivee(algo);
    const pubAtt = longueurClePublique(algo);
    if (secretKey.length !== privAtt) {
        throw new Error(`cryptoProvider: clé privée ${algo} de ${secretKey.length} octets au lieu de ${privAtt}`);
    }
    if (publicKey.length !== pubAtt) {
        throw new Error(`cryptoProvider: clé publique ${algo} de ${publicKey.length} octets au lieu de ${pubAtt}`);
    }
}

/** Génération Subtle d'une paire; renvoie `undefined` si indisponible/échec. */
async function genererPairSubtle(algo: EncAlgo): Promise<PairEphemere | undefined> {
    const subtle = subtleCrypto();
    if (!subtle) return undefined;

    try {
        if (estEncAlgoEC(algo)) {
            const nomSubtle = nomSubtleCurve(algo);
            const champ = longueurSecretEcdh(algo); // 48 / 66
            const kp = (await (subtle.generateKey as unknown as (
                this: SubtleCrypto, a: object, e: boolean, u: string[],
            ) => Promise<CryptoKeyPair>).call(
                subtle, { name: 'ECDH', namedCurve: nomSubtle }, true, ['deriveBits'],
            )) as CryptoKeyPair;
            const jwkPriv = (await subtle.exportKey('jwk', kp.privateKey)) as JsonWebKey;
            const jwkPub = (await subtle.exportKey('jwk', kp.publicKey)) as JsonWebKey;
            if (!jwkPriv.d || !jwkPub.x || !jwkPub.y) return undefined;
            const dec = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
            const padder = (b: Uint8Array) => {
                if (b.length === champ) return b;
                if (b.length > champ) throw new Error(`cryptoProvider: JWK trop long (${b.length} > ${champ})`);
                const out = new Uint8Array(champ);
                out.set(b, champ - b.length);
                return out;
            };
            return {
                secretKey: padder(dec(jwkPriv.d)),
                publicKey: concatBuffersLocal([padder(dec(jwkPub.x)), padder(dec(jwkPub.y))]),
            };
        }

        const nomSubtle = nomSubtleCurve(algo);
        const kp = (await (subtle.generateKey as unknown as (
            this: SubtleCrypto, a: object, e: boolean, u: string[],
        ) => Promise<CryptoKeyPair>).call(
            subtle, { name: nomSubtle }, true, ['deriveBits'],
        )) as CryptoKeyPair;
        const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey));
        const spki = new Uint8Array(await subtle.exportKey('spki', kp.publicKey));
        const privAtt = longueurClePrivee(algo);
        const pubAtt = longueurClePublique(algo);
        return {
            secretKey: pkcs8.slice(pkcs8.length - privAtt),
            publicKey: spki.slice(spki.length - pubAtt),
        };
    } catch {
        return undefined;
    }
}

/** Génération noble d'une paire; convertit les formats en formats wire. */
function genererPairNoble(algo: EncAlgo): PairEphemere {
    if (algo === 'x25519') {
        const kp = x25519.keygen();
        return { secretKey: new Uint8Array(kp.secretKey), publicKey: new Uint8Array(kp.publicKey) };
    }
    if (algo === 'x448') {
        const kp = x448.keygen();
        return { secretKey: new Uint8Array(kp.secretKey), publicKey: new Uint8Array(kp.publicKey) };
    }
    if (algo === 'secp384r1') {
        const kp = p384.keygen();
        // noble renvoie le point compressé (1 + taille du champ) — format wire
        // = X‖Y décompressé sans préfixe.
        const point = p384.Point.fromBytes(kp.publicKey).toBytes(false);
        return { secretKey: new Uint8Array(kp.secretKey), publicKey: rawDepuisPointSEC1(algo, point) };
    }
    // secp521r1
    const kp = p521.keygen();
    const point = p521.Point.fromBytes(kp.publicKey).toBytes(false);
    return { secretKey: new Uint8Array(kp.secretKey), publicKey: rawDepuisPointSEC1(algo, point) };
}

/**
 * Génère une paire éphémère sur la courbe de `algo` (formats bruts wire).
 * Subtle si disponible, sinon noble.
 */
export async function genererPairEphemere(algo: EncAlgo): Promise<PairEphemere> {
    const backend = await backendPour(algo as Capacite);
    if (backend === 'subtle') {
        const pair = await genererPairSubtle(algo);
        if (pair) {
            validerLongueurs(algo, pair.secretKey, pair.publicKey);
            return pair;
        }
        console.warn(`cryptoProvider: génération Subtle indisponible pour ${algo}, repli noble`);
    }
    const pair = genererPairNoble(algo);
    validerLongueurs(algo, pair.secretKey, pair.publicKey);
    return pair;
}

/**
 * ECDH: secret brut (non hashé) entre la clé privée et la clé publique pair
 * (formats wire). Longueurs: 32 (x25519), 56 (x448), 48 (P-384), 66 (P-521 —
 * coordonnée X). Subtle si disponible, sinon noble; repli en cas d'échec.
 */
export async function calculerSecretPartage(
    algo: EncAlgo,
    secretKey: Uint8Array,
    peerPublicKey: Uint8Array,
): Promise<Uint8Array> {
    validerLongueurs(algo, secretKey, peerPublicKey);
    const attente = longueurSecretEcdh(algo);

    const nobleCalc = (): Uint8Array => {
        if (estEncAlgoEC(algo)) {
            // noble retourne le point partagé encodé — on extrait la coordonnée X.
            const pointUncompressed = pointSEC1Uncompressed(algo, peerPublicKey);
            let point: Uint8Array;
            if (algo === 'secp384r1') {
                point = p384.getSharedSecret(bsOctets(secretKey), bsOctets(pointUncompressed), false);
            } else {
                point = p521.getSharedSecret(bsOctets(secretKey), bsOctets(pointUncompressed), false);
            }
            return new Uint8Array(point.slice(1, 1 + attente));
        }
        const shared = algo === 'x25519'
            ? x25519.getSharedSecret(bsOctets(secretKey), bsOctets(peerPublicKey))
            : x448.getSharedSecret(bsOctets(secretKey), bsOctets(peerPublicKey));
        return new Uint8Array(shared);
    };

    const subtleCalc = async (): Promise<Uint8Array> => {
        const nomSubtle = nomSubtleCurve(algo);
        const privDer = estEncAlgoEC(algo) ? pkcs8Ec(algo, secretKey) : pkcs8Brut(algo, secretKey);
        const pubDer = estEncAlgoEC(algo) ? spkiEc(algo, pointSEC1Uncompressed(algo, peerPublicKey)) : spkiBrut(algo, peerPublicKey);
        const priv = await importerCle('pkcs8', privDer, { name: 'ECDH', namedCurve: nomSubtle }, true, ['deriveBits']);
        const pub = await importerCle('spki', pubDer, { name: 'ECDH', namedCurve: nomSubtle }, true, []);
        const bits = await deriverBits({ name: 'ECDH', namedCurve: nomSubtle, public: pub }, priv, 8 * attente);
        return new Uint8Array(bits);
    };

    const backend = await backendPour(algo as Capacite);
    if (backend === 'subtle') {
        try {
            const secret = await subtleCalc();
            if (secret.length !== attente) throw new Error(`longueur inattendue ${secret.length} ≠ ${attente}`);
            return secret;
        } catch (err) {
            console.warn(`cryptoProvider: ECDH Subtle a échoué pour ${algo}, repli noble —`, err);
        }
    }
    const secret = nobleCalc();
    if (secret.length !== attente) throw new Error(`cryptoProvider: secret ECDH ${algo} de ${secret.length} octets au lieu de ${attente}`);
    return secret;
}

// ---------------------------------------------------------------------------
// Ed25519 (signature de keyId, etc.) — digests signés en message brut
// ---------------------------------------------------------------------------

/**
 * Signe `message` avec la graine Ed25519 (32 o). Le message est signé tel
 * quel (pas de pré-hash) — sémantique identique à libsodium
 * `crypto_sign_detached` et à Subtle Ed25519. Subtle si disponible, sinon noble.
 */
export async function ed25519Signer(seed: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
    if (seed.length !== 32) throw new Error('cryptoProvider: graine Ed25519 de 32 octets attendue');

    const nobleSign = (): Uint8Array => new Uint8Array(ed25519.sign(bsOctets(message), bsOctets(seed)));

    const subtleSign = async (): Promise<Uint8Array> => {
        const priv = await importerCle('pkcs8', pkcs8Brut('ed25519', seed), { name: 'Ed25519' }, true, ['sign']);
        return new Uint8Array(await signerSubtle({ name: 'Ed25519' }, priv, message));
    };

    const backend = await backendPour('ed25519');
    if (backend === 'subtle') {
        try {
            return await subtleSign();
        } catch (err) {
            console.warn('cryptoProvider: signature Subtle a échoué, repli noble —', err);
        }
    }
    return nobleSign();
}

/**
 * Vérifie une signature Ed25519 (message brut, signature 64 o).
 * @returns true si valide, false sinon (ne lève pas sur signature invalide).
 */
export async function ed25519Verifier(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
    if (publicKey.length !== 32) throw new Error('cryptoProvider: clé publique Ed25519 de 32 octets attendue');
    if (signature.length !== 64) return false;

    const nobleVerify = (): boolean => {
        try {
            return ed25519.verify(bsOctets(signature), bsOctets(message), bsOctets(publicKey));
        } catch {
            return false;
        }
    };

    const subtleVerify = async (): Promise<boolean> => {
        const pub = await importerCle('spki', spkiBrut('ed25519', publicKey), { name: 'Ed25519' }, true, ['verify']);
        return await verifierSubtle({ name: 'Ed25519' }, pub, signature, message);
    };

    const backend = await backendPour('ed25519');
    if (backend === 'subtle') {
        try {
            return await subtleVerify();
        } catch (err) {
            console.warn('cryptoProvider: vérification Subtle a échoué, repli noble —', err);
        }
    }
    return nobleVerify();
}

/** Clé publique Ed25519 à partir de la graine (noble — déterministe). */
export function ed25519PubliqueDepuisGraine(seed: Uint8Array): Uint8Array {
    if (seed.length !== 32) throw new Error('cryptoProvider: graine Ed25519 de 32 octets attendue');
    return ed25519.getPublicKey(bsOctets(seed));
}

// ---------------------------------------------------------------------------
// Clés de chiffrement persistantes (« encryption only ») — tâche
// cryptoupdate2026: priorité Subtle (clé privée **non-extractable**, usage
// `deriveBits` seulement) avec repli noble (octets bruts), échec fermé si
// aucun algorithme n'est sélectionnable.
// ---------------------------------------------------------------------------

/**
 * Ordre de priorité des algorithmes de génération (AGENTS.md
 * cryptoupdate2026): **P-384 > X448 > X25519**. P-521 doit être supporté mais
 * n'est **jamais** sélectionné automatiquement — uniquement via `allow`.
 */
export const ORDRE_ALGOS_DEFAUT: readonly EncAlgo[] = ['secp384r1', 'x448', 'x25519'];

/** Résultat de la sélection d'un algo de génération: algo + backend prévu. */
export type SelectionGeneration = {
    algo: EncAlgo;
    backend: Backend;
};

/**
 * Sélectionne l'algorithme de la clé de chiffrement à générer, selon la
 * politique de priorité (défaut: P-384 > X448 > X25519; P-521 explicitement
 * via `allow` uniquement). L'ordre des algorithmes prime; le backend est
 * Subtle si la sonde réussit, sinon noble (repli « as required » — la clé est
 * alors brute en mémoire JS, accepté pour les algo de repli).
 *
 * @throws Error si `allow` est vide ou contient un algo inconnu — **échec
 *         fermé**, jamais de repli silencieux vers un algo hors politique.
 */
export async function selectionnerAlgoGeneration(
    options: { allow?: EncAlgo[] } = {},
): Promise<SelectionGeneration> {
    const ordre = options.allow ?? ORDRE_ALGOS_DEFAUT;
    if (ordre.length === 0) {
        throw new Error('cryptoProvider: sélection impossible — aucun algorithme autorisé (allow vide)');
    }
    for (const algo of ordre) {
        if (!encAlgoDepuisNom(algo)) {
            throw new Error(`cryptoProvider: algorithme inconnu "${algo}" dans allow — échec fermé`);
        }
        const backend = await backendPour(algo as Capacite);
        return { algo, backend };
    }
    // Inatteignable (ordre non vide vérifié ci-dessus).
    throw new Error('cryptoProvider: sélection impossible — aucun algorithme sélectionnable');
}

/** Paire de clés de chiffrement générée (formats « persistants »). */
export type CleChiffrementGeneree = {
    algo: EncAlgo;
    /** Clé privée: `CryptoKey` non-extractable (Subtle, `deriveBits`
     *  seulement — impossible à exporter) ou octets bruts wire (repli noble). */
    privateKey: CryptoKey | Uint8Array;
    /** Clé publique brute (format wire: EC = X‖Y sans préfixe 0x04). */
    publicKey: Uint8Array;
    /** Backend effectif (`subtle` = clé non-extractable, `noble` = brute). */
    backend: Backend;
};

/** Algo classique d'une `CryptoKey` ECDH (d'après `namedCurve`); `undefined` si autre. */
export function algoDepuisCleCryptoKey(cle: CryptoKey): EncAlgo | undefined {
    const nom = (cle.algorithm as { namedCurve?: string }).namedCurve;
    switch (nom) {
        case 'P-384': return 'secp384r1';
        case 'P-521': return 'secp521r1';
        case 'X25519': return 'x25519';
        case 'X448': return 'x448';
        default: return undefined;
    }
}

function decJwk(s: string): Uint8Array {
    return Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
}

function paddJwk(b: Uint8Array, champ: number): Uint8Array {
    if (b.length === champ) return b;
    if (b.length > champ) throw new Error(`cryptoProvider: JWK trop long (${b.length} > ${champ})`);
    const out = new Uint8Array(champ);
    out.set(b, champ - b.length);
    return out;
}

/**
 * Génération Subtle d'une paire « encryption only »: la clé privée est
 * **non-extractable** (`extractable: false`, usage `deriveBits` uniquement).
 * La paire est générée extractable le temps d'extraire les formats bruts,
 * puis la clé privée est ré-importée non-extractable et le tampon brut
 * zéroïsé (meilleur effort — JS ne garantit pas l'effacement).
 * Renvoie `undefined` si Subtle est indisponible/échoue.
 */
async function genererPairSubtleNonExtractable(
    algo: EncAlgo,
): Promise<{ privateKey: CryptoKey; publicKey: Uint8Array } | undefined> {
    const subtle = subtleCrypto();
    if (!subtle) return undefined;

    const nomSubtle = nomSubtleCurve(algo);
    try {
        const kp = (await (subtle.generateKey as unknown as (
            this: SubtleCrypto, a: object, e: boolean, u: string[],
        ) => Promise<CryptoKeyPair>).call(
            subtle, { name: 'ECDH', namedCurve: nomSubtle }, true, ['deriveBits'],
        )) as CryptoKeyPair;

        let privRaw: Uint8Array;
        let pubRaw: Uint8Array;
        if (estEncAlgoEC(algo)) {
            const champ = longueurSecretEcdh(algo); // 48 / 66
            const jwkPriv = (await subtle.exportKey('jwk', kp.privateKey)) as JsonWebKey;
            const jwkPub = (await subtle.exportKey('jwk', kp.publicKey)) as JsonWebKey;
            if (!jwkPriv.d || !jwkPub.x || !jwkPub.y) return undefined;
            privRaw = paddJwk(decJwk(jwkPriv.d), champ);
            pubRaw = concatBuffersLocal([paddJwk(decJwk(jwkPub.x), champ), paddJwk(decJwk(jwkPub.y), champ)]);
        } else {
            const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey));
            const spki = new Uint8Array(await subtle.exportKey('spki', kp.publicKey));
            const privAtt = longueurClePrivee(algo);
            const pubAtt = longueurClePublique(algo);
            privRaw = pkcs8.slice(pkcs8.length - privAtt);
            pubRaw = spki.slice(spki.length - pubAtt);
        }
        validerLongueurs(algo, privRaw, pubRaw);

        // Ré-import non-extractable: la clé retournée ne peut pas être exportée.
        const privDer = estEncAlgoEC(algo) ? pkcs8Ec(algo, privRaw) : pkcs8Brut(algo, privRaw);
        const priv = await importerCle(
            'pkcs8', privDer, { name: 'ECDH', namedCurve: nomSubtle }, false, ['deriveBits'],
        );
        if (priv.extractable) {
            throw new Error('cryptoProvider: clé privée ré-importée extractable — inattendu');
        }
        privRaw.fill(0); // zéroïsation au meilleur effort du tampon brut temporaire
        return { privateKey: priv, publicKey: pubRaw };
    } catch {
        return undefined;
    }
}

/**
 * Génère une clé de chiffrement **persistante** pour `algo` (paire fraîche —
 * aucune réutilisation, décision D-Q3): Subtle non-extractable si la sonde
 * réussit et que la génération aboutit, sinon repli noble (octets bruts —
 * la clé est alors en clair en mémoire, repli accepté « as required »).
 * @throws Error si les deux backends échouent — **échec fermé**, jamais de
 *         downgrade silencieux ni d'algorithme différent.
 */
export async function genererCleChiffrement(algo: EncAlgo): Promise<CleChiffrementGeneree> {
    const backend = await backendPour(algo as Capacite);
    if (backend === 'subtle') {
        const pair = await genererPairSubtleNonExtractable(algo);
        if (pair) {
            return { algo, privateKey: pair.privateKey, publicKey: pair.publicKey, backend: 'subtle' };
        }
        console.warn(`cryptoProvider: génération Subtle indisponible pour ${algo}, repli noble`);
    }
    let pair: PairEphemere;
    try {
        pair = genererPairNoble(algo);
    } catch (err) {
        throw new Error(`cryptoProvider: échec de génération noble pour ${algo} — aucun algorithme sélectionnable (échec fermé): ${err}`);
    }
    validerLongueurs(algo, pair.secretKey, pair.publicKey);
    return { algo, privateKey: pair.secretKey, publicKey: pair.publicKey, backend: 'noble' };
}

/**
 * ECDH avec une clé privée « au choix »: `CryptoKey` non-extractable (Subtle —
 * `deriveBits` avec la clé publique pair importée) ou octets bruts (chemin
 * existant, Subtle ou noble). La courbe de la `CryptoKey` doit correspondre à
 * `algo` — **refus du déchiffrement croisé** (échec fermé).
 */
export async function calculerSecretPartageAvecCle(
    algo: EncAlgo,
    privateKey: CryptoKey | Uint8Array,
    peerPublicKey: Uint8Array,
): Promise<Uint8Array> {
    if (!estCleCryptoKey(privateKey)) {
        return await calculerSecretPartage(algo, privateKey, peerPublicKey);
    }
    if (privateKey.type !== 'private') {
        throw new Error(`cryptoProvider: clé CryptoKey de type ${privateKey.type} au lieu de private`);
    }
    const algoCle = algoDepuisCleCryptoKey(privateKey);
    if (algoCle !== algo) {
        throw new Error(
            `cryptoProvider: clé CryptoKey ${algoCle ?? 'inconnue'} ≠ algo ${algo} — refus de déchiffrement croisé`,
        );
    }
    const attente = longueurSecretEcdh(algo);
    const nomSubtle = nomSubtleCurve(algo);
    const pubDer = estEncAlgoEC(algo)
        ? spkiEc(algo, pointSEC1Uncompressed(algo, peerPublicKey))
        : spkiBrut(algo, peerPublicKey);
    const pub = await importerCle('spki', pubDer, { name: 'ECDH', namedCurve: nomSubtle }, true, []);
    const bits = await deriverBits({ name: 'ECDH', namedCurve: nomSubtle, public: pub }, privateKey, 8 * attente);
    const secret = new Uint8Array(bits);
    if (secret.length !== attente) {
        throw new Error(`cryptoProvider: secret ECDH CryptoKey ${algo} de ${secret.length} octets au lieu de ${attente}`);
    }
    return secret;
}

/**
 * PEM PKCS#8 d'une clé privée **brute** (repli noble) — pour stockage/export
 * applicatif. Une `CryptoKey` non-extractable ne peut PAS être exportée:
 * erreur franche dans ce cas (l'appelant omet le PEM pour les clés Subtle).
 * @throws Error si la clé est une CryptoKey ou si la longueur est invalide.
 */
export function pemClePriveeBrute(algo: EncAlgo, privateKey: Uint8Array): string {
    if (estCleCryptoKey(privateKey)) {
        throw new Error('cryptoProvider: une clé CryptoKey (non-extractable) ne peut pas être exportée en PEM');
    }
    const privAtt = longueurClePrivee(algo);
    if (privateKey.length !== privAtt) {
        throw new Error(`cryptoProvider: clé privée ${algo} de ${privateKey.length} octets au lieu de ${privAtt}`);
    }
    const der = estEncAlgoEC(algo) ? pkcs8Ec(algo, privateKey) : pkcs8Brut(algo, privateKey);
    let b64 = '';
    for (let i = 0; i < der.length; i += 0x8000) {
        b64 += String.fromCharCode(...der.slice(i, i + 0x8000));
    }
    const body = btoa(b64).replace(/(.{64})/g, '$1\n');
    return `-----BEGIN PRIVATE KEY-----\n${body}-----END PRIVATE KEY-----\n`;
}