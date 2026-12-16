/**
 * Tests — clés de chiffrement « encryption only » (tâche cryptoupdate2026).
 *
 * Couvre:
 * - `selectionnerAlgoGeneration`: priorité P-384 > X448 > X25519, P-521 en
 *   explicite uniquement, échec fermé (allow vide / algo inconnu);
 * - `genererCleChiffrement`: CryptoKey **non-extractable** (Subtle) ou octets
 *   bruts (repli noble), repli Subtle→noble journalisé, PEM pour clés brutes;
 * - `calculerSecretPartageAvecCle`: parité CryptoKey ↔ brut, refus du
 *   déchiffrement croisé (algo ≠ courbe de la clé);
 * - `dechiffrerCleSecreteV2` avec clé CryptoKey (round-trip complet V2);
 * - `generateCsr`: clé fraîche par appel, extension X-Key générique par algo,
 *   champs legacy `x25519*` supprimés (clean break D-Q7).
 *
 * Environnement: Node 20 — Subtle couvre P-384/P-521, pas X25519/X448 (les
 * assertions de backend tiennent compte de cela; les formes « au choix » sont
 * vérifiées de façon robuste).
 */
import "reflect-metadata";
import { jest } from '@jest/globals';
import {
    selectionnerAlgoGeneration,
    genererCleChiffrement,
    calculerSecretPartageAvecCle,
    calculerSecretPartage,
    pemClePriveeBrute,
    algoDepuisCleCryptoKey,
    backendPour,
    fixerBackend,
    reinitialiserSondes,
    ORDRE_ALGOS_DEFAUT,
    ed25519PubliqueDepuisGraine,
    genererPairEphemere,
} from '../lib/cryptoProvider';
import { p384, p521 } from '@noble/curves/nist.js';
import { EncAlgo, estCleCryptoKey, encAlgoCode, longueurClePrivee, longueurClePublique } from '../lib/cryptoAlgos';
import { dechiffrerCleSecreteV2, chiffrerCleSecreteV2 } from '../lib/cleEntree';
import { generateCsr } from '../lib/certificates';
import { Pkcs10CertificateRequest } from '@peculiar/x509';
import { getRandom } from '../lib/random';
import { encodeHex } from '../lib/multiencoding';

afterEach(() => {
    reinitialiserSondes();
    jest.restoreAllMocks();
});

// ---------------------------------------------------------------------------
// Sélection d'algorithme (politique de priorité)
// ---------------------------------------------------------------------------

describe('selectionnerAlgoGeneration — politique P-384 > X448 > X25519', () => {
    test('ordre par défaut: P-384 en tête, P-521 jamais automatique', () => {
        expect([...ORDRE_ALGOS_DEFAUT]).toStrictEqual(['secp384r1', 'x448', 'x25519']);
        expect(ORDRE_ALGOS_DEFAUT).not.toContain('secp521r1');
    });

    test('sélection par défaut → P-384 (backend selon sonde)', async () => {
        const sel = await selectionnerAlgoGeneration();
        expect(sel.algo).toBe('secp384r1');
        expect(['subtle', 'noble']).toContain(sel.backend);
    });

    test('P-521 uniquement en explicite', async () => {
        const sel = await selectionnerAlgoGeneration({ allow: ['secp521r1'] });
        expect(sel.algo).toBe('secp521r1');
    });

    test('allow vide → échec fermé', async () => {
        await expect(selectionnerAlgoGeneration({ allow: [] }))
            .rejects.toThrow(/aucun algorithme autorisé/);
    });

    test('algo inconnu dans allow → échec fermé', async () => {
        await expect(selectionnerAlgoGeneration({ allow: ['toto' as EncAlgo] }))
            .rejects.toThrow(/algorithme inconnu "toto"/);
    });

    test('override de backend respecté par la sélection', async () => {
        fixerBackend('secp384r1', 'noble');
        const sel = await selectionnerAlgoGeneration();
        expect(sel).toStrictEqual({ algo: 'secp384r1', backend: 'noble' });
    });
});

// ---------------------------------------------------------------------------
// Génération de clés « encryption only »
// ---------------------------------------------------------------------------

describe('genererCleChiffrement — formes Subtle (non-extractable) et noble (brute)', () => {
    const ALGOS: EncAlgo[] = ['x25519', 'x448', 'secp384r1', 'secp521r1'];

    test.each(ALGOS)('%s — forme cohérente avec le backend effectif', async (algo) => {
        const backend = await backendPour(algo);
        const cle = await genererCleChiffrement(algo);
        expect(cle.algo).toBe(algo);
        expect(cle.backend).toBe(backend);
        expect(cle.publicKey.length).toBe(longueurClePublique(algo));

        if (cle.backend === 'subtle') {
            expect(estCleCryptoKey(cle.privateKey)).toBe(true);
            expect((cle.privateKey as CryptoKey).extractable).toBe(false);
            expect(algoDepuisCleCryptoKey(cle.privateKey as CryptoKey)).toBe(algo);
        } else {
            expect(estCleCryptoKey(cle.privateKey)).toBe(false);
            expect((cle.privateKey as Uint8Array).length).toBe(longueurClePrivee(algo));
        }
    });

    test('P-384 sur Node → clé Subtle non-extractable', async () => {
        const cle = await genererCleChiffrement('secp384r1');
        expect(cle.backend).toBe('subtle');
        expect(estCleCryptoKey(cle.privateKey)).toBe(true);
    });

    test('X448 → noble (Subtle indisponible), clé brute', async () => {
        const cle = await genererCleChiffrement('x448');
        expect(cle.backend).toBe('noble');
        expect((cle.privateKey as Uint8Array).length).toBe(56);
    });

    test('clé Subtle non-extractable: exportKey refusé', async () => {
        const cle = await genererCleChiffrement('secp384r1');
        if (!estCleCryptoKey(cle.privateKey)) return; // runtime sans Subtle P-384
        await expect(crypto.subtle.exportKey('pkcs8', cle.privateKey)).rejects.toThrow();
        await expect(crypto.subtle.exportKey('jwk', cle.privateKey)).rejects.toThrow();
    });

    test('repli Subtle→noble journalisé quand la génération Subtle échoue', async () => {
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
        // Force le backend Subtle sur X25519 (non supporté par Node) — la
        // génération échoue au runtime → repli noble avec avertissement.
        fixerBackend('x25519', 'subtle');
        const cle = await genererCleChiffrement('x25519');
        expect(cle.backend).toBe('noble');
        expect(estCleCryptoKey(cle.privateKey)).toBe(false);
        expect(warn).toHaveBeenCalledWith(
            expect.stringContaining('repli noble'),
        );
    });

    test('paires fraîches à chaque appel (D-Q3 — aucune réutilisation)', async () => {
        const a = await genererCleChiffrement('x448');
        const b = await genererCleChiffrement('x448');
        expect(encodeHex(a.publicKey)).not.toBe(encodeHex(b.publicKey));
    });
});

describe('pemClePriveeBrute — PEM des clés brutes (repli noble)', () => {
    test('refuse une CryptoKey (jamais exporter une clé non-extractable)', async () => {
        const cle = await genererCleChiffrement('secp384r1');
        if (!estCleCryptoKey(cle.privateKey)) return;
        expect(() => pemClePriveeBrute('secp384r1', cle.privateKey as unknown as Uint8Array))
            .toThrow(/ne peut pas être exportée en PEM/);
    });

    test('X25519 brut → PKCS#8 PEM chargeable (OpenSSL)', async () => {
        fixerBackend('x25519', 'noble');
        const cle = await genererCleChiffrement('x25519');
        const pem = pemClePriveeBrute('x25519', cle.privateKey as Uint8Array);
        expect(pem).toContain('-----BEGIN PRIVATE KEY-----');
        expect(pem).toContain('-----END PRIVATE KEY-----');
        // Validation structurelle via OpenSSL (Node crypto).
        const { createPrivateKey } = await import('crypto');
        const priv = createPrivateKey({ key: pem, format: 'pem' });
        expect(priv.asymmetricKeyType).toBe('x25519');
    });

    test('longueur invalide → erreur', async () => {
        expect(() => pemClePriveeBrute('x448', new Uint8Array(32)))
            .toThrow(/au lieu de 56/);
    });
});

// ---------------------------------------------------------------------------
// ECDH avec clé « au choix » (CryptoKey | brut)
// ---------------------------------------------------------------------------

function decB64Url(s: string): Uint8Array {
    return Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
}

/** Paire Subtle extractable → (scalaire brut, pub brute wire) — P-384/P-521. */
async function pairSubtleBrute(algo: 'secp384r1' | 'secp521r1') {
    const champ = algo === 'secp384r1' ? 48 : 66;
    const kp = await crypto.subtle.generateKey(
        { name: 'ECDH', namedCurve: algo === 'secp384r1' ? 'P-384' : 'P-521' }, true, ['deriveBits'],
    );
    const jwkPriv = await crypto.subtle.exportKey('jwk', kp.privateKey) as JsonWebKey;
    const jwkPub = await crypto.subtle.exportKey('jwk', kp.publicKey) as JsonWebKey;
    const pad = (b: Uint8Array) => {
        const out = new Uint8Array(champ);
        out.set(b, champ - b.length);
        return out;
    };
    const scalar = pad(decB64Url(jwkPriv.d!));
    const pub = new Uint8Array(2 * champ);
    pub.set(pad(decB64Url(jwkPub.x!)), 0);
    pub.set(pad(decB64Url(jwkPub.y!)), champ);
    // Même matériau, ré-importé non-extractable (JWK → CryptoKey).
    const nonExtractable = await crypto.subtle.importKey(
        'jwk', jwkPriv, { name: 'ECDH', namedCurve: algo === 'secp384r1' ? 'P-384' : 'P-521' },
        false, ['deriveBits'],
    );
    return { scalar, pub, nonExtractable };
}

describe('calculerSecretPartageAvecCle — parité CryptoKey ↔ brut', () => {
    test.each(['secp384r1', 'secp521r1'] as const)('%s: même secret via CryptoKey non-extractable et brut', async (algo) => {
        const { scalar, nonExtractable } = await pairSubtleBrute(algo);
        // Pair éphémère noble (formats bruts) — n'importe quelle clé publique
        // pair convient; le secret doit être identique selon la forme de la clé
        // privée du destinataire (même matériau scalaire).
        const noble = algo === 'secp384r1' ? p384 : p521;
        const kp = noble.keygen();
        const point = noble.Point.fromBytes(kp.publicKey).toBytes(false);
        const ephPub = new Uint8Array(point.slice(1));

        const viaCryptoKey = await calculerSecretPartageAvecCle(algo, nonExtractable, ephPub);
        const viaBrutDispatch = await calculerSecretPartageAvecCle(algo, scalar, ephPub);
        const viaBrutDirect = await calculerSecretPartage(algo, scalar, ephPub);
        expect(encodeHex(viaCryptoKey)).toBe(encodeHex(viaBrutDispatch));
        expect(encodeHex(viaBrutDispatch)).toBe(encodeHex(viaBrutDirect));
    });

    test('CryptoKey d\'un autre algo → refus du déchiffrement croisé', async () => {
        const cle = await genererCleChiffrement('secp384r1');
        if (!estCleCryptoKey(cle.privateKey)) return; // runtime sans Subtle P-384
        await expect(calculerSecretPartageAvecCle('x25519', cle.privateKey, new Uint8Array(32)))
            .rejects.toThrow(/refus de déchiffrement croisé/);
    });

    test('clé CryptoKey de type inattendu → erreur', async () => {
        const cle = await genererCleChiffrement('secp384r1');
        if (!estCleCryptoKey(cle.privateKey)) return;
        // Fausse clé: même prototype (instanceof OK) mais `type` ≠ private.
        const fausse = Object.create(cle.privateKey) as CryptoKey;
        Object.defineProperty(fausse, 'type', { value: 'public' });
        await expect(calculerSecretPartageAvecCle('secp384r1', fausse, new Uint8Array(96)))
            .rejects.toThrow(/au lieu de private/);
    });

    test('dispatch brut: Uint8Array → chemin existant (x448)', async () => {
        fixerBackend('x448', 'noble');
        const dest = await genererCleChiffrement('x448');
        const eph = await genererPairEphemere('x448');
        const secret = await calculerSecretPartageAvecCle('x448', dest.privateKey as Uint8Array, eph.publicKey);
        expect(secret.length).toBe(56);
    });
});

// ---------------------------------------------------------------------------
// Round-trip V2 avec clé CryptoKey
// ---------------------------------------------------------------------------

describe('dechiffrerCleSecreteV2 — entrée V2 avec clé non-extractable', () => {
    test('round-trip complet P-384 (CryptoKey non-extractable)', async () => {
        const dest = await genererCleChiffrement('secp384r1');
        expect(estCleCryptoKey(dest.privateKey)).toBe(true);
        const secret = getRandom(32);
        const seedEd = getRandom(32);
        const entree = await chiffrerCleSecreteV2(
            secret, { algo: 'secp384r1', publicKey: dest.publicKey }, seedEd, [],
        );
        expect(entree.encAlgo).toBe('secp384r1');
        const dechiffre = await dechiffrerCleSecreteV2(
            entree, dest.privateKey as CryptoKey, ed25519PubliqueDepuisGraine(seedEd),
        );
        expect(encodeHex(dechiffre)).toBe(encodeHex(secret));
    });

    test('round-trip brut P-521 (repli noble forcé)', async () => {
        fixerBackend('secp521r1', 'noble');
        const dest = await genererCleChiffrement('secp521r1');
        expect(estCleCryptoKey(dest.privateKey)).toBe(false);
        const secret = getRandom(32);
        const seedEd = getRandom(32);
        const entree = await chiffrerCleSecreteV2(
            secret, { algo: 'secp521r1', publicKey: dest.publicKey }, seedEd, ['dom'],
        );
        const dechiffre = await dechiffrerCleSecreteV2(
            entree, dest.privateKey as Uint8Array, ed25519PubliqueDepuisGraine(seedEd),
        );
        expect(encodeHex(dechiffre)).toBe(encodeHex(secret));
    });

    test('clé CryptoKey P-384 + entrée x448 → refus (échec fermé)', async () => {
        const dest = await genererCleChiffrement('secp384r1');
        if (!estCleCryptoKey(dest.privateKey)) return;
        const destX448 = await genererCleChiffrement('x448');
        const secret = getRandom(32);
        const seedEd = getRandom(32);
        const entree = await chiffrerCleSecreteV2(
            secret, { algo: 'x448', publicKey: destX448.publicKey }, seedEd, [],
        );
        // La clé stockée est P-384, l'entrée est x448: getCleChiffrement(algo)
        // côté messageStruct refuse; au niveau cleEntree la longueur ne matche
        // pas — les deux chemins doivent échouer franchement.
        await expect(dechiffrerCleSecreteV2(
            entree, dest.privateKey as CryptoKey, ed25519PubliqueDepuisGraine(seedEd),
        )).rejects.toThrow();
    });
});

// ---------------------------------------------------------------------------
// generateCsr — clé de chiffrement générique (clean break)
// ---------------------------------------------------------------------------

function extensionCsr(csrPem: string, oid: string): Uint8Array {
    const csr = new Pkcs10CertificateRequest(csrPem);
    const ext = csr.extensions.find((e) => e.type === oid);
    if (!ext) throw new Error('extension introuvable dans le CSR');
    return new Uint8Array(ext.value as ArrayBuffer);
}

describe('generateCsr — clé de chiffrement par politique + extension X-Key générique', () => {
    test('défaut: P-384 (Node), clé non-extractable, pas de PEM, champs legacy absents', async () => {
        const result = await generateCsr('algoUser', 'zUID1');
        const cle = result.cleChiffrement;
        expect(cle.algo).toBe('secp384r1');
        expect(cle.backend).toBe('subtle');
        expect(estCleCryptoKey(cle.privateKey)).toBe(true);
        expect((cle.privateKey as CryptoKey).extractable).toBe(false);
        expect(cle.privateKeyPem).toBeUndefined();
        expect(cle.publicKey.length).toBe(96);
        // Clean break D-Q7: plus de champs x25519*.
        expect((result as Record<string, unknown>).x25519PrivateKey).toBeUndefined();
        expect((result as Record<string, unknown>).x25519PrivateKeyPem).toBeUndefined();
        expect((result as Record<string, unknown>).x25519PublicKey).toBeUndefined();

        // Extension X-Key du CSR: [0x03][pub 96 o] — octet-pour-octet.
        const ext = extensionCsr(result.csr, '1.2.3.4.7');
        expect(ext.length).toBe(97);
        expect(ext[0]).toBe(encAlgoCode('secp384r1'));
        expect(encodeHex(ext.slice(1))).toBe(encodeHex(cle.publicKey));

        // Le CSR reste auto-signé et l'identité Ed25519 est intacte.
        const { verifyCsr } = await import('../lib/certificates');
        const verifie = await verifyCsr(result.csr);
        expect(verifie.commonName).toBe('algoUser');
        expect(verifie.userId).toBe('zUID1');
    });

    test('explicite x448: noble brut + PEM PKCS#8, extension [0x02][56 o]', async () => {
        const result = await generateCsr('algoUser', undefined, { cleChiffrement: 'x448' });
        const cle = result.cleChiffrement;
        expect(cle.algo).toBe('x448');
        expect(cle.backend).toBe('noble');
        expect(estCleCryptoKey(cle.privateKey)).toBe(false);
        expect(cle.privateKeyPem).toContain('-----BEGIN PRIVATE KEY-----');
        const ext = extensionCsr(result.csr, '1.2.3.4.7');
        expect(ext.length).toBe(57);
        expect(ext[0]).toBe(encAlgoCode('x448'));
        expect(encodeHex(ext.slice(1))).toBe(encodeHex(cle.publicKey));
    });

    test('explicite secp521r1: supporté mais jamais automatique', async () => {
        const auto = await selectionnerAlgoGeneration();
        expect(auto.algo).not.toBe('secp521r1');
        const result = await generateCsr('algoUser', undefined, { cleChiffrement: 'secp521r1' });
        expect(result.cleChiffrement.algo).toBe('secp521r1');
        const ext = extensionCsr(result.csr, '1.2.3.4.7');
        expect(ext.length).toBe(133);
        expect(ext[0]).toBe(encAlgoCode('secp521r1'));
        expect(encodeHex(ext.slice(1))).toBe(encodeHex(result.cleChiffrement.publicKey));
    });

    test('algo inconnu → échec fermé', async () => {
        await expect(generateCsr('algoUser', undefined, { cleChiffrement: 'rsa2048' as EncAlgo }))
            .rejects.toThrow(/algorithme de chiffrement inconnu/);
    });

    test('clés fraîches à chaque CSR (D-Q3)', async () => {
        const a = await generateCsr('algoUser');
        const b = await generateCsr('algoUser');
        expect(encodeHex(a.cleChiffrement.publicKey)).not.toBe(encodeHex(b.cleChiffrement.publicKey));
        expect(a.csr).not.toBe(b.csr);
    });
});