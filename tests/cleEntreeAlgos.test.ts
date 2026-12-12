import { jest } from '@jest/globals';
import {
    CLE_ENTREE_VERSION,
    chiffrerCleSecreteV2,
    dechiffrerCleSecreteV2,
    estHybride,
    CleEntreeV2,
} from '../lib/cleEntree';
import { EncAlgo, longueurClePublique } from '../lib/cryptoAlgos';
import { fixerBackend, reinitialiserSondes } from '../lib/cryptoProvider';
import { x448 } from '@noble/curves/ed448.js';
import { p384, p521 } from '@noble/curves/nist.js';
import _sodium from 'libsodium-wrappers';

// Référentiel de destinataires par algo — clés en formats bruts wire.
type PaireDestinataire = { algo: EncAlgo; pub: Uint8Array; priv: Uint8Array };

async function paireDestinataire(algo: EncAlgo): Promise<PaireDestinataire> {
    await _sodium.ready;
    switch (algo) {
        case 'x25519': {
            const kp = _sodium.crypto_kx_keypair();
            return { algo, pub: new Uint8Array(kp.publicKey), priv: new Uint8Array(kp.privateKey) };
        }
        case 'x448': {
            const kp = x448.keygen();
            return { algo, pub: new Uint8Array(kp.publicKey), priv: new Uint8Array(kp.secretKey) };
        }
        case 'secp384r1': {
            const kp = p384.keygen();
            const point = p384.Point.fromBytes(kp.publicKey).toBytes(false); // 0x04‖X‖Y
            return { algo, pub: point.slice(1), priv: new Uint8Array(kp.secretKey) };
        }
        case 'secp521r1': {
            const kp = p521.keygen();
            const point = p521.Point.fromBytes(kp.publicKey).toBytes(false);
            return { algo, pub: point.slice(1), priv: new Uint8Array(kp.secretKey) };
        }
    }
}

async function ed25519Keypair() {
    await _sodium.ready;
    const kp = _sodium.crypto_sign_seed_keypair(_sodium.randombytes_buf(32));
    return { pub: new Uint8Array(kp.publicKey), seed: new Uint8Array(kp.privateKey.slice(0, 32)) };
}

const DOMAINES = ['domaine1', 'domaine2'];

describe('cleEntree — round-trips par algorithme (X448/P-384/P-521)', () => {
    beforeEach(() => reinitialiserSondes());

    test.each(['x25519', 'x448', 'secp384r1', 'secp521r1'] as EncAlgo[])(
        '%s: chiffrement → déchiffrement round-trip (clé objet explicite)',
        async (algo) => {
            const sender = await ed25519Keypair();
            const destinataire = await paireDestinataire(algo);
            const cle = new Uint8Array(32).fill(0x3c);

            const entry = await chiffrerCleSecreteV2(cle, { algo, publicKey: destinataire.pub }, sender.seed, DOMAINES);
            expect(entry.version).toBe(CLE_ENTREE_VERSION);
            expect(entry.encAlgo).toBe(algo);
            expect(entry.pqcEncPub).toBeUndefined();
            expect(estHybride(entry)).toBe(false);

            const dec = await dechiffrerCleSecreteV2(entry, destinataire.priv, sender.pub);
            expect(dec).toEqual(cle);
        },
    );

    test.each(['x25519', 'x448', 'secp384r1', 'secp521r1'] as EncAlgo[])(
        '%s: clé brute seule — algo inféré de la longueur',
        async (algo) => {
            const sender = await ed25519Keypair();
            const destinataire = await paireDestinataire(algo);
            const cle = new Uint8Array(32).fill(0x77);

            const entry = await chiffrerCleSecreteV2(cle, destinataire.pub, sender.seed, DOMAINES);
            expect(entry.encAlgo).toBe(algo);
            // La clé publique éphémère a la longueur du format wire de l'algo.
            expect(entry.encPub).toBeDefined();

            const dec = await dechiffrerCleSecreteV2(entry, destinataire.priv, sender.pub);
            expect(dec).toEqual(cle);
        },
    );

    test('x448 round-trip avec backend noble forcé (runtime sans Subtle X448)', async () => {
        fixerBackend('x448', 'noble');
        try {
            const sender = await ed25519Keypair();
            const destinataire = await paireDestinataire('x448');
            const cle = new Uint8Array(32).fill(0x11);
            const entry = await chiffrerCleSecreteV2(cle, destinataire.pub, sender.seed, DOMAINES);
            const dec = await dechiffrerCleSecreteV2(entry, destinataire.priv, sender.pub);
            expect(dec).toEqual(cle);
        } finally {
            reinitialiserSondes();
        }
    });

    test('entrée produite par l\'un / déchiffrée par l\'autre backend (parité)', async () => {
        const sender = await ed25519Keypair();
        const destinataire = await paireDestinataire('secp384r1');
        const cle = new Uint8Array(32).fill(0x5a);

        fixerBackend('secp384r1', 'noble');
        const entry = await chiffrerCleSecreteV2(cle, destinataire.pub, sender.seed, DOMAINES);
        fixerBackend('secp384r1', 'subtle');
        try {
            const dec = await dechiffrerCleSecreteV2(entry, destinataire.priv, sender.pub);
            expect(dec).toEqual(cle);
        } finally {
            reinitialiserSondes();
        }
    });
});

describe('cleEntree — échec fermé (rejects)', () => {
    beforeEach(() => reinitialiserSondes());

    test('entrée hybride (ML-KEM) → rejet franc avec log', async () => {
        const sender = await ed25519Keypair();
        const destinataire = await paireDestinataire('x25519');
        const cle = new Uint8Array(32).fill(0x01);
        const entry = await chiffrerCleSecreteV2(cle, destinataire.pub, sender.seed, DOMAINES);

        // Simule une entrée hybride telle que produite par KeyMaster.
        const hybride: CleEntreeV2 = {
            ...entry,
            pqcEncPub: 'QUJDREVG',
            pqcEncAlgo: 'mlkem-768',
        };
        expect(estHybride(hybride)).toBe(true);

        const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
        try {
            await expect(dechiffrerCleSecreteV2(hybride, destinataire.priv, sender.pub))
                .rejects.toThrow(/hybride/);
            expect(warn).toHaveBeenCalled(); // jamais de rejet silencieux
        } finally {
            warn.mockRestore();
        }
    });

    test('encAlgo inconnu dans l\'entrée → rejet', async () => {
        const sender = await ed25519Keypair();
        const destinataire = await paireDestinataire('x25519');
        const entry = await chiffrerCleSecreteV2(new Uint8Array(32).fill(0x02), destinataire.pub, sender.seed, DOMAINES);
        entry.encAlgo = 'p256';
        await expect(dechiffrerCleSecreteV2(entry, destinataire.priv, sender.pub))
            .rejects.toThrow(/algorithme ephemere inconnu/);
    });

    test('clé privée de mauvaise longueur pour l\'algo → rejet', async () => {
        const sender = await ed25519Keypair();
        const destinataire = await paireDestinataire('secp521r1');
        const entry = await chiffrerCleSecreteV2(new Uint8Array(32).fill(0x03), destinataire.pub, sender.seed, DOMAINES);
        await expect(dechiffrerCleSecreteV2(entry, new Uint8Array(32), sender.pub))
            .rejects.toThrow(/au lieu de 66/);
    });

    test('clé de destinataire de longueur inconnue → rejet à l\'encryption', async () => {
        const sender = await ed25519Keypair();
        await expect(chiffrerCleSecreteV2(new Uint8Array(32).fill(0x04), new Uint8Array(33), sender.seed, DOMAINES))
            .rejects.toThrow(/impossible d'inférer/);
    });

    test('objet X-Key avec algo/longueur incohérents → rejet à l\'encryption', async () => {
        const sender = await ed25519Keypair();
        await expect(
            chiffrerCleSecreteV2(new Uint8Array(32).fill(0x05), { algo: 'x448', publicKey: new Uint8Array(96) }, sender.seed, DOMAINES),
        ).rejects.toThrow(/au lieu de 56/);
    });

    test('version d\'entrée inattendue → rejet', async () => {
        const sender = await ed25519Keypair();
        const destinataire = await paireDestinataire('x25519');
        const entry = await chiffrerCleSecreteV2(new Uint8Array(32).fill(0x06), destinataire.pub, sender.seed, DOMAINES);
        entry.version = 99;
        await expect(dechiffrerCleSecreteV2(entry, destinataire.priv, sender.pub))
            .rejects.toThrow(/version/);
    });

    test('clé publique du format EC avec préfixe 0x04 (mauvais format wire) → rejet', async () => {
        const sender = await ed25519Keypair();
        const destinataire = await paireDestinataire('secp384r1');
        const pubAvecPrefixe = new Uint8Array(1 + destinataire.pub.length);
        pubAvecPrefixe[0] = 0x04;
        pubAvecPrefixe.set(destinataire.pub, 1);
        // 97 octets ≠ 96 → longueur inconnue, échec fermé.
        await expect(chiffrerCleSecreteV2(new Uint8Array(32).fill(0x07), pubAvecPrefixe, sender.seed, DOMAINES))
            .rejects.toThrow(/impossible d'inférer/);
    });
});

describe('cleEntree — cohérence des longueurs', () => {
    test('encPub de l\'entrée = longueur wire de l\'algo', async () => {
        const sender = await ed25519Keypair();
        for (const algo of ['x25519', 'x448', 'secp384r1', 'secp521r1'] as EncAlgo[]) {
            const destinataire = await paireDestinataire(algo);
            const entry = await chiffrerCleSecreteV2(new Uint8Array(32), destinataire.pub, sender.seed, DOMAINES);
            // base64url sans padding: ceil(4n/3) caractères pour n octets.
            const attendue = Math.ceil((longueurClePublique(algo) * 4) / 3);
            expect(entry.encPub.length).toBe(attendue);
        }
    });
});