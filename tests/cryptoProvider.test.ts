import {
    backendPour,
    calculerSecretPartage,
    ed25519PubliqueDepuisGraine,
    ed25519Signer,
    ed25519Verifier,
    fixerBackend,
    genererPairEphemere,
    reinitialiserSondes,
} from '../lib/cryptoProvider';
import { EncAlgo } from '../lib/cryptoAlgos';

// Chaque capacité est sondée indépendamment; on réinitialise le cache entre
// les tests pour que les overrides s'appliquent proprement.
const ALGOS: EncAlgo[] = ['x25519', 'x448', 'secp384r1', 'secp521r1'];

function graine(algo: EncAlgo | 'ed25519'): Uint8Array {
    // Valeur déterministe ≠ 0 (scalaire EC valide pour toute taille).
    const tailles: Record<string, number> = {
        ed25519: 32, x25519: 32, x448: 56, secp384r1: 48, secp521r1: 66,
    };
    return Uint8Array.from({ length: tailles[algo] }, (_, i) => (i === 0 ? 0x01 : (i * 3) & 0xff));
}

describe('cryptoProvider — sondes de capacités', () => {
    beforeEach(() => reinitialiserSondes());

    test('backend par défaut détecté pour toutes les capacités', async () => {
        const caps = ['ed25519', ...ALGOS] as const;
        for (const cap of caps) {
            const backend = await backendPour(cap);
            expect(['subtle', 'noble']).toContain(backend);
        }
    });

    test('fixerBackend court-circuite la sonde', async () => {
        fixerBackend('x25519', 'noble');
        expect(await backendPour('x25519')).toBe('noble');
        fixerBackend('x25519', 'subtle');
        expect(await backendPour('x25519')).toBe('subtle');
        fixerBackend('x25519', 'auto');
        // Retour à la sonde: ne lève pas.
        await expect(backendPour('x25519')).resolves.toMatch(/subtle|noble/);
    });
});

describe('cryptoProvider — roundtrips par algorithme', () => {
    beforeEach(() => reinitialiserSondes());

    for (const algo of ALGOS) {
        test(`${algo}: génération de paire éphémère (formats wire valides)`, async () => {
            const pair = await genererPairEphemere(algo);
            const longueursPriv: Record<EncAlgo, number> = { x25519: 32, x448: 56, secp384r1: 48, secp521r1: 66 };
            const longueursPub: Record<EncAlgo, number> = { x25519: 32, x448: 56, secp384r1: 96, secp521r1: 132 };
            expect(pair.secretKey.length).toBe(longueursPriv[algo]);
            expect(pair.publicKey.length).toBe(longueursPub[algo]);
        });

        test(`${algo}: ECDH symétrique (A→B == B→A)`, async () => {
            const a = await genererPairEphemere(algo);
            const b = await genererPairEphemere(algo);
            const secretAB = await calculerSecretPartage(algo, a.secretKey, b.publicKey);
            const secretBA = await calculerSecretPartage(algo, b.secretKey, a.publicKey);
            expect(secretAB.length).toBe(secretBA.length);
            expect(Buffer.from(secretAB)).toEqual(Buffer.from(secretBA));
        });

        test(`${algo}: ECDH identique sur les deux backends (subtle vs noble)`, async () => {
            const a = await genererPairEphemere(algo);
            const b = await genererPairEphemere(algo);

            fixerBackend(algo, 'noble');
            const secretNoble = await calculerSecretPartage(algo, a.secretKey, b.publicKey);

            fixerBackend(algo, 'subtle');
            let secretSubtle: Uint8Array | undefined;
            try {
                secretSubtle = await calculerSecretPartage(algo, a.secretKey, b.publicKey);
            } catch {
                // Subtle peut être indisponible (runtime sans X448, etc.) — le
                // repli noble a déjà été vérifié par le test précédent.
            }
            if (secretSubtle) {
                expect(Buffer.from(secretSubtle)).toEqual(Buffer.from(secretNoble));
            }
            reinitialiserSondes();
        });

        test(`${algo}: rejette des clés de mauvaise longueur`, async () => {
            await expect(calculerSecretPartage(algo, new Uint8Array(5), new Uint8Array(5)))
                .rejects.toThrow(/octets au lieu de/);
        });
    }
});

describe('cryptoProvider — Ed25519', () => {
    beforeEach(() => reinitialiserSondes());

    test('sign/verify roundtrip (backend par défaut)', async () => {
        const seed = graine('ed25519');
        const pub = ed25519PubliqueDepuisGraine(seed);
        expect(pub.length).toBe(32);
        const msg = new TextEncoder().encode('millegrilles provider test');
        const sig = await ed25519Signer(seed, msg);
        expect(sig.length).toBe(64);
        expect(await ed25519Verifier(pub, msg, sig)).toBe(true);
    });

    test('signatures identiques sur les deux backends', async () => {
        const seed = graine('ed25519');
        const pub = ed25519PubliqueDepuisGraine(seed);
        const msg = new TextEncoder().encode('parity check');

        fixerBackend('ed25519', 'noble');
        const sigNoble = await ed25519Signer(seed, msg);

        fixerBackend('ed25519', 'subtle');
        let sigSubtle: Uint8Array | undefined;
        try {
            sigSubtle = await ed25519Signer(seed, msg);
        } catch {
            // Subtle indisponible — acceptable (repli noble déjà couvert).
        }
        if (sigSubtle) {
            expect(Buffer.from(sigSubtle)).toEqual(Buffer.from(sigNoble));
            expect(await ed25519Verifier(pub, msg, sigSubtle)).toBe(true);
        }
        reinitialiserSondes();
    });

    test('verify refuse une signature falsifiée', async () => {
        const seed = graine('ed25519');
        const pub = ed25519PubliqueDepuisGraine(seed);
        const msg = new TextEncoder().encode('message original');
        const sig = await ed25519Signer(seed, msg);
        sig[0] ^= 0xff;
        expect(await ed25519Verifier(pub, msg, sig)).toBe(false);
    });

    test('verify refuse un mauvais message', async () => {
        const seed = graine('ed25519');
        const pub = ed25519PubliqueDepuisGraine(seed);
        const sig = await ed25519Signer(seed, new TextEncoder().encode('message A'));
        expect(await ed25519Verifier(pub, new TextEncoder().encode('message B'), sig)).toBe(false);
    });

    test('rejette une graine/publique de mauvaise taille', async () => {
        await expect(ed25519Signer(new Uint8Array(31), new Uint8Array(8))).rejects.toThrow(/32 octets/);
        await expect(ed25519Verifier(new Uint8Array(31), new Uint8Array(8), new Uint8Array(64))).rejects.toThrow(/32 octets/);
        expect(await ed25519Verifier(ed25519PubliqueDepuisGraine(graine('ed25519')), new Uint8Array(8), new Uint8Array(10))).toBe(false);
    });
});