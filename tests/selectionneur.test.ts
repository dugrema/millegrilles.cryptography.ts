import { jest } from '@jest/globals';
import {
    CertificatAvecExtensions,
    MlkemIndisponibleError,
    OptionsSelection,
    PlanChiffrage,
    chiffrerCleSecreteV2DepuisPlan,
    chiffrerClesV2,
    chiffrerPourPlanAvecRepli,
    estPlanHybride,
    selectionnerPlan,
} from '../lib/selectionneur';
import { PqcKeyInfo, XKeyInfo } from '../lib/cryptoAlgos';
import { dechiffrerCleSecreteV2, estHybride } from '../lib/cleEntree';
import {
    ed25519PubliqueDepuisGraine,
    genererPairEphemere,
} from '../lib/cryptoProvider';
import { getRandom } from '../lib/random';

// ---------------------------------------------------------------------------
// Certificats fictifs (vue structurelle minimale du sélecteur)
// ---------------------------------------------------------------------------

const FP_A = 'aa'.repeat(32);
const FP_B = 'bb'.repeat(32);

function fakeCert(fingerprint: string, xKey?: XKeyInfo, pqcKey?: PqcKeyInfo): CertificatAvecExtensions {
    return {
        extensions: xKey || pqcKey ? { xKey, pqcKey } : undefined,
        getPublicKey: () => fingerprint,
    };
}

async function xKeyInfo(algo: XKeyInfo['algo']): Promise<XKeyInfo> {
    const pair = await genererPairEphemere(algo);
    return { algo, publicKey: pair.publicKey };
}

const MLKEM_768_PUB = (): Uint8Array => new Uint8Array(1184).fill(0x42);

describe('selectionneur — sélection du plan', () => {
    test('plan classique depuis l\'extension X-Key', async () => {
        const x = await xKeyInfo('x25519');
        const plan = selectionnerPlan(fakeCert(FP_A, x));
        expect(plan.fingerprint).toBe(FP_A);
        expect(plan.algoClassique).toBe('x25519');
        expect(plan.cleClassiquePub).toBe(x.publicKey);
        expect(plan.algoPqc).toBeUndefined();
        expect(estPlanHybride(plan)).toBe(false);
    });

    test('échec fermé (D-029): pas d\'extension X-Key → erreur', () => {
        expect(() => selectionnerPlan(fakeCert(FP_A))).toThrow(/X-Key/);
        expect(() => selectionnerPlan(fakeCert(FP_A), { hybride: true })).toThrow(/X-Key/);
    });

    test('populations des extensions si absentes', () => {
        const x = { algo: 'x25519' as const, publicKey: new Uint8Array(32).fill(1) };
        let populated = false;
        const cert: CertificatAvecExtensions = {
            extensions: undefined,
            populateExtensions() { populated = true; this.extensions = { xKey: x }; },
            getPublicKey: () => FP_A,
        };
        const plan = selectionnerPlan(cert);
        expect(populated).toBe(true);
        expect(plan.algoClassique).toBe('x25519');
    });

    test('automatique: X-PQC-Key présente → plan hybride', async () => {
        const x = await xKeyInfo('secp384r1');
        const pqc: PqcKeyInfo = { algo: 'mlkem-768', publicKey: MLKEM_768_PUB() };
        const plan = selectionnerPlan(fakeCert(FP_A, x, pqc));
        expect(estPlanHybride(plan)).toBe(true);
        expect(plan.algoPqc).toBe('mlkem-768');
        expect(plan.clePqcPub).toBe(pqc.publicKey);
    });

    test('hybride=false force le classique-seul (X-PQC-Key ignorée)', async () => {
        const x = await xKeyInfo('x448');
        const pqc: PqcKeyInfo = { algo: 'mlkem-1024', publicKey: new Uint8Array(1568).fill(7) };
        const plan = selectionnerPlan(fakeCert(FP_A, x, pqc), { hybride: false });
        expect(estPlanHybride(plan)).toBe(false);
    });

    test('hybride=true requis sans X-PQC-Key → erreur', async () => {
        const x = await xKeyInfo('x25519');
        expect(() => selectionnerPlan(fakeCert(FP_A, x), { hybride: true }))
            .toThrow(/X-PQC-Key/);
    });

    test('override classique remplace l\'extension; longueur invalide → erreur', async () => {
        const xCert = await xKeyInfo('x25519');
        const xOverride = await xKeyInfo('secp521r1');
        const plan = selectionnerPlan(fakeCert(FP_A, xCert), { cleClassique: xOverride });
        expect(plan.algoClassique).toBe('secp521r1');

        expect(() => selectionnerPlan(fakeCert(FP_A, xCert), { cleClassique: new Uint8Array(10) }))
            .toThrow(/impossible d'inférer/);
        expect(() => selectionnerPlan(fakeCert(FP_A), { cleClassique: { algo: 'x448', publicKey: new Uint8Array(32) } }))
            .toThrow(/au lieu de 56/);
    });

    test('override PQC: hybride avec la clé fournie; contradiction hybride=false → erreur', async () => {
        const x = await xKeyInfo('x25519');
        const pqc: PqcKeyInfo = { algo: 'mlkem-512', publicKey: new Uint8Array(800).fill(3) };
        const plan = selectionnerPlan(fakeCert(FP_A, x), { clePqc: pqc });
        expect(estPlanHybride(plan)).toBe(true);
        expect(plan.algoPqc).toBe('mlkem-512');

        expect(() => selectionnerPlan(fakeCert(FP_A, x), { hybride: false, clePqc: pqc }))
            .toThrow(/contradiction/);
        expect(() => selectionnerPlan(fakeCert(FP_A, x), { clePqc: { algo: 'mlkem-768', publicKey: new Uint8Array(10) } }))
            .toThrow(/au lieu de 1184/);
    });
});

describe('selectionneur — chiffrement selon plan', () => {
    const SENDER_SEED = new Uint8Array(32).fill(0x5a);

    test('plan classique: entrée V2 déchiffrable par le destinataire', async () => {
        for (const algo of ['x25519', 'x448', 'secp384r1', 'secp521r1'] as const) {
            const destinataire = await genererPairEphemere(algo);
            const plan: PlanChiffrage = {
                fingerprint: FP_A,
                algoClassique: algo,
                cleClassiquePub: destinataire.publicKey,
            };
            const cle = getRandom(32);
            const entree = await chiffrerCleSecreteV2DepuisPlan(cle, plan, SENDER_SEED, ['dom1']);
            expect(entree.encAlgo).toBe(algo);
            expect(estHybride(entree)).toBe(false);

            const dec = await dechiffrerCleSecreteV2(
                entree, destinataire.secretKey, ed25519PubliqueDepuisGraine(SENDER_SEED),
            );
            expect(dec).toEqual(cle);
        }
    });

    test('plan hybride: MlkemIndisponibleError explicite (pas de chiffrement silencieux)', async () => {
        const x = await xKeyInfo('x25519');
        const plan: PlanChiffrage = {
            fingerprint: FP_A,
            algoClassique: 'x25519',
            cleClassiquePub: x.publicKey,
            algoPqc: 'mlkem-768',
            clePqcPub: MLKEM_768_PUB(),
        };
        await expect(chiffrerCleSecreteV2DepuisPlan(getRandom(32), plan, SENDER_SEED, []))
            .rejects.toThrow(MlkemIndisponibleError);
    });

    test('repli classique-seul avec avertissement (precedent Python approuvé)', async () => {
        const destinataire = await genererPairEphemere('secp384r1');
        const plan: PlanChiffrage = {
            fingerprint: FP_A,
            algoClassique: 'secp384r1',
            cleClassiquePub: destinataire.publicKey,
            algoPqc: 'mlkem-768',
            clePqcPub: MLKEM_768_PUB(),
        };
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
        try {
            const cle = getRandom(32);
            const entree = await chiffrerPourPlanAvecRepli(cle, plan, SENDER_SEED, []);
            expect(estHybride(entree)).toBe(false); // classique-seul
            expect(entree.encAlgo).toBe('secp384r1');
            expect(warn).toHaveBeenCalledWith(expect.stringContaining('repli classique-seul'));

            const dec = await dechiffrerCleSecreteV2(
                entree, destinataire.secretKey, ed25519PubliqueDepuisGraine(SENDER_SEED),
            );
            expect(dec).toEqual(cle);
        } finally {
            warn.mockRestore();
        }
    });

    test('chiffrerClesV2: map fingerprint → entrée, échec fermé par destinataire', async () => {
        const destA = await genererPairEphemere('x25519');
        const destB = await genererPairEphemere('x448');
        const certA = fakeCert(FP_A, { algo: 'x25519', publicKey: destA.publicKey });
        const certB = fakeCert(FP_B, { algo: 'x448', publicKey: destB.publicKey });
        const certSansXKey = fakeCert('cc'.repeat(32));

        const cle = getRandom(32);
        const options: OptionsSelection = {};
        const resultat = await chiffrerClesV2(cle, [certA, certB], SENDER_SEED, ['d1'], options);
        expect(Object.keys(resultat).sort()).toEqual([FP_A, FP_B]);
        expect(resultat[FP_A].encAlgo).toBe('x25519');
        expect(resultat[FP_B].encAlgo).toBe('x448');

        // Un seul destinataire sans X-Key → erreur (l'émission entière échoue).
        await expect(chiffrerClesV2(cle, [certA, certSansXKey], SENDER_SEED, [], {}))
            .rejects.toThrow(/X-Key/);
    });

    test('chiffrerClesV2: repli hybride désactivé → MlkemIndisponibleError propagee', async () => {
        const destA = await genererPairEphemere('x25519');
        const certHybride = fakeCert(
            FP_A,
            { algo: 'x25519', publicKey: destA.publicKey },
            { algo: 'mlkem-768', publicKey: MLKEM_768_PUB() },
        );
        await expect(
            chiffrerClesV2(getRandom(32), [certHybride], SENDER_SEED, [], { repliHybride: false }),
        ).rejects.toThrow(MlkemIndisponibleError);
    });
});