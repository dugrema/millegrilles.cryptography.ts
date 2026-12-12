import "reflect-metadata";
import {
    EncAlgo,
    OID_X_KEY,
    OID_PQC_KEY,
    encAlgoCode,
    encAlgoDepuisCode,
    encAlgoDepuisNom,
    encAlgoDepuisLongueur,
    longueurClePublique,
    longueurClePrivee,
    longueurSecretEcdh,
    estEncAlgoEC,
    pqcAlgoCode,
    pqcAlgoDepuisCode,
    pqcAlgoDepuisNom,
    longueurClePubliquePqc,
    normaliserXKeyInput,
    pointSEC1Uncompressed,
    rawDepuisPointSEC1,
} from '../lib/cryptoAlgos';

const ALGOS: EncAlgo[] = ['x25519', 'x448', 'secp384r1', 'secp521r1'];

describe('cryptoAlgos — métadonnées', () => {
    test('OIDs canoniques', () => {
        expect(OID_X_KEY).toBe('1.2.3.4.7');
        expect(OID_PQC_KEY).toBe('1.2.3.4.8');
    });

    test('codes X-Key conformes à key_handling.md §3.1', () => {
        expect(encAlgoCode('x25519')).toBe(0x01);
        expect(encAlgoCode('x448')).toBe(0x02);
        expect(encAlgoCode('secp384r1')).toBe(0x03);
        expect(encAlgoCode('secp521r1')).toBe(0x04);
    });

    test('roundtrip code <-> nom', () => {
        for (const algo of ALGOS) {
            expect(encAlgoDepuisCode(encAlgoCode(algo))).toBe(algo);
            expect(encAlgoDepuisNom(algo)).toBe(algo);
        }
        expect(encAlgoDepuisCode(0x00)).toBeUndefined();
        expect(encAlgoDepuisCode(0x05)).toBeUndefined();
        expect(encAlgoDepuisNom('p256')).toBeUndefined();
        expect(encAlgoDepuisNom('')).toBeUndefined();
    });

    test('longueurs de clés (publique/privée/ECDH)', () => {
        expect(ALGOS.map(longueurClePublique)).toEqual([32, 56, 96, 132]);
        expect(ALGOS.map(longueurClePrivee)).toEqual([32, 56, 48, 66]);
        expect(ALGOS.map(longueurSecretEcdh)).toEqual([32, 56, 48, 66]);
    });

    test('estEncAlgoEC', () => {
        expect(estEncAlgoEC('secp384r1')).toBe(true);
        expect(estEncAlgoEC('secp521r1')).toBe(true);
        expect(estEncAlgoEC('x25519')).toBe(false);
        expect(estEncAlgoEC('x448')).toBe(false);
    });

    test('codes PQC conformes à key_handling.md §3.1', () => {
        expect(pqcAlgoCode('mlkem-512')).toBe(0x01);
        expect(pqcAlgoCode('mlkem-768')).toBe(0x02);
        expect(pqcAlgoCode('mlkem-1024')).toBe(0x03);
        expect(pqcAlgoDepuisCode(0x01)).toBe('mlkem-512');
        expect(pqcAlgoDepuisCode(0x02)).toBe('mlkem-768');
        expect(pqcAlgoDepuisCode(0x03)).toBe('mlkem-1024');
        expect(pqcAlgoDepuisCode(0x04)).toBeUndefined();
        expect(pqcAlgoDepuisNom('mlkem-768')).toBe('mlkem-768');
        expect(pqcAlgoDepuisNom('mlkem-2048')).toBeUndefined();
        expect((['mlkem-512', 'mlkem-768', 'mlkem-1024'] as const).map(longueurClePubliquePqc)).toEqual([800, 1184, 1568]);
    });

    test('inférence d\'algo par longueur de clé publique', () => {
        expect(encAlgoDepuisLongueur(new Uint8Array(32))).toBe('x25519');
        expect(encAlgoDepuisLongueur(new Uint8Array(56))).toBe('x448');
        expect(encAlgoDepuisLongueur(new Uint8Array(96))).toBe('secp384r1');
        expect(encAlgoDepuisLongueur(new Uint8Array(132))).toBe('secp521r1');
        expect(encAlgoDepuisLongueur(new Uint8Array(33))).toBeUndefined();
        expect(encAlgoDepuisLongueur(new Uint8Array(64))).toBeUndefined();
    });
});

describe('cryptoAlgos — normaliserXKeyInput', () => {
    test('accepte un objet explicite avec la bonne longueur', () => {
        const pub = new Uint8Array(56).fill(0x11);
        const out = normaliserXKeyInput({ algo: 'x448', publicKey: pub });
        expect(out.algo).toBe('x448');
        expect(out.publicKey).toBe(pub);
    });

    test('rejette un objet explicite avec une mauvaise longueur', () => {
        expect(() => normaliserXKeyInput({ algo: 'x448', publicKey: new Uint8Array(32) }))
            .toThrow(/au lieu de 56/);
    });

    test('infère l\'algo d\'une clé brute', () => {
        expect(normaliserXKeyInput(new Uint8Array(32)).algo).toBe('x25519');
        expect(normaliserXKeyInput(new Uint8Array(96)).algo).toBe('secp384r1');
        expect(normaliserXKeyInput(new Uint8Array(132)).algo).toBe('secp521r1');
    });

    test('rejette une clé brute de longueur inconnue', () => {
        expect(() => normaliserXKeyInput(new Uint8Array(33))).toThrow(/impossible d'inférer/);
    });
});

describe('cryptoAlgos — codecs de points EC', () => {
    test('pointSEC1Uncompressed ajoute le préfixe 0x04 (EC uniquement)', () => {
        const raw = new Uint8Array(96).fill(0xab);
        const point = pointSEC1Uncompressed('secp384r1', raw);
        expect(point.length).toBe(97);
        expect(point[0]).toBe(0x04);
        expect(point.slice(1)).toEqual(raw);

        // Non-EC: identité.
        const raw32 = new Uint8Array(32).fill(0x01);
        expect(pointSEC1Uncompressed('x25519', raw32)).toBe(raw32);
    });

    test('pointSEC1Uncompressed valide la longueur', () => {
        expect(() => pointSEC1Uncompressed('secp384r1', new Uint8Array(95))).toThrow(/au lieu de 96/);
        expect(() => pointSEC1Uncompressed('secp521r1', new Uint8Array(131))).toThrow(/au lieu de 132/);
    });

    test('rawDepuisPointSEC1 retire le préfixe 0x04', () => {
        const point = new Uint8Array(133);
        point[0] = 0x04;
        point.fill(0xcd, 1);
        const raw = rawDepuisPointSEC1('secp521r1', point);
        expect(raw.length).toBe(132);
        expect(raw.every((b) => b === 0xcd)).toBe(true);
    });

    test('rawDepuisPointSEC1 rejette préfixe manquant ou format compressé', () => {
        const sansPrefixe = new Uint8Array(132);
        expect(() => rawDepuisPointSEC1('secp521r1', sansPrefixe)).toThrow(/uncompressed attendu/);

        const compresse = new Uint8Array(67);
        compresse[0] = 0x02;
        expect(() => rawDepuisPointSEC1('secp384r1', compresse)).toThrow(/uncompressed attendu/);

        const mauvaisPrefixe = new Uint8Array(97);
        mauvaisPrefixe[0] = 0x03;
        expect(() => rawDepuisPointSEC1('secp384r1', mauvaisPrefixe)).toThrow(/non uncompressed/);
    });

    test('roundtrip point <-> raw', () => {
        for (const algo of ['secp384r1', 'secp521r1'] as const) {
            const raw = new Uint8Array(longueurClePublique(algo));
            raw.forEach((_, i) => { raw[i] = (i * 7) & 0xff; });
            expect(rawDepuisPointSEC1(algo, pointSEC1Uncompressed(algo, raw))).toEqual(raw);
        }
    });
});