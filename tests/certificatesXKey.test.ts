import "reflect-metadata";
import { execSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { wrapperFromPems } from '../lib/certificates';
import { encodeHex } from '../lib/multiencoding';
import {
    EncAlgo,
    PqcEncAlgo,
    longueurClePublique,
    longueurClePubliquePqc,
} from '../lib/cryptoAlgos';
import { x25519 } from '@noble/curves/ed25519.js';
import { x448 } from '@noble/curves/ed448.js';
import { p384, p521 } from '@noble/curves/nist.js';

// ---------------------------------------------------------------------------
// Génération de certificats de test avec extensions X-Key / X-PQC-Key.
// Les certificats sont signés via openssl (syntaxe extfile `DER:<hex>` pour
// les OID arbitraires — vérifié localement).
// ---------------------------------------------------------------------------

function sh(cmd: string): void {
    execSync(cmd, { stdio: 'pipe' });
}

/** Clé publique brute (format wire) déterministe par algo, via noble. */
function pubKeyWire(algo: EncAlgo): Uint8Array {
    switch (algo) {
        case 'x25519':
            return x25519.getPublicKey(new Uint8Array(32).fill(0xa1));
        case 'x448':
            return x448.getPublicKey(new Uint8Array(56).fill(0xa2));
        case 'secp384r1': {
            // noble renvoie le point compressé — décompresser puis retirer 0x04.
            // Scalaire valide déterministe (< ordre de la courbe).
            const compressed = p384.getPublicKey(new Uint8Array(48).fill(0x01));
            const point = p384.Point.fromBytes(compressed).toBytes(false);
            return point.slice(1); // X‖Y
        }
        case 'secp521r1': {
            const compressed = p521.getPublicKey(new Uint8Array(66).fill(0x01));
            const point = p521.Point.fromBytes(compressed).toBytes(false);
            return point.slice(1); // X‖Y
        }
    }
}

/** Clé PQC factice (analyse seule: seules la longueur et le code comptent). */
function pubKeyPqcFactice(algo: PqcEncAlgo): Uint8Array {
    return new Uint8Array(longueurClePubliquePqc(algo)).fill(0x5c);
}

const CODE_X: Record<EncAlgo, string> = { x25519: '01', x448: '02', secp384r1: '03', secp521r1: '04' };
const CODE_PQC: Record<PqcEncAlgo, string> = { 'mlkem-512': '01', 'mlkem-768': '02', 'mlkem-1024': '03' };

function mintCertWithExtensions(extLines: string[]): { caPem: string; leafPem: string } {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-xkey-'));
    try {
        const caKey = path.join(tmpDir, 'ca.key');
        const caPem = path.join(tmpDir, 'ca.pem');
        const leafKey = path.join(tmpDir, 'leaf.key');
        const leafCsr = path.join(tmpDir, 'leaf.csr');
        const leafPem = path.join(tmpDir, 'leaf.pem');
        const extFile = path.join(tmpDir, 'leaf.ext');

        sh(`openssl genpkey -algorithm ED25519 -out "${caKey}"`);
        sh(
            `openssl req -new -x509 -key "${caKey}" -out "${caPem}" -days 30 ` +
            `-subj "/CN=test-ca" -addext "basicConstraints=critical,CA:TRUE"`,
        );
        sh(`openssl genpkey -algorithm ED25519 -out "${leafKey}"`);
        sh(`openssl req -new -key "${leafKey}" -out "${leafCsr}" -subj "/CN=test-leaf"`);
        fs.writeFileSync(extFile, ['basicConstraints=CA:FALSE', ...extLines].join('\n'));
        sh(
            `openssl x509 -req -in "${leafCsr}" -CA "${caPem}" -CAkey "${caKey}" -CAcreateserial ` +
            `-out "${leafPem}" -days 30 -extfile "${extFile}"`,
        );
        return { caPem: fs.readFileSync(caPem, 'utf8'), leafPem: fs.readFileSync(leafPem, 'utf8') };
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

function extXKey(algo: EncAlgo): string {
    return `1.2.3.4.7=DER:${CODE_X[algo]}${encodeHex(pubKeyWire(algo))}`;
}

function extPqcKey(algo: PqcEncAlgo): string {
    return `1.2.3.4.8=DER:${CODE_PQC[algo]}${encodeHex(pubKeyPqcFactice(algo))}`;
}

describe('certificates — extension X-Key générique (OID 1.2.3.4.7)', () => {
    test.each(['x25519', 'x448', 'secp384r1', 'secp521r1'] as EncAlgo[])(
        'parse %s: algo + clé publique brute',
        (algo) => {
            const { leafPem } = mintCertWithExtensions([extXKey(algo)]);
            const wrapper = wrapperFromPems([leafPem]);
            wrapper.populateExtensions();

            const xKey = wrapper.getXKey();
            expect(xKey).toBeDefined();
            expect(xKey!.algo).toBe(algo);
            expect(xKey!.publicKey.length).toBe(longueurClePublique(algo));
            expect(encodeHex(xKey!.publicKey)).toBe(encodeHex(pubKeyWire(algo)));

            // Pas de clé PQC dans ce certificat.
            expect(wrapper.getPqcKey()).toBeUndefined();
        },
    );

    test('alias compat: getX25519EncryptionKey() ne renvoie que les clés x25519', () => {
        const { leafPem } = mintCertWithExtensions([extXKey('x25519'), extPqcKey('mlkem-768')]);
        const wrapper = wrapperFromPems([leafPem]);
        wrapper.populateExtensions();
        expect(wrapper.getX25519EncryptionKey()).toBeDefined();
        expect(wrapper.getX25519EncryptionKey()!.length).toBe(32);
    });

    test('alias compat: undefined quand l\'algo n\'est pas x25519', () => {
        const { leafPem } = mintCertWithExtensions([extXKey('secp384r1')]);
        const wrapper = wrapperFromPems([leafPem]);
        wrapper.populateExtensions();
        expect(wrapper.getXKey()!.algo).toBe('secp384r1');
        expect(wrapper.getX25519EncryptionKey()).toBeUndefined();
    });

    test('échec fermé: code d\'algo inconnu → xKey undefined', () => {
        // Code 0x09 inconnu + 32 octets arbitraires.
        const fake = `1.2.3.4.7=DER:09${'ab'.repeat(32)}`;
        const { leafPem } = mintCertWithExtensions([fake]);
        const wrapper = wrapperFromPems([leafPem]);
        wrapper.populateExtensions();
        expect(wrapper.getXKey()).toBeUndefined();
        expect(wrapper.getX25519EncryptionKey()).toBeUndefined();
    });

    test('échec fermé: longueur de clé inattendue → xKey undefined', () => {
        // Code 0x01 (x25519) mais 31 octets.
        const fake = `1.2.3.4.7=DER:01${'ab'.repeat(31)}`;
        const { leafPem } = mintCertWithExtensions([fake]);
        const wrapper = wrapperFromPems([leafPem]);
        wrapper.populateExtensions();
        expect(wrapper.getXKey()).toBeUndefined();
    });

    test('certificat sans extension: xKey undefined (legacy)', () => {
        const { leafPem } = mintCertWithExtensions(['basicConstraints=CA:FALSE']);
        const wrapper = wrapperFromPems([leafPem]);
        wrapper.populateExtensions();
        expect(wrapper.getXKey()).toBeUndefined();
        expect(wrapper.getPqcKey()).toBeUndefined();
    });
});

describe('certificates — extension X-PQC-Key (OID 1.2.3.4.8, analyse seule)', () => {
    test.each(['mlkem-512', 'mlkem-768', 'mlkem-1024'] as PqcEncAlgo[])(
        'parse %s: algo + clé publique brute',
        (algo) => {
            const { leafPem } = mintCertWithExtensions([extPqcKey(algo)]);
            const wrapper = wrapperFromPems([leafPem]);
            wrapper.populateExtensions();

            const pqcKey = wrapper.getPqcKey();
            expect(pqcKey).toBeDefined();
            expect(pqcKey!.algo).toBe(algo);
            expect(pqcKey!.publicKey.length).toBe(longueurClePubliquePqc(algo));
        },
    );

    test('échec fermé: code ou longueur inattendus → pqcKey undefined', () => {
        const codeInvalide = `1.2.3.4.8=DER:09${'cd'.repeat(longueurClePubliquePqc('mlkem-512'))}`;
        const longueurInvalide = `1.2.3.4.8=DER:02${'cd'.repeat(10)}`;
        const { leafPem } = mintCertWithExtensions([codeInvalide, longueurInvalide]);
        const wrapper = wrapperFromPems([leafPem]);
        wrapper.populateExtensions();
        expect(wrapper.getPqcKey()).toBeUndefined();
    });

    test('X-Key + X-PQC-Key coexistent dans le même certificat', () => {
        const { leafPem } = mintCertWithExtensions([extXKey('x448'), extPqcKey('mlkem-1024')]);
        const wrapper = wrapperFromPems([leafPem]);
        wrapper.populateExtensions();
        expect(wrapper.getXKey()!.algo).toBe('x448');
        expect(wrapper.getPqcKey()!.algo).toBe('mlkem-1024');
        expect(wrapper.getX25519EncryptionKey()).toBeUndefined();
    });
});