import {
    CLE_ENTREE_VERSION,
    construireInputSigne, hacherInputSigne, calculerKeyId, verifierKeyId,
    kdfClassique, chiffrerCleSecreteV2, dechiffrerCleSecreteV2,
    calculerBackupKeyId, estHybride, CleEntreeV2,
} from '../lib/cleEntree';
import { encodeBase64Url, decodeBase64Url, decodeHex, encodeHex } from '../lib/multiencoding';
import _sodium from 'libsodium-wrappers';

// Deterministic vectors generated from the Rust source of truth
// (millegrilles_cryptographie/examples/gen_vectors.rs). Byte-exact — these are the
// cross-language agreement anchor.
const V = {
    domaines: ['domaine1', 'domaine2'],
    ephPubHex: '42'.repeat(32),
    signedInputHex: '6d672d6b65792d5b22646f6d61696e6531222c22646f6d61696e6532225d' + '42'.repeat(32),
    hacherInputHex: 'a5035e6129376e9f285989161e11c9093344ba6e4fcb4cd73a3e679a72004ad5',
    seedHex: '01'.repeat(32),
    pubHex: '8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c',
    keyidB64url: 'ntJbVdRZr09cNCIYvRfwrdQAxk1wXCIbve-CV5Z92R6tjLFyTRYKpDLhR1n3ls9h2jNQ172U1Kr0qZgwVb4FBA',
    kdfSharedHex: 'c3'.repeat(32),
    kdfKeyHex: '43e4622b0b8f539fa8714fca63046fe3046611cdc65d0469f030c74637cc4f5d',
    kdfNonceHex: '43e4622b0b8f539fa8714fca',
    backupPubHex: 'ab'.repeat(56),
    backupKeyId: 'Jnh3uO2_ug6U0dbd9qLKsg',
};

beforeAll(async () => { await _sodium.ready; });

describe('cleEntree — deterministic cross-language vectors (Rust parity)', () => {
    test('construireInputSigne matches Rust', async () => {
        const out = construireInputSigne(V.domaines, decodeHex(V.ephPubHex));
        expect(encodeHex(out)).toBe(V.signedInputHex);
    });

    test('hacherInputSigne (blake2s-256) matches Rust', async () => {
        const h = await hacherInputSigne(V.domaines, decodeHex(V.ephPubHex));
        expect(encodeHex(h)).toBe(V.hacherInputHex);
    });

    test('calculerKeyId (Ed25519 over digest) matches Rust', async () => {
        const keyid = await calculerKeyId(decodeHex(V.seedHex), V.domaines, decodeHex(V.ephPubHex));
        expect(keyid.length).toBe(64);
        expect(encodeBase64Url(keyid)).toBe(V.keyidB64url);
    });

    test('kdfClassique matches Rust (key = full hash, nonce = hash[0:12])', async () => {
        const { key, nonce } = await kdfClassique(decodeHex(V.kdfSharedHex), decodeHex(V.ephPubHex));
        expect(encodeHex(key)).toBe(V.kdfKeyHex);
        expect(encodeHex(nonce)).toBe(V.kdfNonceHex);
    });

    test('calculerBackupKeyId matches Rust (22 chars)', async () => {
        const id = await calculerBackupKeyId(decodeHex(V.backupPubHex));
        expect(id).toBe(V.backupKeyId);
        expect(id.length).toBe(22);
    });

    test('verifierKeyId accepts the Rust-generated keyId', async () => {
        await expect(
            verifierKeyId(decodeHex(V.pubHex), V.keyidB64url, V.domaines, decodeHex(V.ephPubHex)),
        ).resolves.toBeUndefined();
    });
});

describe('cleEntree — round-trip and security', () => {
    async function x25519Keypair() {
        const kp = _sodium.crypto_kx_keypair();
        return { pub: new Uint8Array(kp.publicKey), priv: new Uint8Array(kp.privateKey) };
    }
    async function ed25519Keypair(seed?: Uint8Array) {
        const kp = _sodium.crypto_sign_seed_keypair(seed ?? _sodium.randombytes_buf(32));
        return { pub: new Uint8Array(kp.publicKey), seed: new Uint8Array(kp.privateKey.slice(0, 32)) };
    }

    test('classical X25519 round-trip', async () => {
        const sender = await ed25519Keypair();
        const recipient = await x25519Keypair();
        const cle = new Uint8Array(32).fill(0xa5);

        const entry = await chiffrerCleSecreteV2(cle, recipient.pub, sender.seed, V.domaines);
        expect(entry.version).toBe(CLE_ENTREE_VERSION);
        expect(entry.ephAlgo).toBe('x25519');
        expect(entry.pqcPub).toBeUndefined();
        expect(estHybride(entry)).toBe(false);
        expect(entry.keyId.length).toBe(86);  // 64 bytes base64url no-pad

        const dec = await dechiffrerCleSecreteV2(entry, recipient.priv, sender.pub);
        expect(dec).toEqual(cle);
    });

    test('tampering with domaines breaks keyId verification', async () => {
        const sender = await ed25519Keypair();
        const recipient = await x25519Keypair();
        const cle = new Uint8Array(32).fill(0x00);

        const entry = await chiffrerCleSecreteV2(cle, recipient.pub, sender.seed, V.domaines);
        entry.domaines = ['domaine2'];
        await expect(dechiffrerCleSecreteV2(entry, recipient.priv, sender.pub)).rejects.toThrow('signature keyId invalide');
    });

    test('tampering with ephPub breaks keyId verification', async () => {
        const sender = await ed25519Keypair();
        const recipient = await x25519Keypair();
        const cle = new Uint8Array(32).fill(0x00);

        const entry = await chiffrerCleSecreteV2(cle, recipient.pub, sender.seed, V.domaines);
        entry.ephPub = encodeBase64Url(new Uint8Array(32));
        await expect(dechiffrerCleSecreteV2(entry, recipient.priv, sender.pub)).rejects.toThrow('signature keyId invalide');
    });

    test('wrong sender is rejected', async () => {
        const sender = await ed25519Keypair();
        const other = await ed25519Keypair();
        const recipient = await x25519Keypair();
        const cle = new Uint8Array(32).fill(0x00);

        const entry = await chiffrerCleSecreteV2(cle, recipient.pub, sender.seed, V.domaines);
        await expect(dechiffrerCleSecreteV2(entry, recipient.priv, other.pub)).rejects.toThrow('signature keyId invalide');
    });

    test('JSON wire has no pqcPub for classical entries and round-trips', async () => {
        const sender = await ed25519Keypair();
        const recipient = await x25519Keypair();
        const cle = new Uint8Array(32).fill(0x42);
        const entry = await chiffrerCleSecreteV2(cle, recipient.pub, sender.seed, V.domaines);
        const json = JSON.stringify(entry);
        expect(json).not.toContain('pqcPub');
        const parsed: CleEntreeV2 = JSON.parse(json);
        const dec = await dechiffrerCleSecreteV2(parsed, recipient.priv, sender.pub);
        expect(dec).toEqual(cle);
    });
});
