import "reflect-metadata";
import stringify from 'json-stable-stringify';
import pako from 'pako';
import { execSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { loadPrivateKeyEd25519, wrapperFromPems, CertificateWrapper } from '../lib/certificates';
import { generateKeypairEd5519, newMessageSigningKey, newMessageSigningKeyWithCle } from '../lib/ed25519';
import { MessageKind, createRoutedMessage, MilleGrillesMessage, Routage, createResponse, createEncryptedResponse, createEncryptedCommand, parseMessage } from '../lib/messageStruct'
import { chiffrerCleSecreteV2 } from '../lib/cleEntree';
import { getMgs4CipherWithSecret } from '../lib/encryption.mgs4';
import { generateX25519KeyPair } from '../lib/x25519';
import { getRandom } from '../lib/random';
import { encodeBase64Nopad } from '../lib/multiencoding';
import { concatBuffers } from '../lib/encryption';

// ---------------------------------------------------------------------------
// Destinataire V2 avec extension X-Key (OID 1.2.3.4.7) — émis via openssl.
// Depuis la modernisation V2 de l'envoi (task.md Phase 3), createEncrypted*
// est fail-closed (D-029): tout destinataire doit porter une clé X-Key.
// ---------------------------------------------------------------------------

let recipientFixture: { wrapper: CertificateWrapper; seed: Uint8Array; x25519Private: Uint8Array } | null = null;

async function getRecipientFixture() {
    if (recipientFixture) return recipientFixture;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-msgstruct-'));
    try {
        const leafKey = path.join(tmpDir, 'leaf.key');
        const leafCsr = path.join(tmpDir, 'leaf.csr');
        const leafPem = path.join(tmpDir, 'leaf.pem');
        const extFile = path.join(tmpDir, 'leaf.ext');

        const x = await generateX25519KeyPair();
        execSync(`openssl genpkey -algorithm ED25519 -out "${leafKey}"`);
        execSync(`openssl req -new -key "${leafKey}" -out "${leafCsr}" -subj "/CN=recipient-test"`);
        // X-Key: [algo 0x01 = x25519][pub 32 o] — format canonique (Phase 1).
        fs.writeFileSync(extFile, `basicConstraints=CA:FALSE\n1.2.3.4.7=DER:01${Buffer.from(x.publicKey).toString('hex')}`);
        execSync(`openssl x509 -req -in "${leafCsr}" -signkey "${leafKey}" -out "${leafPem}" -days 30 -extfile "${extFile}"`);

        const seed = await loadPrivateKeyEd25519(fs.readFileSync(leafKey, 'utf8'));
        const wrapper = wrapperFromPems([fs.readFileSync(leafPem, 'utf8')]);
        wrapper.populateExtensions();
        expect(wrapper.getXKey()?.algo).toBe('x25519');

        recipientFixture = { wrapper, seed, x25519Private: x.privateKey };
        return recipientFixture;
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

const PRIVATE_KEY = new Uint8Array(Buffer.from('0123456789012345678901234567890123456789012345678901234567890123', 'hex'));
const CERTIFICATE_1 = [
    `-----BEGIN CERTIFICATE-----
MIICPDCCAe6gAwIBAgIUWw4LLOaWvtl2+e1NKBN1YXuHHywwBQYDK2VwMHIxLTAr
BgNVBAMTJGEwYmI1ZGJiLTcyZmItNDEzZi05N2ZmLTc5OGQyYWVmMGQ1MDFBMD8G
A1UEChM4emVZbmNScUVxWjZlVEVtVVo4d2hKRnVIRzc5NmVTdkNUV0U0TTQzMml6
WHJwMjJiQXR3R203SmYwHhcNMjQwNzE3MTEyODU1WhcNMjQwODE3MTEyOTE1WjCB
hTEtMCsGA1UEAwwkYTBiYjVkYmItNzJmYi00MTNmLTk3ZmYtNzk4ZDJhZWYwZDUw
MREwDwYDVQQLDAhjZWR1bGV1cjFBMD8GA1UECgw4emVZbmNScUVxWjZlVEVtVVo4
d2hKRnVIRzc5NmVTdkNUV0U0TTQzMml6WHJwMjJiQXR3R203SmYwKjAFBgMrZXAD
IQCv+cw5YWC3IEeb2RAYdik4jBSqIq8PCE+ab2iLyxfNSqOBgTB/MCsGBCoDBAAE
IzQuc2VjdXJlLDMucHJvdGVnZSwyLnByaXZlLDEucHVibGljMBAGBCoDBAEECGNl
ZHVsZXVyMB8GA1UdIwQYMBaAFLMsL7gWXQsYHdzcwM0+JnFPgEj4MB0GA1UdDgQW
BBR1sDSSZO4CFbSeOOreef/hQcxN7TAFBgMrZXADQQBlcKnfGnVP7tNWXZRLdnCD
pY7ezNBLcr+4U+D0uxumRnQjj7V/56zK06u/IjKd3PnMB5gRqK7kCGbivO6hAgEH
-----END CERTIFICATE-----`,
`-----BEGIN CERTIFICATE-----
MIIBozCCAVWgAwIBAgIKBoEAlpIHYAWTaDAFBgMrZXAwFjEUMBIGA1UEAxMLTWls
bGVHcmlsbGUwHhcNMjQwNzE3MTEyODA4WhcNMjYwMTI2MTEyODA4WjByMS0wKwYD
VQQDEyRhMGJiNWRiYi03MmZiLTQxM2YtOTdmZi03OThkMmFlZjBkNTAxQTA/BgNV
BAoTOHplWW5jUnFFcVo2ZVRFbVVaOHdoSkZ1SEc3OTZlU3ZDVFdFNE00MzJpelhy
cDIyYkF0d0dtN0pmMCowBQYDK2VwAyEAZ/cAJCrI5igFVQNa2YmgL3CPvERXhlyS
WvnGAV+4OVGjYzBhMBIGA1UdEwEB/wQIMAYBAf8CAQAwCwYDVR0PBAQDAgEGMB0G
A1UdDgQWBBSzLC+4Fl0LGB3c3MDNPiZxT4BI+DAfBgNVHSMEGDAWgBTTiP/MFw4D
DwXqQ/J2LLYPRUkkETAFBgMrZXADQQCmqcjq64U/cKDhGpLV4LE2WNRVloXeUK3z
tEjszGAVQ+Kr04y/k3FuCVJ1aoLwaZbmPB2CzV9XyQzub2vc/+AO
-----END CERTIFICATE-----`
];

const PRIVATE_KEY_1 = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIA7VRb79082AF1FmkaveVcENAUGjNZDAb2fvcdYxnqV/
-----END PRIVATE KEY-----`;

const MILLEGRILLE_CERT = `-----BEGIN CERTIFICATE-----
MIIBQzCB9qADAgECAgoHBykXJoaCCWAAMAUGAytlcDAWMRQwEgYDVQQDEwtNaWxs
ZUdyaWxsZTAeFw0yMjAxMTMyMjQ3NDBaFw00MjAxMTMyMjQ3NDBaMBYxFDASBgNV
BAMTC01pbGxlR3JpbGxlMCowBQYDK2VwAyEAnnixameVCZAzfx4dO+L63DOk/34I
/TC4fIA1Rxn19+KjYDBeMA8GA1UdEwEB/wQFMAMBAf8wCwYDVR0PBAQDAgLkMB0G
A1UdDgQWBBTTiP/MFw4DDwXqQ/J2LLYPRUkkETAfBgNVHSMEGDAWgBTTiP/MFw4D
DwXqQ/J2LLYPRUkkETAFBgMrZXADQQBSb0vXhw3pw25qrWoMjqROjawe7/kMlu7p
MJyb/Ppa2C6PraSVPgJGWKl+/5S5tBr58KFNg+0H94CH4d1VCPwI
-----END CERTIFICATE-----`

test('sign-message 1', async () => {
    let certificateWrapper = wrapperFromPems(CERTIFICATE_1)
    let signingKey = await newMessageSigningKey(PRIVATE_KEY, certificateWrapper);
    let message = new MilleGrillesMessage(1721592075, MessageKind.Document, 'DUMMY CONTENT');
    await message.sign(signingKey);
    expect(message.pubkey).toStrictEqual('4ff87c18844b0575b77946fb84a469b58d931622672b3c2614439bc9b609cdc4');
    expect(message.id).toStrictEqual('06e7ebf2e0b83338a0eb6779d9cd0cb0c6d9fc68cf34dbe978da61291d746fdc');
    expect(message.certificat).toStrictEqual(CERTIFICATE_1);
    expect(Buffer.from(message.sig).length).toBe(128);

    let result = await message.verify();
    expect(result).toBe(true);
});

test('sign-command', async () => {
    let certificateWrapper = wrapperFromPems(CERTIFICATE_1)
    let signingKey = await newMessageSigningKey(PRIVATE_KEY, certificateWrapper);
    let message = new MilleGrillesMessage(1721592075, MessageKind.Command, 'DUMMY CONTENT');
    message.routage = {domaine: 'DUMMY-DOMAINE', action: 'DUMMY-ACTION'}
    await message.sign(signingKey);
    expect(message.pubkey).toStrictEqual('4ff87c18844b0575b77946fb84a469b58d931622672b3c2614439bc9b609cdc4');
    expect(message.id).toStrictEqual('d3b050d8f15a2c97f7aa3ee4d024a6211e501c89bd3413fa5fa279f16a973d9d');
    expect(message.certificat).toStrictEqual(CERTIFICATE_1);
    expect(Buffer.from(message.sig).length).toBe(128);

    let result = await message.verify();
    expect(result).toBe(true);
});

test('create routed message', async () => {
    let certificateWrapper = wrapperFromPems(CERTIFICATE_1)
    let signingKey = await newMessageSigningKey(PRIVATE_KEY, certificateWrapper);
    let content = {value: "DUMMY content", n: 18, b: true, sub: {b: 12, a: "More text"}};
    let routing: Routage = {domaine: "DUMMY domaine", action: "DUMMY ACTION"};
    let timestamp = new Date(1721592075000);
    let message = await createRoutedMessage(signingKey, MessageKind.Request, content, routing, timestamp);
    expect(message.pubkey).toBe("4ff87c18844b0575b77946fb84a469b58d931622672b3c2614439bc9b609cdc4");
    expect(message.contenu).toBe('{"b":true,"n":18,"sub":{"a":"More text","b":12},"value":"DUMMY content"}');
    expect(message.estampille).toBe(1721592075);
    expect(message.kind).toBe(MessageKind.Request);
    expect(message.id).toBe("bf158f1c235dea7fbb4af8cdf8641ae61e9dca8861396a5f879b6d7ed2775ec1");
    expect(message.sig).toBeTruthy();
    expect(message.certificat).toStrictEqual(CERTIFICATE_1);
    expect(await message.getContent()).toStrictEqual(content);

    let result = await message.verify();
    expect(result).toBe(true);
});

test('create response', async () => {
    let certificateWrapper = wrapperFromPems(CERTIFICATE_1)
    let signingKey = await newMessageSigningKey(PRIVATE_KEY, certificateWrapper);
    let content = {value: "DUMMY content", n: 18, b: true, sub: {b: 12, a: "More text"}};
    let timestamp = new Date(1721592075000);
    let message = await createResponse(signingKey, content, timestamp);
    expect(message.pubkey).toBe("4ff87c18844b0575b77946fb84a469b58d931622672b3c2614439bc9b609cdc4");
    expect(message.contenu).toBe('{"b":true,"n":18,"sub":{"a":"More text","b":12},"value":"DUMMY content"}');
    expect(message.estampille).toBe(1721592075);
    expect(message.kind).toBe(MessageKind.Document);
    expect(message.id).toBe("32491f643f2c85d86106a81217960a7122b2247406e227e024249b67ea71bed0");
    expect(message.sig).toBeTruthy();
    expect(message.certificat).toStrictEqual(CERTIFICATE_1);
    expect(await message.getContent()).toStrictEqual(content);
});

test('create encrypted response', async () => {
    let certificateWrapper = wrapperFromPems(CERTIFICATE_1, MILLEGRILLE_CERT)
    let signingKey = await newMessageSigningKey(PRIVATE_KEY, certificateWrapper);
    let content = {value: "DUMMY content", n: 18, b: true, sub: {b: 12, a: "More text"}};
    let recipient = await getRecipientFixture();
    let encryptionKeys = [recipient.wrapper]
    let timestamp = new Date(1721592075000);
    let message = await createEncryptedResponse(signingKey, encryptionKeys, content, timestamp);

    expect(message.pubkey).toBe("4ff87c18844b0575b77946fb84a469b58d931622672b3c2614439bc9b609cdc4");
    expect(message.estampille).toBe(1721592075);
    expect(message.kind).toBe(MessageKind.EncryptedResponse);
    expect(message.id).toBeTruthy();  // Encrypted content changes every time
    expect(message.dechiffrage).toBeTruthy();
    expect(message.sig).toBeTruthy();
    expect(message.contenu).toBeTruthy();
    expect(message.certificat).toStrictEqual(CERTIFICATE_1);

    // Wrapping V2: entrée typique dans clesV2 (fingerprint du destinataire),
    // plus de map legacy cles (émission V1 désactivée — Phase 3).
    let entry = message.dechiffrage!.clesV2?.[recipient.wrapper.getPublicKey()];
    expect(entry).toBeTruthy();
    expect(entry!.encAlgo).toBe('x25519');
    expect(message.dechiffrage!.cles).toBeUndefined();

    // Decrypt the message (clé X25519 indépendante du certificat)
    let decryptionKey = await newMessageSigningKeyWithCle(recipient.seed, recipient.wrapper, {algo: 'x25519', privateKey: recipient.x25519Private});
    let cleartextContent = await message.getContent(decryptionKey);
    
    // Compare content to confirm round-trip
    expect(cleartextContent).toStrictEqual(content);
});

test('create encrypted command', async () => {
    let certificateWrapper = wrapperFromPems(CERTIFICATE_1, MILLEGRILLE_CERT)
    let signingKey = await newMessageSigningKey(PRIVATE_KEY, certificateWrapper);
    let content = {value: "DUMMY content", n: 18, b: true, sub: {b: 12, a: "More text"}};
    let routing: Routage = {domaine: "DUMMY domaine", action: "DUMMY ACTION"};
    let recipient = await getRecipientFixture();
    let encryptionKeys = [recipient.wrapper]
    let timestamp = new Date(1721592075000);
    let message = await createEncryptedCommand(signingKey, encryptionKeys, content, routing, timestamp);

    expect(message.pubkey).toBe("4ff87c18844b0575b77946fb84a469b58d931622672b3c2614439bc9b609cdc4");
    expect(message.estampille).toBe(1721592075);
    expect(message.kind).toBe(MessageKind.EncryptedCommand);
    expect(message.id).toBeTruthy();  // Encrypted content changes every time
    expect(message.dechiffrage).toBeTruthy();
    expect(message.dechiffrage!.signature).toBeTruthy();
    expect(message.sig).toBeTruthy();
    expect(message.contenu).toBeTruthy();
    expect(message.certificat).toStrictEqual(CERTIFICATE_1);

    // Wrapping V2 (Phase 3): clesV2 typique, domaines = domaine de la commande.
    let entry = message.dechiffrage!.clesV2?.[recipient.wrapper.getPublicKey()];
    expect(entry).toBeTruthy();
    expect(entry!.encAlgo).toBe('x25519');
    expect(entry!.domaines).toStrictEqual(["DUMMY domaine"]);

    // Decrypt the message
    let decryptionKey = await newMessageSigningKeyWithCle(recipient.seed, recipient.wrapper, {algo: 'x25519', privateKey: recipient.x25519Private});
    let cleartextContent = await message.getContent(decryptionKey);
    
    // Compare content to confirm round-trip
    expect(cleartextContent).toStrictEqual(content);
});

test('fail-closed: destinataire sans X-Key refusé à l\'émission (D-029)', async () => {
    let certificateWrapper = wrapperFromPems(CERTIFICATE_1, MILLEGRILLE_CERT);
    let signingKey = await newMessageSigningKey(PRIVATE_KEY, certificateWrapper);
    // CERTIFICATE_1 porte aucune extension MilleGrilles — pas de X-Key.
    // L'émission V2 est fail-closed: plus de repli legacy Ed→X (D-029).
    await expect(createEncryptedResponse(signingKey, [certificateWrapper], {a: 1}, new Date(1721592075000)))
        .rejects.toThrow(/X-Key/);
    await expect(createEncryptedCommand(signingKey, [certificateWrapper], {a: 1}, {domaine: 'd', action: 'a'}, new Date(1721592075000)))
        .rejects.toThrow(/X-Key/);
});

test('serialize-deserialize message', async () => {
    let certificateWrapper = wrapperFromPems(CERTIFICATE_1)
    let privateKey = await loadPrivateKeyEd25519(PRIVATE_KEY_1);
    let signingKey = await newMessageSigningKey(privateKey, certificateWrapper);
    let content = {value: "DUMMY content", n: 18, b: true, sub: {b: 12, a: "More text"}};
    let routing: Routage = {domaine: "DUMMY domain", action: "DUMMY ACTION"};
    let timestamp = new Date(1721592075000);
    let message = await createRoutedMessage(signingKey, MessageKind.Request, content, routing, timestamp);

    let jsonMessage = stringify(message);

    let deserializedMessage = parseMessage(jsonMessage!);
    let result = await deserializedMessage.verify();
    expect(result).toBe(true);

    // Compare content to confirm round-trip
    expect(await message.getContent()).toStrictEqual(content);
})

const MESSAGE_FROM_PYTHON = {
    "pubkey": "4a9cedf45aa5d0269de906a8cb5a692661668eed866de3b89714f61c04aa9c04",
    "estampille": 1722287727,
    "kind": 0,
    "contenu": "{\"texte\":\"Du texte.\",\"valeur\":1}",
    "id": "a0d8f81e3704b5e0283a674c169c7e19a2f3abd8020562fe8fbb3f65d70bd824",
    "sig": "65e2c1ce15f9c476af6f0fc8ac2b9bdc022fd6ae97c3d44014461b5c50077cfa2361557a1e592593308d9e2a336f3618e3c52055c4c81f64d7d2c4b7e2449d05",
    "certificat": [
      "-----BEGIN CERTIFICATE-----\nMIIClDCCAkagAwIBAgIUXC5AOCMbTbgN7iWKOvw+1hkamokwBQYDK2VwMHIxLTAr\nBgNVBAMTJGEwYmI1ZGJiLTcyZmItNDEzZi05N2ZmLTc5OGQyYWVmMGQ1MDFBMD8G\nA1UEChM4emVZbmNScUVxWjZlVEVtVVo4d2hKRnVIRzc5NmVTdkNUV0U0TTQzMml6\nWHJwMjJiQXR3R203SmYwHhcNMjQwNzE3MTEyOTAwWhcNMjQwODE3MTEyOTIwWjCB\ngTEtMCsGA1UEAwwkYTBiYjVkYmItNzJmYi00MTNmLTk3ZmYtNzk4ZDJhZWYwZDUw\nMQ0wCwYDVQQLDARjb3JlMUEwPwYDVQQKDDh6ZVluY1JxRXFaNmVURW1VWjh3aEpG\ndUhHNzk2ZVN2Q1RXRTRNNDMyaXpYcnAyMmJBdHdHbTdKZjAqMAUGAytlcAMhAEqc\n7fRapdAmnekGqMtaaSZhZo7thm3juJcU9hwEqpwEo4HdMIHaMCsGBCoDBAAEIzQu\nc2VjdXJlLDMucHJvdGVnZSwyLnByaXZlLDEucHVibGljMAwGBCoDBAEEBGNvcmUw\nTAYEKgMEAgREQ29yZUJhY2t1cCxDb3JlQ2F0YWxvZ3VlcyxDb3JlTWFpdHJlRGVz\nQ29tcHRlcyxDb3JlUGtpLENvcmVUb3BvbG9naWUwDwYDVR0RBAgwBoIEY29yZTAf\nBgNVHSMEGDAWgBSzLC+4Fl0LGB3c3MDNPiZxT4BI+DAdBgNVHQ4EFgQUL6rsDhKr\nNXHN8NWdaT65cl5uUjcwBQYDK2VwA0EAGnb5qFGWVnqAeUg8oteXE3m8+oYKuzlI\npjrYag3mY79CtvnWZ1H6h9JLfDRl4j5S2i8D1ywxrbg8wBULD0ucDg==\n-----END CERTIFICATE-----",
      "-----BEGIN CERTIFICATE-----\r\nMIIBozCCAVWgAwIBAgIKBoEAlpIHYAWTaDAFBgMrZXAwFjEUMBIGA1UEAxMLTWls\r\nbGVHcmlsbGUwHhcNMjQwNzE3MTEyODA4WhcNMjYwMTI2MTEyODA4WjByMS0wKwYD\r\nVQQDEyRhMGJiNWRiYi03MmZiLTQxM2YtOTdmZi03OThkMmFlZjBkNTAxQTA/BgNV\r\nBAoTOHplWW5jUnFFcVo2ZVRFbVVaOHdoSkZ1SEc3OTZlU3ZDVFdFNE00MzJpelhy\r\ncDIyYkF0d0dtN0pmMCowBQYDK2VwAyEAZ/cAJCrI5igFVQNa2YmgL3CPvERXhlyS\r\nWvnGAV+4OVGjYzBhMBIGA1UdEwEB/wQIMAYBAf8CAQAwCwYDVR0PBAQDAgEGMB0G\r\nA1UdDgQWBBSzLC+4Fl0LGB3c3MDNPiZxT4BI+DAfBgNVHSMEGDAWgBTTiP/MFw4D\r\nDwXqQ/J2LLYPRUkkETAFBgMrZXADQQCmqcjq64U/cKDhGpLV4LE2WNRVloXeUK3z\r\ntEjszGAVQ+Kr04y/k3FuCVJ1aoLwaZbmPB2CzV9XyQzub2vc/+AO\n-----END CERTIFICATE-----"
    ]
};

test('deserialize message from python', async () => {
    let deserializedMessage = parseMessage(JSON.stringify(MESSAGE_FROM_PYTHON));
    let result = await deserializedMessage.verify();
    expect(result).toBe(true);
})

test('encrypted response decompression bomb is bounded (#8)', async () => {
    let certificateWrapper = wrapperFromPems(CERTIFICATE_1, MILLEGRILLE_CERT);
    let signingKey = await newMessageSigningKey(PRIVATE_KEY, certificateWrapper);
    // Highly repetitive payload: compresses to a tiny ciphertext but inflates
    // past the 10 MB cap, exercising the streaming decompression guard.
    let content = { d: 'A'.repeat(11 * 1024 * 1024) };
    let recipient = await getRecipientFixture();
    let encryptionKeys = [recipient.wrapper];
    let timestamp = new Date(1721592075000);
    let message = await createEncryptedResponse(signingKey, encryptionKeys, content, timestamp);

    // Ciphertext stays tiny even though the plaintext is >10 MB.
    expect(message.contenu.length).toBeLessThan(1_000_000);

    let decryptionKey = await newMessageSigningKeyWithCle(recipient.seed, recipient.wrapper, {algo: 'x25519', privateKey: recipient.x25519Private});
    await expect(message.getContent(decryptionKey)).rejects.toThrow(
        "Decompressed content exceeds maximum allowed size",
    );
}, 30000);

describe("MilleGrillesMessage constructor validation (#18)", () => {
    test("rejects missing / wrong-typed required fields", () => {
        expect(() => new MilleGrillesMessage(1721592075, MessageKind.Document, "")).toThrow(
            "contenu must be a non-empty string",
        );
        expect(() => new MilleGrillesMessage(undefined as any, MessageKind.Document, "x")).toThrow(
            "estampille must be a number",
        );
        expect(() => new MilleGrillesMessage(NaN, MessageKind.Document, "x")).toThrow(
            "estampille must be a number",
        );
        expect(() => new MilleGrillesMessage(1721592075, "Document" as any, "x")).toThrow(
            "kind must be a valid MessageKind",
        );
        expect(() => new MilleGrillesMessage(1721592075, 999 as MessageKind, "x")).toThrow(
            "kind must be a valid MessageKind",
        );
    });

    test("accepts legitimate zero-valued stamp and kind", () => {
        // epoch 0 / kind 0 (Document) are valid, not falsy-rejected.
        const message = new MilleGrillesMessage(0, MessageKind.Document, "payload");
        expect(message.estampille).toBe(0);
        expect(message.kind).toBe(MessageKind.Document);
        expect(message.contenu).toBe("payload");
    });

    test("parseMessage fails loudly on malformed input instead of building an invalid message", () => {
        expect(() => parseMessage("{}")).toThrow();
        expect(() => parseMessage('{"kind": 1}')).toThrow("estampille must be a number");
        expect(() => parseMessage('{"estampille": 1721592075, "kind": 1}')).toThrow(
            "contenu must be a non-empty string",
        );
    });
});

describe("V2 key entry decryption (D-027 receiver)", () => {
    // Simulates a KeyMaster-style encrypted response where the recipient key is
    // a V2 cle_entree entry (wrapped to the recipient's X25519 key) instead of
    // the legacy base64 Ed→X blob. Current wire format: structured entry in the
    // `clesV2` map (structfix §3.1). The intermediate dev format (JSON-string
    // entry inside `cles`) is kept as a compat case.
    async function buildV2Response(useClesV2Map = true) {
        let senderWrapper = wrapperFromPems(CERTIFICATE_1, MILLEGRILLE_CERT);
        let senderSeed = getRandom(32);
        let senderSigningKey = await newMessageSigningKey(senderSeed, senderWrapper);

        // Recipient: Ed25519 signing key + independent X25519 private key (as stored in IDB)
        let recipientSeed = getRandom(32);
        let recipientX = await generateX25519KeyPair();
        let recipientSigningKey = await newMessageSigningKeyWithCle(recipientSeed, senderWrapper, {algo: 'x25519', privateKey: recipientX.privateKey});

        // Content key + mgs4 stream (mirrors createEncryptedResponse)
        let content = {value: "V2 content", n: 42};
        let secret = getRandom(32);
        let cipher = await getMgs4CipherWithSecret(secret);
        let contentBytes = pako.deflate(new TextEncoder().encode(stringify(content)));
        let outputBuffers = [await cipher.update(contentBytes), await cipher.finalize()].filter((b): b is Uint8Array => !!b);
        let contenu = encodeBase64Nopad(concatBuffers(outputBuffers));

        // V2 entry wrapping the secret to the recipient's X25519 key.
        // domaines: [] matches the Rust response path (domaines_chiffrage unset).
        let entry = await chiffrerCleSecreteV2(secret, recipientX.publicKey, senderSeed, []);

        let message = new MilleGrillesMessage(1721592075, MessageKind.EncryptedResponse, contenu);
        if(useClesV2Map) {
            // Format actuel: entrée structurée dans la map clesV2.
            message.dechiffrage = {
                clesV2: { [recipientSigningKey.publicKey]: entry },
                format: 'mgs4',
                nonce: encodeBase64Nopad(cipher.header),
            };
        } else {
            // Format intermédiaire de dev: JSON-string dans la map cles legacy.
            message.dechiffrage = {
                cles: { [recipientSigningKey.publicKey]: JSON.stringify(entry) },
                format: 'mgs4',
                nonce: encodeBase64Nopad(cipher.header),
            };
        }
        await message.sign(senderSigningKey);

        return { message, recipientSigningKey, content };
    }

    test('decrypts a V2 key entry from the clesV2 map with the X25519 private key', async () => {
        let { message, recipientSigningKey, content } = await buildV2Response(true);
        let cleartextContent = await message.getContent(recipientSigningKey);
        expect(cleartextContent).toStrictEqual(content);
    });

    test('decrypts a legacy JSON-string V2 entry inside the cles map (compat)', async () => {
        let { message, recipientSigningKey, content } = await buildV2Response(false);
        let cleartextContent = await message.getContent(recipientSigningKey);
        expect(cleartextContent).toStrictEqual(content);
    });

    test('V2 entry without matching decryption key is refused (échec fermé)', async () => {
        let { message, recipientSigningKey } = await buildV2Response(true);
        // Rebuild the same Ed25519 key (seed = first 32 bytes of the expanded
        // private key) but without the encryption-key component — simulates a
        // clean-break IDB entry (legacy x25519 fields removed, D-Q2/Q7). The
        // clesV2 lookup still matches (same fingerprint), so decryption reaches
        // the V2 branch and must refuse for lack of a matching cleChiffrement.
        let legacyKey = await newMessageSigningKey(
            recipientSigningKey.key.private.slice(0, 32),
            recipientSigningKey.certificate,
        );
        expect(legacyKey.publicKey).toBe(recipientSigningKey.publicKey);
        expect(legacyKey.cleChiffrement).toBeUndefined();
        await expect(message.getContent(legacyKey)).rejects.toThrow(/aucune clé de déchiffrement x25519/);
    });

    test('V2 entry with mismatched-algo key is refused (pas de déchiffrement croisé)', async () => {
        let { message, recipientSigningKey } = await buildV2Response(true);
        // Same Ed25519 identity but the stored encryption key declares another
        // algo than the entry's encAlgo (x25519) — cross-algo decryption must
        // fail loudly, never silently.
        let fauxAlgoKey = await newMessageSigningKeyWithCle(
            recipientSigningKey.key.private.slice(0, 32),
            recipientSigningKey.certificate,
            {algo: 'secp384r1', privateKey: getRandom(48)},
        );
        expect(fauxAlgoKey.cleChiffrement?.algo).toBe('secp384r1');
        await expect(message.getContent(fauxAlgoKey)).rejects.toThrow(/aucune clé de déchiffrement x25519/);
    });
});

