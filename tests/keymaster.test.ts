import "reflect-metadata";
import { DomainSignature, decryptKey, construireCommandeAjouterCleDomainesV2, ACTION_AJOUTER_CLE_DOMAINES_V2 } from "../lib/keymaster";
import { verifierKeyId } from "../lib/cleEntree";
import { generateX25519KeyPair } from "../lib/x25519";
import { generateKeypairEd5519 } from "../lib/ed25519";
import { getRandom } from "../lib/random";
import { decodeBase64Url } from "../lib/multiencoding";

const CA_PRIVATE_KEY = new Uint8Array(Buffer.from('01234567890123456789012345678901234567890123456789012345678901234', 'hex'));

test('sign domains 1', async () => {
    let ds = new DomainSignature(['DomainA', 'DomainB']);
    await ds.sign(CA_PRIVATE_KEY);
    expect(ds.signature).toBeTruthy();

    let result = await ds.verify(CA_PRIVATE_KEY);
    expect(result).toBe(true);
});

test('sign domains err', async () => {
    expect.assertions(2)

    let ds = new DomainSignature(['DomainA', 'DomainB']);
    await ds.sign(CA_PRIVATE_KEY);
    expect(ds.signature).toBeTruthy();

    // Corrupt the domains
    ds.domaines = ['DomainA', 'DomainC']
    
    // Ensure failure at verify
    try {
        await ds.verify(CA_PRIVATE_KEY);
    } catch(err) {
        expect(err).toBeTruthy()
    }
    
});

test('decryptKey rejects unexpected key length (L4)', async () => {
    // 16 bytes is neither 32 (direct) nor 80 (indirect); must throw rather than
    // silently return undefined.
    const badKey = new Uint8Array(16);
    await expect(decryptKey(badKey, CA_PRIVATE_KEY)).rejects.toThrow(
        "Invalid encrypted key length",
    );
});

describe("V2 registration command (CommandeAjouterCleDomainesV2)", () => {
    test('builds a command with the Rust wire field names and a verifiable keyId', async () => {
        const secret = getRandom(32);
        const domaines = ["GrosFichiers"];
        const recipient = await generateX25519KeyPair();
        const sender = await generateKeypairEd5519();

        const command = await construireCommandeAjouterCleDomainesV2(
            secret, domaines, recipient.publicKey, sender.private.slice(0, 32),
        );

        // Wire format: exactly the CleEntreeV2 fields, camelCase, no extras.
        expect(Object.keys(command).sort()).toStrictEqual(
            ["ct", "domaines", "encAlgo", "encPub", "keyId", "nonce", "version"].sort(),
        );
        expect(command.version).toBe(2);
        expect(command.encAlgo).toBe("x25519");
        expect(command.domaines).toStrictEqual(domaines);
        expect(ACTION_AJOUTER_CLE_DOMAINES_V2).toBe("ajouterCleDomainesV2");

        // keyId verifies against the sender Ed25519 public key (KeyMaster-side check).
        await verifierKeyId(sender.public, command.keyId, command.domaines, decodeBase64Url(command.encPub));

        // No PQC fields for a classical client entry.
        expect(command.pqcEncPub).toBeUndefined();
        expect(command.pqcEncAlgo).toBeUndefined();
    });

    test('keyId fails verification with the wrong sender public key', async () => {
        const secret = getRandom(32);
        const recipient = await generateX25519KeyPair();
        const sender = await generateKeypairEd5519();
        const impostor = await generateKeypairEd5519();

        const command = await construireCommandeAjouterCleDomainesV2(
            secret, ["Documents"], recipient.publicKey, sender.private.slice(0, 32),
        );

        await expect(
            verifierKeyId(impostor.public, command.keyId, command.domaines, decodeBase64Url(command.encPub)),
        ).rejects.toThrow(/keyId invalide/);
    });
});
