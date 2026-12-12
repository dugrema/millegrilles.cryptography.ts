import _sodium from 'libsodium-wrappers';
import stringify from "json-stable-stringify";
import { generateKeypairEd5519, signMessage, verifyMessageSignature } from "./ed25519";
import { digest } from "./digest";
import { baseDecode } from "./multiencoding";
import { multiencoding } from '.';
import { decryptEd25519, secretFromEd25519PrivateX25519Peer } from './x25519';
import { CleEntreeV2, chiffrerCleSecreteV2 } from './cleEntree';
import { XKeyInput } from './cryptoAlgos';
import { CertificatAvecExtensions, chiffrerPourPlanAvecRepli, selectionnerPlan } from './selectionneur';

const CURRENT_VERSION = 1;

/** MQ routing action for V2 key registration (Rust: `COMMANDE_AJOUTER_CLE_DOMAINES_V2`). */
export const ACTION_AJOUTER_CLE_DOMAINES_V2 = "ajouterCleDomainesV2";

/**
 * V2 key registration command wire format (`CommandeAjouterCleDomaineV2`, serde
 * camelCase — `millegrilles_common_rust::v3::models`). Identical to a
 * {@link CleEntreeV2}: the client wraps the symmetric key to the KeyMaster
 * certificate X-Key (OID 1.2.3.4.7) and signs the `keyId` with the sender's
 * Ed25519 seed over `blake2s-256("mg-key-" || json(domaines) || encPub)`.
 *
 * Sent as a routed Command message with
 * `{domaine: "MaitreDesCles", action: ACTION_AJOUTER_CLE_DOMAINES_V2}`.
 */
export type CommandeAjouterCleDomainesV2 = CleEntreeV2;

/**
 * Build the V2 registration command for a symmetric key.
 *
 * @param cleSecrete 32-byte symmetric (content) key to register.
 * @param domaines Domains the key grants access to (signed payload).
 * @param keymaster MaitreDesCles target, in one of three forms:
 *        - a certificate wrapper (`CertificateWrapper` — preferred): the
 *          encryption plan is selected from the certificate extensions via
 *          `selectionneur.selectionnerPlan` (X-Key OID 1.2.3.4.7, any
 *          algorithm: x25519/x448/secp384r1/secp521r1; X-PQC-Key → hybrid
 *          plan with logged classical-only fallback, ML-KEM not implemented
 *          in TS; fail-closed D-029 without X-Key);
 *        - `{algo, publicKey}` — explicit algorithm + raw wire-format key;
 *        - a raw key alone (algorithm inferred from length: 32/56/96/132).
 * @param senderEd25519PrivSeed Sender's 32-byte Ed25519 private seed — must
 *        match the certificate signing the command message (KeyMaster verifies
 *        the keyId against the sender certificate Ed25519 public key).
 */
export async function construireCommandeAjouterCleDomainesV2(
    cleSecrete: Uint8Array,
    domaines: string[],
    keymaster: XKeyInput | CertificatAvecExtensions,
    senderEd25519PrivSeed: Uint8Array,
): Promise<CommandeAjouterCleDomainesV2> {
    // Un certificat destinataire est reconnu à son accesseur `getPublicKey()`
    // (empreinte hex) — ni `Uint8Array` ni `{algo, publicKey}` ne l'ont.
    if (typeof (keymaster as CertificatAvecExtensions).getPublicKey === 'function') {
        const plan = selectionnerPlan(keymaster as CertificatAvecExtensions);
        return await chiffrerPourPlanAvecRepli(cleSecrete, plan, senderEd25519PrivSeed, domaines);
    }
    return await chiffrerCleSecreteV2(cleSecrete, keymaster as XKeyInput, senderEd25519PrivSeed, domaines);
}

export class DomainSignature {
    domaines: string[];
    version: number;
    signature?: string;  // Base64 no padding encoding of the signed domain.
    ca?: string;

    constructor(domaines: string[], version?: number, ca?: string) {
        this.domaines = domaines;
        this.version = typeof(version)==='number'?version:CURRENT_VERSION;
        this.ca = ca;
        this.signature = '';
    }

    /**
     * Sign the domain list allowed to decrypt this key.
     * @param secretKey Secret key being encrypted
     */
    async sign(secretKey: Uint8Array) {
        this.signature = await signDomains(secretKey, this.domaines)
    }

    async verify(secretKey: Uint8Array): Promise<boolean> {
        const signature = this.signature;
        if(!signature) throw new Error("Signature missing");
        return await verifyDomains(secretKey, this.domaines, signature);
    }

    /**
     * Reusable unique value to identify this key.
     * @returns {string} Blake2s digest of the signature as a base58btc string.
     */
    async getKeyId(): Promise<string> {
        if(!this.signature) throw new Error("Missing signature")
        let signatureBytes = multiencoding.decodeBase64Nopad(this.signature);
        let shortDigestBytes = await digest(signatureBytes, {encoding: 'bytes', digestName: 'blake2s-256'}) as Uint8Array;
        let shortDigestString =  multiencoding.encodeBase58btc(shortDigestBytes);
        // Retain the 'z' multibase marker
        return 'z' + shortDigestString;
    }
}

/**
 * Signs the domains with a secret key.
 * @param secretKey Secret key that is being saved for the domains
 * @param domains List of domains allowed to decrypt this key
 * @returns Signature
 */
async function signDomains(secretKey: Uint8Array, domains: string[]): Promise<string> {
    let domainsBytes = new TextEncoder().encode(stringify(domains));

    // Digest with blake2s-256, encode with base64 without padding
    let digestBytes = await digest(domainsBytes, {encoding: 'bytes', digestName: 'blake2s-256'});
    if(!ArrayBuffer.isView(digestBytes)) throw new Error('digest result of wrong type');
    
    let signatureBase64 = await signMessage(secretKey, digestBytes);
    signatureBase64 = signatureBase64.slice(1);  // Remove leading 'm' from multibase encoding
    
    return signatureBase64
}

async function verifyDomains(secretKey: Uint8Array, domains: string[], signature: string): Promise<boolean> {
    let key = await generateKeypairEd5519(secretKey);
    let domainsBytes = new TextEncoder().encode(stringify(domains));

    let digestBytes = await digest(domainsBytes, {encoding: 'bytes', digestName: 'blake2s-256'});
    if(!ArrayBuffer.isView(digestBytes)) throw new Error('digest result of wrong type');

    let signatureBytes = baseDecode('m'+signature);

    return await verifyMessageSignature(key.public, digestBytes, signatureBytes);
}

export async function decryptKey(encryptedKey: string | Uint8Array, privateKey: Uint8Array) {
    let encryptedKeyBytes = encryptedKey;
    if(typeof(encryptedKeyBytes) === 'string') {
        encryptedKeyBytes = multiencoding.decodeBase64Nopad(encryptedKeyBytes);
    }
    if(encryptedKeyBytes.length === 32) {
        // Decrypt directly
        return await secretFromEd25519PrivateX25519Peer(privateKey, encryptedKeyBytes)
    } else if(encryptedKeyBytes.length === 80) {
        // Indirect decryption
        return await decryptEd25519(encryptedKeyBytes, privateKey)
    } else {
        throw new Error(`Invalid encrypted key length: expected 32 or 80 bytes, got ${encryptedKeyBytes.length}`);
    }
}

export type EncryptionResult = {
    format: string, 
    nonce: Uint8Array, 
    ciphertext: Uint8Array, 
    digest?: Uint8Array,
    cle?: {cles?: {[key: string]: string}, signature: DomainSignature}
    cle_id?: string,
    cleSecrete?: Uint8Array,
    compression?: string,
};

export type EncryptionBase64Result = {
    format: string, 
    nonce: string, 
    ciphertext_base64: string, 
    digest?: string,
    cle?: {cles?: {[key: string]: string}, signature: DomainSignature}
    cle_id?: string,
    cleSecrete?: Uint8Array,
    compression?: string,
};

export function encryptionResultToBase64(value: EncryptionResult): EncryptionBase64Result {
    return {
        format: value.format,
        nonce: multiencoding.encodeBase64(value.nonce),
        ciphertext_base64: multiencoding.encodeBase64(value.ciphertext),
        digest: value.digest ? multiencoding.encodeBase64(value.digest) : undefined,
        cle: value.cle,
        cle_id: value.cle_id,
        cleSecrete: value.cleSecrete,
        compression: value.compression,
    };
}
