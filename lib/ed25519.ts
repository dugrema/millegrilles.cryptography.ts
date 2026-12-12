import _sodium from 'libsodium-wrappers';
import { getRandom } from './random';
import { baseEncode, baseDecode, decodeHex, encodeHex } from './multiencoding';
import { CertificateWrapper, loadPrivateKeyEd25519, splitCertificatePems, wrapperFromPems } from './certificates';

type Ed25519KeyPair = {public: Uint8Array, private: Uint8Array};

export async function generateKeypairEd5519(seed?: Uint8Array): Promise<Ed25519KeyPair> {
    await _sodium.ready;
    const sodium = _sodium;

    if(seed) {
        if(seed.length != 32) throw new Error("Seed length must be 32 bytes");
    } else {
        seed = getRandom(32)
    }
    
    const newKey = sodium.crypto_sign_seed_keypair(seed);
    return {public: newKey.publicKey, private: newKey.privateKey};
}

export async function signMessage(privateKey: Uint8Array, digest: string | Uint8Array): Promise<string> {
    await _sodium.ready;
    const sodium = _sodium;

    if(typeof(digest) === 'string') {
        digest = decodeHex(digest);
    }

    const privateKeyFull = sodium.crypto_sign_seed_keypair(privateKey).privateKey;
    const signature = sodium.crypto_sign_detached(digest, privateKeyFull);
    return baseEncode('base64', signature);
}

export async function verifyMessageSignature(publicKey: Uint8Array, digest: string | Uint8Array, signature: string | Uint8Array) {
    await _sodium.ready;
    const sodium = _sodium;

    if(typeof(digest) === 'string') {
        digest = decodeHex(digest);
    }

    if(typeof(signature) === 'string') {
        signature = baseDecode(signature);
    }

    const result = sodium.crypto_sign_verify_detached(signature, digest, publicKey);
    if(!result) throw new Error("Signature verification failed");
    return true;
}

export async function messageSigningKeyFromBytes(privateKey: Uint8Array, certificate: Array<string>, caPem?: string) {
    let wrapper = new CertificateWrapper(certificate, caPem);
    let keypair = await generateKeypairEd5519(privateKey);
    return new MessageSigningKey(keypair, wrapper);
}

export class MessageSigningKey {
    key: Ed25519KeyPair;
    publicKey: string;
    certificate: CertificateWrapper;
    // v2 independent X25519 encryption key (for encrypting to other users)
    x25519PrivateKey?: Uint8Array;

    constructor(key: Ed25519KeyPair, certificate: CertificateWrapper, x25519PrivateKey?: Uint8Array) {
        this.key = key;
        this.publicKey = encodeHex(key.public);
        this.certificate = certificate;
        this.x25519PrivateKey = x25519PrivateKey;
    }

    async sign(value: Uint8Array) {
        await _sodium.ready;
        const sodium = _sodium;
        const signature = sodium.crypto_sign_detached(value, this.key.private);
        return encodeHex(signature);
    }

    async verify(signature: Uint8Array, value: Uint8Array): Promise<boolean> {
        await _sodium.ready;
        const sodium = _sodium;
        const result = sodium.crypto_sign_verify_detached(signature, value, this.key.public);
        if(!result) throw new Error("Signature verification failed");
        return result
    }

    getChain() {
        return this.certificate.pemChain;
    }

    /** Returns the X25519 private key bytes for v2 encryption, or undefined if not available. */
    getPrivateX25519(): Uint8Array | undefined {
        return this.x25519PrivateKey;
    }

    /**
     * Ed25519 seed (32 bytes) — la graine de la clé de signature, c.-à-d. les
     * 32 premiers octets de la clé privée libsodium étendue (seed‖public).
     * Utilisée pour signer le `keyId` des entrées V2 (`chiffrerCleSecreteV2`):
     * le destinataire vérifie la signature contre la pubkey Ed25519 du
     * certificateur du message (`message.pubkey`).
     */
    getEd25519Seed(): Uint8Array {
        return this.key.private.slice(0, 32);
    }
}

export async function newMessageSigningKey(privateKey: Uint8Array, certificate: CertificateWrapper): Promise<MessageSigningKey> {
    let keypair = await generateKeypairEd5519(privateKey);
    return new MessageSigningKey(keypair, certificate)
}

export async function newMessageSigningKeyWithX25519(
    privateKey: Uint8Array, certificate: CertificateWrapper, x25519PrivateKey: Uint8Array
): Promise<MessageSigningKey> {
    let keypair = await generateKeypairEd5519(privateKey);
    return new MessageSigningKey(keypair, certificate, x25519PrivateKey);
}

export async function messageSigningKeyFromBytesWithX25519(
    privateKey: Uint8Array, certificate: Array<string>, x25519PrivateKey: Uint8Array | undefined, caPem?: string
): Promise<MessageSigningKey> {
    let wrapper = new CertificateWrapper(certificate, caPem);
    let keypair = await generateKeypairEd5519(privateKey);
    return new MessageSigningKey(keypair, wrapper, x25519PrivateKey);
}

export async function loadSigningKeyFromPems(
    privateKeyPem: string,
    certificateChain: string,
    caPem: string,
    password?: string,
) {
    let certificatChainList = splitCertificatePems(certificateChain);
    let certificateWrapper = wrapperFromPems(certificatChainList, caPem);
    let privateKey = await loadPrivateKeyEd25519(privateKeyPem, password);
    return await newMessageSigningKey(privateKey, certificateWrapper);
}
