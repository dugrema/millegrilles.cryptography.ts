import { digest } from './digest';
import { encodeBase64Nopad, decodeBase64Nopad, baseDecode } from './multiencoding';
import { encryptChacha20Poly1305, decryptChacha20Poly1305 } from './encryption'
import { generateKeypairEd5519, signMessage, verifyMessageSignature } from './ed25519';
import _sodium, { KeyPair } from 'libsodium-wrappers';

type SecretFromEd25519Result = {
    secret: Uint8Array,     // Secret value to use
    peer: string,           // Peer to save as the encrypted key
    peerBytes: Uint8Array,  // Byte value of the peer
    publicKey: Uint8Array,  // Public ed25519 value for the key, can be used to verify a signature associated to this shared key.
    privateKey: Uint8Array, // Private ed25519 value, can be used for signing content associated to this shared key.
};

/**
 * Generate a new shared secret from a Ed25519 public key (e.g. CA or public peer)
 * @param publicKey 
 * @returns The generated secret and x25519 public peer value to save as part of the encrypted key.
 */
export async function secretFromEd25519(publicKey: Uint8Array) : Promise<SecretFromEd25519Result> {
    await _sodium.ready;
    const sodium = _sodium;

    // Convert the provided public key to curve (X25519)
    const x25519PublicKey = sodium.crypto_sign_ed25519_pk_to_curve25519(publicKey);

    // Convert a newly generated Ed25519 keypair to curve (X25519)
    const ed25519Keypair = await generateKeypairEd5519();
    const newX25519PublicKey = sodium.crypto_sign_ed25519_pk_to_curve25519(ed25519Keypair.public);
    const newX25519PrivateKey = sodium.crypto_sign_ed25519_sk_to_curve25519(ed25519Keypair.private);

    // Prepare the shared secret based on the provided public key and newly generated private key
    const sharedSecretKey = sodium.crypto_scalarmult(newX25519PrivateKey, x25519PublicKey);
    const digestedSecret = await digest(sharedSecretKey, {digestName: 'blake2s-256', encoding: 'bytes'});
    if(!ArrayBuffer.isView(digestedSecret)) throw new Error("digest wrong response type");  // Check type
    
    // Convert the public peer value to a string. Allows to serialize it as part of a json message.
    const newPublicX25519String = encodeBase64Nopad(newX25519PublicKey);

    return {
        secret: digestedSecret,
        peer: newPublicX25519String,
        peerBytes: newX25519PublicKey,
        publicKey: ed25519Keypair.public,
        privateKey: ed25519Keypair.private,
    };
}

/**
 * Recalculates a shared secret previously generated from a public CA key. 
 * @param privateKey The Ed25519 private key used to decrypt the value.
 * @param peerPublicKey X25519 public key generated as the encrypted value of a shared secret.
 * @returns Shared secret.
 */
export async function secretFromEd25519PrivateX25519Peer(ed25519PrivateKey: Uint8Array, x25519PublicKey: Uint8Array): Promise<Uint8Array> {
    await _sodium.ready;
    const sodium = _sodium;

    // Convert the ed25519 values to x25519.
    const privateKeyFull = sodium.crypto_sign_seed_keypair(ed25519PrivateKey).privateKey;
    const x25519PrivateKey = sodium.crypto_sign_ed25519_sk_to_curve25519(privateKeyFull);

    // Recalculate and digest the shared secret.
    const sharedSecretKey = sodium.crypto_scalarmult(x25519PrivateKey, x25519PublicKey);
    const digestedSecret = await digest(sharedSecretKey, {digestName: 'blake2s-256', encoding: 'bytes'});
    if(!ArrayBuffer.isView(digestedSecret)) throw new Error("wrong type");  // Check type
    
    return digestedSecret;
}

/**
 * 
 * @param pk Ed25519 public key
 * @returns X25519 public key
 */
export async function convertPublicEd25519toX25519(pk: Uint8Array) {
    await _sodium.ready;
    const sodium = _sodium;
    
    return sodium.crypto_sign_ed25519_pk_to_curve25519(pk);
}

/**
 * 
 * @param sk Ed25519 private key
 * @returns X25519 private key
 */
export async function convertPrivateEd25519ToX25519(sk: Uint8Array) {
    await _sodium.ready;
    const sodium = _sodium;

    const privateKeyFull = sodium.crypto_sign_seed_keypair(sk).privateKey;
    return sodium.crypto_sign_ed25519_sk_to_curve25519(privateKeyFull);
}

export async function encryptEd25519(secretKey: Uint8Array, publicKey: Uint8Array): Promise<string> {
    // Obtenir une nouvelle cle peer pour le chiffrage du secret
    const newKey = await secretFromEd25519(publicKey);
    const publicPeer = newKey.peerBytes;
    // Generate the nonce from the key
    const nonce = (await digest(publicPeer, {digestName: 'blake2s-256', encoding: 'bytes'})).slice(0, 12);
    if(!ArrayBuffer.isView(nonce)) throw new Error("digest - nonce format must be bytes");  // Check format
    const ciphertext = await encryptChacha20Poly1305(secretKey, nonce, newKey.secret);

    // Put key content in a buffer
    const encryptedKeyBuffer = new Uint8Array(80);
    encryptedKeyBuffer.set(newKey.peerBytes, 0); // 32 bytes x25519 public peer
    encryptedKeyBuffer.set(ciphertext, 32);      // 32 bytes encrypted secret key (chacha20-poly1305) + 16 bytes authentication tag
    const encryptedKey = encodeBase64Nopad(encryptedKeyBuffer);

    return encryptedKey;
}

export async function decryptEd25519(key: string | Uint8Array, privateKey: Uint8Array): Promise<Uint8Array> {
    let keyBytes = key;
    if(typeof(keyBytes) === 'string') {
        keyBytes = decodeBase64Nopad(keyBytes);
    }

    // Get shared secret to decrypt key
    const publicPeer = keyBytes.slice(0, 32);
    const sharedSecret = await secretFromEd25519PrivateX25519Peer(privateKey, publicPeer);

    // Decrypt the key
    const ciphertextTag = keyBytes.slice(32, 80);
    const nonce = (await digest(publicPeer, {digestName: 'blake2s-256', encoding: 'bytes'})).slice(0, 12);
    if(!ArrayBuffer.isView(nonce)) throw new Error("digest - nonce format must be bytes");  // Check format

    const cleartext = await decryptChacha20Poly1305(ciphertextTag, nonce, sharedSecret);

    return cleartext;
}

export async function generateX25519KeyPair(): Promise<KeyPair> {
    await _sodium.ready;
    const sodium = _sodium;
    return sodium.crypto_kx_keypair();
}

export async function sharedSecretFromX22519(privateX25519: Uint8Array, peerPublicX25519: Uint8Array): Promise<Uint8Array> {
    await _sodium.ready;
    const sodium = _sodium;
    return sodium.crypto_scalarmult(privateX25519, peerPublicX25519);
    // return await digest(sharedSecretKey, {digestName: 'blake2s-256', encoding: 'bytes'}) as Uint8Array;
}

// ---- Dual-Key v2 Encryption (independent X25519, no Ed->X conversion) ----

const V2_EPH_PUB_LEN = 32;
const V2_SIG_LEN = 64;
const V2_NONCE_LEN = 12;
const V2_CT_TAG_LEN = 48;  // ChaCha20-Poly1305: 32 bytes secret + 16 bytes tag
const V2_TOTAL_LEN = V2_EPH_PUB_LEN + V2_SIG_LEN + V2_NONCE_LEN + V2_CT_TAG_LEN;  // 156

/**
 * Encrypt a 32-byte secret with the v2 format (independent X25519 key).
 * Format: [ephemeral_pub: 32B | ephemeral_sig: 64B | nonce: 12B | ciphertext: 48B] = 156B
 *
 * IMPORTANT: senderX25519Pub is required — the sender's certificate must have the X25519
 * extension (1.2.3.4.7). This blocks v2 encryption for legacy certificates that don't
 * have an independent X25519 key. Use the Ed→X derived key path for backwards-compatible
 * decryption of old messages, but never for encryption.
 *
 * @param recipientX25519Pub - Recipient's independent X25519 public key (32 bytes)
 * @param senderEd25519Priv - Sender's Ed25519 private key (32 bytes seed)
 * @param senderX25519Pub - Sender's independent X25519 public key (32 bytes, proves X25519 extension)
 * @param senderIdmg - Sender's IDMG (for context binding in KDF and signature)
 * @param cleSecrete - 32-byte secret to encrypt
 * @returns Base64-encoded encrypted key (without 'm' multibase prefix)
 */
export async function chiffrerAsymmetriqueV2(
    recipientX25519Pub: Uint8Array,
    senderEd25519Priv: Uint8Array,
    senderX25519Pub: Uint8Array,
    senderIdmg: string,
    cleSecrete: Uint8Array,
): Promise<string> {
    await _sodium.ready;
    const sodium = _sodium;

    if (cleSecrete.length !== 32) {
        throw new Error("cleSecrete must be 32 bytes");
    }
    if (recipientX25519Pub.length !== 32) {
        throw new Error("recipientX25519Pub must be 32 bytes");
    }
    if (senderX25519Pub.length !== 32) {
        throw new Error("senderX25519Pub must be 32 bytes — sender must have X25519 extension");
    }

    // 1. Generate ephemeral X25519 keypair (use libsodium's crypto_kx for X25519)
    const ephKeypair = sodium.crypto_kx_keypair();
    const ephPubBytes = ephKeypair.publicKey;
    const ephPrivBytes = ephKeypair.privateKey;

    // 2. Compute ECDH shared secret (direct X25519 — no conversion)
    const sharedSecret = sodium.crypto_scalarmult(ephPrivBytes, recipientX25519Pub);

    // 3. Context-bound KDF: BLAKE2s-256(shared || sender_idmg || ephemeral_pub)
    const senderIdmgBytes = new TextEncoder().encode(senderIdmg);
    const hashInput = new Uint8Array(32 + senderIdmgBytes.length + 32);
    hashInput.set(sharedSecret, 0);
    hashInput.set(senderIdmgBytes, 32);
    hashInput.set(ephPubBytes, 32 + senderIdmgBytes.length);
    const contextHash = await digest(hashInput, { digestName: 'blake2s-256', encoding: 'bytes' }) as Uint8Array;

    // 4. Derive ChaCha20 key and nonce
    const chachaKey = contextHash;  // Full 32 bytes
    const nonce = contextHash.slice(0, 12);

    // 5. Encrypt with ChaCha20-Poly1305
    const ciphertextTag = await encryptChacha20Poly1305(cleSecrete, nonce, chachaKey);

    // 6. Sign ephemeral key with sender's Ed25519 key (context-bound)
    //    Context: sender_idmg + ephemeral_pub (prevents replay)
    const sigContext = new Uint8Array(senderIdmgBytes.length + 32);
    sigContext.set(senderIdmgBytes, 0);
    sigContext.set(ephPubBytes, senderIdmgBytes.length);
    const ephemeralSigB64 = await signMessage(senderEd25519Priv, sigContext);
    // signMessage returns 'm' + base64 signature, decode it to bytes
    const ephemeralSig = baseDecode(ephemeralSigB64);

    // 7. Build encrypted key blob
    const cleComplete = new Uint8Array(V2_TOTAL_LEN);
    cleComplete.set(ephPubBytes, 0);
    cleComplete.set(ephemeralSig, V2_EPH_PUB_LEN);
    cleComplete.set(nonce, V2_EPH_PUB_LEN + V2_SIG_LEN);
    cleComplete.set(ciphertextTag, V2_EPH_PUB_LEN + V2_SIG_LEN + V2_NONCE_LEN);

    return encodeBase64Nopad(cleComplete);
}

/**
 * Decrypt a v2-format encrypted key (independent X25519 key).
 *
 * @param cleChiffree - Encrypted key (Base64-encoded string or raw bytes)
 * @param recipientX25519Priv - Recipient's independent X25519 private key (32 bytes)
 * @param senderEd25519Pub - Sender's Ed25519 public key (32 bytes, for signature verification)
 * @param senderIdmg - Sender's IDMG (for context binding)
 * @returns Decrypted 32-byte secret
 */
export async function dechiffrerAsymmetriqueV2(
    cleChiffree: string | Uint8Array,
    recipientX25519Priv: Uint8Array,
    senderEd25519Pub: Uint8Array,
    senderIdmg: string,
): Promise<Uint8Array> {
    await _sodium.ready;
    const sodium = _sodium;

    let cleBytes: Uint8Array;
    if (typeof cleChiffree === 'string') {
        cleBytes = decodeBase64Nopad(cleChiffree);
    } else {
        cleBytes = cleChiffree;
    }

    if (cleBytes.length !== V2_TOTAL_LEN) {
        throw new Error(`Invalid v2 encrypted key length: ${cleBytes.length}, expected ${V2_TOTAL_LEN}`);
    }

    // Parse the encrypted key
    const ephPubBytes = cleBytes.slice(0, V2_EPH_PUB_LEN);
    const sigBytes = cleBytes.slice(V2_EPH_PUB_LEN, V2_EPH_PUB_LEN + V2_SIG_LEN);
    const nonce = cleBytes.slice(V2_EPH_PUB_LEN + V2_SIG_LEN, V2_EPH_PUB_LEN + V2_SIG_LEN + V2_NONCE_LEN);
    const ciphertextTag = cleBytes.slice(V2_EPH_PUB_LEN + V2_SIG_LEN + V2_NONCE_LEN);

    // 1. Verify ephemeral key signature using Ed25519
    //    Context: sender_idmg + ephemeral_pub
    const senderIdmgBytes = new TextEncoder().encode(senderIdmg);
    const sigContext = new Uint8Array(senderIdmgBytes.length + 32);
    sigContext.set(senderIdmgBytes, 0);
    sigContext.set(ephPubBytes, senderIdmgBytes.length);

    const valid = await verifyMessageSignature(senderEd25519Pub, sigContext, sigBytes);
    if (!valid) {
        throw new Error("Signature de la cle ephemere invalide");
    }

    // 2. Compute ECDH shared secret (direct X25519 — no conversion)
    const sharedSecret = sodium.crypto_scalarmult(recipientX25519Priv, ephPubBytes);

    // 3. Context-bound KDF (same as encryption)
    const hashInput = new Uint8Array(32 + senderIdmgBytes.length + 32);
    hashInput.set(sharedSecret, 0);
    hashInput.set(senderIdmgBytes, 32);
    hashInput.set(ephPubBytes, 32 + senderIdmgBytes.length);
    const contextHash = await digest(hashInput, { digestName: 'blake2s-256', encoding: 'bytes' }) as Uint8Array;

    // 4. Decrypt with ChaCha20-Poly1305
    const cleDecrypted = await decryptChacha20Poly1305(ciphertextTag, nonce, contextHash);

    return cleDecrypted;
}
