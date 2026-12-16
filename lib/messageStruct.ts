import stringify from 'json-stable-stringify';
import pako from 'pako';

import { digest } from './digest';
import { MessageSigningKey, verifyMessageSignature } from './ed25519';
import { CertificateWrapper } from './certificates';
import { getMgs4CipherWithSecret, getMgs4Decipher } from './encryption.mgs4';
import { decryptEd25519 } from './x25519';
import { decodeBase64Nopad, decodeHex, encodeBase64Nopad, encodeHex } from './multiencoding';
import { DomainSignature } from './keymaster';
import { concatBuffers } from './encryption';
import { getRandom } from './random';
import { CleEntreeV2, TAILLE_CLE_SECRETE, dechiffrerCleSecreteV2, estHybride } from './cleEntree';
import { chiffrerClesV2 } from './selectionneur';
import { encAlgoDepuisNom } from './cryptoAlgos';

export enum MessageKind {
    Document = 0,
    Request = 1,
    Command = 2,
    Transaction = 3,
    Response = 4,
    Event = 5,
    EncryptedResponse = 6,
    MigratedTransaction = 7,
    EncryptedCommand = 8,
}

export type Routage = {domaine?: string, action?: string, partition?: string};

export type PreMigration = {};

export type MessageDecryption = {
    cle_id?: string,
    /**
     * @deprecated Legacy V1 blobs (fingerprint → multibase `encryptEd25519`).
     * L'émission V1 est désactivée depuis la modernisation V2 (décision
     * 2026-12-12, `task.md` §6 Q4) — le champ est conservé pour la **lecture**
     * des anciens messages. Les émetteurs peuplent `clesV2`.
     */
    cles?: Record<string, string>,
    /// Structured V2 key entries (structfix §3.1, D-027/D-033): fingerprint
    /// (hex pubkey) -> cle_entree object. The provenance map is the
    /// legacy/V2 discriminator — V2 entries never live in `cles`.
    clesV2?: Record<string, CleEntreeV2>,
    format: string,
    hachage?: string,
    header?: string,
    nonce?: string,
    signature?: DomainSignature,
    compression?: string,
    verification?: string,
};

export class MilleGrillesMessage {
    estampille: number;  // Timestamp in epoch (seconds)
    kind: MessageKind;  // Message kind
    contenu: string;  // Content of the message. Encoding depends on the kind of message.
    pubkey?: string;  // Public key of the certificate used for signing the message.
    id?: string;  // Unique message identifier. Hex value of the blake2s-256 digest for this message kind.
    routage?: Routage;  // Routing information
    pre_migration?: PreMigration;  // Transaction migration information
    origine?: string;  // System of origin (IDMG)
    dechiffrage?: MessageDecryption;  // Decryption information
    sig: string = '';  // Message signature
    certificat?: string[];  // PEM certificat chain (excluding the CA/root)
    millegrille?: string;  // PEM certificate of the system (CA/root)
    attachements?: Record<string, any>  // Attachments to this message
    [key: string]: any;

    constructor(estampille: number, kind: MessageKind, contenu: string) {
        // Reject malformed messages at construction instead of letting them
        // circulate in an invalid state (kind 0 / estampille 0 are valid values,
        // so these check the type rather than simple truthiness).
        if (typeof estampille !== 'number' || Number.isNaN(estampille)) {
            throw new Error("estampille must be a number");
        }
        if (typeof kind !== 'number' || MessageKind[kind] === undefined) {
            throw new Error("kind must be a valid MessageKind");
        }
        if (typeof contenu !== 'string' || contenu.length === 0) {
            throw new Error("contenu must be a non-empty string");
        }
        this.estampille = estampille;
        this.kind = kind;
        this.contenu = contenu;
    }


    async sign(signingKey: MessageSigningKey) {
        this.pubkey = signingKey.publicKey;
        verifyForKind(this);
        if(!this.id) this.id = await generateMessageId(this);
        this.sig = await(signMessage(this, signingKey));
    }

    async verify() {
        let messageId = await generateMessageId(this);
        if(this.id !== messageId) throw new Error("Message digest is invalid");
        return await verifyMessage(this);
    }

    async getContent(decryptionKey?: MessageSigningKey): Promise<Object> {
        if(![MessageKind.EncryptedResponse, MessageKind.EncryptedCommand].includes(this.kind)) {
            // This is not an encrypted message. The content is a JSON string.
            return JSON.parse(this.contenu);
        }

        // This is an encrytped message.
        if(!decryptionKey) throw new Error("The message is encrypted. The decryption key must be provided.");
        if(!this.dechiffrage) throw new Error("The message is encrypted but is missing the decryption information.");

        let decryptedContent = await decryptMessageContent(decryptionKey, this.kind, this.dechiffrage, this.contenu, true, this.pubkey);

        // Decompress
        return JSON.parse(decryptedContent);
    }
};

/**
 * Verifies a message by kind to find any missing or empty elements.
 * @param message Message to check
 */
function verifyForKind(message: MilleGrillesMessage) {
    const kind = message.kind;
    if(typeof(kind) !== 'number') throw new Error("Kind missing");
    if(!message.pubkey) throw new Error("pubkey missing");
    if(!message.estampille) throw new Error("estampille missing");
    if(!message.contenu) throw new Error("contenu missing");
    if([1,2,3,5,7,8].includes(kind) && !message.routage) throw new Error("routage missing");
    if([6,8].includes(kind) && !message.dechiffrage) throw new Error("dechiffrage missing");
    if(kind === 7 && !message.pre_migration) throw new Error("pre_migration missing");
    if(kind === 8 && !message.origine) throw new Error("origine missing");
}

async function generateMessageId(message: MilleGrillesMessage): Promise<string> {
    const kind = message.kind;
    if(typeof(kind) !== 'number') throw new Error("Kind missing");

    // The digest is done on an array of elements. The array depends on the kind of message.

    let content: any[] = [message.pubkey, message.estampille, message.kind, message.contenu];
    if([0,4].includes(kind)) {
        // Nothing to add
    } else if([1,2,3,5].includes(kind)) {
        content.push(message.routage)
    } else if(kind === 6) {
        content.push(message.dechiffrage)
    } else if(kind === 7) {
        content.push(message.routage)
        content.push(message.pre_migration)
    } else if(kind === 8) {
        content.push(message.routage)
        content.push(message.origine)
        content.push(message.dechiffrage)
    } else {
        throw new Error('Unsupported kind of message');
    }

    // Convert to JSON (properly ordered for dict elements)
    const outputStr = (stringify(content) as string).normalize();
    // Convert to bytes
    const outputBytes = new TextEncoder().encode(outputStr);
    
    // Digest with blake2s-256 to hex
    let digestBytes = await digest(outputBytes, {digestName: 'blake2s-256', encoding: 'bytes'})
    if(typeof(digestBytes) === 'string') throw new Error("digest wrong type");
    let digestString = encodeHex(digestBytes);
    
    return digestString;
}

async function signMessage(message: MilleGrillesMessage, key: MessageSigningKey): Promise<string> {
    if(!message.id) throw new Error("Message id is missing");
    let messageId = decodeHex(message.id);
    let signature = await key.sign(messageId);
    message.certificat = key.certificate.pemChain;
    return signature
}

async function verifyMessage(message: MilleGrillesMessage): Promise<boolean> {
    if(!message.id) throw new Error("Message id is missing");
    let messageId = decodeHex(message.id);
    let signatureBytes = decodeHex(message.sig);
    if(!message.pubkey) throw new Error("pubkey missing");
    let pubkey = decodeHex(message.pubkey);
    return await verifyMessageSignature(pubkey, messageId, signatureBytes);
}

export async function createRoutedMessage(
    signingKey: MessageSigningKey, kind: MessageKind, content: Object, routing: Routage, timestamp?: Date
): Promise<MilleGrillesMessage> {
    if(![1,2,3,5].includes(kind)) throw new Error("createStandardMessage Only supports kinds 1, 2, 3 and 5");
    
    if(!timestamp) timestamp = new Date();
    let timestampEpoch: number = Math.floor(timestamp.getTime() / 1000);
    let contentString = stringify(content) as string;
    let message = new MilleGrillesMessage(timestampEpoch, kind, contentString);
    message.routage = routing;
    await message.sign(signingKey);

    return message
}

export async function createDocument(
    signingKey: MessageSigningKey, content: Object, timestamp?: Date
): Promise<MilleGrillesMessage> {
    return await createSimpleMessage(signingKey, MessageKind.Document, content, timestamp);
}

export async function createResponse(
    signingKey: MessageSigningKey, content: Object, timestamp?: Date
): Promise<MilleGrillesMessage> {
    return await createSimpleMessage(signingKey, MessageKind.Response, content, timestamp);
}

async function createSimpleMessage(
    signingKey: MessageSigningKey, kind: MessageKind, content: Object, timestamp?: Date
): Promise<MilleGrillesMessage> {
    let currentTimestamp = timestamp ?? new Date();
    let timestampEpoch: number = Math.floor(currentTimestamp.getTime() / 1000);
    let contentString = stringify(content) as string;
    let message = new MilleGrillesMessage(timestampEpoch, MessageKind.Document, contentString);
    await message.sign(signingKey);

    return message
}

/**
 * Crée une réponse chiffrée (kind 6) — wrapping V2 par destinataire
 * (modernisation 2026-12-12, `task.md` §6 Q4 / Phase 3).
 *
 * - Clé de contenu: **aléatoire 32 octets** (`key_handling.md` §2 — jamais
 *   dérivée de la clé CA comme dans le chemin V1 legacy).
 * - Wrapping par destinataire via `selectionneur.chiffrerClesV2`: extension
 *   X-Key du certificat (tous algorithmes: x25519/x448/secp384r1/secp521r1);
 *   les entrées vont dans `dechiffrage.clesV2` (fingerprint → `CleEntreeV2`).
 * - **Échec fermé (D-029)**: destinataire sans X-Key → erreur (plus de repli
 *   legacy Ed→X côté émetteur; la compatibilité de **lecture** V1 est
 *   conservée côté récepteur).
 * - Destinataire hybride (X-PQC-Key): repli classique-seul **avec
 *   avertissement** (precedent Python approuvé 2026-12-11) — ML-KEM n'est
 *   pas implémenté côté TypeScript.
 */
export async function createEncryptedResponse(
    signingKey: MessageSigningKey, encryptionKeys: CertificateWrapper[], content: Object, timestamp?: Date
): Promise<MilleGrillesMessage> {

    // Clé de contenu aléatoire (V2) — le chiffteur MGS4 et le wrapping partagent la même clé.
    let cleSecrete = getRandom(TAILLE_CLE_SECRETE);
    let cipher = await getMgs4CipherWithSecret(cleSecrete);

    // Convert content to binary
    let contentBytes = new TextEncoder().encode(stringify(content));
    // Compress — gzip: le récepteur Rust (`dechiffrer` → `gz_to_vec`) exige
    // toujours gzip, et le lecteur Python dispatche sur le champ `compression`
    // ('gz'). pako.Inflate côté TS lit les deux formats (auto-détection), la
    // compatibilité de lecture avec les anciens messages zlib est conservée.
    contentBytes = pako.gzip(contentBytes);

    // Encrypt content, serialize with base64nopad
    let outputBuffers: (Uint8Array | null)[] = [];
    outputBuffers.push(await cipher.update(contentBytes));
    outputBuffers.push(await cipher.finalize());
    outputBuffers = outputBuffers.filter((item): item is Uint8Array => !!item);
    let output = concatBuffers(outputBuffers as Uint8Array[]);

    let contentString = encodeBase64Nopad(output);

    // Wrapping V2 par destinataire (sélecteur): entrées typiques dans clesV2,
    // échec fermé si un destinataire n'a pas d'extension X-Key (D-029).
    let clesV2 = await chiffrerClesV2(cleSecrete, encryptionKeys, signingKey.getEd25519Seed(), []);

    // Populate decryption information
    let decryption: MessageDecryption = {
        clesV2,
        format: 'mgs4',
        nonce: encodeBase64Nopad(cipher.header),
        compression: 'gz',
    }

    if(!timestamp) timestamp = new Date();
    let timestampEpoch: number = Math.floor(timestamp.getTime() / 1000);
    let message = new MilleGrillesMessage(timestampEpoch, MessageKind.EncryptedResponse, contentString);
    message.dechiffrage = decryption;
    await message.sign(signingKey);

    return message;
}

/**
 * Crée une commande chiffrée (kind 8) — wrapping V2 par destinataire
 * (modernisation 2026-12-12, `task.md` §6 Q4 / Phase 3). Mêmes règles que
 * {@link createEncryptedResponse}: clé de contenu aléatoire, entrées V2 dans
 * `dechiffrage.clesV2` via le sélecteur, échec fermé sans X-Key (D-029),
 * repli classique-seul journalisé pour les destinataires hybrides.
 *
 * La `DomainSignature` (domaines de la commande) est conservée pour la
 * structure de fil — elle est signée avec la clé de contenu V2 aléatoire.
 */
export async function createEncryptedCommand(
    signingKey: MessageSigningKey, encryptionKeys: CertificateWrapper[], content: Object, routing: Routage, timestamp?: Date
): Promise<MilleGrillesMessage> {
    // Clé de contenu aléatoire (V2) — jamais dérivée de la clé CA (key_handling.md §2).
    let cleSecrete = getRandom(TAILLE_CLE_SECRETE);
    let cipher = await getMgs4CipherWithSecret(cleSecrete);

    let idmg = signingKey.certificate.certificate.subjectName.getField('O').pop();

    // Convert content to binary
    let contentBytes = new TextEncoder().encode(stringify(content));
    // Compress
    contentBytes = pako.gzip(contentBytes);

    // Encrypt content, serialize with base64nopad
    let outputBuffers: (Uint8Array | null)[] = [];
    outputBuffers.push(await cipher.update(contentBytes));
    outputBuffers.push(await cipher.finalize());
    outputBuffers = outputBuffers.filter((item): item is Uint8Array => !!item);
    let output = concatBuffers(outputBuffers as Uint8Array[]);
    let contentString = encodeBase64Nopad(output);

    // Wrapping V2 par destinataire (sélecteur) — domaines de la commande pour
    // le payload signé du keyId (cohérent avec la DomainSignature ci-dessous).
    let domaines = routing.domaine ? [routing.domaine] : [];
    let clesV2 = await chiffrerClesV2(cleSecrete, encryptionKeys, signingKey.getEd25519Seed(), domaines);

    let domainSignature = new DomainSignature(domaines, 1);
    await domainSignature.sign(cleSecrete);

    // Populate decryption information
    let decryption: MessageDecryption = {
        clesV2,
        format: 'mgs4',
        nonce: encodeBase64Nopad(cipher.header),
        compression: 'gz',
        signature: domainSignature,
    }

    if(!timestamp) timestamp = new Date();
    let timestampEpoch: number = Math.floor(timestamp.getTime() / 1000);
    let message = new MilleGrillesMessage(timestampEpoch, MessageKind.EncryptedCommand, contentString);
    message.routage = routing;
    message.dechiffrage = decryption;
    message.origine = idmg;
    await message.sign(signingKey);

    return message;
}

/**
 * Déchiffre une entrée V2 classique avec la clé de chiffrement du destinataire
 * **dont l'algo correspond** à `entry.encAlgo` (déchiffrement croisé refusé —
 * échec fermé). La clé peut être un `CryptoKey` non-extractable (Subtle) ou
 * des octets bruts (repli noble).
 */
async function dechiffrerEntreeV2(
    entry: CleEntreeV2, decryptionKey: MessageSigningKey, pubId: string, senderPubkey?: string,
): Promise<Uint8Array> {
    const algo = encAlgoDepuisNom(entry.encAlgo);
    if(!algo) throw new Error(`messageStruct: algorithme d'entrée V2 inconnu (${entry.encAlgo})`);
    const cle = decryptionKey.getCleChiffrement(algo);
    if(!cle) {
        throw new Error(
            `messageStruct: entrée V2 (${entry.encAlgo}) pour ${pubId.slice(0, 16)}… mais aucune clé de déchiffrement ${algo} ` +
            `(${decryptionKey.cleChiffrement ? `clé disponible: ${decryptionKey.cleChiffrement.algo}` : 'aucune clé de chiffrement'}) — échec fermé`,
        );
    }
    if(!senderPubkey) throw new Error("V2 key entry requires the sender public key for keyId verification");
    return await dechiffrerCleSecreteV2(entry, cle.privateKey, decodeHex(senderPubkey));
}

async function decryptMessageContent(
    decryptionKey: MessageSigningKey, kind: MessageKind, decryption: MessageDecryption, content: string, compressed?: boolean,
    senderPubkey?: string,
): Promise<string> {
    let pubId = decryptionKey.publicKey;
    if(!decryption.nonce) throw new Error("nonce missing");
    const headerBytes = decodeBase64Nopad(decryption.nonce);

    let secretKey: Uint8Array;
    // Structured V2 entries take priority (clesV2 map) — structfix §3.1: la map
    // de provenance est le discriminateur. Le wrap V1 dual-use étant désactivé
    // côté émetteur (Rust chiffrer_cles_v2), les messages récents ne portent
    // des entrées que dans clesV2 pour les destinataires avec X-Key.
    const v2Entry = decryption.clesV2?.[pubId];
    if(v2Entry) {
        // Rejet franc des entrées hybrides (ML-KEM) **avant** toute vérification
        // de clé: le motif du refus doit être explicite même si le destinataire
        // ne possède pas de clé classique (décision key_handling.md §7).
        if(estHybride(v2Entry)) {
            const msg = `messageStruct: entrée hybride (${v2Entry.pqcEncAlgo}) reçue — le déchiffrement ML-KEM n'est pas implémenté côté TypeScript (rejet franc)`;
            console.warn(msg);
            throw new Error(msg);
        }
        secretKey = await dechiffrerEntreeV2(v2Entry, decryptionKey, pubId, senderPubkey);
    } else {
        const encryptedKey = decryption.cles?.[pubId];
        if(!encryptedKey) throw new Error("No matching key found to decrypt message");
        if(encryptedKey.trimStart().startsWith('{')) {
            // Format intermédiaire de dev (pré-structfix): entrée V2 sérialisée
            // en JSON-string dans la map legacy cles. Conservé pour lire les
            // anciens messages; le fil actuel utilise la map clesV2 (objet).
            const entry: CleEntreeV2 = JSON.parse(encryptedKey);
            if(estHybride(entry)) {
                const msg = `messageStruct: entrée hybride (${entry.pqcEncAlgo}) reçue — le déchiffrement ML-KEM n'est pas implémenté côté TypeScript (rejet franc)`;
                console.warn(msg);
                throw new Error(msg);
            }
            secretKey = await dechiffrerEntreeV2(entry, decryptionKey, pubId, senderPubkey);
        } else {
            // Legacy V1 wrap (compat lecture côté récepteur — émetteur désactivé):
            // conversion Ed→X avec la clé Ed25519 (D-026).
            let privateKey = decryptionKey.key.private.slice(0, 32);  // The key has the private + public components.
            secretKey = await decryptEd25519(encryptedKey, privateKey);
        }
    }

    let decipher = await getMgs4Decipher(secretKey, headerBytes);
    let contentBytes = decodeBase64Nopad(content);
    let outputBuffers: (Uint8Array | null)[] = [];
    outputBuffers.push(await decipher.update(contentBytes));
    outputBuffers.push(await decipher.finalize());
    outputBuffers = outputBuffers.filter((item): item is Uint8Array => !!item);
    let output = concatBuffers(outputBuffers as Uint8Array[]);

    if(compressed) {
        // Prevent decompression bomb attacks by limiting the accumulated output
        // size. Stream the inflate so the guard fires *before* the full plaintext
        // is allocated, instead of after pako.ungzip has already materialised it.
        const maxDecompressedSize = 10 * 1024 * 1024; // 10 MB limit
        const chunks: Uint8Array[] = [];
        let total = 0;
        let endStatus: number | undefined;
        let endMessage: string | undefined;
        const inflater = new pako.Inflate({ chunkSize: 64 * 1024 });
        inflater.onData = (chunk: Uint8Array) => {
            total += chunk.length;
            if (total > maxDecompressedSize) {
                throw new Error("Decompressed content exceeds maximum allowed size");
            }
            chunks.push(chunk);
        };
        inflater.onEnd = (status: number) => {
            endStatus = status;
            endMessage = inflater.msg;
        };
        inflater.push(output, true);
        if (endStatus === undefined || endStatus !== 0) {
            throw new Error(`Failed to decompress message content: ${endMessage ?? String(endStatus)}`);
        }
        output = concatBuffers(chunks);
    }

    return new TextDecoder().decode(output);
}

export function parseMessage(message: string): MilleGrillesMessage {
    let obj = JSON.parse(message);
    
    // Create an instance
    let m = new MilleGrillesMessage(obj.estampille, obj.kind, obj.contenu);

    // Copy all fields
    Object.keys(obj).forEach(key=>{
        if(key in m && !m[key]) {
            m[key] = obj[key];
        }
    })
    
    return m;
}
