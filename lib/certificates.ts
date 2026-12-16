import {
  BasicConstraintsExtension,
  X509Certificate,
  Extension,
  Pkcs10CertificateRequest,
  Pkcs10CertificateRequestGenerator,
  KeyUsagesExtension,
  KeyUsageFlags,
  X509CertificateVerifyParams,
  PublicKey,
} from "@peculiar/x509";
import {
  baseEncode,
  encodeHex,
  getMultihashBytes,
  decodeBase64,
  encodeBase64,
} from "./multiencoding";
import { digest } from "./digest";
import { AsnConvert, OctetString } from "@peculiar/asn1-schema";
import { CertificationRequest } from "@peculiar/asn1-csr";
import { PrivateKeyInfo } from "@peculiar/asn1-asym-key";
import { AlgorithmIdentifier, Certificate } from "@peculiar/asn1-x509";
import {
  PrivateKey as PrivateKeyPkcs8,
  PrivateKeyInfo as PrivateKeyInfoPkcs8,
} from "@peculiar/asn1-pkcs8";
import { decryptPrivateKeyPem, isEncryptedPrivateKeyPem } from "./pkcs8";
import { MilleGrillesMessage } from "./messageStruct";
import { verifyMessageSignature } from "./ed25519";
import {
  CleChiffrementGeneree,
  genererCleChiffrement,
  pemClePriveeBrute,
  selectionnerAlgoGeneration,
} from "./cryptoProvider";
import {
  EncAlgo,
  PqcKeyInfo,
  XKeyInfo,
  construireValeurExtensionXKey,
  encAlgoDepuisCode,
  encAlgoDepuisNom,
  estCleCryptoKey,
  longueurClePublique,
  longueurClePubliquePqc,
  pqcAlgoDepuisCode,
} from "./cryptoAlgos";

export { isEncryptedPrivateKeyPem };

// Custom x509v3 OID extensions for MilleGrille certificates
const OID_EXCHANGES = "1.2.3.4.0";
const OID_ROLES = "1.2.3.4.1";
const OID_DOMAINS = "1.2.3.4.2";
const OID_USERID = "1.2.3.4.3";
const OID_ADMIN_GRANTS = "1.2.3.4.4";
const OID_DOMAIN_GRANTS = "1.2.3.4.5";
const OID_ENCRYPTION_KEY = "1.2.3.4.7";
const OID_PQC_ENCRYPTION_KEY = "1.2.3.4.8";

export const OIDS = {
  OID_EXCHANGES,
  OID_ROLES,
  OID_DOMAINS,
  OID_USERID,
  OID_ADMIN_GRANTS,
  OID_DOMAIN_GRANTS,
  OID_ENCRYPTION_KEY,
  OID_PQC_ENCRYPTION_KEY,
};

// Clock-skew tolerance when checking certificate validity periods (notBefore /
// notAfter). A small window avoids rejecting valid chains due to drift between
// the validating host and the certificate issuer.
const CERT_VALIDITY_SKEW_MS = 5 * 60 * 1000; // 5 minutes

export async function verifyCertificatePem(
  certificatePems: string[],
  caCertPem: string,
  date?: Date | false,
): Promise<boolean> {
  // Load the CA certificate
  const caCert = new X509Certificate(caCertPem);

  // Map the PEMs to certificate objects
  let chain = certificatePems.map((item) => new X509Certificate(item));

  return await verifyCertificate(chain, caCert, date);
}

export async function verifyCertificate(
  chain: X509Certificate[],
  ca: X509Certificate,
  date?: Date | false,
): Promise<boolean> {
  // Ensure CA certificate has the CA extension flag.
  const caExtensions = ca.getExtension("2.5.29.19") as BasicConstraintsExtension;
  if (caExtensions && caExtensions.ca !== true) throw new Error("Invalid CA certificate");

  // Determine how the certificate validity period should be checked.
  //   Date           -> validate the chain at that specific moment
  //   false          -> skip the validity-period checks entirely
  //   null/undefined -> validate against the current clock
  let validationDate: Date | undefined;
  let skipDateCheck = false;
  if (date instanceof Date) {
    validationDate = date;
  } else if (date === false) {
    skipDateCheck = true;
  } else if (date == null) {
    validationDate = new Date(); // Use current date
  } else {
    throw new Error(
      "Bad value for date. Must be a Date object, false or null.",
    );
  }

  let certs = [...chain];
  // Add the CA cert (self-signed).
  certs.push(ca);

  // Reverse to verify the certificate chain in order (CA/intermediary first).
  certs.reverse();

  let parentKey: PublicKey | undefined = ca.publicKey; // Initialise verification with the CA key (self-signed, checks itself)
  for (let cert of certs) {
    if (!parentKey)
      throw new Error(
        "Invalid chain, at least one signing certificate does not have the CA flag",
      );
    const result = await verifyCertficateKeys(cert, parentKey, {
      date: validationDate,
      signatureOnly: false,
      skipDateCheck,
    });
    if (!result) {
      // console.warn("invalid certificate (result:%O), %O (parentKey: %O)", result, cert, parentKey);
      throw new Error("Invalid certificate");
    }

    const basicExtensions = cert.getExtension("2.5.29.19") as BasicConstraintsExtension;
    if (basicExtensions && basicExtensions.ca === true) {
      // This is a CA cert (root, intermediary). Use current publicKey to check next certificate.
      parentKey = cert.publicKey;
    } else {
      // This is a leaf certificate. Ensure no other certificates are present by crashing if any.
      parentKey = undefined;
    }
  }

  return true;
}

// Toggled when Ed25519 is not supported by Subtle.
let subtleModeEd25519 = true;

// From @peculiar/x-509
/**
 * Validates a certificate signature. Mostly taken from @peculiar/x-509, added fallback on libsodium if Ed25519 is not available for Subtle.
 * @param params Verification parameters
 * @param crypto Crypto provider. Default is from CryptoProvider
 */
async function verifyCertficateKeys(
  cert: X509Certificate,
  parentKey: PublicKey,
  params: X509CertificateVerifyParams & { skipDateCheck?: boolean },
): Promise<boolean> {
  if (!parentKey)
    throw new Error("Missing parentKey key to validate the certificate");

  // Extract information to verify certificate signature
  const signature = new Uint8Array(cert.signature);
  const algorithmEd25519 = cert.signatureAlgorithm.name === "Ed25519";
  const certTbs = AsnConvert.parse(cert.rawData, Certificate);
  const tbs = AsnConvert.serialize(certTbs.tbsCertificate);
  const tbsView = new Uint8Array(tbs);

  // Support a fallback on libsodium if Subtle does not support Ed25519 natively
  let ok = false;
  if (!algorithmEd25519 || subtleModeEd25519) {
    let publicKeyExported: CryptoKey | undefined;
    try {
      publicKeyExported = await parentKey.export();
    } catch (err) {
      console.info("Subtle does not support Ed25519, reverting to libsodium");
      subtleModeEd25519 = false;
      ok = await verifyCertificateLibsodium(tbsView, signature, parentKey);
    }
    if (!algorithmEd25519 || subtleModeEd25519) {
      if (publicKeyExported) {
        ok = await crypto.subtle.verify(
          "Ed25519",
          publicKeyExported,
          signature,
          tbsView,
        );
      } else {
        ok = await verifyCertificateLibsodium(tbsView, signature, parentKey);
      }
    }
  } else {
    ok = await verifyCertificateLibsodium(tbsView, signature, parentKey);
  }

  if (params.signatureOnly) {
    return ok;
  } else if (params.skipDateCheck) {
    // Caller explicitly opted out of validity-period checks.
    return ok;
  } else {
    const date = params.date ?? new Date();
    const time = date.getTime();
    // Inclusive bounds plus a skew tolerance: notAfter is the last valid moment,
    // and clocks may drift a few minutes between issuer and validator.
    return (
      ok &&
      cert.notBefore.getTime() - CERT_VALIDITY_SKEW_MS <= time &&
      time <= cert.notAfter.getTime() + CERT_VALIDITY_SKEW_MS
    );
  }
}

/**
 * Check the certificate signature
 * @param tbs
 * @param signature
 * @param parentKey
 * @returns
 */
async function verifyCertificateLibsodium(
  tbs: Uint8Array,
  signature: Uint8Array,
  parentKey: PublicKey,
) {
  // Rip-out the ASN formatting on the Ed25519 public key.
  const rawKey = new Uint8Array(
    parentKey.rawData.slice(parentKey.rawData.byteLength - 32),
  );
  // Verify with libsodium
  return await verifyMessageSignature(rawKey, tbs, signature);
}

export type MilleGrillesCertificateExtensions = {
  exchanges?: string[];
  roles?: string[];
  domains?: string[];
  userId?: string;
  commonName?: string;
  adminGrants?: string[];
  domainGrants?: string[];
  /**
   * Clé classique de chiffrement (extension X-Key, OID 1.2.3.4.7) — algo +
   * clé publique brute au format wire (x25519 32 o, x448 56 o, secp384r1
   * 96 o = X‖Y, secp521r1 132 o = X‖Y). `undefined` pour les certificats
   * legacy sans extension ou avec un code/longueur inattendu (échec fermé
   * en aval).
   */
  xKey?: XKeyInfo;
  /**
   * Clé PQC de chiffrement (extension X-PQC-Key, OID 1.2.3.4.8) — analyse
   * seule: le chiffrement hybride ML-KEM n'est pas implémenté côté TS.
   */
  pqcKey?: PqcKeyInfo;
  /**
   * @deprecated Utiliser `xKey` (tous algorithmes). Conservé pour la
   * compatibilité: clé publique X25519 seule, ou `undefined` si l'extension
   * X-Key porte un autre algo.
   */
  /// X25519 public key for encryption (independent key, not derived from Ed25519).
  /// Format: [version: 1 byte][x25519_public: 32 bytes]
  encryptionKeyX25519?: Uint8Array;
};

/**
 * Wrapper for a X509 certificate. Adds MilleGrilles specific features.
 */
export class CertificateWrapper {
  readonly certificate: X509Certificate;
  readonly chain: X509Certificate[];
  readonly millegrille?: X509Certificate;
  readonly pemChain: string[];
  readonly pemMillegrille?: string;
  extensions?: MilleGrillesCertificateExtensions;

  constructor(pemChain: string[], pemMillegrille?: string) {
    // Save PEMs for future reference (e.g. when signing). Cleanup \r.
    this.pemChain = pemChain.map((item) => {
      return item.replace(/\r/g, "");
    });
    if (pemMillegrille) {
      this.pemMillegrille = pemMillegrille.replace(/\r/g, "");
    }

    // Map the PEMs to certificate objects
    this.chain = this.pemChain.map((item) => new X509Certificate(item));
    if (this.pemMillegrille) {
      this.millegrille = new X509Certificate(this.pemMillegrille);
    }

    // Point to main certificate for easier reference
    this.certificate = this.chain[0];
  }

  populateExtensions() {
    this.extensions = extractMillegrillesExtensions(this.certificate);
  }

  async verify(ca?: X509Certificate, date?: Date | false): Promise<boolean> {
    const certificate = ca || this.millegrille;
    if (!certificate)
      throw new Error("The CA certificate must be provided");
    return await verifyCertificate(this.chain, certificate, date);
  }

  getPublicKey(): string {
    const publicKey = this.certificate.publicKey;
    if (publicKey.algorithm.name !== "Ed25519")
      throw new Error("Unsupported algorithm");
    // Extract the EC public key from this ASN.1 structure
    const publicKeySlice = publicKey.rawData.slice(
      publicKey.rawData.byteLength - 32,
    );
    // Return in hex format
    return encodeHex(publicKeySlice);
  }

  getMillegrillePublicKey(): string {
    if (!this.millegrille)
      throw new Error("The millegrille certificate was not provided");

    const publicKey = this.millegrille.publicKey;
    if (publicKey.algorithm.name !== "Ed25519")
      throw new Error("Unsupported algorithm");
    // Extract the EC public key from this ASN.1 structure
    const publicKeySlice = publicKey.rawData.slice(
      publicKey.rawData.byteLength - 32,
    );

    // Return in hex format
    return encodeHex(publicKeySlice);
  }

  getCommonName(): string {
    const subject = this.certificate.subjectName;
    // RelativeName order is significant; the first CN is the subject name.
    const cnField = subject.getField("CN")[0];
    return cnField ?? "";
  }

  /**
   * Get the independent X25519 public key from the certificate extension.
   * Returns undefined for legacy certificates (without the extension) or when
   * the X-Key extension carries a different algorithm (use `getXKey()`).
   */
  getX25519EncryptionKey(): Uint8Array | undefined {
    return this.extensions?.encryptionKeyX25519;
  }

  /**
   * Clé classique de chiffrement du certificat (extension X-Key, OID
   * 1.2.3.4.7): algo + clé publique brute. `undefined` si absente ou
   * illisible (les appelants doivent échouer de façon fermée).
   */
  getXKey(): XKeyInfo | undefined {
    return this.extensions?.xKey;
  }

  /**
   * Clé PQC du certificat (extension X-PQC-Key, OID 1.2.3.4.8) — analyse
   * seule (ML-KEM non implémenté côté TS). `undefined` si absente.
   */
  getPqcKey(): PqcKeyInfo | undefined {
    return this.extensions?.pqcKey;
  }
}

/**
 * Extracts any MilleGrilles specific extensions with their meaning.
 * @param certificate
 * @returns Extensions present in the certificate.
 */
function extractMillegrillesExtensions(
  certificate: X509Certificate,
): MilleGrillesCertificateExtensions {
  const exchanges = readExtensionListValue(
    certificate.getExtension(OID_EXCHANGES),
  );
  const roles = readExtensionListValue(certificate.getExtension(OID_ROLES));
  const domains = readExtensionListValue(certificate.getExtension(OID_DOMAINS));
  const userId = readExtensionValue(certificate.getExtension(OID_USERID));
  const adminGrants = readExtensionListValue(
    certificate.getExtension(OID_ADMIN_GRANTS),
  );
  const domainGrants = readExtensionListValue(
    certificate.getExtension(OID_DOMAIN_GRANTS),
  );
  // Parse X-Key encryption key extension: [algo: 1 byte][raw public key]
  const xKey = readXKeyExtension(certificate.getExtension(OID_ENCRYPTION_KEY));
  // Parse X-PQC-Key extension: [algo: 1 byte][raw public key] (analyse seule)
  const pqcKey = readPqcKeyExtension(certificate.getExtension(OID_PQC_ENCRYPTION_KEY));

  // Make availble for times when the certificate is transferred as a proxy (comlink).
  const commonName = certificate.subjectName.getField("CN")[0];

  const extensions: MilleGrillesCertificateExtensions = {
    exchanges,
    roles,
    domains,
    userId,
    adminGrants,
    domainGrants,
    commonName,
    xKey,
    pqcKey,
    // Compatibilité: alias X25519 (undefined si l'algo est un autre).
    encryptionKeyX25519: xKey && xKey.algo === "x25519" ? xKey.publicKey : undefined,
  };

  return extensions;
}

function readExtensionListValue(extension: Extension | null) {
  if (!extension) return undefined;
  const decodedValue = new TextDecoder().decode(extension.value);
  return decodedValue.split(",");
}

function readExtensionValue(extension: Extension | null) {
  if (!extension) return undefined;
  return new TextDecoder().decode(extension.value);
}

/**
 * Read the X-Key encryption key from a certificate extension.
 * Format: [algo: 1 byte][raw public key] — algo codes: 0x01 x25519 (32 o),
 * 0x02 x448 (56 o), 0x03 secp384r1 (96 o = X‖Y), 0x04 secp521r1 (132 o = X‖Y).
 * @param extension
 * @returns XKeyInfo (algo + clé publique brute) or undefined when the
 *          extension is absent, has an unknown algo code, or a wrong key
 *          length (fail-closed: callers must treat undefined as "no usable
 *          classical encryption key").
 */
function readXKeyExtension(extension: Extension | null): XKeyInfo | undefined {
  if (!extension) return undefined;
  const value = new Uint8Array(extension.value);
  if (value.length < 1) return undefined;
  const algo = encAlgoDepuisCode(value[0]);
  if (!algo) return undefined;
  const expected = longueurClePublique(algo);
  if (value.length !== 1 + expected) return undefined;
  return { algo, publicKey: value.slice(1) };
}

/**
 * Read the X-PQC-Key (ML-KEM) from a certificate extension.
 * Format: [algo: 1 byte][raw public key] — 0x01 mlkem-512 (800 o),
 * 0x02 mlkem-768 (1184 o), 0x03 mlkem-1024 (1568 o). Analyse seule en TS.
 * @returns PqcKeyInfo or undefined (absente, code inconnu ou longueur erronée).
 */
function readPqcKeyExtension(extension: Extension | null): PqcKeyInfo | undefined {
  if (!extension) return undefined;
  const value = new Uint8Array(extension.value);
  if (value.length < 1) return undefined;
  const algo = pqcAlgoDepuisCode(value[0]);
  if (!algo) return undefined;
  const expected = longueurClePubliquePqc(algo);
  if (value.length !== 1 + expected) return undefined;
  return { algo, publicKey: value.slice(1) };
}

export function wrapperFromPems(
  pems: string[],
  ca?: string,
): CertificateWrapper {
  return new CertificateWrapper(pems, ca);
}

/**
 * Generate a MilleGrilles identifier (IDMG).
 * @param ca CA certificate for the MilleGrille.
 * @returns The IDMG for this certificate.
 */
export async function getIdmg(ca: X509Certificate | string) {
  if (typeof ca === "string") {
    let cleanCert = ca.replace(/\r/g, "");
    ca = new X509Certificate(cleanCert);
  }

  // Get the public key digest using blake2s-256
  const certDigest = await digest(new Uint8Array(ca.rawData), {
    encoding: "bytes",
    digestName: "blake2s-256",
  });
  if (!ArrayBuffer.isView(certDigest)) throw new Error("wrong encoding");

  // Encode with multihash
  // Legacy multihashes v4 code 0xb260 for blake2s-256
  let certMhDigest = getMultihashBytes(
    { code: 0xb260, length: 32 },
    new Uint8Array(certDigest),
  );

  // Prepare expiration date to fit in 32 bytes
  const expirationDateBuffer = _idmgExpirationTo32Uint(ca.notAfter);

  let outputBuffer = new Uint8Array(41);
  outputBuffer.set([0x2], 0); // Version 2
  outputBuffer.set(expirationDateBuffer, 1); // 4 bytes for the expiration date
  outputBuffer.set(certMhDigest, 5); // Multihash of the public key

  return baseEncode("base58btc", outputBuffer);
}

function _idmgExpirationTo32Uint(notAfter: Date): Uint8Array {
  const dateExpEpoch_1000 = Math.ceil(notAfter.getTime() / 1000000);
  const bufferExpiration = new ArrayBuffer(4);
  const view32Uint = new Uint32Array(bufferExpiration);
  view32Uint[0] = dateExpEpoch_1000;

  return new Uint8Array(bufferExpiration);
}

// Full certificate PEM block. The BEGIN marker is anchored to a line start and
// the body is matched non-greedily, so text sitting between blocks (or before
// the first one) is dropped, the BEGIN header is always preserved, and a marker
// that happens to appear inside a block cannot split it in half.
const CERTIFICATE_PEM_BLOCK_RE =
  /^-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/gm;

/**
 * Split a concatenated PEM string into individual certificate blocks.
 * Each returned block is self-contained: it includes both the BEGIN and END
 * headers, so callers can parse every element on its own.
 * @param pems PEM string holding one or more certificates.
 * @returns One string per certificate; empty array if none are found.
 */
export function splitCertificatePems(pems: string) {
  return pems.match(CERTIFICATE_PEM_BLOCK_RE) ?? [];
}

const KEY_BEGIN = "-----BEGIN PRIVATE KEY-----";
const KEY_END = "-----END PRIVATE KEY-----";

const OID_ED25519 = "1.3.101.112";

/**
 * Load an Ed25519 private key from a PKCS#8 PEM. Password-protected
 * `ENCRYPTED PRIVATE KEY` blocks (PBES2) are decrypted first.
 * @param pem PKCS#8 private key PEM, plain or encrypted.
 * @param password Password of an encrypted key. Ignored when the key is plain.
 * @returns The 32-byte Ed25519 private key seed.
 */
export async function loadPrivateKeyEd25519(
  pem: string,
  password?: string,
): Promise<Uint8Array> {
  return extractEd25519Seed(await privateKeyDer(pem, password));
}

/**
 * Same as `loadPrivateKeyEd25519`, returning the plain (unencrypted) PKCS#8 PEM
 * instead of the raw seed.
 */
export async function loadPrivateKeyPem(
  pem: string,
  password?: string,
): Promise<string> {
  return derToPrivateKeyPem(await privateKeyDer(pem, password));
}

function derToPrivateKeyPem(der: Uint8Array): string {
  return [KEY_BEGIN, encodeBase64(der), KEY_END].join("\n");
}

async function privateKeyDer(
  pem: string,
  password?: string,
): Promise<Uint8Array> {
  if (isEncryptedPrivateKeyPem(pem)) {
    if (!password)
      throw new Error("The private key is encrypted, a password is required");
    return await decryptPrivateKeyPem(pem, password);
  }

  // Unencrypted keyfile: the password, if any, is meaningless and ignored.
  const keyString = pem
    .replace(KEY_BEGIN, "")
    .replace(KEY_END, "")
    .replace(/[\n\r]/g, "");
  return decodeBase64(keyString);
}

function extractEd25519Seed(der: Uint8Array): Uint8Array {
  const ecParams = AsnConvert.parse(der, PrivateKeyInfo);

  // Reject a non-Ed25519 key before touching its key material.
  if (ecParams.privateKeyAlgorithm.algorithm !== OID_ED25519) {
    throw new Error(
      `Invalid algorithm OID for Ed25519 private key: expected ${OID_ED25519}, got ${ecParams.privateKeyAlgorithm.algorithm}`,
    );
  }

  const privateKey = new Uint8Array(ecParams.privateKey);

  // Validate the key length to prevent truncation attacks
  if (privateKey.length < 32) {
    throw new Error("Invalid private key: too short");
  }

  let seed: Uint8Array;
  if (privateKey[0] === 0x04 && privateKey[1] === 0x20 && privateKey.length >= 34) {
    // RFC 8410 wraps the seed in a nested OCTET STRING (04 20 <32 bytes>). The old
    // node-forge fork additionally appended the public key after it, so the nested
    // value has to be read explicitly instead of slicing the tail blindly.
    seed = privateKey.subarray(2, 34);
  } else if (privateKey.length === 32) {
    // Bare seed with no DER wrapper.
    seed = privateKey;
  } else {
    throw new Error("Invalid private key: unexpected structure");
  }

  return new Uint8Array(seed);
}

export function savePrivateKeyEd25519(
  key: Uint8Array,
  password?: string,
): string {
  if (key.length != 32)
    throw new Error("The private key must by 32 bytes in length");

  if (password)
    throw new Error(
      "savePrivateKeyEd25519 only writes unencrypted keys. Encrypt them with a tool such as `openssl pkcs8 -topk8 -cipher AES-256-CBC`.",
    );

  // From : https://github.com/PeculiarVentures/asn1-schema/issues/82

  const algorithm = new AlgorithmIdentifier({
    algorithm: "1.3.101.112",  // Ed25519 OID
  });

  // CurvePrivateKey ::= OCTET STRING
  const curvePrivateKey = new OctetString(key.length);
  // copy raw
  const edPrivateKeyView = new Uint8Array(curvePrivateKey.buffer);
  edPrivateKeyView.set(key);

  const pkcs8 = new PrivateKeyInfoPkcs8({
    privateKeyAlgorithm: algorithm,
    privateKey: new PrivateKeyPkcs8(AsnConvert.serialize(curvePrivateKey)),
  });
  let keyBase64 = encodeBase64(new Uint8Array(AsnConvert.serialize(pkcs8)));

  let pemList = [KEY_BEGIN, keyBase64, KEY_END];
  return pemList.join("\n");
}

export class CertificateCache {
  maxSize: number;
  cacheContent: {
    [pubkey: string]: { wrapper: CertificateWrapper; date: Date };
  };

  constructor(maxSize?: number) {
    this.maxSize = maxSize ?? 20;
    this.cacheContent = {};
  }

  /**
   * @returns Certificate if cached
   * @param pubkey Certificate to load from the cache
   */
  async getCertificate(pubkey: string): Promise<CertificateWrapper | undefined> {
    const cacheValue = this.cacheContent[pubkey];
    if (cacheValue) {
      cacheValue.date = new Date(); // Touch
      return cacheValue.wrapper;
    }
    return undefined;
  }

  /**
   * Saves a certificate in the cache.
   * @param pubkey Public key in hex of this certificate
   * @param chain X509Certificate chain
   * @returns True if saved, false if the cache is full.
   */
  async saveCertificate(
    chain: string[],
  ): Promise<CertificateWrapper | boolean> {
    if (Object.keys(this.cacheContent).length >= this.maxSize) {
      // Evict expired entries before rejecting
      await this.maintain();
      if (Object.keys(this.cacheContent).length >= this.maxSize) {
        return false; // Still full after eviction
      }
    }

    // Save the wrapper with the public key as identifier.
    let wrapper = new CertificateWrapper(chain);
    wrapper.populateExtensions();
    this.cacheContent[wrapper.getPublicKey()] = { wrapper, date: new Date() };

    return wrapper;
  }

  async touch(pubkey: string) {
    let cacheValue = this.cacheContent[pubkey];
    if (cacheValue) cacheValue["date"] = new Date();
  }

  /**
   * Run regularly to expire the cache entries.
   * @param expiration Expiration of a cache entry after its last access.
   */
  async maintain(expiration?: number) {
    const exp = expiration ?? 300_000; // Default is 5 minutes.
    const keys = Object.keys(this.cacheContent);
    const expirationDate = new Date().getTime() - exp;
    for (const key of keys) {
      const value = this.cacheContent[key];
      if (value.date.getTime() <= expirationDate) {
        delete this.cacheContent[key];
      }
    }
  }
}

export class CertificateStore {
  ca: X509Certificate;
  caPem: string;
  cache: CertificateCache;

  constructor(ca: string) {
    const cleanCert = ca.replace(/\r/g, "");
    this.caPem = cleanCert;
    this.ca = new X509Certificate(cleanCert);
    this.cache = new CertificateCache();
  }

  async verifyCertificate(pems: string[], date?: Date): Promise<boolean> {
    const chain = pems.map((item) => new X509Certificate(item));
    const result = await verifyCertificate(chain, this.ca, date);
    if (result) {
      await this.cache.saveCertificate(pems);
    }
    return result;
  }

  // Verify a message's certificate chain.
  //
  // By default the chain is validated against the current clock. The message's
  // own `estampille` is attacker-controlled on the network: without this, a
  // holder of an expired key could backdate `estampille` into the certificate's
  // old validity window and reactivate it (there is no CRL/OCSP here, so
  // expiry is the only lifetime defence).
  //
  // `options.validateAt` lets a *trusted* caller validate against a specific
  // historical date. It is intended only for replaying transactions from a
  // trusted redo-log backup, where the recorded timestamp is trustworthy and
  // a certificate valid at that moment should be accepted. Never pass a value
  // derived from untrusted input.
  async verifyMessage(
    message: MilleGrillesMessage,
    options?: { validateAt?: Date },
  ): Promise<CertificateWrapper> {
    const validateAt = options?.validateAt ?? new Date();

    const publicKey = message.pubkey;
    let certificateWrapper: CertificateWrapper | undefined;
    let chain: X509Certificate[];

    if (this.cache)
      if(publicKey) certificateWrapper = await this.cache.getCertificate(publicKey);
    if (certificateWrapper) {
      // We got a cache hit. Recover the chain.
      chain = certificateWrapper.chain;
    } else {
      // Cache miss, extract the certificate and parse.
      if (!message.certificat) {
        throw new Error("Message must contain a certificate");
      }
      chain = message.certificat.map((item) => {
        const cleanCert = item.replace(/\r/g, "");
        return new X509Certificate(cleanCert);
      });
      // Ensure that the pubkey field and attached certificate match.
      const certPublickey = chain[0].publicKey;
      if (certPublickey.algorithm.name !== "Ed25519")
        throw new Error("Unsupported algorithm");
      const publicKeySlice = certPublickey.rawData.slice(
        certPublickey.rawData.byteLength - 32,
      );
      const publicKeyCert = encodeHex(publicKeySlice);
      if (publicKey !== publicKeyCert)
        throw new Error("Mismatch between pubkey and attached certificate");
    }

    const verifyResult = await verifyCertificate(chain, this.ca, validateAt);
    if (verifyResult && this.cache && !certificateWrapper) {
      // Save to cache - reuse wrapper if possible.
      if(message.certificat) {
        const saveResult = await this.cache.saveCertificate(message.certificat);
        if (typeof saveResult !== "boolean" && saveResult) certificateWrapper = saveResult;
      }
    }

    if (!certificateWrapper) {
      // Generate new wrapper for this certificate.
      if (!message.certificat) {
        throw new Error("Message must contain a certificate");
      }
      certificateWrapper = new CertificateWrapper(message.certificat);
    }

    return certificateWrapper;
  }
}

export type GenerateCsrOptions = {
  /**
   * Algorithme de la clé de chiffrement (extension X-Key, OID 1.2.3.4.7).
   * Défaut `'auto'` = politique de priorité **P-384 > X448 > X25519**
   * (P-521 supporté mais jamais sélectionné automatiquement — explicit only).
   * Backend préféré: SubtleCrypto (clé privée non-extractable, « encryption
   * only »), repli noble (octets bruts), échec fermé si rien n'est
   * sélectionnable.
   */
  cleChiffrement?: "auto" | EncAlgo;
};

export type GenerateCsrResult = {
  csr: string;
  privateKeyPem: string;
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  keys: CryptoKeyPair;
  /**
   * Clé de chiffrement indépendante de l'identité Ed25519 (extension X-Key).
   * Fraîche à chaque appel — aucune réutilisation ni transfert (décision
   * D-Q3): les clés de chiffrement sont éphémères, utilisées pour le
   * transfert de données pendant la session.
   *
   * `privateKey` est un `CryptoKey` **non-extractable** (Subtle, usage
   * `deriveBits` seulement — impossible à exporter) lorsque le backend Subtle
   * est disponible, sinon des octets bruts (repli noble). `privateKeyPem`
   * n'est présent que pour les clés brutes exportables — jamais pour une
   * clé Subtle non-extractable.
   */
  cleChiffrement: CleChiffrementGeneree & { privateKeyPem?: string };
};

/**
 * Generate a new Ed25519 keypair and a certificate signing request for it.
 * @param username Subject common name (CN).
 * @param userId Optional MilleGrilles user id, added as a custom extension.
 * @param opts Optional — `cleChiffrement`: algorithme de la clé de chiffrement
 * (défaut `'auto'`: priorité P-384 > X448 > X25519, P-521 en explicite).
 * @throws Error si aucun algorithme de chiffrement n'est sélectionnable
 * (échec fermé — pas de repli silencieux vers x25519 ni le format legacy).
 */
export async function generateCsr(
  username: string,
  userId?: string,
  opts?: GenerateCsrOptions,
): Promise<GenerateCsrResult> {
  // Generate new Ed25519 keypair (identity/signing)
  const keys = await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ]);

  // Clé de chiffrement indépendante — fraîche à chaque appel (D-Q3). Politique
  // de priorité: P-384 > X448 > X25519 (P-521: explicite uniquement); Subtle
  // préféré (clé privée non-extractable, « encryption only »), repli noble,
  // échec fermé si rien n'est sélectionnable.
  let algo: EncAlgo;
  if (!opts?.cleChiffrement || opts.cleChiffrement === "auto") {
    algo = (await selectionnerAlgoGeneration()).algo;
  } else {
    const explicite = encAlgoDepuisNom(opts.cleChiffrement);
    if (!explicite) {
      throw new Error(
        `generateCsr: algorithme de chiffrement inconnu "${opts.cleChiffrement}" — échec fermé`,
      );
    }
    algo = explicite;
  }
  const cleChiffrement = await genererCleChiffrement(algo);
  const cleChiffrementPem = estCleCryptoKey(cleChiffrement.privateKey)
    ? undefined  // jamais exporter une clé Subtle non-extractable
    : pemClePriveeBrute(cleChiffrement.algo, cleChiffrement.privateKey);

  // Add extensions including userId when provided.
  let extensions: Array<Extension> = [
    new KeyUsagesExtension(
      KeyUsageFlags.digitalSignature | KeyUsageFlags.keyEncipherment,
    ),
  ];
  if (userId) {
    let userIdExtension = new Extension(
      OID_USERID,
      false,
      new TextEncoder().encode(userId),
    );
    extensions.push(userIdExtension);
  }
  // Clé de chiffrement indépendante: extension X-Key générique
  // [algo: 1 octet][clé publique brute wire] (cf. cryptoAlgos —
  // construireValeurExtensionXKey; le premier octet était historiquement
  // nommé « version » — 0x01 est identique aux deux lectures).
  const xKeyExtValue = construireValeurExtensionXKey(
    cleChiffrement.algo,
    cleChiffrement.publicKey,
  );
  extensions.push(new Extension(OID_ENCRYPTION_KEY, false, xKeyExtValue as Uint8Array<ArrayBuffer>));

  // Generate new CSR
  const csr = await Pkcs10CertificateRequestGenerator.create({
    name: "CN=" + username,
    keys,
    signingAlgorithm: { name: "Ed25519" },
    extensions,
  });

  const pkcs8Der = new Uint8Array(
    await crypto.subtle.exportKey("pkcs8", keys.privateKey),
  );
  const publicKey = new Uint8Array(
    await crypto.subtle.exportKey("raw", keys.publicKey),
  );
  if (publicKey.length !== 32)
    throw new Error("Unexpected Ed25519 public key length");

  return {
    csr: csr.toString(),
    privateKeyPem: derToPrivateKeyPem(pkcs8Der),
    privateKey: extractEd25519Seed(pkcs8Der),
    publicKey,
    keys,
    cleChiffrement: { ...cleChiffrement, privateKeyPem: cleChiffrementPem },
  };
}

export type VerifyCsrResult = {
  commonName: string;
  userId?: string;
  publicKeyHex: string;
};

/**
 * Verify a certificate signing request's self-signature and read back its subject.
 * @param pem CSR PEM.
 * @returns The common name, the MilleGrilles userId when present, and the CSR's
 * public key in hex.
 * @throws If the signature is invalid or the common name is missing.
 */
export async function verifyCsr(pem: string): Promise<VerifyCsrResult> {
  const csr = new Pkcs10CertificateRequest(pem);

  if (csr.signatureAlgorithm.name !== "Ed25519")
    throw new Error(
      `Unsupported CSR signature algorithm: ${csr.signatureAlgorithm.name}`,
    );

  if (!(await verifyCsrSignature(csr))) throw new Error("Invalid CSR");

  const commonName = csr.subjectName.getField("CN")[0];
  if (!commonName) throw new Error("Username missing from the CSR");

  const userIdExtension = csr.extensions.find((ext) => ext.type === OID_USERID);
  const userId = userIdExtension
    ? new TextDecoder().decode(userIdExtension.value)
    : undefined;

  const publicKeyRaw = new Uint8Array(csr.publicKey.rawData);

  return {
    commonName,
    userId,
    publicKeyHex: encodeHex(publicKeyRaw.subarray(publicKeyRaw.byteLength - 32)),
  };
}

/**
 * Verify the CSR self-signature, falling back on libsodium when Subtle does not
 * support Ed25519 (same strategy as certificate verification).
 */
async function verifyCsrSignature(
  csr: Pkcs10CertificateRequest,
): Promise<boolean> {
  const signature = new Uint8Array(csr.signature);
  // Re-serialize the certificationRequestInfo: that is exactly what was signed.
  const asn = AsnConvert.parse(csr.rawData, CertificationRequest);
  const tbs = new Uint8Array(AsnConvert.serialize(asn.certificationRequestInfo));

  if (subtleModeEd25519) {
    try {
      const publicKey = await csr.publicKey.export();
      return await crypto.subtle.verify("Ed25519", publicKey, signature, tbs);
    } catch (err) {
      // Subtle lacks Ed25519: remember it and use libsodium from now on.
      subtleModeEd25519 = false;
    }
  }

  // Strip the ASN.1/SPKI framing: the raw Ed25519 key is the last 32 bytes.
  const rawKey = new Uint8Array(csr.publicKey.rawData);
  try {
    return await verifyMessageSignature(
      rawKey.subarray(rawKey.byteLength - 32),
      tbs,
      signature,
    );
  } catch (err) {
    return false;
  }
}

export type SplitPemResult = {"key": string | null, "chain": string[]}

/**
 * Splits a PEM string containing a private key and one or more certificates.
 * 
 * @param {string} pem - The input PEM formatted string.
 * @returns {{key: string|null, chain: string[]}} An object containing the private key and the certificate chain.
 */
export function splitKeyCertPem(pem: string): SplitPemResult {
  // Regex to find PEM blocks. 
  // It captures the header type in group 1 and uses \1 to ensure the END tag matches the BEGIN tag.
  // [\s\S]*? performs a non-greedy match for any character including newlines.
  const regex = /-----BEGIN ([\w\s]+)-----[\s\S]*?-----END \1-----/g;
  
  const matches = Array.from(pem.matchAll(regex));
  
  let key = null;
  const chain = [];

  for (const match of matches) {
    const block = match[0];
    
    // Determine if the block is a private key or a certificate based on its header.
    if (block.includes('PRIVATE KEY')) {
      key = block;
    } else if (block.includes('CERTIFICATE')) {
      chain.push(block);
    }
  }

  return { key, chain };
}
