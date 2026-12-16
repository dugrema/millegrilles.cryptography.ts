# Changelog

All notable changes to **millegrilles.cryptographie.ts** are documented in this file.

The findings referenced below (numbers and `L#` ids) correspond to
`docs/security_assessment_2026-11-25.md`.

## [Unreleased]

### Generic encryption keys (X-Key): policy-based generation + `x25519*` clean break (branch `cryptoupdate2026`)

The independent encryption key carried in the certificate X-Key extension
(OID 1.2.3.4.7) is no longer x25519-specific. Generation follows a selection
policy (**P-384 > X448 > X25519**; P-521 supported but never auto-selected —
explicit opt-in only), prefers **SubtleCrypto** so the private key stays a
non-extractable `CryptoKey` (`deriveBits` only — "encryption only", cannot be
exported, structured-cloneable for IndexedDB storage and worker transfer), and
falls back to `@noble/curves` with raw bytes when Subtle lacks the curve
(X25519/X448 on Node). Hard-fail if no algorithm is selectable.
See `docs/migration-notes-2026-generic-encryption.md` for consumer call-site
rewrites (clean break — existing local sessions are invalidated, re-login
required).

#### Added
- **`lib/cryptoProvider.ts`**:
  - `selectionnerAlgoGeneration(opts?)` — policy P-384 > X448 > X25519 over
    probed capabilities; `allow: ['secp521r1']` opts in to P-521 (appended
    last); throws if nothing is selectable (no silent downgrade).
  - `genererCleChiffrement(algo)` — fresh key per call: non-extractable Subtle
    `CryptoKey` (`usage: deriveBits`, raw SPKI public key attached) when the
    backend is subtle, else noble raw private bytes + public key. Result shape
    `CleChiffrementGeneree {algo, backend, privateKey, publicKey}`.
  - `calculerSecretPartageAvecCle(clePrivee, clePubliquePair)` — ECDH accepting
    a `CryptoKey` or raw bytes on either side; cross-algorithm pairs refused
    (fail-closed).
  - `algoDepuisCleCryptoKey(cle)` — algorithm inference from a Subtle ECDH key.
  - `pemClePriveeBrute(algo, privateKey)` — PKCS#8 PEM for exportable (noble)
    keys only; never succeeds for non-extractable Subtle keys.
- **`lib/certificates.ts`**: `generateCsr(username, userId?, opts?)` with
  `opts.cleChiffrement?: 'auto' | EncAlgo` (default `'auto'` = policy). The
  X-Key extension is written via `construireValeurExtensionXKey` for every
  algorithm. Result carries a generic `cleChiffrement` field.
- **`lib/cryptoAlgos.ts`**: `construireValeurExtensionXKey(algo, publicKey)`
  (wire value `[algo code][raw pub key]`, EC as X‖Y without the 0x04 prefix),
  `estCleCryptoKey`, `longueurSecretEcdh`.
- **`lib/ed25519.ts`**: `MessageSigningKey.cleChiffrement` carrier,
  `getCleChiffrement(algo)` (returns the matching key or undefined),
  `newMessageSigningKeyWithCle` / `messageSigningKeyFromBytesWithCle`.
- **`tests/cleChiffrement.test.ts`** — 31 tests: policy matrix, CryptoKey ↔ raw
  ECDH parity, export refusal, X-Key wire bytes, CSR extension, decrypt dispatch.

#### Changed
- **`lib/messageStruct.ts`** — `decryptMessageContent` dispatches V2 key
  entries on `entry.encAlgo` via `dechiffrerCleSecreteV2` (CryptoKey or raw);
  hybrid (ML-KEM) entries are rejected frankly **before** key checks; missing
  or cross-algorithm keys produce frank "échec fermé" errors naming the
  algorithms involved.
- **Fixed (pre-existing, Subtle path had never actually worked)**:
  1. detached Subtle method calls (`const fn = subtle.importKey; fn(...)`) lost
     the `this` brand check → all Subtle calls now go through `.call(subtle, …)`;
  2. `publiqueNoble` used noble's default **compressed** point where
     `rawDepuisPointSEC1` requires the uncompressed encoding → EC probes were
     impossible; now `getPublicKey(seed, false)`. Probe errors are logged under
     `MG_DEBUG_SONDE=1`.

#### Removed (clean break — no migration, re-login required)
- `generateCsr` legacy result fields `x25519PrivateKey`, `x25519PrivateKeyPem`,
  `x25519PublicKey` and the `x25519ToPkcs8Pem` helper.
- `ed25519` x25519-specific helpers `newMessageSigningKeyWithX25519`,
  `messageSigningKeyFromBytesWithX25519` and the `MessageSigningKey.x25519PrivateKey`
  field.
- `lib/x25519.ts` (legacy keymaster / device key-exchange module) is **kept
  unchanged** — out of scope for the clean break.

### Key-exchange refactor: Subtle-first with noble fallback (branch `x25519_refact2026`)

Key exchange now supports **X25519, X448, P-384 and P-521**, with a V2 wire format
wire-compatible with the Rust (`millegrilles_cryptographie`) and Python implementations.
ML-KEM (512/768/1024) is **parse-only**: hybrid certificate entries are parsed and
rejected frankly on send (with a log), never silently downgraded — the framework is
ready for their later implementation, which is out of scope for this release.
See `docs/migration-notes-2026-key-exchange.md` for consumer call-site rewrites.

#### Removed
- Declared-but-never-imported packages (Phase 0): `pkijs`, `asn1js`, `pvutils`, `bs58`,
  `multiformats`, `@peculiar/webcrypto`, `@types/ed2curve`. Asymmetric/key-exchange work
  now goes exclusively through WebCrypto SubtleCrypto with a `@noble/curves` fallback.
- `ed2curve`-based Ed25519→X25519 conversion is no longer used; the provider computes
  Montgomery-form keys natively (Subtle or noble).
- `libsodium-wrappers` is **kept** for symmetric operations only (ChaCha20Poly1305,
  MGS4/XChaCha20-Poly1305 secretstream) and `hash-wasm` for blake2s/blake2b. Both are
  replaceable by `@noble/*` (`@noble/hashes` 2.x ships blake2s/blake2b; `@noble/ciphers`
  ships ChaCha20/Poly1305) — the migration plan, including the MGS4 secretstream
  port, is documented in workspace `docs/noble_symmetric_migration.md` for a later
  release.

#### Added
- **`lib/cryptoAlgos.ts`** — algorithm metadata shared by all layers: X-Key wire codes
  (`0x01` x25519 / `0x02` x448 / `0x03` secp384r1 / `0x04` secp521r1, OID 1.2.3.4.7),
  PQC codes (mlkem-512/768/1024 = `0x01`/`0x02`/`0x03`, OID 1.2.3.4.8), wire key
  lengths, algorithm inference by length, SEC1 ↔ raw point codecs and
  `normaliserXKeyInput` (accepts raw key or `{algo, publicKey}`).
- **`lib/cryptoProvider.ts`** — the Subtle-first / noble-fallback layer. Capability
  probes are cached; Subtle DER output is verified byte-for-byte against noble before
  first use; any fallback emits a `console.warn` (never silent). Exposes Ed25519
  sign/verify and keygen/ECDH for x25519/x448/secp384r1/secp521r1 in raw wire formats.
  EC shared secret = X coordinate (noble `getSharedSecret(..., false)` point encoding
  sliced to the coordinate; byte-identical to Subtle `deriveBits`).
- **`lib/selectionneur.ts`** — V2 key-plan selector mirroring the Rust `chiffrage_cles`
  and Python `ChiffrageUtils`:
  - `selectionnerPlan(cert, options)` → `PlanChiffrage` (classical + optional PQC),
    **fail-closed** (D-029): a certificate without a usable X-Key is an error, with no
    legacy Ed25519→X25519 fallback.
  - `MlkemIndisponibleError` when a hybrid plan is requested (PQC send not implemented).
  - `chiffrerPourPlanAvecRepli(...)` — approved Python precedent (2026-12-11): hybrid
    unsupported → `console.warn` → classical-only re-wrap. Never silent.
  - `chiffrerClesV2(...)` → `Record<fingerprint, CleEntreeV2>` where fingerprint is the
    hex Ed25519 public key.
- `certificates`: generic X-Key parsing with `getXKey(): XKeyInfo | undefined`
  (`{algo, publicKey}`, all algorithms, fail-closed on unreadable extensions) and
  `getPqcKey()` (parse-only). `getX25519EncryptionKey()` is kept as a **deprecated**
  x25519-only alias.
- `keymaster`: the V2 registration command builder accepts a certificate **or** an
  `XKeyInput` (raw key or `{algo, publicKey}`).
- `MessageSigningKey.getEd25519Seed()` — the 32-byte seed (libsodium 64-byte key
  `slice(0, 32)`), used to sign V2 registration commands.

#### Changed
- **Breaking (behaviour)**: `messageStruct.createEncryptedResponse` /
  `createEncryptedCommand` now emit **V2 only**: a random 32-byte content key (no more
  CA-derived key), per-recipient wrapping through `selectionneur`, entries in
  `dechiffrage.clesV2`. Legacy V1 emit is disabled (legacy *read* compatibility is
  kept, including for the replaced AI Chat / SenseursPassifs components). Recipients
  whose certificate has no X-Key cause a fail-closed error (D-029). The `DomainSignature`
  (kind 8) is kept and signed with the V2 random content key; the kind-8 wire structure
  is unchanged.
- **Compression is now gzip** (`pako.gzip`, `dechiffrage.compression = 'gz'`). The Rust
  `dechiffrer` always inflates with `gz_to_vec` and Python dispatches on the field; the
  old TS `pako.deflate` (zlib) output was rejected by Rust. The TS reader uses
  `pako.Inflate`, which auto-detects zlib/gzip, so legacy messages still read.
- `decryptMessageContent`: frank hybrid (ML-KEM) rejection moved **before** the
  key-presence checks (both the `clesV2` map and the intermediate JSON-string branches),
  so a hybrid entry is always reported as hybrid, never as "missing key".
- `cleEntree`: curve-generic wrap/unwrap with `encAlgo` dispatch; `chiffrerCleSecreteV2`
  accepts `XKeyInput`. keyId/KDF unchanged — Rust vectors remain byte-exact
  (KDF = blake2s-256(shared ‖ encPub); keyId = Ed25519-sign(blake2s-256("mg-key-" ‖
  json(domaines) ‖ encPub))).
- Jest runs in ESM mode (`ts-jest/presets/default-esm` + `node --experimental-vm-modules`)
  because `@noble/curves` is ESM-only. Consumers bundling the lib are unaffected
  (rollup output unchanged in format).

#### Tests
- 18 suites / 190 tests. New: `tests/selectionneur.test.ts` (plan selection, fail-closed,
  hybrid policy), `tests/interopRust.test.ts` (TS↔Rust both directions against captured
  fixtures — x25519/x448 decrypt, frank hybrid rejection, TS→Rust decryption of all 5
  certificate variants via the Rust `decrypt_helper`; auto-skipped when fixtures are
  absent), `tests/cryptoAlgos.test.ts`, `tests/cryptoProvider.test.ts` (Subtle↔noble
  parity), `tests/certificatesXKey.test.ts` (OpenSSL-minted certificates with DER
  extensions), `tests/cleEntreeAlgos.test.ts` (x448/P-384/P-521 round-trips).

### node-forge removal and 2026-11-26 security hardening

#### Removed
- **`@dugrema/node-forge`**, the private Git-fork dependency, is gone (`package.json`),
  along with the `forgeCsr` and `forgePrivateKey` namespaces (`lib/forgeCsr.ts`,
  `lib/forgePrivateKey.ts`, `lib/forge.d.ts`). This closes `#4` (no audit trail, no
  registry patch tracking, build breaks if the private Git host is unavailable).
  **Breaking change** for consumers — see `docs/migration-notes.md` for the exact
  call-site rewrites in `millegrilles.authentication.typescript` and
  `millegrilles.coupdoeil.react`.
- `forgePrivateKey.generateNewPrivateKeyPem`, `generateMilleGrilleCertificate` and
  `generateIntermediateCertificate` are removed with no replacement. They were CA
  issuance helpers with a hard-coded 20-year certificate validity (`#11`) and had no
  caller left in the ecosystem; issue certificates with a real CA instead.

#### Added
- **Encrypted PKCS#8 private keys are now supported** (`#13`). `loadPrivateKeyEd25519`
  decrypts `ENCRYPTED PRIVATE KEY` blocks written by OpenSSL, python-cryptography and the
  old node-forge fork: PBES2 / PBKDF2 (HMAC-SHA1, SHA-256, SHA-384, SHA-512) with
  AES-128/192/256-CBC, using WebCrypto so it works in Node and in browsers. DES, 3DES,
  PBES1 and other non-decryptable schemes are rejected with an explicit error rather than
  silently failing. Passwords are decoded as UTF-8.
  - New internal module `lib/pkcs8.ts` with a bounded DER reader: indefinite lengths,
    non-minimal length encodings, multi-byte tags, truncated elements, negative
    iteration counts, absurd PEM sizes and runaway PBKDF2 iteration counts are all
    rejected before any crypto is performed.
- `certificates.loadPrivateKeyPem(pem, password?)` — decrypts to a plain PKCS#8 PEM.
- `certificates.isEncryptedPrivateKeyPem(pem)` — tells a caller whether a password is
  required without trying to load the key.
- `certificates.verifyCsr(pem)` — replaces `forgeCsr.verifyUserCsr`. Verifies the Ed25519
  self-signature (SubtleCrypto with a libsodium fallback, like certificate verification),
  rejects CSRs not signed with Ed25519, and returns
  `{ commonName, userId?, publicKeyHex }`.
- `ed25519.loadSigningKeyFromPems(..., password?)` accepts an optional password so an
  encrypted signing key can be loaded in one call.

#### Changed
- **Breaking**: `loadPrivateKeyEd25519` is now `async` and returns `Promise<Uint8Array>`.
  Call sites that pass an unencrypted key keep working once they `await`.
- **Breaking**: `generateCsr` returns `csr` instead of `pem`, and now also returns
  `privateKeyPem`, `privateKey` (32-byte seed), `publicKey` and `keys` (the generated
  `CryptoKeyPair`), so a CSR + keypair can be created without the removed forge helpers.
  Keys it writes are standard RFC 8410 PKCS#8 (`openssl pkey` can read them), unlike the
  non-standard shape the fork emitted; both shapes still *load*.
- `getCommonName()`, `extractMillegrillesExtensions()` and `verifyCsr()` read the
  **first** CN (`getField("CN")[0]`) instead of the last (`.pop()`).
- `savePrivateKeyEd25519(key, password)` still refuses to encrypt — it says so in terms of
  what to use instead, rather than saying "not implemented".
- Pinned `@peculiar/asn1-asym-key`, `@peculiar/asn1-pkcs8`, `@peculiar/asn1-schema` and
  `@peculiar/asn1-x509` to `2.11.1`, and added `@peculiar/asn1-csr@2.11.1` as a direct
  dependency. The previous mix resolved to two copies of `@peculiar/asn1-schema`, which
  made every `@peculiar/x509` CSR parse and generate call fail with
  `Cannot get schema for 'CertificationRequestInfo' target`.

#### Tests
- `tests/privateKey.test.ts`: OpenSSL (AES-256-CBC, HMAC-SHA256, UTF-8 password),
  OpenSSL (AES-128-CBC, PRF field absent → HMAC-SHA1 default), node-forge legacy
  (HMAC-SHA512), wrong password, missing password, truncated DER, 3DES and PBES1
  rejection, non-Ed25519 key rejection, save/load round-trip.
- CSR generation is now asserted to *work*, plus verification of a CSR produced by
  another tool and rejection of a tampered one.

## [2026.8.1] - 2026-11-26

Security release addressing the 2026-11-25 automated security assessment.
It bundles the fixes already applied on this version line with the hardening
passes completed on 2026-11-26.

### Fixed in this pass (2026-11-26)

- **[HIGH] `#20` Certificate chain validated against attacker-controlled timestamp**
  (`lib/certificates.ts`, `CertificateStore.verifyMessage`). The chain is now
  validated against the current wall-clock by default instead of the message's
  own `estampille`. A holder of an expired key could previously backdate
  `estampille` into the certificate's old validity window and reactivate it.
  Added an explicit `options.validateAt` opt-in that lets a *trusted* caller
  (e.g. replaying a transaction from a redo-log backup) validate against a
  recorded historical date; the opt-in pins a date, it does not skip expiry.
  - Added a 5-minute clock-skew tolerance (`CERT_VALIDITY_SKEW_MS`) to the
    validity-period comparison.
- **[MEDIUM] `#8` Decompression bomb (completed the partial fix)**
  (`lib/messageStruct.ts`, `decryptMessageContent`). Replaced `pako.ungzip`
  with a streaming `pako.Inflate` that accumulates a running byte total and
  aborts as soon as the 10 MB cap is exceeded, instead of materialising the
  entire plaintext first.
- **[MEDIUM] `#10` `splitCertificatePems` could produce invalid PEM blocks**
  (`lib/certificates.ts`). Replaced the `split(CERTIFICATE_END)` approach with a
  regex anchored to `^-----BEGIN CERTIFICATE-----` at line start and matching
  non-greedily to the END marker. Each returned block is now self-contained
  (BEGIN and END headers preserved), text sitting between/before certificates is
  ignored, and a stray END marker in surrounding text no longer corrupts the
  first block.
- **[Logic] `L1` `date: false` did not disable certificate date checks**
  (`lib/certificates.ts`, `verifyCertificate` / `verifyCertficateKeys`). The
  `false` and `undefined` cases were collapsed and fell back to the current
  clock, so the documented "skip date checks" option never actually skipped
  them. `verifyCertificate` now resolves `Date` / `false` / `null` distinctly
  and threads an explicit `skipDateCheck` flag through verification.
- **[Logic] `L2` `verifyDigest` guarded the wrong argument** (`lib/digest.ts`).
  The `ArrayBuffer.isView(content)` guard mutated `encodedDigest`; the block was
  both unreachable and incorrect, and has been removed.
- **[Logic] `L4` `decryptKey` returned `undefined` for unexpected input length**
  (`lib/keymaster.ts`). Any length that is neither 32 nor 80 bytes now throws
  with the actual length instead of falling through to an implicit `undefined`.
- **[LOW] `#17` Certificate date comparison used strict `<`**
  (`lib/certificates.ts`). Resolved as part of the `#20` work: validity bounds
  are now inclusive (`<=`) so a certificate valid exactly at `notAfter` is
  accepted, alongside the added skew tolerance.
- **[LOW] `#16` Duplicate `reflect-metadata` import** (`lib/messageStruct.ts`).
  Removed the redundant side-effect import. `lib/index.ts` already imports it
  and no decorators or reflection APIs are used, so it served no purpose and
  only pulled the polyfill in when `messageStruct` was loaded directly.
- **[LOW] `#18` `MilleGrillesMessage` constructor did not validate required
  fields** (`lib/messageStruct.ts`). The constructor now rejects a missing /
  non-numeric / `NaN` `estampille`, an out-of-range `kind`, and an empty
  `contenu` (type-based, so a legitimate epoch-0 stamp or `Document` kind 0 is
  still accepted). Since `parseMessage` builds through the constructor,
  malformed input now fails loudly instead of producing an invalid message.

### Tests

- Added an expired-leaf fixture generator (`tests/certificates.test.ts`) and
  tests covering `#20` (default rejection, trusted `validateAt` acceptance,
  out-of-window rejection, wall-clock-not-estampille) and `L1` (`date: false`
  truly skips).
- Added a `splitCertificatePems` suite (`tests/certificates.test.ts`) for `#10`
  (single/multiple blocks, leading prose with a stray END marker, round-trip
  parseability, empty input).
- Added a streaming decompression-bomb test (`tests/messageStruct.test.ts`).
- Added a `decryptKey` unexpected-length rejection test
  (`tests/keymaster.test.ts`).
- Added a `MilleGrillesMessage` constructor-validation suite
  (`tests/messageStruct.test.ts`) for `#18` (missing/wrong-typed fields,
  legitimate zero values, malformed `parseMessage` inputs).

### Previously applied on this version line (from the 2026-11-25 audit)

- **[HIGH] `#2` Wrong certificate referenced in the chain-building loop**
  (`lib/certificates.ts:105`). Each certificate's own `basicConstraints`
  extension is now inspected (`cert.getExtension(...)`) rather than the CA's.
- **[HIGH] `#3` ASN.1 parsing without bounds validation**
  (`lib/certificates.ts`, `loadPrivateKeyEd25519`). Added a
  `privateKey.byteLength < 32` check; maliciously short keys now throw
  `"Invalid private key: too short"`.
- **[HIGH] `#5` PKCS#8 key parsing did not validate the algorithm OID**
  (`lib/certificates.ts`, `loadPrivateKeyEd25519`). The OID is checked against
  Ed25519 (`1.3.101.112`); mismatched keys throw.
- **[MEDIUM] `#7` `CertificateCache` had no eviction when full**
  (`lib/certificates.ts`). `saveCertificate()` now calls `maintain()` before
  rejecting new entries, evicting expired entries and retrying.
- **[MEDIUM] `#8` Decompression bomb (first iteration)**
  (`lib/messageStruct.ts`). A 10 MB maximum decompressed size check was added
  (completed by the streaming fix above in this pass).
- **[MEDIUM] `#9` Deprecated `multihashes` and `multibase` packages removed**
  (`lib/multiencoding.ts`). Replaced with a native multibase/multihash
  implementation supporting legacy and modern hash codes; decoding accepts both
  regardless of mode.

### Known open items (not addressed in this release)

- `#4` Private `@dugrema/node-forge` Git-fork dependency (audit upstream).
- `N1` Possibly-unused `multiformats` dependency (confirm intent or drop).
- `N2` Breaking API changes (`createHasher`, `WrappedHasher`, `domaines`,
  `cleSecrete`) - keep deprecated aliases under a major version bump.
- `L3` Non-constant-time digest comparison, `L6` `pathLenConstraint` not
  enforced, `#11` 20-year CA validity, `#13` password support not implemented.
