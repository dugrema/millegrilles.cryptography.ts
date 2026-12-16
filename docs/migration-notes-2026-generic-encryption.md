# Migration notes: generic encryption keys (X-Key) — `x25519*` clean break

Audience: applications that import `millegrilles.cryptography` —
`millegrilles.private_apps.react`, `millegrilles.reactdeps.typescript`,
`millegrilles.coupdoeil.react`, `millegrilles.authentication.typescript`.

Branch: `cryptoupdate2026` (lib commit `b271c43` + version bump `75cebc8`).
Companion changelog: `docs/changelog.md` `[Unreleased]` → "Generic encryption
keys (X-Key)".

**Clean break (decisions D-Q2/D-Q7, workspace `docs/task.md` §7): no migration
path — legacy `x25519*` fields are removed everywhere and existing local
sessions/certificates without a usable encryption key require re-login.**

---

## 1. What changed at a glance

| Area | Before | After |
|---|---|---|
| CSR encryption key | x25519 only, extractable, PEM always available | policy **P-384 > X448 > X25519** (P-521 opt-in); non-extractable Subtle `CryptoKey` (`deriveBits` only) or noble raw bytes |
| `generateCsr` result | `x25519PrivateKey` / `x25519PrivateKeyPem` / `x25519PublicKey` | generic `cleChiffrement: {algo, backend, privateKey: CryptoKey\|Uint8Array, publicKey, privateKeyPem?}` |
| IDB storage shape | three `x25519*` fields (cleartext raw key) | `CleChiffrementStockee {algo, privateKey: CryptoKey\|Uint8Array, privateKeyPem?}` — CryptoKey is structured-cloneable (IDB + worker postMessage), stays non-extractable after the round-trip |
| Public key storage | `x25519PublicKey` stored separately | **not stored** — lives in the certificate X-Key extension (OID 1.2.3.4.7) |
| `MessageSigningKey` | `.x25519PrivateKey` field | `.cleChiffrement` carrier + `getCleChiffrement(algo)` |
| V2 decryption | x25519 path only | dispatch on `entry.encAlgo` (x25519/x448/secp384r1/secp521r1); cross-algorithm, hybrid (ML-KEM) and missing keys → frank "échec fermé" errors |
| Key freshness | reused across requests | **fresh per certificate request** (D-Q3) — never carried over from an earlier request |

## 2. Consumer action items

### 2.1 Refresh pins / lockfiles

All apps pin `millegrilles.cryptography` (and often
`millegrilles.reactdeps.typescript`) to git branches. Refresh with:

```bash
npm install github:mathieu/millegrilles.cryptographie.ts#cryptoupdate2026
# then, in each app pinning reactdeps:
npm install github:mathieu/millegrilles.reactdeps.typescript#cryptoupdate2026
```

### 2.2 Storage (reactdeps `lib/userStoreIdb.ts` and the auth app's local copy)

- Replace the three `x25519*` fields on `UserCertificate` /
  `UserCertificateRequest` / `UserStoreType` with a single
  `cleChiffrement?: CleChiffrementStockee | null`.
- `receiveCertificate(username, certificate, cleChiffrement?)` — carry the
  **pending request's** key (D-Q3: the request always carries the fresh key;
  never reuse an older one).
- Clear paths (`clearCertificate`, user deletion) must clear `cleChiffrement`.

### 2.3 Message factory preparation

`connectionV3.prepareMessageFactory(privateKey, certificate, cleChiffrement?)`
— third parameter is now `cryptoAlgos.CleChiffrementPrivee` (the stored
`CleChiffrementStockee` shape is compatible) instead of a raw x25519
`Uint8Array`; it builds the signing key via
`ed25519.messageSigningKeyFromBytesWithCle`.

### 2.4 CSR generation (auth app worker)

`certificates.generateCsr(username, userId)` now returns `cleChiffrement`
(no `x25519*` fields). The value is structured-cloneable — it can be passed
through `postMessage` to workers and stored in IndexedDB as-is.
`privateKeyPem` is **undefined for non-extractable Subtle keys** (by design —
the key can never be exported); only the noble raw fallback carries a PEM.

### 2.5 CryptoKey handling rules

- Never call `exportKey` on `cleChiffrement.privateKey` — it is non-extractable
  for Subtle backends (P-384/P-521) and that is the point ("encryption only").
- Use `cryptoAlgos.estCleCryptoKey(v)` to discriminate CryptoKey vs raw bytes
  before any operation.
- `pemClePriveeBrute(algo, raw)` only works on the noble fallback shape.

## 3. Verified end-to-end (dev1, 2026-12-16)

`integration_harness/e2e/e2e_full.mjs` (this workspace) — **65/65 PASS**:

- policy default → secp384r1 via Subtle; per-algo generation backends as
  expected; `structuredClone` round-trip preserves non-extractability
  (IDB/worker simulation);
- full cycle per algorithm (default, x448, x25519, secp521r1 explicit):
  TS `generateCsr` → signed by the **dev1 intermediate CA** through the
  production path (`signer_usager`, X-Key validated and copied verbatim) →
  V2 wrapping **cross-implementation** (Python `chiffrage_asymmetrique_v2`) +
  MGS4 content → TS decryption via `MilleGrillesMessage.getContent`, derived
  secret byte-identical to the Python original;
- fail-closed negatives: cross-algorithm key, hybrid ML-KEM entry, missing key.

**Wire-format gotcha found during the E2E**: MGS4 envelope fields
(`dechiffrage.nonce`, `contenu`) use **standard** base64 without padding
(`encodeBase64Nopad`), while V2 entry fields (`encPub`, `nonce`, `ct`,
`keyId`) use **base64url** without padding. The lib's `base64Decode` silently
maps unknown characters to 0 — mixing alphabets corrupts bytes without any
error (surfaces as "MGS4 Decryption error, out of sync" at finalize).

## 4. Not covered by the automated E2E (manual steps)

- Real browser run: IndexedDB round-trip of the non-extractable CryptoKey
  across page reloads and worker `postMessage` (the Node `structuredClone`
  simulation covers the same serialization rules, but browsers remain the
  target environment).
- Full user-facing flow on dev1: registration → certificate-challenge login →
  private_apps session decryption with a real account (needs test-user
  credentials and a browser).
- KeyMaster `save_keys`/`get_keys` runtime path from private_apps (backend
  side already E2E-verified in the `manager_encryption_selection` workspace).