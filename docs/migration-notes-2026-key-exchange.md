# Migration notes: 2026 key-exchange refactor (V2 send paths)

Audience: applications that import `millegrilles.cryptography` — `millegrilles.private_apps.react`,
`millegrilles.reactdeps.typescript`, `millegrilles.coupdoeil.react`,
`millegrilles.authentication.typescript`.

Branch: `x25519_refact2026` (lib commits `8c00a3f` → `b187c32` → `2558de6`).
Companion changelog: `docs/changelog.md` `[Unreleased]` → "Key-exchange refactor".

---

## 1. What changed at a glance

| Area | Before | After |
|---|---|---|
| Key exchange algorithms | x25519 only (via `ed2curve` from Ed25519) | x25519, x448, P-384, P-521 — SubtleCrypto first, `@noble/curves` fallback |
| Send paths (`createEncryptedResponse` / `createEncryptedCommand`) | V1 blobs (Ed25519-derived key, legacy `cles` map) | **V2 only**: random 32-byte content key, per-recipient wrapping via `selectionneur`, `dechiffrage.clesV2` |
| Recipient without X-Key extension | silently fell back to Ed25519→X25519 conversion | **fail-closed** error (decision D-029), no legacy fallback |
| Hybrid (ML-KEM) recipients | n/a (parsed nowhere) | send: frank rejection with log; `chiffrerPourPlanAvecRepli` warns then re-wraps classical-only (Python-approved precedent) |
| Compression | `pako.deflate` (zlib), `compression: 'z'` | `pako.gzip`, `compression: 'gz'` — Rust `dechiffrer` only accepts gzip |
| Read paths | V1 + V2 (dispatched) | unchanged — legacy V1 messages still read (`pako.Inflate` auto-detects zlib/gzip) |
| Dependencies | pkijs, asn1js, pvutils, bs58, multiformats, @peculiar/webcrypto, @types/ed2curve | removed; `@noble/curves` added. libsodium (symmetric) and hash-wasm (blake2s) kept |

## 2. Consumer action items

### 2.1 Refresh pins / lockfiles

All four apps pin `millegrilles.cryptography` (and often `millegrilles.reactdeps.typescript`)
to the `x25519_refact2026` branch. Refresh with:

```sh
npm update millegrilles.cryptography millegrilles.reactdeps.typescript
```

(`npm install` alone keeps the locked git commit — use `npm update` for the two packages.)

Refreshed lockfile resolutions (2026-12-12): lib `2558de6`, reactdeps `435f6d9`.

### 2.2 Fail-closed V2 sends (D-029)

Any code path that sends an encrypted message to a recipient certificate **without an
X-Key extension (OID 1.2.3.4.7)** now throws instead of silently converting the
Ed25519 key. Survey of dev1: all MilleGrilles instance certificates (including
MaitreDesCles) carry an x25519 X-Key, so dev1 is safe. TLS certificates
(`web.cert.pem`) have none but are not identity/recipient certificates.

If you register or distribute certificates, ensure recipient certificates carry the
X-Key extension. The CA/registration flows in `millegrilles.instance.python` and the
Python tooling already mint them.

### 2.3 X-Key accessors

```ts
// Deprecated (x25519 only) — still works, kept as an alias:
cert.getX25519EncryptionKey(): Uint8Array | undefined

// Preferred (all algorithms):
cert.getXKey(): { algo: 'x25519' | 'x448' | 'secp384r1' | 'secp521r1', publicKey: Uint8Array } | undefined
```

`getXKey()` requires `populateExtensions()` first if `cert.extensions` is falsy
(`messageStruct`/`selectionneur` do this automatically).

### 2.4 Key registration (V2)

Use the V2 registration command everywhere; the V1 helpers are marked `@deprecated`:

```ts
import { keymaster } from 'millegrilles.cryptography';

// XKeyInput = raw Uint8Array (algo inferred from length) or { algo, publicKey }
const command = await keymaster.construireCommandeAjouterCleDomainesV2(
  secret /* 32 bytes */, domaines, xKey /* Uint8Array | XKeyInfo | certificate */, senderEd25519PrivSeed);
```

The command is signed with the sender's Ed25519 seed
(`MessageSigningKey.getEd25519Seed()` = libsodium 64-byte key `slice(0, 32)`);
the KeyMaster verifies the `keyId` signature against the sender certificate.

### 2.5 Hybrid / ML-KEM policy (send side)

- Asking for a hybrid plan directly → `MlkemIndisponibleError` (explicit, never silent).
- `chiffrerPourPlanAvecRepli(...)` → hybrid unsupported: `console.warn` + classical-only
  re-wrap (mirrors the Python precedent approved 2026-12-11).
- Receiving a hybrid entry (`X-PQC-Key`, OID 1.2.3.4.8) → parsed, then **frankly
  rejected** with a log; the rejection happens *before* key-presence checks so a hybrid
  entry is never misreported as "missing key".

ML-KEM-768/1024 send support is out of scope for this release; the framework
(`cryptoAlgos` codes/lengths, `getPqcKey()` parsing, selector plan shape) is ready for it.

### 2.6 Compression

No action needed for consumers of `messageStruct` (gzip + `compression: 'gz'` is set
internally on send; the reader auto-detects). If you inflate message content yourself,
use `pako.Inflate` (auto-detects) — **not** `pako.ungzip` alone, which rejects legacy
zlib messages, and note Rust only produces/consumes gzip.

## 3. Per-app status (2026-12-12)

| App | State |
|---|---|
| `millegrilles.private_apps.react` | Lockfile refreshed (`14e38b8`). Live key registrations already V2 (D-028: `generateSecretKeyV2`, `keyVersion: 2`, shared-transfer/metadata/notepad). `encryption.ts` uses typed `getXKey()`, no transitional casts. V1 helpers (`generateSecretKey`, `encryptSecretKey`, `encryptMessageMgs4ForDomain`, V1 branch of `encryptMessageMgs4`) marked `@deprecated`; remaining V1 consumers are AI Chat (component replaced, hors maintenance per AGENTS.md) and the disabled RAG path (D-032). |
| `millegrilles.reactdeps.typescript` | Lockfile refreshed (`435f6d9`). `MessageFactory.createEncryptedCommand` delegates to the lib → becomes V2 fail-closed automatically. |
| `millegrilles.coupdoeil.react` | Lockfile refreshed (`aa2fc4a`). Its `encryption.worker.ts` still uses V1 x25519 helpers (`secretFromEd25519`, `encryptEd25519`) — still exported, still functional; modernization optional, later release. |
| `millegrilles.authentication.typescript` | Lockfile refreshed (`e5cb514`); vitest 11/11 pass. Key *creation* flow review + hardening options: workspace `docs/auth_app_key_review.md` (Phase 5, deferred). |

## 4. Interoperability verification

`tests/interopRust.test.ts` (auto-skipped when fixtures are absent) covers both
directions against the Rust implementation:

- Rust/Python → TS: decryption of captured + synthetic fixtures (x25519, x448),
  frank hybrid rejection for ML-KEM variants.
- TS → Rust: `decrypt_helper` decrypts TS-sent messages for all 5 certificate
  variants (x25519, x448, secp384r1, secp521r1, hybrid); hybrid certs exercise the
  logged classical-only fallback.

Wire formats (stable, shared with Rust/Python):

- X-Key OID 1.2.3.4.7 = `[algo 1B][raw pub]` — x25519 `0x01`/32 B, x448 `0x02`/56 B,
  secp384r1 `0x03`/96 B (X‖Y), secp521r1 `0x04`/132 B (X‖Y).
- X-PQC-Key OID 1.2.3.4.8 — mlkem-512/768/1024 = `0x01`/`0x02`/`0x03`, pub
  800/1184/1568 B.
- KDF = blake2s-256(shared ‖ encPub); keyId = Ed25519-sign(blake2s-256("mg-key-" ‖
  json(domaines) ‖ encPub)). EC shared secret = X coordinate.
