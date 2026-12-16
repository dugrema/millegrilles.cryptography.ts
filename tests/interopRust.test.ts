/**
 * Tests d'interop inter-langages (Phase 3, `task.md` §7 / `key_handling.md` §9).
 *
 * Matériel: fixtures Phase-4 de `/mnt/tas/users/mathieu/ai_workspace/encryption_algos/tmp`
 * (surchargeable via `MG_INTEROP_FIXTURES`):
 * - `test_certs/<variante>/` — certificats signés CA + clés privées par variante
 *   d'extensions (admin_x25519, x448_classique, p384_mlkem768, p521_mlkem1024,
 *   x25519_mlkem768);
 * - `responses/` + `python_to_rust_*.json` — messages produits par Python/Rust;
 * - `decrypt_helper` (Rust) — déchiffre un message JSON avec les clés du dossier.
 *
 * Directions couvertes:
 * 1. **Rust/Python → TS**: les messages capturés/synthétiques sont déchiffrés
 *    par `getContent` avec les clés des fixtures (conformité §9); les entrées
 *    hybrides ML-KEM sont refusées franchement (jamais de déchiffrement partiel).
 * 2. **TS → Rust**: `createEncryptedResponse` produit un message que le helper
 *    Rust déchiffre avec les mêmes clés. Pour les certificats hybrides, le TS
 *    émet une entrée classique-seule (repli journalisé — ML-KEM non implémenté)
 *    que le helper doit accepter (dispatch sur l'entrée).
 *
 * La suite est **ignorée** si les fixtures ne sont pas présentes (machine sans
 * le workspace `encryption_algos`) — le CI lib seul ne dépend pas d'elles.
 */
import "reflect-metadata";
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { loadPrivateKeyEd25519, splitCertificatePems, wrapperFromPems, CertificateWrapper } from '../lib/certificates';
import { newMessageSigningKey, newMessageSigningKeyWithCle } from '../lib/ed25519';
import { createEncryptedResponse, parseMessage } from '../lib/messageStruct';
import { XKeyInfo } from '../lib/cryptoAlgos';
import { x25519 } from '@noble/curves/ed25519.js';
import { x448 } from '@noble/curves/ed448.js';
import { encodeHex } from '../lib/multiencoding';

const FIXTURES = process.env.MG_INTEROP_FIXTURES
    ?? '/mnt/tas/users/mathieu/ai_workspace/encryption_algos/tmp';
const HELPER = path.join(FIXTURES, 'decrypt_helper/target/release/decrypt_helper');
/** Secrets dev1 — certaines identités de fixtures (admin_x25519 = réémission
 *  de l'identité manager) n'ont pas de clés privées dans test_certs/; leurs
 *  clés vivent dans `environment_dev1/secrets/`. */
const SECRETS_DEV1 = process.env.MG_DEV1_SECRETS
    ?? '/mnt/tas/users/mathieu/ai_workspace/typescript_crypto_refact2026/environment_dev1/secrets';
const available = fs.existsSync(path.join(FIXTURES, 'test_certs')) && fs.existsSync(HELPER);
const describeInterop = available ? describe : describe.skip;

if (!available) {
    console.warn(`interopRust: fixtures introuvables (${FIXTURES}) — suite ignorée (MG_INTEROP_FIXTURES pour surcharger)`);
}

// Variantes dont les clés privées sont dans les secrets dev1 (fichier: bloc
// PEM → clé primaire). admin_x25519: manager.pem (bundle clé+certificats) +
// manager.xkey.pem (clé X-Key PKCS#8).
const SECRETS_PAR_VARIANTE: Record<string, { ed25519: string; xkey: string }> = {
    admin_x25519: { ed25519: 'manager.pem', xkey: 'manager.xkey.pem' },
};

/** Extrait le bloc « PRIVATE KEY » d'un bundle PEM (clé + certificats). */
function blocClePrivee(pemBundle: string): string {
    const m = pemBundle.match(/-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/);
    if (!m) throw new Error('interop: bloc PRIVATE KEY introuvable dans le PEM');
    return m[0];
}

// ---------------------------------------------------------------------------
// Chargement des fixtures
// ---------------------------------------------------------------------------

type Variante = {
    nom: string;
    dossier: string;
    chainPems: string[];
    wrapper: CertificateWrapper;
    fingerprint: string;
    ed25519Seed: Uint8Array;
    /** PEM texte de la clé Ed25519 de l'identité (dossier ou secrets dev1). */
    ed25519Pem: string;
    /** PEM texte de la clé privée X-Key (PKCS#8) — variantes classiques. */
    xKeyPem?: string;
    /** Clé privée X-Key brute (extraite du PKCS#8) — variantes classiques seulement. */
    xPriv?: Uint8Array;
};

/**
 * Extrait la clé privée brute (seed/scalaire) d'un PKCS#8 « brut » X25519/X448:
 * les derniers N octets du DER (l'OCTET STRING interne RFC 8410 est le payload
 * final). Auto-vérifiée: la clé publique dérivée (noble) doit correspondre à
 * l'extension X-Key du certificat.
 */
function extrairePrivBrutPkcs8(pem: string, algo: XKeyInfo['algo'], pubAttendue: Uint8Array): Uint8Array {
    const b64 = pem.split('\n').filter((l) => !l.startsWith('-----')).join('');
    const der = new Uint8Array(Buffer.from(b64, 'base64'));
    const n = algo === 'x25519' ? 32 : 56;
    const priv = der.slice(der.length - n);
    const pub = algo === 'x25519'
        ? new Uint8Array(x25519.getPublicKey(priv))
        : new Uint8Array(x448.getPublicKey(priv));
    if (encodeHex(pub) !== encodeHex(pubAttendue)) {
        throw new Error(`interop: clé privée ${algo} extraite incohérente avec le certificat`);
    }
    return priv;
}

async function chargerVariante(nom: string): Promise<Variante> {
    const dossier = path.join(FIXTURES, 'test_certs', nom);
    const chainPem = fs.readFileSync(path.join(dossier, 'chain.pem'), 'utf8');
    const chainPems = splitCertificatePems(chainPem);
    const wrapper = wrapperFromPems(chainPems);
    wrapper.populateExtensions();

    const xKey = wrapper.getXKey();
    if (!xKey) throw new Error(`interop: variante ${nom} sans X-Key`);

    // Clés privées: test_certs/<variante>/ d'abord, sinon secrets dev1.
    const cheminEd25519 = path.join(dossier, 'ed25519.pem');
    const cheminXKey = path.join(dossier, 'xkey.pem');
    const viaSecrets = SECRETS_PAR_VARIANTE[nom];
    let ed25519Pem: string;
    if (fs.existsSync(cheminEd25519)) {
        ed25519Pem = fs.readFileSync(cheminEd25519, 'utf8');
    } else if (viaSecrets) {
        ed25519Pem = blocClePrivee(fs.readFileSync(path.join(SECRETS_DEV1, viaSecrets.ed25519), 'utf8'));
    } else {
        throw new Error(`interop: ed25519.pem absent pour ${nom}`);
    }
    const ed25519Seed = await loadPrivateKeyEd25519(ed25519Pem);

    // Clé privée X-Key: toujours résolue (le helper Rust l'exige même pour les
    // variantes EC/hybrides — l'entrée de repli TS est classique). La clé brute
    // n'est extraite que pour x25519/x448 (déchiffrement TS des fixtures).
    let xPriv: Uint8Array | undefined;
    let xKeyPem: string | undefined;
    if (fs.existsSync(cheminXKey)) {
        xKeyPem = fs.readFileSync(cheminXKey, 'utf8');
    } else if (viaSecrets) {
        xKeyPem = blocClePrivee(fs.readFileSync(path.join(SECRETS_DEV1, viaSecrets.xkey), 'utf8'));
    }
    if (xKey.algo === 'x25519' || xKey.algo === 'x448') {
        if (!xKeyPem) throw new Error(`interop: xkey.pem absent pour ${nom}`);
        xPriv = extrairePrivBrutPkcs8(xKeyPem, xKey.algo, xKey.publicKey);
    }

    const fingerprint = fs.existsSync(path.join(dossier, 'fingerprint.txt'))
        ? fs.readFileSync(path.join(dossier, 'fingerprint.txt'), 'utf8').trim()
        : wrapper.getPublicKey();
    if (fingerprint !== wrapper.getPublicKey()) {
        throw new Error(`interop: fingerprint fixture ${fingerprint} ≠ certificat ${wrapper.getPublicKey()}`);
    }

    return { nom, dossier, chainPems, wrapper, fingerprint, ed25519Seed, xPriv, ed25519Pem, xKeyPem };
}

// ---------------------------------------------------------------------------
// Direction 1 — Rust/Python → TS
// ---------------------------------------------------------------------------

describeInterop('interop — messages Rust/Python déchiffrés par TS (conformité §9)', () => {
    test('réponse capturée x25519 (admin_x25519)', async () => {
        const v = await chargerVariante('admin_x25519');
        const brut = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'responses/admin_x25519.json'), 'utf8'));
        const message = parseMessage(JSON.stringify(brut));
        const cle = await newMessageSigningKeyWithCle(v.ed25519Seed, v.wrapper, v.xPriv ? {algo: v.wrapper.getXKey()!.algo, privateKey: v.xPriv} : undefined);
        const contenu = await message.getContent(cle);
        expect(contenu).toBeTruthy();
    }, 30000);

    test('réponse capturée x448 (x448_classique)', async () => {
        const v = await chargerVariante('x448_classique');
        const brut = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'responses/x448_classique.json'), 'utf8'));
        const message = parseMessage(JSON.stringify(brut));
        const cle = await newMessageSigningKeyWithCle(v.ed25519Seed, v.wrapper, v.xPriv ? {algo: v.wrapper.getXKey()!.algo, privateKey: v.xPriv} : undefined);
        const contenu = await message.getContent(cle);
        expect(contenu).toBeTruthy();
    }, 30000);

    test('message synthétique Python → TS (x448_classique)', async () => {
        const v = await chargerVariante('x448_classique');
        const brut = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python_to_rust_x448_classique.json'), 'utf8'));
        const message = parseMessage(JSON.stringify(brut));
        const cle = await newMessageSigningKeyWithCle(v.ed25519Seed, v.wrapper, v.xPriv ? {algo: v.wrapper.getXKey()!.algo, privateKey: v.xPriv} : undefined);
        const contenu: any = await message.getContent(cle);
        // Le script Python met un marqueur dans le payload.
        expect(contenu.ok).toBe(true);
    }, 30000);

    test.each(['x25519_mlkem768', 'p384_mlkem768', 'p521_mlkem1024'])(
        'entrée hybride ML-KEM (%s) → rejet franc, jamais de déchiffrement partiel',
        async (variante) => {
            const fichier = path.join(FIXTURES, `python_to_rust_${variante}.json`);
            if (!fs.existsSync(fichier)) return; // fixture absente — rien à tester
            const v = await chargerVariante(variante);
            const brut = JSON.parse(fs.readFileSync(fichier, 'utf8'));
            const message = parseMessage(JSON.stringify(brut));
            // Le TS ne possède pas de clé ML-KEM: la clé de signature suffit
            // (le rejet hybride doit précéder tout usage de clé classique).
            const cle = await newMessageSigningKey(v.ed25519Seed, v.wrapper);
            await expect(message.getContent(cle)).rejects.toThrow(/hybride/);
        },
    );
});

// ---------------------------------------------------------------------------
// Direction 2 — TS → Rust (decrypt_helper)
// ---------------------------------------------------------------------------

describeInterop('interop — messages TS déchiffrés par le helper Rust', () => {
    let tmpDir: string;
    beforeAll(() => {
        tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-interop-ts-'));
    });
    afterAll(() => {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    test.each([
        { variante: 'admin_x25519', hybride: false },
        { variante: 'x448_classique', hybride: false },
        { variante: 'p384_mlkem768', hybride: true },   // repli classique-seul TS
        { variante: 'p521_mlkem1024', hybride: true },  // repli classique-seul TS
    ])('createEncryptedResponse → decrypt_helper ($variante)', async ({ variante, hybride }) => {
        const v = await chargerVariante(variante);
        const marqueur = `marqueur-interop-${variante}-${Date.now()}`;
        const content = { ok: true, origine: 'ts-interop', marqueur };

        // Émetteur = identité de la fixture (le helper vérifie le keyId contre
        // message.pubkey; la signature du message n'est pas vérifiée par le
        // chemin dechiffrer du helper).
        const senderKey = await newMessageSigningKey(v.ed25519Seed, v.wrapper);
        const message = await createEncryptedResponse(senderKey, [v.wrapper], content, new Date(1797031960000));

        // L'entrée doit être classique-seule (repli journalisé si hybride).
        const entree = message.dechiffrage?.clesV2?.[v.fingerprint];
        expect(entree).toBeTruthy();
        expect(entree!.pqcEncPub).toBeUndefined();
        if (hybride) {
            expect(entree!.encAlgo).toBe(v.wrapper.getXKey()!.algo);
        }

        const pathMessage = path.join(tmpDir, `ts_to_rust_${variante}.json`);
        fs.writeFileSync(pathMessage, JSON.stringify(message));

        // Le helper prend des chemins de fichiers — écrire les PEM (dossier ou
        // secrets dev1) dans le tmpDir.
        const pathEd25519 = path.join(tmpDir, `ed25519_${variante}.pem`);
        fs.writeFileSync(pathEd25519, v.ed25519Pem);
        const pathXKey = path.join(tmpDir, `xkey_${variante}.pem`);
        if (v.xKeyPem) fs.writeFileSync(pathXKey, v.xKeyPem);

        const args = [
            'decrypt',
            '--message', pathMessage,
            '--chain', path.join(v.dossier, 'chain.pem'),
            '--ed25519', pathEd25519,
        ];
        if (v.xKeyPem) args.push('--xkey', pathXKey);
        const pathMlkem = path.join(v.dossier, 'mlkem.pem');
        if (fs.existsSync(pathMlkem)) args.push('--mlkem', pathMlkem);

        const stdout = execFileSync(HELPER, args, { encoding: 'utf8', timeout: 30000 });
        expect(stdout).toContain('contenu dechiffre');
        expect(stdout).toContain(marqueur);
    }, 60000);
});