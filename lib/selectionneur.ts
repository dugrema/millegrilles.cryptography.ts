/**
 * Sélecteur de plan de chiffrement V2 — miroir TS du Rust
 * `millegrilles_cryptographie::chiffrage_cles::selectionner_plan_chiffrage` et
 * du port Python `ChiffrageUtils._entree_v2_ou_none`.
 *
 * Spécification: `docs/encryption_algos_docs/key_handling.md` §3.7 (sélection
 * automatique) et §7 (règles TS). Principes:
 *
 * - **Échec fermé (D-029)**: un destinataire sans extension X-Key (OID
 *   1.2.3.4.7) et sans override est une **erreur** — plus de repli legacy
 *   Ed→X côté émetteur TS.
 * - **ML-KEM (hybride)**: le type `PlanChiffrage` représente un plan hybride
 *   (prêt pour ML-KEM), mais le chiffrement hybride n'est **pas implémenté**
 *   côté TypeScript. `chiffrerCleSecreteV2DepuisPlan` lève alors
 *   `MlkemIndisponibleError` (chemin d'erreur explicatif).
 * - **Repli classique-seul (precedent Python approuvé 2026-12-11)**:
 *   `chiffrerClesV2` rattrape `MlkemIndisponibleError`, journalise un
 *   avertissement et re-sélectionne un plan classique-seul (`hybride: false`).
 *   Jamais de repli silencieux; jamais de repli au déchiffrement (une entrée
 *   hybride reçue est refusée franchement — cf. `cleEntree.dechiffrerCleSecreteV2`).
 */
import {
    EncAlgo,
    PqcEncAlgo,
    PqcKeyInfo,
    XKeyInput,
    XKeyInfo,
    longueurClePubliquePqc,
    normaliserXKeyInput,
} from './cryptoAlgos';
import { CleEntreeV2, chiffrerCleSecreteV2 } from './cleEntree';

/**
 * Vue structurelle minimale d'un certificat destinataire — satisfaite par
 * `CertificateWrapper` sans l'importer (évite un cycle au niveau des types).
 * Les extensions doivent être peuplées (`populateExtensions()`); le sélecteur
 * l'appelle si nécessaire.
 */
export type CertificatAvecExtensions = {
    extensions?: {
        xKey?: XKeyInfo;
        pqcKey?: PqcKeyInfo;
        [key: string]: unknown;
    };
    populateExtensions?(): void;
    /** Empreinte du certificat = clé publique Ed25519 en hexadécimal. */
    getPublicKey(): string;
};

/**
 * Plan de chiffrement d'un destinataire — tout ce qu'il faut pour wraper la
 * clé de contenu (miroir de `PlanChiffrageDestinataire` Rust).
 */
export type PlanChiffrage = {
    /** Empreinte du destinataire (hex pubkey Ed25519) — clé de la map `clesV2`. */
    fingerprint: string;
    /** Algorithme classique — extension X-Key (ou override). */
    algoClassique: EncAlgo;
    /** Clé publique classique brute (format wire: EC = X‖Y sans préfixe). */
    cleClassiquePub: Uint8Array;
    /** Algorithme PQC — présent = plan hybride (ML-KEM, non implémenté en TS). */
    algoPqc?: PqcEncAlgo;
    /** Clé publique ML-KEM brute — présente ssi `algoPqc`. */
    clePqcPub?: Uint8Array;
};

/**
 * Options du sélecteur (miroir de `OptionsChiffrageCles` Rust — Q5: la logique
 * vit en cryptographie, modifiable). Défaut: tout vient du certificat —
 * hybride si le destinataire déclare une extension X-PQC-Key (OID 1.2.3.4.8),
 * sinon classique-seul; pas de clé classique → erreur (D-029).
 */
export type OptionsSelection = {
    /** `undefined` = automatique; `true` = hybride requis (erreur si absent);
     *  `false` = classique-seul forcé (X-PQC-Key ignorée — contradiction avec
     *  un override `clePqc`, erreur). */
    hybride?: boolean;
    /** Override de la clé publique classique — remplace l'extension X-Key. */
    cleClassique?: XKeyInput;
    /** Override de la clé publique PQC — remplace l'extension X-PQC-Key. */
    clePqc?: PqcKeyInfo;
};

/** Le plan produirait une entrée hybride (ML-KEM) — non chiffrable en TS. */
export function estPlanHybride(plan: PlanChiffrage): boolean {
    return plan.algoPqc !== undefined && plan.clePqcPub !== undefined;
}

/** Erreur explicite: chiffrement hybride ML-KEM non implémenté côté TypeScript. */
export class MlkemIndisponibleError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'MlkemIndisponibleError';
    }
}

/**
 * Sélectionne le plan de chiffrement d'un certificat destinataire
 * **fail-closed** (D-029): aucune clé publique classique (extension X-Key ou
 * override) → erreur.
 * @throws Error si le certificat n'a pas d'extension X-Key lisible, si la
 *         politique hybride est insatisfiable, ou si un override a une
 *         longueur invalide.
 */
export function selectionnerPlan(
    certificat: CertificatAvecExtensions,
    options: OptionsSelection = {},
): PlanChiffrage {
    if (!certificat.extensions && certificat.populateExtensions) {
        certificat.populateExtensions();
    }
    const extensions = certificat.extensions;
    const fingerprint = certificat.getPublicKey();

    // ── Moitié classique: override ou extension X-Key (requise) ──
    let classique: XKeyInfo;
    if (options.cleClassique !== undefined) {
        classique = normaliserXKeyInput(options.cleClassique);
    } else if (extensions?.xKey) {
        classique = { algo: extensions.xKey.algo, publicKey: extensions.xKey.publicKey };
    } else {
        throw new Error(
            `selectionneur: certificat ${fingerprint.slice(0, 16)}… sans extension X-Key (OID 1.2.3.4.7) — échec fermé (D-029)`,
        );
    }

    // ── Moitié PQC: override ou extension X-PQC-Key (politique hybride) ──
    let algoPqc: PqcEncAlgo | undefined;
    let clePqcPub: Uint8Array | undefined;

    if (options.hybride === false && options.clePqc !== undefined) {
        throw new Error(
            'selectionneur: hybride=false forcé avec un override clePqc — contradiction',
        );
    } else if (options.hybride === false) {
        // Classique-seul — X-PQC-Key ignorée.
    } else if (options.clePqc !== undefined) {
        // Override explicite → hybride avec la clé fournie.
        const attendu = longueurClePubliquePqc(options.clePqc.algo);
        if (options.clePqc.publicKey.length !== attendu) {
            throw new Error(
                `selectionneur: override PQC ${options.clePqc.algo} de ${options.clePqc.publicKey.length} octets au lieu de ${attendu}`,
            );
        }
        algoPqc = options.clePqc.algo;
        clePqcPub = options.clePqc.publicKey;
    } else if (options.hybride === true) {
        // Hybride requis — doit venir du certificat.
        if (!extensions?.pqcKey) {
            throw new Error(
                `selectionneur: hybride requis mais le certificat ${fingerprint.slice(0, 16)}… n'a pas d'extension X-PQC-Key (OID 1.2.3.4.8)`,
            );
        }
        algoPqc = extensions.pqcKey.algo;
        clePqcPub = extensions.pqcKey.publicKey;
    } else if (extensions?.pqcKey) {
        // Automatique — hybride si le certificat déclare X-PQC-Key.
        algoPqc = extensions.pqcKey.algo;
        clePqcPub = extensions.pqcKey.publicKey;
    }

    return {
        fingerprint,
        algoClassique: classique.algo,
        cleClassiquePub: classique.publicKey,
        algoPqc,
        clePqcPub,
    };
}

/**
 * Wraper un secret selon un plan présélectionné (miroir de
 * `chiffrer_cle_secrete_v2_depuis_plan` Rust).
 * @throws MlkemIndisponibleError si le plan est hybride (ML-KEM non implémenté
 *         côté TypeScript — chemin d'erreur explicite, cf. `chiffrerClesV2`
 *         pour le repli classique-seul approuvé).
 */
export async function chiffrerCleSecreteV2DepuisPlan(
    cleSecrete: Uint8Array,
    plan: PlanChiffrage,
    senderEd25519PrivSeed: Uint8Array,
    domaines: string[],
): Promise<CleEntreeV2> {
    if (estPlanHybride(plan)) {
        throw new MlkemIndisponibleError(
            `selectionneur: chiffrement hybride ML-KEM (${plan.algoPqc}) non implémenté côté TypeScript — destinataire ${plan.fingerprint.slice(0, 16)}…`,
        );
    }
    return await chiffrerCleSecreteV2(
        cleSecrete,
        { algo: plan.algoClassique, publicKey: plan.cleClassiquePub },
        senderEd25519PrivSeed,
        domaines,
    );
}

/**
 * Wraper un secret selon un plan, avec repli classique-seul **explicite et
 * journalisé** si le plan est hybride (precedent Python approuvé 2026-12-11:
 * « PQC indisponible → repli classique-seul avec avertissement. Jamais de
 * repli au déchiffrement. »).
 * @throws MlkemIndisponibleError si le plan est hybride et `repliClassiqueSiHybride`
 *         est désactivé (option `repliHybride: false` de `chiffrerClesV2`).
 */
export async function chiffrerPourPlanAvecRepli(
    cleSecrete: Uint8Array,
    plan: PlanChiffrage,
    senderEd25519PrivSeed: Uint8Array,
    domaines: string[],
    repliClassiqueSiHybride: boolean = true,
): Promise<CleEntreeV2> {
    if (!estPlanHybride(plan)) {
        return await chiffrerCleSecreteV2DepuisPlan(cleSecrete, plan, senderEd25519PrivSeed, domaines);
    }
    if (!repliClassiqueSiHybride) {
        return await chiffrerCleSecreteV2DepuisPlan(cleSecrete, plan, senderEd25519PrivSeed, domaines);
    }
    console.warn(
        `selectionneur: PQC indisponible côté TypeScript (${plan.algoPqc}) — repli classique-seul (${plan.algoClassique}) pour ${plan.fingerprint.slice(0, 16)}… (avertissement explicite, jamais silencieux)`,
    );
    return await chiffrerCleSecreteV2(
        cleSecrete,
        { algo: plan.algoClassique, publicKey: plan.cleClassiquePub },
        senderEd25519PrivSeed,
        domaines,
    );
}

/**
 * Wraper un secret pour plusieurs destinataires (miroir de
 * `chiffrer_cles_v2_avec_options` Rust): chaque certificat est wrappé selon
 * son plan — **échec fermé** si un destinataire n'a pas de clé classique.
 *
 * @returns Map fingerprint (hex pubkey Ed25519) → entrée V2 — à placer dans
 *          `dechiffrage.clesV2` (le discriminateur de provenance structfix §3.1).
 * @throws Error si un destinataire n'a pas d'extension X-Key (D-029) ou si la
 *         politique hybride est insatisfiable; `MlkemIndisponibleError` si un
 *         plan hybride ne peut pas être replié (`repliHybride: false`).
 */
export async function chiffrerClesV2(
    cleSecrete: Uint8Array,
    certificats: CertificatAvecExtensions[],
    senderEd25519PrivSeed: Uint8Array,
    domaines: string[],
    options: OptionsSelection & { repliHybride?: boolean } = {},
): Promise<Record<string, CleEntreeV2>> {
    const { repliHybride = true, ...optionsSelection } = options;
    const resultat: Record<string, CleEntreeV2> = {};
    for (const certificat of certificats) {
        const plan = selectionnerPlan(certificat, optionsSelection);
        const entree = await chiffrerPourPlanAvecRepli(
            cleSecrete, plan, senderEd25519PrivSeed, domaines, repliHybride,
        );
        resultat[plan.fingerprint] = entree;
    }
    return resultat;
}