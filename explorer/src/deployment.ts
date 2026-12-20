/**
 * The voting domain is deployment configuration. A checkpoint does not encode
 * it, so it is pinned next to the genesis checkpoint at build time and never
 * read from the indexer.
 *
 *     default    <88 hex>             existing cookies, vaults, wallets and histories
 *     coded MAC  coded-mac:<88 hex>   separate caches and wallet keys
 *
 * Every client cache is keyed by this material, so the two never share state.
 */
export type ConsensusDomain = 'consensus' | 'coded-mac';

export interface Deployment {
    readonly genesis: string;
    readonly domain: ConsensusDomain;
}

const CODED_MAC = 'coded-mac:';
const CHECKPOINT = /^[0-9a-f]{88}$/;

/** Combine the configured checkpoint and domain. An unknown domain fails closed. */
export function deploymentMaterial(checkpoint: string, domain: string | undefined): string {
    const genesis = checkpoint.trim().toLowerCase();
    // Only the separate domain setting may select a verifier. Never accept an
    // already-prefixed material string as the checkpoint of a default build.
    if (genesis && !CHECKPOINT.test(genesis)) throw new Error('invalid Simplex verification material');
    switch ((domain ?? '').trim()) {
        case '':
        case 'consensus':
            return genesis;
        case 'coded-mac':
            if (!genesis) throw new Error('coded MAC requires a Simplex checkpoint');
            return CODED_MAC + genesis;
        default:
            throw new Error('VITE_SIMPLEX_CONSENSUS_DOMAIN must be empty, "consensus" or "coded-mac"');
    }
}

/** Split normalized material. Only the exact configured forms are accepted. */
export function parseDeployment(material: string): Deployment {
    const coded = material.startsWith(CODED_MAC);
    const genesis = coded ? material.slice(CODED_MAC.length) : material;
    if (!CHECKPOINT.test(genesis)) throw new Error('invalid Simplex verification material');
    return { genesis, domain: coded ? 'coded-mac' : 'consensus' };
}
