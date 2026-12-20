import { bytesEqual, fromHex, toHex } from './codec.ts';
import type { ConsensusDomain } from './deployment.ts';
import {
    certificate_epoch, checkpoint_epoch, verify_coded_mac_finalization, verify_finalization,
} from './gen/account_wasm/constantinople_account_proof.js';
import { MAX_FINALIZATION_CERTIFICATE_BYTES, type LatestProofTarget } from './qmdb.ts';

type Target = Omit<LatestProofTarget, 'sequenceNumber'> & { readonly parentDigest: Uint8Array };
type Header = Omit<Target, 'superRoot'> & { readonly nextEpoch?: Uint8Array };
type Load = (firstEpoch: bigint, count: number, signal: AbortSignal) => Promise<readonly Uint8Array[]>;

interface HandoffPage {
    readonly controller: AbortController;
    readonly proofs: Promise<readonly Uint8Array[]>;
    readers: number;
}

const PAGE = 7n;
const MAX_EPOCH = 65534n;

// The configured genesis and domain scope the cookie to one network. The
// default name is unchanged. Only verified successors are cached. Browsers
// with cookies disabled start at genesis.
function cookieName(genesis: Uint8Array, domain: ConsensusDomain): string {
    const prefix = globalThis.location?.protocol === 'https:' ? '__Host-' : '';
    const scope = domain === 'coded-mac' ? 'coded-mac-' : '';
    return `${prefix}constantinople-${scope}${toHex(genesis)}`;
}

function storedCheckpoint(name: string): Uint8Array | undefined {
    try {
        const entry = document.cookie.split('; ').find((entry) => entry.startsWith(name + '='));
        const value = entry?.slice(name.length + 1);
        if (!value || !/^[0-9a-f]{88}$/.test(value)) return;
        const bytes = fromHex(value);
        const epoch = checkpoint_epoch(bytes);
        if (epoch > 0n && epoch <= MAX_EPOCH) return bytes;
    } catch {
        // A missing or malformed cookie cannot introduce a trust anchor.
    }
}

/**
 * A signed boundary advances trust by one epoch. The target itself is
 * verified before any of the newly learned checkpoints become reusable.
 *
 *     checkpoint[e] + boundary[e] -> checkpoint[e+1] + target[e+1]
 */
export class EpochVerifier {
    private readonly checkpoints = new Map<bigint, Uint8Array>();
    private readonly pending = new Map<bigint, HandoffPage>();
    private readonly cookie: string;
    private readonly verifyFinalization: typeof verify_finalization;

    /** The domain comes from deployment configuration and holds for every epoch. */
    constructor(genesis: Uint8Array, domain: ConsensusDomain = 'consensus') {
        if (checkpoint_epoch(genesis) !== 0n) throw new Error('expected the genesis checkpoint');
        this.checkpoints.set(0n, genesis.slice());
        this.verifyFinalization = domain === 'coded-mac' ? verify_coded_mac_finalization : verify_finalization;
        this.cookie = cookieName(genesis, domain);
        const latest = storedCheckpoint(this.cookie);
        if (latest && bytesEqual(latest.slice(40), genesis.slice(40))) {
            this.checkpoints.set(checkpoint_epoch(latest), latest);
        }
    }

    async verify(bytes: Uint8Array, load: Load, signal?: AbortSignal): Promise<Target> {
        signal?.throwIfAborted();
        const epoch = certificate_epoch(bytes);
        if (epoch > MAX_EPOCH) throw new Error('certificate epoch exceeds the voting schedule');

        // A historical read can start from an older cached checkpoint without
        // moving the persistent checkpoint backwards.
        let start = 0n;
        for (const known of this.checkpoints.keys()) {
            if (known <= epoch && known > start) start = known;
        }
        let trust = this.checkpoints.get(start)!;
        const learned: Uint8Array[] = [];
        while (start < epoch) {
            const count = Number(epoch - start > PAGE ? PAGE : epoch - start);
            const proofs = await this.page(start, count, load, signal);
            signal?.throwIfAborted();
            for (const proof of proofs) {
                if (!proof.length || proof.length > MAX_FINALIZATION_CERTIFICATE_BYTES) throw new Error('invalid boundary proof size');
                const boundary = this.verifyFinalization(trust, proof) as Header;
                if (!boundary.nextEpoch) throw new Error('expected a signed epoch boundary');
                trust = boundary.nextEpoch;
                learned.push(trust);
                start++;
            }
        }

        // The signed header carries the only successor we accept. No call to
        // the indexer is needed when we already hold the target's checkpoint.
        const { nextEpoch, ...target } = this.verifyFinalization(trust, bytes) as Header;
        if (nextEpoch) learned.push(nextEpoch);
        signal?.throwIfAborted();
        for (const checkpoint of learned) {
            const known = this.checkpoints.get(checkpoint_epoch(checkpoint));
            if (known && !bytesEqual(known, checkpoint)) throw new Error('conflicting epoch checkpoints');
        }
        for (const checkpoint of learned) this.checkpoints.set(checkpoint_epoch(checkpoint), checkpoint);
        const latest = learned.at(-1);
        if (latest) this.persist(latest);
        return { ...target, superRoot: toHex(trust.slice(8, 40)) };
    }

    // The feed and a deep link can start at the same checkpoint but end at
    // different epochs. Each verifies its own prefix before trusting the target.
    private async page(first: bigint, count: number, load: Load, signal?: AbortSignal) {
        let page = this.pending.get(first);
        if (!page) {
            const controller = new AbortController();
            const proofs = load(first, count, controller.signal).then((proofs) => {
                if (proofs.length !== count) throw new Error('incomplete epoch handoff chain');
                return proofs;
            });
            page = { controller, proofs, readers: 0 };
            this.pending.set(first, page);
        }

        // Cancel the transport only when its last reader leaves.
        page.readers++;
        let abort: (() => void) | undefined;
        try {
            const proofs = await new Promise<readonly Uint8Array[]>((resolve, reject) => {
                page.proofs.then(resolve, reject);
                abort = () => reject(signal?.reason);
                if (signal?.aborted) abort();
                else signal?.addEventListener('abort', abort, { once: true });
            });
            return proofs.slice(0, count);
        } finally {
            if (abort) signal?.removeEventListener('abort', abort);
            if (--page.readers === 0) {
                this.pending.delete(first);
                if (signal?.aborted) page.controller.abort();
            }
        }
    }

    private persist(checkpoint: Uint8Array) {
        try {
            const stored = storedCheckpoint(this.cookie);
            if (stored && checkpoint_epoch(stored) >= checkpoint_epoch(checkpoint)) return;
            const secure = location.protocol === 'https:' ? '; Secure' : '';
            document.cookie = `${this.cookie}=${toHex(checkpoint)}; Path=/; SameSite=Strict; Max-Age=2592000${secure}`;
        } catch {
            // The in-memory chain remains valid when storage is unavailable.
        }
    }
}
