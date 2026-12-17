import { bytesEqual, fromHex, toHex } from './codec.ts';
import { certificate_epoch, checkpoint_epoch, verify_finalization } from './gen/account_wasm/constantinople_account_proof.js';
import { MAX_FINALIZATION_CERTIFICATE_BYTES, type LatestProofTarget } from './qmdb.ts';

type Target = Omit<LatestProofTarget, 'sequenceNumber'> & { readonly parentDigest: Uint8Array };
type Header = Omit<Target, 'superRoot'> & { readonly nextEpoch?: Uint8Array };
type Load = (firstEpoch: bigint, count: number) => Promise<readonly Uint8Array[]>;

const PAGE = 7n;
const MAX_EPOCH = 65534n;

// The configured genesis scopes the cookie to one network. Only verified
// successors are cached. Browsers with cookies disabled start at genesis.
function cookieName(genesis: Uint8Array): string {
    const prefix = globalThis.location?.protocol === 'https:' ? '__Host-' : '';
    return `${prefix}constantinople-${toHex(genesis)}`;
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
    private readonly cookie: string;

    constructor(genesis: Uint8Array) {
        if (checkpoint_epoch(genesis) !== 0n) throw new Error('expected the genesis checkpoint');
        this.checkpoints.set(0n, genesis.slice());
        this.cookie = cookieName(genesis);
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
            const proofs = await load(start, count);
            signal?.throwIfAborted();
            if (proofs.length !== count) throw new Error('incomplete epoch handoff chain');
            for (const proof of proofs) {
                if (!proof.length || proof.length > MAX_FINALIZATION_CERTIFICATE_BYTES) throw new Error('invalid boundary proof size');
                const boundary = verify_finalization(trust, proof) as Header;
                if (!boundary.nextEpoch) throw new Error('expected a signed epoch boundary');
                trust = boundary.nextEpoch;
                learned.push(trust);
                start++;
            }
        }

        // The signed header carries the only successor we accept. No call to
        // the indexer is needed when we already hold the target's checkpoint.
        const { nextEpoch, ...target } = verify_finalization(trust, bytes) as Header;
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
