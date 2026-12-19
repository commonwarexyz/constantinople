import { bytesConcat, bytesEqual, encodeTransactionBatch, fromHex, toHex } from './codec.ts';
import { blake3, SigningWallet, verify_transaction } from './gen/account_wasm/constantinople_account_proof.js';
import { nextAvailableNonce, reserveNonces, type NonceState } from './nonce.ts';
import { submitTransactions } from './mempool.ts';
import { loadAccountBundle, loadTransactionBundle, type VerifiedAccountBundle } from './proofBundle.ts';
import { accountLookupFailure, isRetryableProofError, waitForRetry } from './proofRetry.ts';
import { SLOT_COUNT, type SigningState } from './qmdb.ts';
import { Vault, type Journal } from './vault.ts';
import { initAccountProofWasm } from './wasm.ts';

export { listWallets } from './vault.ts';

export interface WalletNetwork {
    readonly simplexVerificationMaterial: string;
    readonly indexerUrl: string;
}

export type WalletAction =
    | { kind: 'open'; id: string }
    | { kind: 'create' | 'recover'; code: string };

export type SlotStatus = 'checking' | 'ready' | 'signing' | 'reserved' | 'pending' | 'exhausted' | 'blocked';

export interface SigningSlot {
    readonly status: SlotStatus;
    readonly confirmed: bigint;
    readonly last: boolean;
}

export interface ActiveWallet {
    readonly publicKey: Uint8Array;
    readonly generation: bigint;
    readonly signingSlots: () => readonly SigningSlot[];
    readonly subscribe: (listener: () => void) => () => void;
    readonly observe: (state: SigningState | null) => void;
    readonly takeRecoveryProof: () => VerifiedAccountBundle | undefined;
    readonly reserve: (nonces: NonceState) => Promise<{
        nonce: bigint;
        sign: (recipient: Uint8Array, amount: bigint, nonce: bigint) => Promise<Uint8Array>;
    }>;
    readonly resend: () => Promise<void>;
    readonly lock: () => void;
}

const STRIDE = BigInt(SLOT_COUNT);
const MAX_U64 = (1n << 64n) - 1n;
const CONFLICT = 'Signing state differs from this device. Stop using other copies and recover from your code.';

function derive(code: string, network: string) {
    if (!/^[0-9a-f]{88}$/.test(network)) throw new Error('Missing network checkpoint.');
    const input = new TextEncoder().encode('constantinople/wallet/network/v1');
    return blake3(bytesConcat(input, fromHex(network), fromHex(code)));
}

export async function recoveryCode(network: string) {
    await initAccountProofWasm();
    const code = toHex(crypto.getRandomValues(new Uint8Array(32)));
    return 'cpl-' + code + '-' + toHex(derive(code, network).slice(0, 4));
}

function parseCode(input: string, network: string) {
    const match = /^cpl-([a-f0-9]{64})-([a-f0-9]{8})$/.exec(input.trim().toLowerCase());
    if (!match || toHex(derive(match[1], network).slice(0, 4)) !== match[2]) {
        throw new Error('Check the recovery code and network.');
    }
    return match[1];
}

function freshSlots(): Journal['slots'] {
    return Array.from({ length: SLOT_COUNT }, () => ({ step: '0', nonce: null, payment: null }));
}

function signerFor(seed: string, network: string, generation: bigint) {
    const master = derive(seed, network);
    try {
        return new SigningWallet(master, generation);
    } finally {
        master.fill(0);
    }
}

// The marker is a self-transfer from a new disposable wallet. An old reset
// proof alone cannot establish that its successor has never signed before.
function marker() {
    const signer = new SigningWallet(crypto.getRandomValues(new Uint8Array(32)), 0n);
    try {
        return signer.sign(0n, signer.public_key().slice(1), 1n, 0n);
    } finally {
        signer.free();
    }
}

async function current(network: WalletNetwork, id: string, signal: AbortSignal) {
    try {
        return await loadAccountBundle({ ...network, account: id.slice(2), includeTransactions: false, signal });
    } catch (error) {
        if (accountLookupFailure(error).notFound) return null;
        throw error;
    }
}

// Publication follows finality. A missing row is never evidence that a key is unused.
async function published<T>(read: () => Promise<T | null>, signal: AbortSignal): Promise<T> {
    for (let attempt = 0; attempt < 16; attempt++) {
        signal.throwIfAborted();
        try {
            const result = await read();
            if (result !== null) return result;
        } catch (error) {
            if (!accountLookupFailure(error).notFound && !isRetryableProofError(error)) throw error;
        }
        await waitForRetry(Math.min(150 * (attempt + 1), 1000), signal);
    }
    throw new Error('Recovery is waiting for proof. Sign in again to resume.');
}

async function resumeRecovery(
    network: WalletNetwork, id: string, vault: Vault, state: Journal, signal: AbortSignal, resume: boolean,
) {
    if (!state.recovery) return;
    const reset = fromHex(state.recovery.reset);
    const witness = fromHex(state.recovery.marker);
    const generation = BigInt(state.generation);
    const active = resume ? (await current(network, id, signal))?.account.generation ?? 0n : generation;

    // A crash can leave the signed batch on either side of finality.
    if (active === generation) {
        await submitTransactions(network.indexerUrl, encodeTransactionBatch([witness, reset]), signal);
    } else if (active !== generation + 1n) {
        throw new Error(CONFLICT);
    }

    // Bind both exact transactions to their owning blocks before trusting a successor.
    const [markerProof, resetProof] = await Promise.all([witness, reset].map((bytes) =>
        published(() => loadTransactionBundle({ ...network, digest: toHex(verify_transaction(bytes)), signal }), signal),
    ));
    if (resetProof.height < markerProof.height) throw new Error(CONFLICT);
    const recovered = await published(async () => {
        const result = await current(network, id, signal);
        return result && result.target.height >= resetProof.height ? result : null;
    }, signal);
    const after = recovered.account;
    if (after.generation !== generation + 1n || !bytesEqual(after.root, reset.slice(129, 161))
        || after.slots.some((slot) => slot.step !== 0n)) throw new Error(CONFLICT);

    // Replacing the recovery journal is the only point that enables new payments.
    await vault.update((record) => {
        if (record.recovery?.marker !== state.recovery?.marker) throw new Error(CONFLICT);
        record.generation = after.generation.toString();
        record.slots = freshSlots();
        record.recovery = null;
    });
    state.generation = after.generation.toString();
    state.recovery = null;
    state.slots = freshSlots();
    return recovered;
}

export async function openWallet(network: WalletNetwork, action: WalletAction, signal: AbortSignal): Promise<ActiveWallet> {
    await initAccountProofWasm();
    const genesis = network.simplexVerificationMaterial;
    let id: string;
    let state: Journal;
    let vault: Vault;
    if (action.kind === 'open') {
        id = action.id;
        ({ vault, state } = await Vault.open(genesis, id, signal));
    } else {
        // Only an independently generated code starts at zero without a certified reset.
        const seed = parseCode(action.code, genesis);
        const initial = signerFor(seed, genesis, 0n);
        id = toHex(initial.public_key());
        initial.free();
        state = { seed, generation: '0', slots: freshSlots(), recovery: null };
        if (action.kind === 'recover') {
            const snapshot = await current(network, id, signal);
            const generation = snapshot?.account.generation ?? 0n;
            const signer = signerFor(seed, genesis, generation);
            try {
                if (generation && !bytesEqual(signer.root(), snapshot!.account.root)) throw new Error(CONFLICT);
                state.generation = generation.toString();
                state.recovery = { reset: toHex(signer.reset()), marker: toHex(marker()) };
            } finally {
                signer.free();
            }
        }
        vault = await Vault.create(genesis, id, state, signal);
    }

    // A saved recovery always resumes before the ordinary signer is made available.
    const proof = await resumeRecovery(network, id, vault, state, signal, action.kind === 'open');
    signal.throwIfAborted();
    const generation = BigInt(state.generation);
    const signer = signerFor(state.seed, genesis, generation);
    if (toHex(signer.public_key()) !== id) {
        signer.free();
        throw new Error(CONFLICT);
    }
    return activeWallet(network, vault, signer, generation, state.slots, proof);
}

/** The display and the durable allocator use the same eligibility check. */
export function slotStatuses(slots: Journal['slots'], confirmed?: bigint[]): SlotStatus[] {
    if (!confirmed) return slots.map(() => 'checking');
    if (slots.some((slot, i) => BigInt(slot.step) < confirmed[i])) return slots.map(() => 'blocked');
    return slots.map((slot, i) => {
        if (BigInt(slot.step) > confirmed[i]) return slot.payment ? 'pending' : 'reserved';
        const position = confirmed[i] * STRIDE + BigInt(i);
        return position < MAX_U64 - STRIDE ? 'ready' : 'exhausted';
    });
}

/** Reserve a random ready position and its nonce in the same encrypted record. */
export function reservePosition(slots: Journal['slots'], confirmed: bigint[], nonces: NonceState) {
    const status = slotStatuses(slots, confirmed);
    if (status.includes('blocked')) throw new Error(CONFLICT);
    const ready = status.flatMap((phase, i) => phase === 'ready' ? [i] : []);
    if (!ready.length) throw new Error('All slots are waiting. Refresh, retry pending payments or recover with your code.');

    // A byte has to cover each eligible index equally often, even for three or seven choices.
    const limit = 256 - 256 % ready.length;
    const sample = new Uint8Array(1);
    do { crypto.getRandomValues(sample); } while (sample[0] >= limit);
    const index = ready[sample[0] % ready.length];

    // Other tabs can hold nonces that the latest account proof still shows as free.
    const held = slots.flatMap((slot) => slot.nonce === null ? [] : [BigInt(slot.nonce)]);
    const nonce = nextAvailableNonce(reserveNonces(nonces, held));
    if (nonce >= MAX_U64) throw new Error('Account nonce exhausted.');
    const position = confirmed[index] * STRIDE + BigInt(index);
    slots[index] = { step: (confirmed[index] + 1n).toString(), nonce: nonce.toString(), payment: null };
    return { position, nonce };
}

function activeWallet(
    network: WalletNetwork, vault: Vault, signer: SigningWallet, generation: bigint, slots: Journal['slots'],
    recoveryProof?: VerifiedAccountBundle,
): ActiveWallet {
    let locked = false;
    let steps: bigint[] | undefined;
    const signing = new Set<number>();
    const listeners = new Set<() => void>();
    let snapshot = describe();

    // A read triggered by another tab can finish after a newer local commit.
    function remember(next: Journal['slots']) {
        slots = next.map((slot, i) => {
            const local = slots[i];
            return BigInt(local.step) > BigInt(slot.step) || (local.step === slot.step && local.payment)
                ? local : slot;
        });
    }

    vault.watch((state) => {
        if (locked) return;
        if (!state || state.recovery || BigInt(state.generation) !== generation) {
            steps = undefined;
        } else {
            remember(state.slots);
        }
        publish();
    });

    function describe(): SigningSlot[] {
        const nonces = slots.map((slot) => slot.nonce === null ? -1n : BigInt(slot.nonce));
        const latest = nonces.reduce((max, nonce) => nonce > max ? nonce : max);
        return slotStatuses(slots, steps).map((status, i) => ({
            status: status === 'reserved' && signing.has(i) ? 'signing' : status,
            confirmed: steps?.[i] ?? 0n,
            last: latest >= 0n && nonces[i] === latest,
        }));
    }

    function publish() {
        snapshot = describe();
        for (const listener of listeners) listener();
    }

    function check(state: Journal) {
        if (locked || !steps || state.recovery || BigInt(state.generation) !== generation) throw new Error(CONFLICT);
        return steps;
    }

    return {
        publicKey: signer.public_key(),
        generation,
        signingSlots: () => snapshot,
        subscribe(listener) {
            listeners.add(listener);
            return () => listeners.delete(listener);
        },
        takeRecoveryProof() {
            const proof = recoveryProof;
            recoveryProof = undefined;
            return proof;
        },
        observe(state) {
            if (locked) return;
            steps = undefined;
            try {
                if (generation !== (state?.generation ?? 0n) ||
                    (generation !== 0n && !bytesEqual(state!.root, signer.root()))) throw new Error(CONFLICT);
                steps = Array.from({ length: SLOT_COUNT }, (_, i) => {
                    const head = state?.slots[i];
                    if (!head || head.step === 0n) return 0n;
                    const position = head.step * STRIDE + BigInt(i);
                    if (position >= MAX_U64 || !bytesEqual(head.commitment, signer.commitment(position))) throw new Error(CONFLICT);
                    return head.step;
                });
            } finally {
                publish();
            }
        },
        async reserve(nonces) {
            // A crash after strict commit strands one position until recovery.
            const reservation = await vault.update((state) => ({
                ...reservePosition(state.slots, check(state), nonces),
                slots: state.slots,
            }));
            const { position, nonce } = reservation;
            const index = Number(position % STRIDE);
            remember(reservation.slots);
            publish();
            return {
                nonce,
                async sign(recipient, amount, requested) {
                    if (locked || requested !== nonce || signing.has(index)) throw new Error(CONFLICT);
                    signing.add(index);
                    publish();
                    try {
                        const bytes = signer.sign(position, recipient, amount, nonce);

                        // Save the exact bytes for a retry before a caller can submit them.
                        const saved = await vault.update((state) => {
                            check(state);
                            const slot = state.slots[index];
                            if (BigInt(slot.step) !== position / STRIDE + 1n || slot.payment
                                || slot.nonce !== nonce.toString()) throw new Error(CONFLICT);
                            slot.payment = toHex(bytes);
                            return state.slots;
                        });
                        if (locked) throw new Error('Wallet is locked.');
                        remember(saved);
                        return bytes;
                    } finally {
                        signing.delete(index);
                        publish();
                    }
                },
            };
        },
        async resend() {
            const payments = slots.flatMap((slot, i) =>
                snapshot[i].status === 'pending' && slot.payment ? [fromHex(slot.payment)] : []);
            if (locked || !payments.length) return;
            await submitTransactions(network.indexerUrl, encodeTransactionBatch(payments));
        },
        lock() {
            if (locked) return;
            locked = true;
            vault.lock();
            signer.free();
        },
    };
}
