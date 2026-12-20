import { bytesConcat, bytesEqual, encodeTransactionBatch, fromHex, toHex, verifyTransaction } from './codec.ts';
import { parseDeployment, type Deployment } from './deployment.ts';
import { blake3, SigningWallet } from './gen/account_wasm/constantinople_account_proof.js';
import { submitTransactions } from './mempool.ts';
import { loadAccountBundle, loadTransactionBundle, type VerifiedAccountBundle } from './proofBundle.ts';
import { accountLookupFailure, isRetryableProofError, waitForRetry } from './proofRetry.ts';
import { EXHAUSTED_STEP, SLOT_COUNT, type SigningState } from './qmdb.ts';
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
    readonly reserve: () => Promise<{
        position: bigint;
        sign: (recipient: Uint8Array, amount: bigint) => Promise<Uint8Array>;
    }>;
    readonly resend: () => Promise<void>;
    readonly lock: () => void;
}

const STRIDE = BigInt(SLOT_COUNT);
const MAX_U64 = (1n << 64n) - 1n;
const CONFLICT = 'Signing state differs from this device. Stop using other copies and recover from your code.';

// Coded MAC wallets have their own keys and recovery codes, so their separate
// vault never shares a one-time slot with a default wallet on the same genesis.
function derive(code: string, network: string) {
    let deployment: Deployment;
    try {
        deployment = parseDeployment(network);
    } catch {
        throw new Error('Missing network checkpoint.');
    }
    const label = deployment.domain === 'coded-mac'
        ? 'constantinople/wallet/network/coded-mac/v1'
        : 'constantinople/wallet/network/v2';
    const input = new TextEncoder().encode(label);
    return blake3(bytesConcat(input, fromHex(deployment.genesis), fromHex(code)));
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
    return Array.from({ length: SLOT_COUNT }, () => ({ step: '0', order: 0, payment: null }));
}

function signerFor(seed: string, network: string, generation: bigint) {
    if (generation < 0n || generation > MAX_U64) throw new Error(CONFLICT);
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
        return signer.sign(0n, signer.public_key().slice(1), 1n);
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

// A recipient can have a funded account before it has ever signed. A reset installs
// all eight heads, including those whose first payment is still outstanding.
function checkAuthority(signer: SigningWallet, generation: bigint, state: SigningState | null): boolean {
    if (generation !== (state?.generation ?? 0n)) throw new Error(CONFLICT);
    if (!state || (generation === 0n && state.slots.every((head) => head.step === 0n))) return false;
    if (!bytesEqual(state.label, signer.label()) || !bytesEqual(state.recovery, signer.recovery_key())) {
        throw new Error(CONFLICT);
    }
    return true;
}

function confirmedSteps(signer: SigningWallet, generation: bigint, state: SigningState | null) {
    if (!checkAuthority(signer, generation, state)) return Array<bigint>(SLOT_COUNT).fill(0n);
    return state!.slots.map((head, i) => {
        const position = head.step * STRIDE + BigInt(i);
        if (!bytesEqual(head.commitment, signer.commitment(position))) throw new Error(CONFLICT);
        return head.step;
    });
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
        published(() => loadTransactionBundle({ ...network, digest: toHex(verifyTransaction(bytes).digest), signal }), signal),
    ));
    if (resetProof.height < markerProof.height) throw new Error(CONFLICT);
    const recovered = await published(async () => {
        const result = await current(network, id, signal);
        return result && result.target.height >= resetProof.height ? result : null;
    }, signal);
    const after = recovered.account;
    const successor = signerFor(state.seed, network.simplexVerificationMaterial, generation + 1n);
    try {
        const steps = confirmedSteps(successor, generation + 1n, after);
        if (steps.some((step) => step !== 0n)) throw new Error(CONFLICT);
    } finally {
        successor.free();
    }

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
                checkAuthority(signer, generation, snapshot?.account ?? null);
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
        return confirmed[i] < EXHAUSTED_STEP ? 'ready' : 'exhausted';
    });
}

/** Reserve a random ready position in the encrypted journal. */
export function reservePosition(slots: Journal['slots'], confirmed: bigint[]) {
    const status = slotStatuses(slots, confirmed);
    if (status.includes('blocked')) throw new Error(CONFLICT);
    const ready = status.flatMap((phase, i) => phase === 'ready' ? [i] : []);
    if (!ready.length) throw new Error('All slots are waiting. Refresh, retry pending payments or recover with your code.');

    // A byte has to cover each eligible index equally often, even for three or seven choices.
    const limit = 256 - 256 % ready.length;
    const sample = new Uint8Array(1);
    do { crypto.getRandomValues(sample); } while (sample[0] >= limit);
    const index = ready[sample[0] % ready.length];

    // Order is local display information. Only a slot's step authorizes its next payment.
    const order = 1 + Math.max(...slots.map((slot) => slot.order));
    const position = confirmed[index] * STRIDE + BigInt(index);
    slots[index] = { step: (confirmed[index] + 1n).toString(), order, payment: null };
    return { position };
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
        const latest = Math.max(...slots.map((slot) => slot.order));
        return slotStatuses(slots, steps).map((status, i) => ({
            status: status === 'reserved' && signing.has(i) ? 'signing' : status,
            confirmed: steps?.[i] ?? 0n,
            last: latest > 0 && slots[i].order === latest,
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
                steps = confirmedSteps(signer, generation, state);
            } finally {
                publish();
            }
        },
        async reserve() {
            // A crash after strict commit strands one position until recovery.
            const reservation = await vault.update((state) => ({
                ...reservePosition(state.slots, check(state)),
                slots: state.slots,
            }));
            const { position } = reservation;
            const index = Number(position % STRIDE);
            remember(reservation.slots);
            publish();
            return {
                position,
                async sign(recipient, amount) {
                    if (locked || signing.has(index)) throw new Error(CONFLICT);
                    signing.add(index);
                    publish();
                    try {
                        const bytes = signer.sign(position, recipient, amount);

                        // Save the exact bytes for a retry before a caller can submit them.
                        const saved = await vault.update((state) => {
                            check(state);
                            const slot = state.slots[index];
                            if (BigInt(slot.step) !== position / STRIDE + 1n || slot.payment) throw new Error(CONFLICT);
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
