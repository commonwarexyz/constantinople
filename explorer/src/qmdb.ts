import { authenticated_header } from './gen/account_wasm/constantinople_account_proof.js';
import { initAccountProofWasm } from './wasm.ts';

export const SLOT_COUNT = 8;
const LABEL_BYTES = 16;
const SLOT_BYTES = 8 + 16;
const SLOTS_START = 32 + 8 + 32 + LABEL_BYTES;
export const ACCOUNT_VALUE_BYTES = SLOTS_START + SLOT_COUNT * SLOT_BYTES;

export interface SigningState {
    readonly generation: bigint;
    readonly root: Uint8Array;
    readonly slots: SlotHead[];
}

export interface SlotHead {
    readonly step: bigint;
    readonly commitment: Uint8Array;
}
export const MAX_ANCESTRY_HEADERS = 4096;
export const MAX_EXECUTION_HEADER_BYTES = 512;

/** Most transactions the indexer returns on one account or block page. */
export const TRANSACTION_PAGE = 50n;
export const MAX_FINALIZATION_CERTIFICATE_BYTES = 1024 * 1024;

export interface VerifiedTransactionProof {
    readonly location: bigint;
    readonly tip: bigint;
    readonly height: bigint;
    readonly view: bigint;
    readonly proofSizeBytes: number;
}

export interface VerifiedFinalizationTarget {
    readonly height: bigint;
    readonly view: bigint;
}

interface FinalizedTransactionTarget {
    readonly epoch: bigint;
    readonly superRoot: string;
    readonly height: bigint;
    readonly view: bigint;
    readonly contextView: bigint;
    readonly timestampMs: bigint;
    readonly blockDigest: Uint8Array;
    readonly stateRoot: Uint8Array;
    readonly stateStart: bigint;
    readonly stateTip: bigint;
    readonly transactionsRoot: Uint8Array;
    readonly transactionsStart: bigint;
    readonly transactionsTip: bigint;
}

export interface LatestProofTarget extends FinalizedTransactionTarget {
    readonly sequenceNumber: bigint;
}

export interface AccountTransactionRow {
    readonly digest: string;
    readonly direction: 'sent' | 'received';
    readonly counterparty: string;
    readonly value: bigint;
    readonly nonce: bigint;
    readonly accountIndex: bigint;
    readonly senderIndex: bigint;
    readonly recipientIndex: bigint;
    readonly location: bigint;
}

export interface AccountTransactionPage {
    readonly rows: AccountTransactionRow[];
    readonly nextCursor: Uint8Array | null;
}

export interface VerifiedAccountProof {
    readonly balance: bigint;
    readonly nonce: bigint;
    readonly nonceBitmap: bigint;
    readonly txCount: bigint;
    readonly writeHeight: bigint;
    readonly timestampMs: bigint;
    readonly location: bigint;
    readonly tip: bigint;
    readonly proofSizeBytes: number;
}

/** A child authenticates its parent through the BLAKE3 digest of the encoded header. */
export interface DecodedBlockHeader {
    readonly epoch: bigint;
    readonly view: bigint;
    readonly timestampMs: bigint;
    readonly parentDigest: Uint8Array;
    readonly height: bigint;
    readonly stateRoot: Uint8Array;
    readonly stateStart: bigint;
    readonly stateTip: bigint;
    readonly transactionsRoot: Uint8Array;
    readonly transactionsStart: bigint;
    readonly transactionsTip: bigint;
}

export async function authenticatedHeader(
    bytes: Uint8Array,
    digest: Uint8Array,
    height: bigint,
): Promise<DecodedBlockHeader> {
    if (bytes.length === 0 || bytes.length > MAX_EXECUTION_HEADER_BYTES) {
        throw new Error('invalid or oversized execution header');
    }
    await initAccountProofWasm();
    const header = authenticated_header(bytes, digest) as DecodedBlockHeader;
    if (header.height !== height) {
        throw new Error(`block header height ${header.height} does not match chain height ${height}`);
    }
    return header;
}

/**
 * The balance of an account with no stored state, which the chain treats as already holding it.
 * The native proof fixture exports the Rust value, and a test asserts the two agree.
 */
export const DEFAULT_ACCOUNT_BALANCE = 100n;

export function decodeAccountValue(
    value: Uint8Array,
): Pick<VerifiedAccountProof, 'balance' | 'nonce' | 'nonceBitmap' | 'txCount'> & SigningState {
    if (value.length !== ACCOUNT_VALUE_BYTES) {
        throw new Error('malformed account proof value');
    }
    return {
        balance: readU64Be(value, 0),
        nonce: readU64Be(value, 8),
        nonceBitmap: readU64Be(value, 16),
        txCount: readU64Be(value, 24),
        generation: readU64Be(value, 32),
        root: value.slice(40, 72),
        slots: Array.from({ length: SLOT_COUNT }, (_, i) => {
            const offset = SLOTS_START + SLOT_BYTES * i;
            const step = readU64Be(value, offset);
            const commitment = new Uint8Array(32);
            if (step !== 0n) {
                commitment.set(value.subarray(SLOTS_START - LABEL_BYTES, SLOTS_START));
                commitment.set(value.subarray(offset + 8, offset + SLOT_BYTES), LABEL_BYTES);
            }
            return { step, commitment };
        }),
    };
}

export function readU64Be(bytes: Uint8Array, offset: number): bigint {
    let value = 0n;
    for (let i = 0; i < 8; i++) {
        value = (value << 8n) | BigInt(bytes[offset + i]);
    }
    return value;
}
