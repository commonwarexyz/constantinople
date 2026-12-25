import { authenticated_header } from './gen/account_wasm/constantinople_account_proof.js';
import { initAccountProofWasm } from './wasm.ts';

export const SLOT_COUNT = 8;
export const EXHAUSTED_STEP = (1n << 32n) - 1n;
const SLOT_BYTES = 4 + 16;
const SLOTS_START = 3 * 8 + 2 * 16;
export const ACCOUNT_VALUE_BYTES = SLOTS_START + SLOT_COUNT * SLOT_BYTES;

export interface SigningState {
    readonly generation: bigint;
    readonly label: Uint8Array;
    readonly recovery: Uint8Array;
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
    readonly generation: bigint;
    readonly position: bigint;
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
    readonly generation: bigint;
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
): Pick<VerifiedAccountProof, 'balance' | 'txCount'> & SigningState {
    if (value.length !== ACCOUNT_VALUE_BYTES) {
        throw new Error('malformed account proof value');
    }
    const view = new DataView(value.buffer, value.byteOffset, value.byteLength);
    return {
        balance: view.getBigUint64(0),
        txCount: view.getBigUint64(8),
        generation: view.getBigUint64(16),
        label: value.slice(24, 40),
        recovery: value.slice(40, 56),
        slots: Array.from({ length: SLOT_COUNT }, (_, i) => {
            const offset = SLOTS_START + SLOT_BYTES * i;
            return {
                step: BigInt(view.getUint32(offset)),
                commitment: value.slice(offset + 4, offset + SLOT_BYTES),
            };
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
