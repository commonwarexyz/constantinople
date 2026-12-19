import { verify_transaction } from './gen/account_wasm/constantinople_account_proof.js';
import { initAccountProofWasm } from './wasm.ts';

const PUBLIC_KEY_BYTES = 33;
const ACCOUNT_KEY_BYTES = 32;
const WOTS_C_SCHEME = 2;
const MAX_U64 = (1n << 64n) - 1n;

export interface TransactionDraft {
    readonly senderPublicKey: Uint8Array;
    readonly toAccountKey: Uint8Array;
    readonly value: bigint;
    readonly nonce: bigint;
}

export interface EncodedTransaction {
    readonly digestHex: string;
    readonly bytes: Uint8Array;
}

export function parseAccountKeyHex(value: string): Uint8Array {
    const normalized = value.trim().replace(/^0x/i, '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(normalized)) {
        throw new Error('expected a 32-byte account key');
    }
    return fromHex(normalized);
}

export function parseU64(value: string, field: string): bigint {
    if (!/^\d+$/.test(value.trim())) {
        throw new Error(`${field} must be an unsigned integer`);
    }

    const parsed = BigInt(value.trim());
    if (parsed > MAX_U64) {
        throw new Error(`${field} must fit in u64`);
    }
    return parsed;
}

export async function encodeSignedTransaction(
    draft: TransactionDraft,
    sign: (recipient: Uint8Array, amount: bigint, nonce: bigint) => Promise<Uint8Array>,
): Promise<EncodedTransaction> {
    // Check every field before reserving a one-time key. WASM integers wrap at 64 bits.
    await accountKeyFromPublicKey(draft.senderPublicKey);
    assertByteLength(draft.toAccountKey, ACCOUNT_KEY_BYTES, 'recipient account key');
    if (draft.value <= 0n || draft.value > MAX_U64) throw new Error('invalid payment amount');
    if (draft.nonce < 0n || draft.nonce >= MAX_U64) throw new Error('invalid payment nonce');

    // The signer fills in the reserved position and both key commitments before sealing.
    await initAccountProofWasm();
    const bytes = await sign(draft.toAccountKey, draft.value, draft.nonce);
    const digestHex = toHex(verify_transaction(bytes));
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (!bytesEqual(bytes.subarray(0, 33), draft.senderPublicKey)
        || !bytesEqual(bytes.subarray(33, 65), draft.toAccountKey)
        || view.getBigUint64(65) !== draft.value || view.getBigUint64(73) !== draft.nonce) {
        throw new Error('signed payment does not match draft');
    }
    return { digestHex, bytes };
}

export function encodeTransactionBatch(transactions: Uint8Array[]): Uint8Array {
    return bytesConcat(encodeUsize(transactions.length), ...transactions);
}

export function toHex(bytes: Uint8Array): string {
    return [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
    const copy = new Uint8Array(bytes.length);
    copy.set(bytes);
    return copy.buffer;
}

export function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
    if (left.length !== right.length) return false;
    for (let index = 0; index < left.length; index++) {
        if (left[index] !== right[index]) return false;
    }
    return true;
}

export function fromHex(value: string): Uint8Array {
    const bytes = new Uint8Array(value.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
    }
    return bytes;
}

export async function accountKeyFromPublicKey(publicKey: Uint8Array): Promise<Uint8Array> {
    assertByteLength(publicKey, PUBLIC_KEY_BYTES, 'public key');
    if (publicKey[0] !== WOTS_C_SCHEME) throw new Error('unsupported wallet address format');
    return publicKey.slice(1);
}

function encodeUsize(value: number): Uint8Array {
    if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) {
        throw new Error('usize value out of range');
    }

    const bytes: number[] = [];
    let next = value;
    while (next >= 0x80) {
        bytes.push((next & 0x7f) | 0x80);
        next = Math.floor(next / 0x80);
    }
    bytes.push(next);
    return new Uint8Array(bytes);
}

export function bytesConcat(...chunks: Uint8Array[]): Uint8Array {
    const len = chunks.reduce((total, chunk) => total + chunk.length, 0);
    const out = new Uint8Array(len);
    let offset = 0;
    for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.length;
    }
    return out;
}

function assertByteLength(bytes: Uint8Array, expected: number, label: string) {
    if (bytes.length !== expected) {
        throw new Error(`${label} must be ${expected} bytes`);
    }
}
