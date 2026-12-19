import { fromBinary, toBinary } from '@bufbuild/protobuf';
import { base64Decode, base64Encode } from '@bufbuild/protobuf/wire';
import { ProofBundleSchema, type ProofBundle } from './gen/constantinople/explorer/v1/explorer_pb.ts';

// Keep optional receipts in the tab, separate from durable signing reservations.
// Bound synchronous reads and writes. Larger proofs can be fetched again.
const MAX_RECEIPT_BYTES = 64 * 1024;

function key(history: string, digest: string) {
    return `constantinople.receipt.v1:${history}:${digest}`;
}

/** A saved receipt is untrusted input to the same verifier as a network response. */
export function readReceipt(history: string, digest: string): ProofBundle | undefined {
    try {
        const text = sessionStorage.getItem(key(history, digest));
        if (!text || text.length > Math.ceil(MAX_RECEIPT_BYTES / 3) * 4) return;
        const bytes = base64Decode(text);
        if (bytes.length <= MAX_RECEIPT_BYTES) return fromBinary(ProofBundleSchema, bytes, { readUnknownFields: false });
    } catch {
        // Unavailable storage or an unreadable entry is a cache miss.
    }
}

export function saveReceipt(history: string, digest: string, evidence: ProofBundle) {
    try {
        const bytes = toBinary(ProofBundleSchema, evidence);
        if (bytes.length <= MAX_RECEIPT_BYTES) sessionStorage.setItem(key(history, digest), base64Encode(bytes));
    } catch {
        // An unavailable or full cache cannot change the verified result.
    }
}

export function forgetReceipt(history: string, digest: string) {
    try {
        sessionStorage.removeItem(key(history, digest));
    } catch {
        // Clearing history still works with storage disabled.
    }
}
