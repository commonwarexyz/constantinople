import { verify_current_account_lookup } from './gen/account_wasm/constantinople_account_proof.js';
import { initAccountProofWasm } from './wasm.ts';
export { initAccountProofWasm } from './wasm.ts';
import { bytesEqual } from './codec.ts';

interface CurrentAccount {
    readonly key: Uint8Array;
    readonly location: bigint;
    readonly value: Uint8Array;
}

/** Verifies a fixed account update at the exact current root and operation tip. */
export async function verifyCurrentAccount(
    proof: Uint8Array, root: Uint8Array, key: Uint8Array, tip: bigint,
    encodedOperation: Uint8Array,
): Promise<CurrentAccount & { readonly proofSizeBytes: number }> {
    await initAccountProofWasm();
    const result = verify_current_account_lookup(proof, root, key, tip, encodedOperation) as CurrentAccount;
    if (!bytesEqual(result.key, key)) throw new Error('account proof does not match the requested key');
    return { ...result, proofSizeBytes: proof.length + encodedOperation.length };
}
