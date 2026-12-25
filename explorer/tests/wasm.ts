import { readFile } from 'node:fs/promises';
import { toArrayBuffer } from '../src/codec.ts';
import { initAccountProofWasm } from '../src/wasm.ts';

export async function initWalletWasm() {
    const file = new URL('../../src/gen/account_wasm/constantinople_account_proof_bg.wasm', import.meta.url);
    await initAccountProofWasm(toArrayBuffer(await readFile(file)));
}
