import init, { type InitInput } from './gen/account_wasm/constantinople_account_proof.js';

let initialization: Promise<unknown> | undefined;

export async function initAccountProofWasm(moduleOrPath?: InitInput): Promise<void> {
    if (!initialization) {
        const pending = init(moduleOrPath === undefined ? undefined : { module_or_path: moduleOrPath });
        initialization = pending;
        pending.catch(() => { if (initialization === pending) initialization = undefined; });
    }
    await initialization;
}
