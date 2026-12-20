/* tslint:disable */
/* eslint-disable */

/**
 * The database commits each slot reservation before calling `sign`.
 */
export class SigningWallet {
    free(): void;
    [Symbol.dispose](): void;
    commitment(position: bigint): Uint8Array;
    label(): Uint8Array;
    constructor(seed: Uint8Array, generation: bigint);
    public_key(): Uint8Array;
    recovery_key(): Uint8Array;
    reset(): Uint8Array;
    sign(position: bigint, recipient: Uint8Array, amount: bigint): Uint8Array;
}

export function authenticated_header(bytes: Uint8Array, digest: Uint8Array): any;

export function blake3(bytes: Uint8Array): Uint8Array;

export function certificate_epoch(bytes: Uint8Array): bigint;

export function checkpoint_epoch(bytes: Uint8Array): bigint;

/**
 * Opt-in for coded MAC deployments. Use it for every epoch of such a deployment.
 */
export function verify_coded_mac_finalization(checkpoint: Uint8Array, bytes: Uint8Array): any;

/**
 * Authenticate one fixed account update, returning `{location, key, value}` and throwing on
 * failure.
 */
export function verify_current_account_lookup(proof: Uint8Array, root: Uint8Array, key: Uint8Array, expected_tip: bigint, encoded_operation: Uint8Array): any;

export function verify_finalization(checkpoint: Uint8Array, bytes: Uint8Array): any;

export function verify_transaction(bytes: Uint8Array): any;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_signingwallet_free: (a: number, b: number) => void;
    readonly authenticated_header: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly blake3: (a: number, b: number) => [number, number];
    readonly certificate_epoch: (a: number, b: number) => [bigint, number, number];
    readonly checkpoint_epoch: (a: number, b: number) => [bigint, number, number];
    readonly signingwallet_commitment: (a: number, b: bigint) => [number, number, number, number];
    readonly signingwallet_label: (a: number) => [number, number];
    readonly signingwallet_new: (a: number, b: number, c: bigint) => [number, number, number];
    readonly signingwallet_public_key: (a: number) => [number, number];
    readonly signingwallet_recovery_key: (a: number) => [number, number];
    readonly signingwallet_reset: (a: number) => [number, number, number, number];
    readonly signingwallet_sign: (a: number, b: bigint, c: number, d: number, e: bigint) => [number, number, number, number];
    readonly verify_coded_mac_finalization: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly verify_current_account_lookup: (a: number, b: number, c: number, d: number, e: number, f: number, g: bigint, h: number, i: number) => [number, number, number];
    readonly verify_finalization: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly verify_transaction: (a: number, b: number) => [number, number, number];
    readonly rust_zstd_wasm_shim_calloc: (a: number, b: number) => number;
    readonly rust_zstd_wasm_shim_free: (a: number) => void;
    readonly rust_zstd_wasm_shim_malloc: (a: number) => number;
    readonly rust_zstd_wasm_shim_memcmp: (a: number, b: number, c: number) => number;
    readonly rust_zstd_wasm_shim_memcpy: (a: number, b: number, c: number) => number;
    readonly rust_zstd_wasm_shim_memmove: (a: number, b: number, c: number) => number;
    readonly rust_zstd_wasm_shim_memset: (a: number, b: number, c: number) => number;
    readonly rust_zstd_wasm_shim_qsort: (a: number, b: number, c: number, d: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
