import { bytesEqual, fromHex, toHex } from './codec.ts';
import { SigningWallet } from './gen/account_wasm/constantinople_account_proof.js';
import { initAccountProofWasm } from './wasm.ts';

const SESSION = 'constantinople.wots.session.v1';
const DATABASE = 'constantinople.wots.wallets.v1';
const STORE = 'wallets';
const SLOTS = 256;

interface StoredWallet {
    readonly seed: Uint8Array;
    readonly publicKeyHex: string;
    readonly next: number;
}

export interface ActiveWallet {
    readonly publicKey: Uint8Array;
    readonly remaining: number;
    readonly sign: (digest: Uint8Array) => Promise<Uint8Array>;
}

function database(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open(DATABASE, 1);
        request.onupgradeneeded = () => request.result.createObjectStore(STORE, { keyPath: 'publicKeyHex' });
        request.onerror = () => reject(request.error);
        request.onsuccess = () => resolve(request.result);
    });
}

// A successful request can still be rolled back. Only the transaction's
// completion permits returning a reserved slot to the signer.
async function transact<T>(mode: IDBTransactionMode, issue: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
    const db = await database();
    try {
        return await new Promise<T>((resolve, reject) => {
            const tx = db.transaction(STORE, mode, { durability: 'strict' });
            tx.onabort = () => reject(tx.error ?? new Error('wallet storage aborted'));
            const request = issue(tx.objectStore(STORE));
            tx.oncomplete = () => resolve(request.result);
        });
    } finally {
        db.close();
    }
}

export async function listWallets(): Promise<string[]> {
    const keys = await transact('readonly', (store) => store.getAllKeys());
    return keys.filter((key): key is string => typeof key === 'string' && /^02[0-9a-f]{64}$/.test(key));
}

export function clearSession() {
    localStorage.removeItem(SESSION);
}

export async function restoreWalletSession(): Promise<ActiveWallet | null> {
    const key = localStorage.getItem(SESSION);
    return key ? openWallet(key) : null;
}

export async function createWallet(): Promise<ActiveWallet> {
    await initAccountProofWasm();
    const seed = crypto.getRandomValues(new Uint8Array(32));
    const signer = new SigningWallet(seed, 0);
    const publicKeyHex = toHex(signer.public_key());
    await transact('readwrite', (store) => store.add({ publicKeyHex, seed, next: 0 }));
    localStorage.setItem(SESSION, publicKeyHex);
    return activeWallet(publicKeyHex, signer);
}

export async function openWallet(key: string): Promise<ActiveWallet> {
    const stored: StoredWallet | undefined = await transact('readonly', (store) => store.get(key));
    if (!stored) throw new Error('this browser has no key for that wallet');
    await initAccountProofWasm();
    const signer = new SigningWallet(stored.seed, stored.next);
    if (!bytesEqual(signer.public_key(), fromHex(key))) throw new Error('wallet root mismatch');
    localStorage.setItem(SESSION, key);
    return activeWallet(key, signer);
}

function activeWallet(key: string, signer: SigningWallet): ActiveWallet {
    return {
        publicKey: signer.public_key(),
        get remaining() { return signer.remaining(); },
        async sign(digest) {
            // IndexedDB serializes read-write transactions on the same store
            // across tabs. Closing the page after commit burns this slot.
            const record: StoredWallet | undefined = await transact('readwrite', (store) => {
                const read = store.get(key);
                read.onsuccess = () => {
                    const wallet: StoredWallet | undefined = read.result;
                    if (wallet && wallet.next < SLOTS) store.put({ ...wallet, next: wallet.next + 1 });
                };
                return read;
            });
            if (!record) throw new Error('wallet data was cleared');
            if (record.next >= SLOTS) throw new Error('all 256 signing keys have been used');
            return signer.sign(record.next, digest);
        },
    };
}
