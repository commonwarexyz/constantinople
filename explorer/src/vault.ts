import { bytesEqual, fromHex, toArrayBuffer, toHex } from './codec.ts';

const STORE = 'wallets';
const VERSION = 'constantinople.wallet.v2';
const utf8 = new TextEncoder();

interface Binding {
    readonly id: string;
    readonly credential: string;
    readonly salt: string;
}

interface Encrypted extends Binding {
    readonly iv: Uint8Array;
    readonly ciphertext: Uint8Array;
}

export interface Journal {
    readonly seed: string;
    generation: string;
    slots: { step: string; nonce: string | null; payment: string | null }[];
    recovery: { reset: string; marker: string } | null;
}

function random() {
    return crypto.getRandomValues(new Uint8Array(32));
}

function requirePasskey() {
    if (!isSecureContext || typeof PublicKeyCredential === 'undefined' || !navigator.credentials) {
        throw new Error('Open the HTTPS site with a browser that supports passkeys.');
    }
}

function result(credential: PublicKeyCredential): BufferSource | undefined {
    return credential.getClientExtensionResults().prf?.results?.first;
}

async function wrappingKey(secret?: BufferSource) {
    if (secret?.byteLength !== 32) {
        throw new Error('This passkey does not support PRF. Choose another passkey provider.');
    }
    try {
        return await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['encrypt', 'decrypt']);
    } finally {
        const view = ArrayBuffer.isView(secret)
            ? new Uint8Array(secret.buffer, secret.byteOffset, secret.byteLength)
            : new Uint8Array(secret);
        view.fill(0);
    }
}

async function authenticate(binding: Binding, signal: AbortSignal) {
    requirePasskey();
    const id = fromHex(binding.credential);
    const credential = await navigator.credentials.get({
        signal,
        publicKey: {
            challenge: random(),
            allowCredentials: [{ type: 'public-key', id: toArrayBuffer(id) }],
            userVerification: 'required',
            extensions: { prf: { eval: { first: toArrayBuffer(fromHex(binding.salt)) } } },
        },
    });
    if (!(credential instanceof PublicKeyCredential) || !bytesEqual(id, new Uint8Array(credential.rawId))) {
        throw new Error('The passkey does not match this wallet.');
    }
    return wrappingKey(result(credential));
}

async function enroll(id: string, signal: AbortSignal) {
    requirePasskey();
    const salt = random();
    const name = `Constantinople · ${id.slice(2, 10)}…${id.slice(-8)}`;
    const credential = await navigator.credentials.create({
        signal,
        publicKey: {
            rp: { name: 'Constantinople' },
            challenge: random(),
            user: { id: random(), name, displayName: name },
            // Offer ES256 for Google Password Manager. Only PRF output unlocks the local vault.
            pubKeyCredParams: [
                { type: 'public-key', alg: -8 },
                { type: 'public-key', alg: -257 },
                { type: 'public-key', alg: -7 },
            ],
            // The vault stores the credential ID for the next sign-in.
            authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
            extensions: { prf: { eval: { first: salt } } },
        },
    }).catch((error: unknown) => {
        if (error instanceof DOMException && (error.name === 'NotAllowedError' || error.name === 'NotSupportedError')) {
            throw new Error('Passkey creation was cancelled or unavailable. Try again with a passkey provider that supports PRF.');
        }
        throw error;
    });
    if (!(credential instanceof PublicKeyCredential)) throw new Error('Passkey creation was cancelled.');

    // Some authenticators can evaluate the PRF only in a separate assertion.
    const binding = { id, credential: toHex(new Uint8Array(credential.rawId)), salt: toHex(salt) };
    const secret = result(credential);
    const key = secret ? await wrappingKey(secret) : await authenticate(binding, signal);
    return { binding, key };
}

function database(network: string): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
        const open = indexedDB.open(VERSION + '.' + network, 1);
        open.onupgradeneeded = () => open.result.createObjectStore(STORE, { keyPath: 'id' });
        open.onerror = () => reject(open.error);
        open.onsuccess = () => resolve(open.result);
    });
}

// Only transaction completion permits the caller to use a reservation.
async function transact<T>(
    network: string, mode: IDBTransactionMode, run: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
    const db = await database(network);
    try {
        return await new Promise<T>((resolve, reject) => {
            const tx = db.transaction(STORE, mode, { durability: 'strict' });
            tx.onabort = () => reject(tx.error ?? new Error('Wallet storage aborted.'));
            if (mode === 'readwrite' && tx.durability !== 'strict') {
                tx.abort();
                reject(new Error('This browser does not support strict IndexedDB writes.'));
                return;
            }
            const request = run(tx.objectStore(STORE));
            tx.oncomplete = () => resolve(request.result);
        });
    } finally {
        db.close();
    }
}

export async function listWallets(network: string): Promise<string[]> {
    const keys = await transact(network, 'readonly', (store) => store.getAllKeys());
    return keys.filter((key): key is string => typeof key === 'string' && /^02[0-9a-f]{64}$/.test(key));
}

async function read(network: string, id: string): Promise<Encrypted | undefined> {
    return transact(network, 'readonly', (store) => store.get(id));
}

function aad(network: string, { id, credential, salt }: Binding) {
    return utf8.encode(JSON.stringify([VERSION, network, id, credential, salt]));
}

async function encrypt(network: string, binding: Binding, key: CryptoKey, state: Journal): Promise<Encrypted> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plain = utf8.encode(JSON.stringify(state));
    try {
        const ciphertext = await crypto.subtle.encrypt({
            name: 'AES-GCM', iv, additionalData: aad(network, binding),
        }, key, plain);
        return { ...binding, iv, ciphertext: new Uint8Array(ciphertext) };
    } finally {
        plain.fill(0);
    }
}

async function decrypt(network: string, record: Encrypted, key: CryptoKey): Promise<Journal> {
    const plain = await crypto.subtle.decrypt({
        name: 'AES-GCM', iv: toArrayBuffer(record.iv), additionalData: aad(network, record),
    }, key, toArrayBuffer(record.ciphertext)).catch(() => {
        throw new Error('Wallet changed or could not be unlocked. Sign in again or use your recovery code.');
    });
    try {
        return JSON.parse(new TextDecoder().decode(plain)) as Journal;
    } finally {
        new Uint8Array(plain).fill(0);
    }
}

// WebCrypto runs outside IndexedDB. Compare the authenticated record and replace
// it in a single read-write transaction, so a second tab cannot reserve the same key.
async function replace(network: string, before: Encrypted | undefined, after: Encrypted): Promise<boolean> {
    let committed = false;
    await transact(network, 'readwrite', (store) => {
        const request = store.get(after.id);
        request.onsuccess = () => {
            const current: Encrypted | undefined = request.result;
            if (before === undefined) {
                if (current !== undefined) return;
            } else if (!current || current.credential !== before.credential || current.salt !== before.salt
                || !bytesEqual(current.iv, before.iv) || !bytesEqual(current.ciphertext, before.ciphertext)) {
                return;
            }
            store.put(after);
            committed = true;
        };
        return request;
    });
    return committed;
}

export class Vault {
    private key: CryptoKey | null;
    private changes?: BroadcastChannel;
    private readonly network: string;
    private readonly id: string;

    private constructor(network: string, id: string, key: CryptoKey) {
        this.network = network;
        this.id = id;
        this.key = key;
    }

    static async create(network: string, id: string, journal: Journal, signal: AbortSignal) {
        const before = await read(network, id);
        if (before && !journal.recovery) throw new Error('This wallet already exists.');
        const { key, binding } = await enroll(id, signal);
        const after = await encrypt(network, binding, key, journal);
        signal.throwIfAborted();
        if (!await replace(network, before, after)) throw new Error('Another tab changed this wallet. Try again.');
        return new Vault(network, id, key);
    }

    static async open(network: string, id: string, signal: AbortSignal) {
        const stored = await read(network, id);
        if (!stored) throw new Error('No wallet on this device. Use your recovery code.');
        const key = await authenticate(stored, signal);
        const state = await decrypt(network, stored, key);
        return { vault: new Vault(network, id, key), state };
    }

    private async load(key: CryptoKey) {
        const record = await read(this.network, this.id);
        if (!record) throw new Error('Wallet data was cleared. Use your recovery code.');
        return { record, state: await decrypt(this.network, record, key) };
    }

    /** Other tabs signal a change. Only the authenticated journal supplies slot state. */
    watch(listener: (state: Journal | null) => void) {
        this.changes = new BroadcastChannel(`${VERSION}.${this.network}.${this.id}`);
        const refresh = () => {
            if (this.key) void this.load(this.key).then(({ state }) => listener(state), () => listener(null));
        };
        this.changes.onmessage = refresh;
        refresh();
    }

    async update<T>(change: (state: Journal) => T): Promise<T> {
        // A losing tab recomputes from the winner's cursor before calling the signer.
        while (this.key) {
            const key = this.key;
            const { record, state } = await this.load(key);
            const result = change(state);
            const after = await encrypt(this.network, record, key, state);
            if (!this.key) break;
            if (await replace(this.network, record, after)) {
                this.changes?.postMessage(null);
                return result;
            }
        }
        throw new Error('Wallet is locked.');
    }

    lock() {
        this.changes?.close();
        this.changes = undefined;
        this.key = null;
    }
}
