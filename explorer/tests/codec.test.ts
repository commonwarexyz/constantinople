import assert from 'node:assert/strict';
import test from 'node:test';

import { accountKeyFromPublicKey, encodeSignedTransaction, fromHex, toHex } from '../src/codec.ts';
import { blake3, SigningWallet, verify_transaction } from '../src/gen/account_wasm/constantinople_account_proof.js';
import { initWalletWasm } from './wasm.ts';

test.before(initWalletWasm);

test('only tagged WOTS+C roots are valid wallet addresses', async () => {
    const root = '11'.repeat(32);
    assert.equal(toHex(await accountKeyFromPublicKey(fromHex('02' + root))), root);
    for (const key of [root, '00' + root, '01' + root, '02' + root + '00']) {
        await assert.rejects(accountKeyFromPublicKey(fromHex(key)));
    }
});

test('a transfer binds the sender, recipient, amount, nonce and one-time opening', async () => {
    const wallet = new SigningWallet(new Uint8Array(32), 0n);
    const toAccountKey = fromHex('33'.repeat(32));
    const draft = { senderPublicKey: wallet.public_key(), toAccountKey, value: 7n, nonce: 9n };
    const { bytes, digestHex } = await encodeSignedTransaction(draft, async (...args) => wallet.sign(0n, ...args));
    assert.deepEqual(bytes.slice(33, 65), toAccountKey);
    assert.equal(toHex(blake3(bytes.slice(0, 161))), digestHex);
    assert.equal(toHex(verify_transaction(bytes)), digestHex);
    assert.equal(bytes.length, 834);

    // A recovery signature belongs to a different key and replaces the whole generation.
    const reset = wallet.reset();
    const restored = new SigningWallet(new Uint8Array(32), 1n);
    assert.deepEqual(restored.public_key(), wallet.public_key());
    assert.deepEqual(reset.slice(129, 161), restored.root());
    assert.deepEqual(reset.slice(33, 65), wallet.public_key().slice(1));
    assert.deepEqual(verify_transaction(reset), blake3(reset.slice(0, 161)));
    restored.free();
    assert.throws(() => wallet.sign(0n, toAccountKey, 1n, 10n));
    const next = wallet.sign(8n, toAccountKey, 1n, 10n);
    assert.equal(next.length, 706);
    assert.deepEqual(next.slice(97, 129), bytes.slice(129, 161));
    assert.deepEqual(verify_transaction(next), blake3(next.slice(0, 161)));
    assert.deepEqual(wallet.reset(), reset);
    assert.throws(() => wallet.sign(8n, toAccountKey, 1n, 11n));
    assert.doesNotThrow(() => wallet.sign(1n, toAccountKey, 1n, 11n));
    wallet.free();

    for (const offset of [0, 1, 33, 65, 73, 88, 96, 97, 129, 161, 177, bytes.length - 1]) {
        const changed = bytes.slice();
        changed[offset] ^= 1;
        assert.throws(() => verify_transaction(changed));
    }
    assert.throws(() => verify_transaction(new Uint8Array([...bytes, 0])));
    assert.throws(() => verify_transaction(bytes.slice(0, -1)));
});

test('invalid drafts do not reserve keys and cannot wrap through wasm-bindgen', async () => {
    const senderPublicKey = fromHex('02' + '01'.repeat(32));
    const draft = { senderPublicKey, toAccountKey: senderPublicKey.slice(1), value: 1n, nonce: 0n };
    let called = false;
    for (const invalid of [{ value: 0n }, { nonce: -1n }, { value: 1n << 64n }, { nonce: (1n << 64n) - 1n }]) {
        await assert.rejects(encodeSignedTransaction({ ...draft, ...invalid }, async () => {
            called = true;
            throw new Error('unexpected reservation');
        }));
    }
    assert.equal(called, false);
});
