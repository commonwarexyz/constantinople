import assert from 'node:assert/strict';
import test from 'node:test';

import { accountKeyFromPublicKey, encodeSignedTransaction, fromHex, toHex } from '../src/codec.ts';
import { blake3, SigningWallet, verify_transaction } from '../src/gen/account_wasm/constantinople_account_proof.js';
import { initWalletWasm } from './wasm.ts';

test.before(initWalletWasm);

test('only tagged WOTS+C roots are valid wallet addresses', async () => {
    const root = '11'.repeat(32);
    assert.equal(toHex(await accountKeyFromPublicKey(fromHex('03' + root))), root);
    for (const key of [root, '00' + root, '01' + root, '02' + root, '03' + root + '00']) {
        await assert.rejects(accountKeyFromPublicKey(fromHex(key)));
    }
});

test('a transfer binds the sender, recipient, amount, position and one-time opening', async () => {
    const wallet = new SigningWallet(new Uint8Array(32), 0n);
    const toAccountKey = fromHex('33'.repeat(32));
    const draft = { senderPublicKey: wallet.public_key(), toAccountKey, value: 7n, generation: 0n, position: 0n };
    const { bytes, digestHex } = await encodeSignedTransaction(draft, async (...args) => wallet.sign(0n, ...args));
    assert.equal(bytes.length, 538);
    const message = verify_transaction(bytes);
    assert.deepEqual(message.recipient, toAccountKey);
    assert.equal(message.value, draft.value);
    assert.equal(message.position, draft.position);
    assert.equal(message.generation, draft.generation);
    assert.equal(toHex(blake3(bytes.slice(0, -272))), digestHex);
    assert.equal(toHex(message.digest), digestHex);

    // The same recovery message works before and after payments.
    const reset = wallet.reset();
    const restored = new SigningWallet(new Uint8Array(32), 1n);
    assert.deepEqual(restored.public_key(), wallet.public_key());
    assert.equal(reset.length, 538);
    const recovery = verify_transaction(reset);
    assert.deepEqual(recovery.recipient, wallet.public_key().slice(1));
    assert.equal(recovery.value, 0n);
    assert.equal(recovery.position, (1n << 64n) - 1n);
    assert.deepEqual(recovery.digest, blake3(reset.slice(0, -272)));
    assert.equal(restored.reset().length, 506);
    const after = restored.sign(0n, toAccountKey, 1n);
    assert.equal(after.length, 410);
    assert.equal(verify_transaction(after).generation, 1n);
    restored.free();

    // Only the matching slot can spend its successor.
    assert.throws(() => wallet.sign(0n, toAccountKey, 1n));
    const next = wallet.sign(8n, toAccountKey, 1n);
    assert.equal(next.length, 410);
    assert.deepEqual(next.slice(58, 74), bytes.slice(82, 98));
    assert.deepEqual(verify_transaction(next).digest, blake3(next.slice(0, -272)));
    assert.deepEqual(wallet.reset(), reset);
    assert.throws(() => wallet.sign(8n, toAccountKey, 1n));
    assert.doesNotThrow(() => wallet.sign(1n, toAccountKey, 1n));
    wallet.free();

    for (const offset of [0, 1, 33, 41, 42, 58, 74, 82, 98, 226, 258, 266, bytes.length - 1]) {
        const changed = bytes.slice();
        changed[offset] ^= 1;
        assert.throws(() => verify_transaction(changed));
    }
    assert.throws(() => verify_transaction(new Uint8Array([...bytes, 0])));
    assert.throws(() => verify_transaction(bytes.slice(0, -1)));
});

test('invalid drafts do not reserve keys and cannot wrap through wasm-bindgen', async () => {
    const senderPublicKey = fromHex('03' + '01'.repeat(32));
    const draft = { senderPublicKey, toAccountKey: senderPublicKey.slice(1), value: 1n, generation: 0n, position: 0n };
    let called = false;
    for (const invalid of [{ value: 0n }, { position: -1n }, { value: 1n << 64n }, { generation: 1n << 64n }, { position: 4294967295n * 8n }]) {
        await assert.rejects(encodeSignedTransaction({ ...draft, ...invalid }, async () => {
            called = true;
            throw new Error('unexpected reservation');
        }));
    }
    assert.equal(called, false);
});
