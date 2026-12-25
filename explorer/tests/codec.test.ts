import assert from 'node:assert/strict';
import test from 'node:test';

import { encodeSignedTransaction, fromHex, toHex } from '../src/codec.ts';
import { blake3, SigningWallet, verify_transaction } from '../src/gen/account_wasm/constantinople_account_proof.js';
import { initWalletWasm } from './wasm.ts';

test.before(initWalletWasm);

test('a transfer binds the sender, recipient, amount, position and one-time opening', async () => {
    const wallet = new SigningWallet(new Uint8Array(32), 0n);
    const toAccountKey = fromHex('33'.repeat(32));
    const draft = { senderPublicKey: wallet.public_key(), toAccountKey, value: 7n, generation: 0n, position: 0n };
    const { bytes, digestHex } = await encodeSignedTransaction(draft, async (...args) => wallet.sign(0n, ...args));
    assert.equal(wallet.public_key().length, 32);
    assert.deepEqual([...bytes.slice(0, 3)], [1, 0, 7]);
    assert.deepEqual(bytes.slice(3, 35), draft.senderPublicKey);
    assert.equal(bytes.length, 483);
    const message = verify_transaction(bytes);
    assert.deepEqual(message.senderPublicKey, draft.senderPublicKey);
    assert.deepEqual(message.recipient, toAccountKey);
    assert.equal(message.value, draft.value);
    assert.equal(message.position, draft.position);
    assert.equal(message.generation, draft.generation);
    assert.equal(toHex(blake3(bytes.slice(0, -240))), digestHex);
    assert.equal(toHex(message.digest), digestHex);

    // The same recovery message works before and after payments.
    const reset = wallet.reset();
    const restored = new SigningWallet(new Uint8Array(32), 1n);
    assert.deepEqual(restored.public_key(), wallet.public_key());
    assert.equal(reset.length, 497);
    assert.equal(reset[0], 3);
    const recovery = verify_transaction(reset);
    assert.deepEqual(recovery.recipient, wallet.public_key());
    assert.equal(recovery.value, 0n);
    assert.equal(recovery.position, (1n << 64n) - 1n);
    assert.deepEqual(recovery.digest, blake3(reset.slice(0, -240)));
    const laterReset = restored.reset();
    assert.equal(laterReset.length, 466);
    assert.deepEqual([...laterReset.slice(0, 2)], [2, 1]);
    const after = restored.sign(0n, toAccountKey, 1n);
    assert.equal(after.length, 356);
    assert.equal(verify_transaction(after).generation, 1n);
    restored.free();

    // Only the matching slot can spend its successor.
    assert.throws(() => wallet.sign(0n, toAccountKey, 1n));
    const next = wallet.sign(8n, toAccountKey, 1n);
    assert.equal(next.length, 356);
    assert.deepEqual([...next.slice(0, 4)], [0, 0, 8, 1]);
    assert.deepEqual(next.slice(52, 68), bytes.slice(67, 83));
    assert.deepEqual(verify_transaction(next).digest, blake3(next.slice(0, -240)));
    assert.deepEqual(wallet.reset(), reset);
    assert.throws(() => wallet.sign(8n, toAccountKey, 1n));
    assert.doesNotThrow(() => wallet.sign(1n, toAccountKey, 1n));
    wallet.free();

    for (const offset of [0, 1, 2, 3, 35, 51, 67, 83, 211, 243, bytes.length - 1]) {
        const changed = bytes.slice();
        changed[offset] ^= 1;
        assert.throws(() => verify_transaction(changed));
    }
    assert.throws(() => verify_transaction(new Uint8Array([...bytes, 0])));
    assert.throws(() => verify_transaction(bytes.slice(0, -1)));
});

test('invalid drafts do not reserve keys and cannot wrap through wasm-bindgen', async () => {
    const senderPublicKey = fromHex('03'.repeat(32));
    const draft = { senderPublicKey, toAccountKey: senderPublicKey, value: 1n, generation: 0n, position: 0n };
    let called = false;
    for (const invalid of [
        { senderPublicKey: senderPublicKey.slice(1) },
        { senderPublicKey: new Uint8Array([3, ...senderPublicKey]) },
        { toAccountKey: new Uint8Array([3, ...senderPublicKey]) },
        { value: 0n }, { position: -1n }, { value: 1n << 64n }, { generation: 1n << 64n },
        { position: 4294967295n * 8n },
    ]) {
        await assert.rejects(encodeSignedTransaction({ ...draft, ...invalid }, async () => {
            called = true;
            throw new Error('unexpected reservation');
        }));
    }
    assert.equal(called, false);
});
