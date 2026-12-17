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
    const wallet = new SigningWallet(new Uint8Array(32), 0);
    const toAccountKey = fromHex('33'.repeat(32));
    const draft = { senderPublicKey: wallet.public_key(), toAccountKey, value: 7n, nonce: 9n };
    const { bytes, digestHex } = await encodeSignedTransaction(draft, async (digest) => wallet.sign(0, digest));
    assert.deepEqual(bytes.slice(33, 65), toAccountKey);
    assert.equal(toHex(blake3(bytes.slice(0, 81))), digestHex);
    assert.equal(toHex(verify_transaction(bytes)), digestHex);
    assert.equal(wallet.remaining(), 255);

    // A skipped or consumed slot must stay unavailable.
    wallet.sign(2, fromHex(digestHex));
    for (const slot of [0, 1, 2, 256]) assert.throws(() => wallet.sign(slot, fromHex(digestHex)));
    assert.equal(wallet.remaining(), 253);
    wallet.free();

    for (const offset of [0, 1, 33, 65, 73, 84, 85, 101, bytes.length - 1]) {
        const changed = bytes.slice();
        changed[offset] ^= 1;
        assert.throws(() => verify_transaction(changed));
    }
    assert.throws(() => verify_transaction(new Uint8Array([...bytes, 0])));
    assert.throws(() => verify_transaction(bytes.slice(0, -1)));
});
