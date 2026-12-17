import assert from 'node:assert/strict';
import test from 'node:test';
import { emptyNonceState } from '../src/nonce.ts';
import { SLOT_COUNT } from '../src/qmdb.ts';
import { reservePosition } from '../src/wallet.ts';
import type { Journal } from '../src/vault.ts';

function emptySlots(): Journal['slots'] {
    return Array.from({ length: SLOT_COUNT }, () => ({ step: '0', nonce: null, payment: null }));
}

test('two signers with the same starting view reserve distinct keys and nonces', () => {
    // Both tabs ask for nonce zero. The second sees only the first tab's committed reservation.
    const slots = emptySlots();
    const confirmed = Array<bigint>(SLOT_COUNT).fill(0n);
    const claim = () => reservePosition(slots, confirmed, 0, emptyNonceState());
    for (let i = 0; i < SLOT_COUNT; i++) {
        assert.deepEqual(claim(), { position: BigInt(i), nonce: BigInt(i) });
    }
    assert.throws(claim, /All slots are waiting/);

    // A single confirmed slot can advance while the rest remain in flight.
    confirmed[3] = 1n;
    assert.deepEqual(claim(), { position: 11n, nonce: 8n });
    assert.throws(claim, /All slots are waiting/);
});

test('a restored counter behind a certified head cannot allocate even an unrelated slot', () => {
    const slots = emptySlots();
    const confirmed = Array<bigint>(SLOT_COUNT).fill(0n);
    confirmed[7] = 1n;
    assert.throws(() => reservePosition(slots, confirmed, 0, emptyNonceState()), /recover/);
    assert.deepEqual(slots, emptySlots());
});

test('the payment nonce window and slot positions advance independently', () => {
    const slots = emptySlots();
    const confirmed = Array<bigint>(SLOT_COUNT).fill(0n);
    const state = { base: 71n, bitmap: 3n };
    assert.deepEqual(reservePosition(slots, confirmed, 7, state), { position: 7n, nonce: 71n });
    assert.deepEqual(reservePosition(slots, confirmed, 7, state), { position: 0n, nonce: 74n });
    assert.throws(() => reservePosition(slots, confirmed, 2, { base: (1n << 64n) - 1n, bitmap: 0n }), /exhausted/);
    assert.deepEqual(slots[2], emptySlots()[2]);
});
