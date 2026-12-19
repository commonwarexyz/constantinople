import assert from 'node:assert/strict';
import test from 'node:test';
import { emptyNonceState } from '../src/nonce.ts';
import { SLOT_COUNT } from '../src/qmdb.ts';
import { openWallet, recoveryCode, reservePosition, slotStatuses } from '../src/wallet.ts';
import { Vault, type Journal } from '../src/vault.ts';
import { initWalletWasm } from './wasm.ts';

function emptySlots(): Journal['slots'] {
    return Array.from({ length: SLOT_COUNT }, () => ({ step: '0', nonce: null, payment: null }));
}

test('two signers with the same starting view reserve distinct keys and nonces', () => {
    // Both tabs ask for nonce zero. The second sees only the first tab's committed reservation.
    const slots = emptySlots();
    const confirmed = Array<bigint>(SLOT_COUNT).fill(0n);
    const claim = () => reservePosition(slots, confirmed, emptyNonceState());
    const positions = new Set<bigint>();
    for (let i = 0; i < SLOT_COUNT; i++) {
        const { position, nonce } = claim();
        assert.equal(nonce, BigInt(i));
        assert.ok(position >= 0n && position < BigInt(SLOT_COUNT) && !positions.has(position));
        positions.add(position);
    }
    assert.throws(claim, /All slots are waiting/);

    // A single confirmed slot can advance while the rest remain in flight.
    confirmed[3] = 1n;
    assert.deepEqual(claim(), { position: 11n, nonce: 8n });
    assert.throws(claim, /All slots are waiting/);
});

test('random choice samples just the ready slots and discards the biased tail', (t) => {
    // Only slots 1, 4 and 7 are free. Byte 255 would give slot 1 an extra chance.
    const slots = emptySlots();
    const confirmed = Array<bigint>(SLOT_COUNT).fill(0n);
    for (const i of [0, 2, 3, 5, 6]) {
        slots[i] = { step: '1', nonce: String(i), payment: i === 0 ? 'ab' : null };
    }
    assert.deepEqual(slotStatuses(slots, confirmed), [
        'pending', 'ready', 'reserved', 'reserved', 'ready', 'reserved', 'reserved', 'ready',
    ]);

    const bytes = [255, 4, 1, 0];
    t.mock.method(crypto, 'getRandomValues', (sample: Uint8Array) => {
        assert.equal(sample.length, 1);
        assert.ok(bytes.length);
        sample[0] = bytes.shift()!;
        return sample;
    });
    const claim = () => reservePosition(slots, confirmed, emptyNonceState()).position;
    assert.deepEqual([claim(), claim(), claim()], [4n, 7n, 1n]);
    assert.equal(bytes.length, 0);
});

test('a payment stays pending until the matching slot advances', () => {
    const slots = emptySlots();
    const confirmed = Array<bigint>(SLOT_COUNT).fill(0n);
    assert.ok(slotStatuses(slots).every((status) => status === 'checking'));

    // A reservation without retry bytes must survive a restart as unavailable.
    const { position } = reservePosition(slots, confirmed, emptyNonceState());
    const index = Number(position);
    assert.equal(slotStatuses(slots, confirmed)[index], 'reserved');
    slots[index].payment = 'ab';
    assert.equal(slotStatuses(slots, confirmed)[index], 'pending');
    confirmed[index] = 1n;
    assert.equal(slotStatuses(slots, confirmed)[index], 'ready');
});

test('a restored counter behind a certified head cannot allocate even an unrelated slot', () => {
    const slots = emptySlots();
    const confirmed = Array<bigint>(SLOT_COUNT).fill(0n);
    confirmed[7] = 1n;
    assert.ok(slotStatuses(slots, confirmed).every((status) => status === 'blocked'));
    assert.throws(() => reservePosition(slots, confirmed, emptyNonceState()), /recover/);
    assert.deepEqual(slots, emptySlots());
});

test('the payment nonce window and slot positions advance independently', () => {
    const slots = emptySlots();
    const confirmed = Array<bigint>(SLOT_COUNT).fill(0n);
    const state = { base: 71n, bitmap: 3n };
    assert.equal(reservePosition(slots, confirmed, state).nonce, 71n);
    assert.equal(reservePosition(slots, confirmed, state).nonce, 74n);
    const before = structuredClone(slots);
    assert.throws(() => reservePosition(slots, confirmed, { base: (1n << 64n) - 1n, bitmap: 0n }), /exhausted/);
    assert.deepEqual(slots, before);
});

test('a successor cannot overlap the maintenance position', () => {
    const slots = emptySlots();
    const step = (1n << 61n) - 2n;
    const confirmed = Array<bigint>(SLOT_COUNT).fill(step);
    for (const slot of slots) slot.step = step.toString();
    assert.deepEqual(slotStatuses(slots, confirmed), [...Array(7).fill('ready'), 'exhausted']);
});

test('a delayed tab snapshot cannot undo a reservation, signature or verified successor', async (t) => {
    // Deliver journal reads by hand so an earlier decryption can finish last.
    await initWalletWasm();
    let saved: Journal;
    let receive: (state: Journal) => void;
    t.mock.method(Vault, 'create', async (_network: string, _id: string, initial: Journal) => {
        saved = structuredClone(initial);
        return {
            watch(listener: typeof receive) { receive = listener; },
            async update<T>(change: (state: Journal) => T) {
                const next = structuredClone(saved);
                const result = change(next);
                saved = next;
                return result;
            },
            lock() {},
        };
    });
    const network = { simplexVerificationMaterial: '00'.repeat(44), indexerUrl: '' };
    const code = await recoveryCode(network.simplexVerificationMaterial);
    const w = await openWallet(network, { kind: 'create', code }, new AbortController().signal);
    t.after(w.lock);
    w.observe(null);
    const idle = saved!;

    // The local slot stays busy until its exact successor is verified.
    const phases: string[] = [];
    const unsubscribe = w.subscribe(() => {
        const last = w.signingSlots().find((slot) => slot.last);
        if (last && last.status !== phases.at(-1)) phases.push(last.status);
    });
    const claim = await w.reserve(emptyNonceState());
    const reserved = saved!;
    receive!(idle);
    const bytes = await claim.sign(w.publicKey.slice(1), 1n, claim.nonce);
    receive!(reserved);
    const index = Number(new DataView(bytes.buffer).getBigUint64(89));
    assert.equal(w.signingSlots()[index].status, 'pending');
    w.observe({
        generation: 0n, root: w.publicKey.slice(1),
        slots: idle.slots.map((_, i) => i === index
            ? { step: 1n, commitment: bytes.slice(129, 161) }
            : { step: 0n, commitment: new Uint8Array(32) }),
    });
    receive!(idle);
    assert.deepEqual(phases, ['reserved', 'signing', 'pending', 'ready']);
    assert.equal(w.signingSlots()[index].confirmed, 1n);
    unsubscribe();

    // A later reservation in another tab takes its slot out of the draw.
    const other = structuredClone(saved!);
    const next = (index + 1) % SLOT_COUNT;
    other.slots[next] = { step: '1', nonce: '1', payment: null };
    receive!(other);
    assert.equal(w.signingSlots()[next].status, 'reserved');
    assert.equal(w.signingSlots().filter((slot) => slot.status === 'ready').length, SLOT_COUNT - 1);
});
