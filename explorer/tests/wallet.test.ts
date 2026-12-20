import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { toHex, verifyTransaction } from '../src/codec.ts';
import { SLOT_COUNT } from '../src/qmdb.ts';
import { deploymentMaterial } from '../src/deployment.ts';
import { openWallet, recoveryCode, reservePosition, slotStatuses } from '../src/wallet.ts';
import { Vault, type Journal } from '../src/vault.ts';
import { initWalletWasm } from './wasm.ts';

function emptySlots(): Journal['slots'] {
    return Array.from({ length: SLOT_COUNT }, () => ({ step: '0', order: 0, payment: null }));
}

test('two signers with the same starting view reserve distinct positions', () => {
    // Both tabs see the same proof. The second also sees the first tab's reservation.
    const slots = emptySlots();
    const confirmed = Array<bigint>(SLOT_COUNT).fill(0n);
    const claim = () => reservePosition(slots, confirmed);
    const positions = new Set<bigint>();
    for (let i = 0; i < SLOT_COUNT; i++) {
        const { position } = claim();
        assert.ok(position >= 0n && position < BigInt(SLOT_COUNT) && !positions.has(position));
        positions.add(position);
    }
    assert.throws(claim, /All slots are waiting/);

    // A single confirmed slot can advance while the rest remain in flight.
    confirmed[3] = 1n;
    assert.deepEqual(claim(), { position: 11n });
    assert.throws(claim, /All slots are waiting/);
});

test('random choice samples just the ready slots and discards the biased tail', (t) => {
    // Only slots 1, 4 and 7 are free. Byte 255 would give slot 1 an extra chance.
    const slots = emptySlots();
    const confirmed = Array<bigint>(SLOT_COUNT).fill(0n);
    for (const i of [0, 2, 3, 5, 6]) {
        slots[i] = { step: '1', order: i + 1, payment: i === 0 ? 'ab' : null };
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
    const claim = () => reservePosition(slots, confirmed).position;
    assert.deepEqual([claim(), claim(), claim()], [4n, 7n, 1n]);
    assert.equal(bytes.length, 0);
});

test('a payment stays pending until the matching slot advances', () => {
    const slots = emptySlots();
    const confirmed = Array<bigint>(SLOT_COUNT).fill(0n);
    assert.ok(slotStatuses(slots).every((status) => status === 'checking'));

    // A reservation without retry bytes must survive a restart as unavailable.
    const { position } = reservePosition(slots, confirmed);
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
    assert.throws(() => reservePosition(slots, confirmed), /recover/);
    assert.deepEqual(slots, emptySlots());
});

test('exhausted slots cannot wrap and leave other slots available', () => {
    const slots = emptySlots();
    const confirmed = Array<bigint>(SLOT_COUNT).fill(4294967295n);
    for (const slot of slots) slot.step = '4294967295';
    assert.ok(slotStatuses(slots, confirmed).every((status) => status === 'exhausted'));
    assert.throws(() => reservePosition(slots, confirmed), /recover/);
    slots[7].step = '4294967294';
    confirmed[7] -= 1n;
    assert.equal(reservePosition(slots, confirmed).position, 4294967295n * 8n - 1n);
    assert.equal(slots[7].step, '4294967295');
});

async function journalWallet(t: TestContext) {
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
    return { w, saved: () => saved, receive: (state: Journal) => receive(state) };
}

test('eight signatures can be in flight while only one slot confirms', async (t) => {
    const { w, saved } = await journalWallet(t);

    // Finish every reservation before delivering a single confirmation.
    const claims = await Promise.all(Array.from({ length: SLOT_COUNT }, () => w.reserve()));
    assert.equal(new Set(claims.map((claim) => claim.position)).size, SLOT_COUNT);
    await assert.rejects(w.reserve(), /All slots are waiting/);
    const payments = await Promise.all(claims.map((claim) => claim.sign(w.publicKey.slice(1), 1n)));
    for (const bytes of payments) {
        const tx = verifyTransaction(bytes);
        assert.equal(tx.generation, 0n);
        assert.equal(saved().slots[Number(tx.position)].payment, toHex(bytes));
    }
    assert.ok(w.signingSlots().every((head) => head.status === 'pending'));

    // Slot 3 settles while the remaining seven claims are still outstanding.
    const third = payments.find((bytes) => verifyTransaction(bytes).position === 3n)!;
    const state = openingState(third);
    w.observe(state);
    const next = await w.reserve();
    assert.equal(next.position, 11n);
    await assert.rejects(w.reserve(), /All slots are waiting/);
    assert.equal(verifyTransaction(await next.sign(w.publicKey.slice(1), 2n)).position, 11n);

    // A different untouched key or recovery authority cannot unlock this wallet.
    for (const change of ['label', 'recovery', 'slot']) {
        const invalid = structuredClone(state);
        const field = change === 'slot' ? invalid.slots[0].commitment :
            change === 'label' ? invalid.label : invalid.recovery;
        field[0] ^= 1;
        assert.throws(() => w.observe(invalid), /Signing state differs/);
        await assert.rejects(w.reserve(), /Signing state differs/);
    }
});

function openingState(bytes: Uint8Array) {
    const index = Number(verifyTransaction(bytes).position);
    return {
        generation: 0n, label: bytes.slice(42, 58),
        recovery: bytes.slice(98 + index * 16, 114 + index * 16),
        slots: Array.from({ length: SLOT_COUNT }, (_, i) => i === index
            ? { step: 1n, commitment: bytes.slice(82, 98) }
            : { step: 0n, commitment: bytes.slice(98 + i * 16, 114 + i * 16) }),
    };
}

test('a delayed tab snapshot cannot undo a reservation, signature or verified successor', async (t) => {
    const { w, saved, receive } = await journalWallet(t);
    const idle = saved();

    // The local slot stays busy until its exact successor is verified.
    const phases: string[] = [];
    const unsubscribe = w.subscribe(() => {
        const last = w.signingSlots().find((slot) => slot.last);
        if (last && last.status !== phases.at(-1)) phases.push(last.status);
    });
    const claim = await w.reserve();
    const reserved = saved();
    receive(idle);
    const bytes = await claim.sign(w.publicKey.slice(1), 1n);
    receive(reserved);
    const index = Number(verifyTransaction(bytes).position);
    assert.equal(w.signingSlots()[index].status, 'pending');
    w.observe(openingState(bytes));
    receive(idle);
    assert.deepEqual(phases, ['reserved', 'signing', 'pending', 'ready']);
    assert.equal(w.signingSlots()[index].confirmed, 1n);
    unsubscribe();

    // A later reservation in another tab takes its slot out of the draw.
    const other = structuredClone(saved());
    const next = (index + 1) % SLOT_COUNT;
    other.slots[next] = { step: '1', order: 2, payment: null };
    receive(other);
    assert.equal(w.signingSlots()[next].status, 'reserved');
    assert.equal(w.signingSlots().filter((slot) => slot.status === 'ready').length, SLOT_COUNT - 1);
});

test('a coded MAC deployment has its own recovery codes, wallet keys and vault', async (t) => {
    await initWalletWasm();
    const genesis = '00'.repeat(44);
    const coded = deploymentMaterial(genesis, 'coded-mac');
    const vaults: string[] = [];
    t.mock.method(Vault, 'create', async (network: string) => {
        vaults.push(network);
        throw new Error('vault reached');
    });
    const open = (network: string, code: string) => openWallet(
        { simplexVerificationMaterial: network, indexerUrl: '' }, { kind: 'create', code }, new AbortController().signal,
    );

    // The checksum is the start of the derived key, so a code from one domain fails in the other.
    const plain = await recoveryCode(genesis);
    const pinned = await recoveryCode(coded);
    await assert.rejects(open(coded, plain), /Check the recovery code and network/);
    await assert.rejects(open(genesis, pinned), /Check the recovery code and network/);
    await assert.rejects(open(genesis, plain), /vault reached/);
    await assert.rejects(open(coded, pinned), /vault reached/);
    assert.deepEqual(vaults, [genesis, coded]);
});
