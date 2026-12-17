import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';

import { fromHex, toHex } from '../src/codec.ts';
import { EpochVerifier } from '../src/epochs.ts';
import { verify_finalization } from '../src/gen/account_wasm/constantinople_account_proof.js';
import { readFixture } from './fixtureSource.ts';
import { initWalletWasm } from './wasm.ts';

let genesis: Uint8Array;
let last0: Uint8Array, first1: Uint8Array, last1: Uint8Array, first2: Uint8Array;

test.before(async () => {
    await initWalletWasm();
    const fixture = await readFixture<{ verificationMaterial: string; transitions: string[] }>('blockFeed');
    genesis = fromHex(fixture.verificationMaterial);
    [last0, first1, last1, first2] = fixture.transitions.map(fromHex);
});

function cookies(t: TestContext) {
    let entry = '';
    Object.defineProperties(globalThis, {
        location: { configurable: true, value: { protocol: 'https:' } },
        document: { configurable: true, value: {
            get cookie() { return entry.split(';')[0]; },
            set cookie(value: string) { entry = value; },
        } },
    });
    t.after(() => {
        Reflect.deleteProperty(globalThis, 'document');
        Reflect.deleteProperty(globalThis, 'location');
    });
    return () => entry;
}

const noFetch = async (): Promise<never> => assert.fail('checkpoint should already be available');

test('a direct boundary supplies the next verifier across browser reloads', async (t) => {
    const entry = cookies(t);
    const target = await new EpochVerifier(genesis).verify(last0, noFetch);
    assert.equal(target.height, 255n);
    assert.equal(target.epoch, 0n);
    assert.equal(target.superRoot, toHex(genesis.slice(8, 40)));
    const next = verify_finalization(genesis, last0).nextEpoch;
    assert.ok(entry().startsWith('__Host-constantinople-' + toHex(genesis) + '=' + toHex(next) + ';'));
    assert.match(entry(), /Path=\/; SameSite=Strict; Max-Age=2592000; Secure$/);
    const resumed = await new EpochVerifier(genesis).verify(first1, noFetch);
    assert.equal(resumed.height, 256n);
    assert.equal(resumed.epoch, 1n);
    assert.equal(resumed.superRoot, toHex(next.slice(8, 40)));
});

test('a cold verifier checks skipped boundaries in order and history cannot roll back the cookie', async (t) => {
    const entry = cookies(t);
    const target = await new EpochVerifier(genesis).verify(first2, async (first, count) => {
        assert.equal(first, 0n);
        assert.equal(count, 2);
        return [last0, last1];
    });
    assert.equal(target.epoch, 2n);
    assert.equal(target.height, 512n);
    const latest = entry();
    const resumed = new EpochVerifier(genesis);
    assert.deepEqual(await resumed.verify(first2, noFetch), target);
    await resumed.verify(last0, noFetch);
    assert.equal(entry(), latest);
    assert.equal((await resumed.verify(first1, noFetch)).epoch, 1n);
    assert.equal(entry(), latest);
});

test('a missing, reordered, substituted or corrupt proof cannot advance trust', async (t) => {
    const entry = cookies(t);
    const verifier = new EpochVerifier(genesis);
    const altered = last1.slice();
    altered[altered.length - 12] ^= 1;
    for (const proofs of [[last0], [last1, last0], [last0, last0], [last0, first1], [last0, altered]]) {
        await assert.rejects(verifier.verify(first2, async () => proofs));
        assert.equal(entry(), '');
    }
    const invalidTarget = first2.slice();
    invalidTarget[160] ^= 1;
    await assert.rejects(verifier.verify(invalidTarget, async () => [last0, last1]), /finalization/);
    assert.equal(entry(), '');
    await verifier.verify(first1, async (first, count) => {
        assert.equal(first, 0n);
        assert.equal(count, 1);
        return [last0];
    });
});

test('a canceled catch-up leaves both caches empty', async (t) => {
    const entry = cookies(t);
    const controller = new AbortController();
    const verifier = new EpochVerifier(genesis);
    await assert.rejects(verifier.verify(first1, async () => {
        controller.abort();
        return [last0];
    }, controller.signal), { name: 'AbortError' });
    assert.equal(entry(), '');
    await assert.rejects(verifier.verify(first1, async () => []), /incomplete/);
});
