import assert from 'node:assert/strict';
import test from 'node:test';

import { accountHistoryContextKey } from '../src/accountHistory.ts';
import { deploymentMaterial, parseDeployment } from '../src/deployment.ts';
import { submittedTransactionHistoryKey } from '../src/historyKey.ts';

const genesis = '0a'.repeat(44);
const codedMaterial = 'coded-mac:' + genesis;

test('the default domain keeps the bare checkpoint material', () => {
    for (const domain of [undefined, '', ' consensus ']) {
        assert.equal(deploymentMaterial(` ${genesis.toUpperCase()}\n`, domain), genesis);
    }
    assert.deepEqual(parseDeployment(genesis), { genesis, domain: 'consensus' });
});

test('only an explicit coded MAC setting selects that domain', () => {
    assert.equal(deploymentMaterial('', undefined), '');
    for (const domain of [undefined, 'consensus', 'coded-mac']) {
        assert.throws(() => deploymentMaterial(codedMaterial, domain), /invalid Simplex/);
    }
    assert.throws(() => deploymentMaterial('', 'coded-mac'), /requires a Simplex checkpoint/);
    assert.equal(deploymentMaterial(genesis, 'coded-mac'), codedMaterial);
    assert.deepEqual(parseDeployment(codedMaterial), { genesis, domain: 'coded-mac' });
    for (const domain of ['coded-macs', 'CODED-MAC', 'coded_mac', 'mac']) {
        assert.throws(() => deploymentMaterial(genesis, domain), /VITE_SIMPLEX_CONSENSUS_DOMAIN/);
    }
    for (const material of ['coded-mac:' + genesis.slice(2), 'coded-mac:', 'coded_mac:' + genesis, 'CODED-MAC:' + genesis, codedMaterial + '00']) {
        assert.throws(() => parseDeployment(material), /invalid Simplex verification material/);
    }
});

test('cached histories are separate for each domain', () => {
    const scope = { indexerUrl: 'https://indexer.example', simplexVerificationMaterial: genesis };
    const codedScope = { ...scope, simplexVerificationMaterial: codedMaterial };
    assert.equal(
        submittedTransactionHistoryKey(scope, 'aa'),
        `constantinople.submitted-transactions.v4:https%3A%2F%2Findexer.example:${genesis}:aa`,
    );
    assert.notEqual(submittedTransactionHistoryKey(codedScope, 'aa'), submittedTransactionHistoryKey(scope, 'aa'));
    assert.notEqual(
        accountHistoryContextKey({ ...codedScope, account: 'aa' }),
        accountHistoryContextKey({ ...scope, account: 'aa' }),
    );
});
