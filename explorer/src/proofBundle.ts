import { accountHistoryPage } from './accountPage.ts';
import type { QmdbProofVerifier } from '@exowarexyz/qmdb';
import { initAccountProofWasm, verifyCurrentAccount } from './accountProof.ts';
import { verify_transaction } from './gen/account_wasm/constantinople_account_proof.js';
import { EpochVerifier } from './epochs.ts';
import { createExplorerClient } from './rpc.ts';
import { forgetReceipt, readReceipt, saveReceipt } from './receipts.ts';
import { type ProofBundle, type WatchBlocksResponse } from './gen/constantinople/explorer/v1/explorer_pb.ts';
import { bytesEqual, fromHex, parseAccountKeyHex, toHex } from './codec.ts';
import {
    ACCOUNT_VALUE_BYTES, authenticatedHeader, decodeAccountValue, type SigningState,
    readU64Be,
    MAX_ANCESTRY_HEADERS, MAX_EXECUTION_HEADER_BYTES, MAX_FINALIZATION_CERTIFICATE_BYTES, TRANSACTION_PAGE,
    type AccountTransactionPage, type DecodedBlockHeader,
    type LatestProofTarget, type VerifiedAccountProof, type VerifiedFinalizationTarget,
    type VerifiedTransactionProof,
} from './qmdb.ts';

const MAX_U64 = (1n << 64n) - 1n;

/** Maximum decoded size in bytes of one account proof or transaction multiproof. */
const MAX_PROOF_BYTES = 1024 * 1024;

/** Maximum number of ancestry headers between a covering certificate and the requested block. */
const MAX_HEADERS = MAX_ANCESTRY_HEADERS;

/** A fixed update encodes a tag, the account key and its authenticated value. */
const ACCOUNT_OPERATION_BYTES = 1 + 32 + ACCOUNT_VALUE_BYTES;

/**
 * Maximum signed transaction size. Mirrors `Transaction::SIZE + TransactionSignature::MAX_SIZE` in
 * the Rust primitives crate.
 */
const MAX_TRANSACTION_BYTES = 161 + 16 + 528 + 1 + 4 * 32;

// The block stream and balance reads need only the account and certificate verifier.
let historyVerifier: Promise<QmdbProofVerifier> | undefined;

/** Start fetching the proof verifier while the relayer or indexer prepares a response. */
export function prewarmTransactionProof() {
    void transactionVerifier().catch(() => {});
}

function transactionVerifier(): Promise<QmdbProofVerifier> {
    return historyVerifier ??= loadTransactionVerifier();
}

async function loadTransactionVerifier() {
    const { initQmdbWasm, QmdbProofVerifier } = await import('@exowarexyz/qmdb');
    await initQmdbWasm();
    return new QmdbProofVerifier({ merkleFamily: 'mmr', hashFamily: 'blake3' });
}

interface CertificateContext {
    readonly verifier: EpochVerifier;

    /** Last verified certificate and target, reused while later responses repeat its bytes. */
    lastVerified?: { readonly certificate: Uint8Array; readonly target: Omit<CertifiedTarget, 'sequenceNumber'> };
}

/** Each network and indexer pair shares pending reads and verified checkpoints. */
const certificateInitializations = new Map<string, Promise<CertificateContext>>();

interface CommonOptions {
    readonly indexerUrl: string;
    readonly simplexVerificationMaterial: string;
    readonly signal?: AbortSignal;
    readonly onFinalizationVerified?: (target: VerifiedFinalizationTarget) => void;
}

export interface AccountBundleOptions extends CommonOptions {
    readonly account: string;
    readonly cursor?: Uint8Array | string | null;
    readonly at?: { readonly height: bigint; readonly blockDigest: Uint8Array };
    readonly includeTransactions?: boolean;
    readonly accountLocation?: bigint;
    readonly expectedTxCount?: bigint;
}

export interface BlockBundleOptions extends CommonOptions {
    readonly height: bigint;
    readonly offset?: bigint;
}

export interface TransactionBundleOptions extends CommonOptions {
    readonly digest: string;
    /** Only wallet history retains receipts across reloads of the current tab. */
    readonly historyKey?: string;
}

interface TransactionRow {
    readonly location: bigint;
    readonly body: Uint8Array;
    readonly senderIndex: bigint;
    readonly recipientIndex: bigint;

    /** Position is authenticated by the owning block for block and transaction views. */
    readonly height: bigint;
    readonly index: number;

    /** Account activity role, 0 for sent and 1 for received. */
    readonly role?: number;
}

/** Unverified combined indexer response after size and syntax checks. */
interface Envelope {
    readonly certificate: Uint8Array;
    readonly headers: Uint8Array[];
    readonly sequenceNumber: bigint;
    readonly account: { readonly location: bigint; readonly proof: Uint8Array; readonly writeHeight: bigint; readonly encodedOperation: Uint8Array } | null;
    readonly transactions: TransactionRow[];
    readonly transactionsProof: Uint8Array | null;
    readonly nextCursor: string | null;
}

type CertifiedTarget = LatestProofTarget & Pick<DecodedBlockHeader, 'parentDigest'>;

export interface VerifiedBlock {
    readonly height: bigint;
    readonly digest: Uint8Array;
    readonly txCount: number;
    readonly timestampMs: bigint;
    readonly finality: {
        readonly certifiedHeight: bigint;
        readonly certificateView: bigint;
    };
}

export interface VerifiedBlockBatch {
    readonly blocks: readonly VerifiedBlock[];
    readonly target: Omit<LatestProofTarget, 'sequenceNumber'>;
    readonly sequenceNumberHint: bigint;
    readonly receivedAt: number;
}

/** Owns one material-bound stream cursor independently of the certificate memo. */
export function createBlockBatchVerifier(simplexVerificationMaterial: string, after?: 0n, indexerUrl = "") {
    if (after !== undefined && after !== 0n) throw new Error('a new block feed can only resume from canonical genesis');
    const material = simplexVerificationMaterial.trim().toLowerCase();
    let cursor: { readonly height: bigint; readonly digest: Uint8Array } | undefined;
    return {
        get after(): bigint | undefined { return cursor?.height ?? after; },
        async verify(message: WatchBlocksResponse, signal?: AbortSignal): Promise<VerifiedBlockBatch | null> {
            signal?.throwIfAborted();
            if (message.certificate.length === 0 || message.certificate.length > MAX_FINALIZATION_CERTIFICATE_BYTES) {
                throw new Error('invalid or oversized certificate');
            }
            if (message.headers.length > MAX_HEADERS) throw new Error('invalid or oversized headers');
            for (const header of message.headers) {
                if (header.length === 0 || header.length > MAX_EXECUTION_HEADER_BYTES) throw new Error('invalid or oversized execution header');
            }
            const envelope = {
                certificate: message.certificate.slice(), headers: message.headers.map((header) => header.slice()),
                sequenceNumber: u64(message.sequenceNumber, 'Store sequence'),
            };
            const target = await certifiedTarget({ simplexVerificationMaterial: material, indexerUrl, signal }, envelope);
            signal?.throwIfAborted();
            if (cursor && target.height <= cursor.height) {
                if (target.height === cursor.height && !bytesEqual(target.blockDigest, cursor.digest)) {
                    throw new Error('block feed conflicts with its accepted head');
                }
                return null;
            }

            const first = cursor ? cursor.height + 1n : after === 0n ? 1n : target.height;
            const lowest = cursor?.height ?? (first === 1n ? 1n : first - 1n);
            if (target.height - first + 1n > BigInt(MAX_HEADERS)) throw new Error('block feed gap exceeds header limit');
            const chain = await authenticatedChain(target, envelope.headers, lowest, signal);
            if (cursor && !bytesEqual(chain.at(-1)!.digest, cursor.digest)) {
                throw new Error('block feed ancestry does not match its accepted head');
            }

            const finality = Object.freeze({ certifiedHeight: target.height, certificateView: target.view });
            const blocks: VerifiedBlock[] = [];
            for (let index = chain.length - 1; index >= 0; index--) {
                const entry = chain[index]!;
                if (entry.header.height < first) continue;
                const { start, end } = appendInterval(entry.header, chain[index + 1]?.header);
                const count = end - start;
                if (count > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('block transaction count exceeds a safe integer');
                blocks.push(Object.freeze({
                    height: entry.header.height, digest: entry.digest.slice(), txCount: Number(count),
                    timestampMs: entry.header.timestampMs, finality,
                }));
            }
            const { sequenceNumber, parentDigest: _parentDigest, ...authenticated } = target;
            const batch: VerifiedBlockBatch = {
                blocks: Object.freeze(blocks), target: authenticated,
                sequenceNumberHint: sequenceNumber, receivedAt: Date.now(),
            };
            signal?.throwIfAborted();
            cursor = { height: target.height, digest: target.blockDigest.slice() };
            return batch;
        },
    };
}

interface CanonicalTransaction {
    readonly digest: string;
    readonly sender: string;
    readonly recipient: string;
    readonly value: bigint;
    readonly nonce: bigint;
    readonly location: bigint;
}

/** Account state and a complete history interval at one certified root. */
export interface VerifiedAccountBundle {
    readonly target: LatestProofTarget;
    readonly account: VerifiedAccountProof & SigningState;
    readonly page: AccountTransactionPage;
    readonly transactionProofs: VerifiedTransactionProof[];
}

export interface VerifiedBlockBundle {
    readonly target: LatestProofTarget;
    readonly block: { readonly height: bigint; readonly blockDigest: Uint8Array; readonly view: bigint; readonly transactionCount: bigint };
    readonly transactions: Array<CanonicalTransaction & { readonly proof: VerifiedTransactionProof }>;
    readonly nextOffset: bigint | null;
}

/** A verified body and exact position under a certified transaction root. */
export interface VerifiedTransactionBundle extends VerifiedTransactionProof {
    readonly target: LatestProofTarget;
    readonly transaction: CanonicalTransaction & { readonly index: number };
    readonly blockDigest: Uint8Array;
}

/** Fetches and verifies one page of account state and activity. */
export async function loadAccountBundle(options: AccountBundleOptions): Promise<VerifiedAccountBundle> {
    const request = accountRequest(options);
    startVerification(request, request.includeTransactions);
    const bundle = await createExplorerClient(request.indexerUrl).getAccount({
        account: fromHex(request.account),
        cursor: request.cursor ?? undefined, at: request.at?.height, digest: request.at?.blockDigest,
        activity: request.includeTransactions, accountLocation: request.accountLocation,
    }, { signal: request.signal });
    request.signal?.throwIfAborted();
    return verifyAccountEnvelope(request, proofBundleInput(bundle, 'account'));
}

/** Fetches and verifies one page of a block's transactions. */
export async function loadBlockBundle(options: BlockBundleOptions): Promise<VerifiedBlockBundle> {
    const request = blockRequest(options);
    startVerification(request, true);
    const bundle = await createExplorerClient(request.indexerUrl).getBlock({
        height: request.height, offset: request.offset,
    }, { signal: request.signal });
    request.signal?.throwIfAborted();
    return verifyBlockEnvelope(request, proofBundleInput(bundle, 'block'));
}

/** Verifies one transaction at its exact inclusion height and block index. */
export async function loadTransactionBundle(options: TransactionBundleOptions): Promise<VerifiedTransactionBundle> {
    const request = transactionRequest(options);
    startVerification(request, true);

    // Each receipt must prove the requested digest again under this network’s checkpoint.
    if (request.historyKey) {
        const cached = readReceipt(request.historyKey, request.digest);
        if (cached) {
            try {
                return await verifyTransactionEnvelope(request, proofBundleInput(cached, 'transaction'));
            } catch {
                request.signal?.throwIfAborted();
                forgetReceipt(request.historyKey, request.digest);
            }
        }
    }

    // Fetch only when this tab lacks a valid receipt.
    const bundle = await createExplorerClient(request.indexerUrl).getTransaction({
        digest: fromHex(request.digest),
    }, { signal: request.signal });
    return verifyTransactionEvidence(request, bundle);
}

/** The relayer and indexer must prove the same transaction facts. */
export async function verifyTransactionEvidence(options: TransactionBundleOptions, evidence: ProofBundle): Promise<VerifiedTransactionBundle> {
    const request = transactionRequest(options);
    request.signal?.throwIfAborted();
    const proof = await verifyTransactionEnvelope(request, proofBundleInput(evidence, 'transaction'));
    if (request.historyKey) saveReceipt(request.historyKey, request.digest, evidence);
    return proof;
}

export async function verifyAccountBundle(options: AccountBundleOptions, raw: unknown): Promise<VerifiedAccountBundle> {
    return verifyAccountEnvelope(accountRequest(options), parseEnvelope(raw, Number(TRANSACTION_PAGE)));
}

async function verifyAccountEnvelope(
    request: ReturnType<typeof accountRequest>,
    envelope: Envelope,
): Promise<VerifiedAccountBundle> {
    const target = await certifiedTarget(request, envelope);
    if (request.at && (target.height !== request.at.height || !bytesEqual(target.blockDigest, request.at.blockDigest))) {
        throw new Error('account bundle does not match requested snapshot');
    }
    if (!request.includeTransactions && (envelope.transactions.length !== 0 || envelope.transactionsProof !== null || envelope.nextCursor !== null)) {
        throw new Error('balance-only bundle contains activity');
    }
    request.signal?.throwIfAborted();
    request.onFinalizationVerified?.({ height: target.height, view: target.view });
    request.signal?.throwIfAborted();
    const account = await verifyAccount(envelope, target, fromHex(request.account), request.signal);
    if (request.accountLocation !== undefined && account.location !== request.accountLocation) {
        throw new Error('account bundle does not match pinned account location');
    }
    if (request.expectedTxCount !== undefined && account.txCount !== request.expectedTxCount) {
        throw new Error('account bundle does not match pinned transaction count');
    }
    const transactions = await verifyTransactions(envelope, target);
    if (transactions.some((transaction) => transaction.location >= account.transactionEnd)) {
        throw new Error('account history is newer than its authenticated account version');
    }
    const page = request.includeTransactions ? accountHistoryPage(
        request.account, account.txCount, request.cursor,
        envelope.nextCursor === null ? null : hex(envelope.nextCursor, 'account cursor', 8, 8),
        transactions.map((transaction, index) => ({ ...transaction, ...envelope.transactions[index] })),
    ) : { rows: [], nextCursor: null };
    request.signal?.throwIfAborted();
    const { transactionEnd: _transactionEnd, ...verifiedAccount } = account;
    return { target, account: verifiedAccount, page, transactionProofs: transactions.map((tx) => tx.proof) };
}

export async function verifyBlockBundle(options: BlockBundleOptions, raw: unknown): Promise<VerifiedBlockBundle> {
    return verifyBlockEnvelope(blockRequest(options), parseEnvelope(raw, Number(TRANSACTION_PAGE)));
}

async function verifyBlockEnvelope(
    request: ReturnType<typeof blockRequest>,
    envelope: Envelope,
): Promise<VerifiedBlockBundle> {
    // Authenticate the ancestry from the covering certificate to the block's parent. Those headers
    // fix the block's own append interval.
    if (envelope.account !== null) throw new Error('block bundle contains account proof');
    const target = await certifiedTarget(request, envelope);
    const { block, blockDigest, start, end } = await owningBlock(target, envelope, request.height, request.signal);
    const count = end - start;

    // The page must fill the interval from the offset, one row per consecutive location, so the
    // indexer cannot omit or reorder transactions.
    if (request.offset > count) throw new Error('block offset exceeds transaction count');
    const expectedCount = Number(count - request.offset < TRANSACTION_PAGE ? count - request.offset : TRANSACTION_PAGE);
    if (envelope.transactions.length !== expectedCount) throw new Error('block page does not cover the expected append interval');
    for (let index = 0; index < expectedCount; index++) {
        const row = envelope.transactions[index]!;
        if (row.height !== request.height || row.location !== start + request.offset + BigInt(index) || BigInt(row.index) !== request.offset + BigInt(index)) {
            throw new Error('block row does not match its exact append position');
        }
    }

    // The next offset follows from the authenticated transaction count, not the indexer's claim.
    const nextOffset = request.offset + BigInt(expectedCount) < count ? request.offset + BigInt(expectedCount) : null;
    if ((envelope.nextCursor === null ? null : decimal(envelope.nextCursor, 'block next offset')) !== nextOffset) {
        throw new Error('block next offset does not match the authenticated transaction count');
    }

    // Report the covering certificate, then attribute each verified proof to the owning block.
    request.signal?.throwIfAborted();
    request.onFinalizationVerified?.({ height: target.height, view: target.view });
    const transactions = (await verifyTransactions(envelope, target)).map((transaction) => ({
        ...transaction, proof: { ...transaction.proof, height: block.height, view: block.view },
    }));
    request.signal?.throwIfAborted();
    return { target, block: { height: block.height, blockDigest, view: block.view, transactionCount: count }, transactions, nextOffset };
}

export async function verifyTransactionBundle(options: TransactionBundleOptions, raw: unknown): Promise<VerifiedTransactionBundle> {
    return verifyTransactionEnvelope(transactionRequest(options), parseEnvelope(raw, 1));
}

async function verifyTransactionEnvelope(
    request: ReturnType<typeof transactionRequest>,
    envelope: Envelope,
): Promise<VerifiedTransactionBundle> {
    // Bind the row to its owning block's append interval to authenticate its height and index.
    if (envelope.account !== null || envelope.transactions.length !== 1 || envelope.nextCursor !== null) {
        throw new Error('single transaction bundle has invalid cardinality');
    }
    const target = await certifiedTarget(request, envelope);
    const row = envelope.transactions[0]!;
    const { block, blockDigest, start, end } = await owningBlock(target, envelope, row.height, request.signal);
    if (row.location < start || row.location >= end || BigInt(row.index) !== row.location - start) {
        throw new Error('transaction is not at its claimed owning-block append position');
    }

    const [transaction] = await verifyTransactions(envelope, target);
    if (transaction!.digest !== request.digest) throw new Error('transaction body does not match requested digest');
    request.signal?.throwIfAborted();
    request.onFinalizationVerified?.({ height: block.height, view: block.view });
    const { proof, ...body } = transaction!;
    return { ...proof, height: block.height, view: block.view, target,
        transaction: { ...body, index: row.index }, blockDigest };
}

type BundleKind = 'account' | 'block' | 'transaction';

// Overlap compilation with the RPC. Balance-only reads never need the history verifier.
function startVerification(options: CommonOptions, activity: boolean) {
    options.signal?.throwIfAborted();
    void initAccountProofWasm().catch(() => {});
    if (activity) prewarmTransactionProof();
}

/** Own the bounded protobuf bytes across asynchronous verification. */
export function proofBundleInput(bundle: ProofBundle, kind: BundleKind): Envelope {
    const bytes = (value: Uint8Array, label: string, maximum: number, minimum = 1) => {
        if (!(value instanceof Uint8Array) || value.length < minimum || value.length > maximum) {
            throw new Error(`invalid or oversized ${label}`);
        }
        return new Uint8Array(value);
    };
    const limit = kind === 'transaction' ? 1 : Number(TRANSACTION_PAGE);
    if (bundle.headers.length > MAX_HEADERS || bundle.transactions.length > limit) throw new Error('oversized proof bundle');
    const next = bundle.nextCursor;
    if (next.case !== undefined && next.case !== (kind === 'account' ? 'activityCursor' : kind === 'block' ? 'blockOffset' : undefined)) {
        throw new Error('proof bundle cursor does not match requested view');
    }

    // Keep the certificate, headers, bodies and proofs binary all the way to WebAssembly.
    return {
        certificate: bytes(bundle.certificate, 'certificate', MAX_FINALIZATION_CERTIFICATE_BYTES),
        headers: bundle.headers.map((header) => bytes(header, 'execution header', MAX_EXECUTION_HEADER_BYTES)),
        sequenceNumber: u64(bundle.sequenceNumber, 'Store sequence'),
        account: bundle.account ? {
            location: u64(bundle.account.location, 'account location'),
            proof: bytes(bundle.account.proof, 'account proof', MAX_PROOF_BYTES),
            writeHeight: u64(bundle.account.writeHeight, 'account write height'),
            encodedOperation: bytes(bundle.account.encodedOperation, 'account operation', ACCOUNT_OPERATION_BYTES, ACCOUNT_OPERATION_BYTES),
        } : null,
        transactions: bundle.transactions.map((row) => ({
            location: u64(row.location, 'transaction location'),
            body: bytes(row.body, 'signed transaction', MAX_TRANSACTION_BYTES),
            height: u64(row.height, 'transaction height'), ...transactionPosition(row.index, row.role),
            senderIndex: u64(row.senderIndex, 'sender index'), recipientIndex: u64(row.recipientIndex, 'recipient index'),
        })),
        transactionsProof: bundle.transactionsProof === undefined ? null : bytes(bundle.transactionsProof, 'transaction multiproof', MAX_PROOF_BYTES),
        nextCursor: next.case === 'activityCursor' ? toHex(bytes(next.value, 'account cursor', 8, 8))
            : next.case === 'blockOffset' ? u64(next.value, 'block offset').toString() : null,
    };
}

function transactionPosition(index: unknown, role: unknown) {
    if (typeof index !== 'number' || !Number.isInteger(index) || index < 0 || index > 0xffffffff) throw new Error('invalid transaction index');
    if (role !== undefined && role !== 0 && role !== 1) throw new Error('invalid transaction role');
    return { index, role };
}

async function certifiedTarget(
    options: Pick<CommonOptions, 'simplexVerificationMaterial' | 'indexerUrl' | 'signal'>,
    envelope: Pick<Envelope, 'certificate' | 'sequenceNumber'>,
): Promise<CertifiedTarget> {
    options.signal?.throwIfAborted();
    const context = await certificateContext(options.simplexVerificationMaterial, options.indexerUrl);
    options.signal?.throwIfAborted();
    let verified = context.lastVerified;

    // Reuse the cached target only for byte-identical certificates, since the certificate bytes
    // include the execution header bound to the signed commitment.
    if (!verified || !bytesEqual(verified.certificate, envelope.certificate)) {
        const target = await context.verifier.verify(envelope.certificate, async (firstEpoch, count, signal) => {
            const client = createExplorerClient(options.indexerUrl);
            const response = await client.getEpochHandoffs({ firstEpoch, count }, { signal });
            return response.certificates;
        }, options.signal);
        verified = { certificate: envelope.certificate.slice(), target };
    }

    // Callers receive copies so they cannot mutate the cached target. The sequence comes from this
    // response because it is not part of the certificate.
    options.signal?.throwIfAborted();
    context.lastVerified = verified;
    const target = verified.target;
    return {
        ...target, blockDigest: target.blockDigest.slice(), parentDigest: target.parentDigest.slice(),
        stateRoot: target.stateRoot.slice(), transactionsRoot: target.transactionsRoot.slice(),
        sequenceNumber: envelope.sequenceNumber,
    };
}

/**
 * Authenticates headers from the certified target back to the parent of `height` and returns the
 * block's own transaction append interval `[start, end)`.
 */
async function owningBlock(target: CertifiedTarget, envelope: Envelope, height: bigint, signal?: AbortSignal) {
    if (height === 0n || height > target.height) throw new Error('invalid owning block height');
    const lowest = height === 1n ? height : height - 1n;
    const chain = await authenticatedChain(target, envelope.headers, lowest, signal);
    const index = Number(target.height - height);
    const { header: block, digest: blockDigest } = chain[index]!;
    const { start, end } = appendInterval(block, chain[index + 1]?.header);
    if (end > target.transactionsTip - 1n) throw new Error('owning-block append interval is invalid');
    return { block, blockDigest, start, end };
}

/** Authenticates an exact descending chain, including its terminal overlap header. */
async function authenticatedChain(target: CertifiedTarget, headers: readonly Uint8Array[], lowest: bigint, signal?: AbortSignal) {
    if (lowest < 1n || lowest > target.height || BigInt(headers.length) !== target.height - lowest) {
        throw new Error('aggregate ancestry does not cover the exact owning block and parent');
    }
    let current: DecodedBlockHeader = { ...target, view: target.contextView };
    let digest = target.blockDigest;
    const chain = [{ header: current, digest }];
    for (const bytes of headers) {
        signal?.throwIfAborted();
        digest = current.parentDigest;
        const parent = await authenticatedHeader(bytes, digest, current.height - 1n);
        if (parent.timestampMs > current.timestampMs) throw new Error('block timestamp precedes its parent');
        appendInterval(current, parent);
        stateAppendInterval(current, parent);
        current = parent;
        chain.push({ header: current, digest });
    }
    signal?.throwIfAborted();
    return chain;
}

/** One Commit follows every block's appends; genesis contributes the initial Commit. */
function appendInterval(block: DecodedBlockHeader, parent?: DecodedBlockHeader) {
    if (block.height === 1n && block.transactionsStart !== 0n) throw new Error('block one has a noncanonical transaction floor');
    const start = block.height === 1n ? 1n : parent?.transactionsTip;
    const end = block.transactionsTip - 1n;
    if (start === undefined || start > end) throw new Error('owning-block append interval is invalid');
    return { start, end };
}

function stateAppendInterval(block: DecodedBlockHeader, parent?: DecodedBlockHeader) {
    const start = block.height === 1n ? 1n : parent?.stateTip;
    const end = block.stateTip - 1n;
    if (start === undefined || start > end) throw new Error('owning-block state interval is invalid');
    return { start, end };
}

/** Verifies the account's active update and the history end of the block that wrote it. */
async function verifyAccount(envelope: Envelope, target: CertifiedTarget, account: Uint8Array, signal?: AbortSignal): Promise<VerifiedAccountBundle['account'] & { transactionEnd: bigint }> {
    if (envelope.account === null) throw new Error('missing account proof');
    const { location, proof, writeHeight, encodedOperation } = envelope.account;
    const verified = await verifyCurrentAccount(proof, target.stateRoot, account, target.stateTip - 1n, encodedOperation);
    signal?.throwIfAborted();
    if (verified.location !== location) throw new Error('account proof location does not match its operation');
    if (writeHeight === 0n || writeHeight > target.height) throw new Error('invalid account write height');
    if (location < target.stateStart || location >= target.stateTip - 1n) throw new Error('account update is outside certified state interval');
    const lowest = writeHeight === 1n ? 1n : writeHeight - 1n;
    const chain = await authenticatedChain(target, envelope.headers, lowest, signal);
    const index = Number(target.height - writeHeight);
    const writer = chain[index]!.header;
    const { start, end } = stateAppendInterval(writer, chain[index + 1]?.header);
    if (location < start || location >= end) throw new Error('account location is outside its writing block');
    return { ...decodeAccountValue(verified.value), location, tip: target.stateTip - 1n,
        writeHeight, timestampMs: writer.timestampMs, transactionEnd: writer.transactionsTip - 1n,
        proofSizeBytes: verified.proofSizeBytes };
}

async function verifyTransactions(envelope: Envelope, target: LatestProofTarget): Promise<Array<CanonicalTransaction & { proof: VerifiedTransactionProof }>> {
    if (envelope.transactions.length === 0) {
        if (envelope.transactionsProof !== null) throw new Error('empty transaction page contains a proof');
        return [];
    }
    if (envelope.transactionsProof === null) throw new Error('transaction page is missing its multiproof');

    // The history commitment binds the body digest and both participant indices.
    const transactions = envelope.transactions.map(decodeTransaction);
    const expectations = new Map<bigint, Uint8Array>();
    for (let index = 0; index < transactions.length; index++) {
        const transaction = transactions[index]!;
        const row = envelope.transactions[index]!;
        if (row.location === 0n || row.location >= target.transactionsTip - 1n) {
            throw new Error('transaction is outside certified history');
        }
        const value = new Uint8Array(48);
        value.set(fromHex(transaction.digest));
        const indices = new DataView(value.buffer);
        indices.setBigUint64(32, row.senderIndex);
        indices.setBigUint64(40, row.recipientIndex);
        const previous = expectations.get(row.location);
        if (previous !== undefined && !bytesEqual(previous, value)) throw new Error('conflicting transaction entries at one location');
        expectations.set(row.location, value);
    }
    const expected = [...expectations].sort(([left], [right]) => left < right ? -1 : 1).map(([location, value]) => ({ location, value }));
    const verifier = await transactionVerifier();
    const proof = await verifier.verifyFixedKeylessAppends(envelope.transactionsProof, { tip: target.transactionsTip - 1n }, target.transactionsRoot, expected);
    return transactions.map((transaction) => ({ ...transaction, proof: {
        location: transaction.location, tip: target.transactionsTip - 1n,
        height: target.height, view: target.view, proofSizeBytes: proof.proofSizeBytes,
    } }));
}

function decodeTransaction(row: TransactionRow): CanonicalTransaction {
    // The native decoder verifies the complete signature and wallet path
    // before any field contributes to the page or its inclusion proof.
    const body = row.body;
    const digest = verify_transaction(body);
    return {
        digest: toHex(digest), sender: toHex(body.slice(1, 33)), recipient: toHex(body.slice(33, 65)),
        value: readU64Be(body, 65), nonce: readU64Be(body, 73),
        location: row.location,
    };
}

/** Checks the response shape and every size bound before any cryptographic work. */
function parseEnvelope(raw: unknown, pageSize: number): Envelope {
    const value = record(raw, 'aggregate response');
    const headers = array(value.headers, 'headers', MAX_HEADERS).map((entry) => hex(entry, 'execution header', 1, MAX_EXECUTION_HEADER_BYTES));
    const transactions = array(value.transactions, 'transactions', pageSize).map((entry) => {
        const row = record(entry, 'transaction row');
        return { location: decimal(row.location, 'transaction location'), body: hex(row.body, 'signed transaction', 1, MAX_TRANSACTION_BYTES), height: decimal(row.height, 'transaction height'), ...transactionPosition(row.index, row.role), senderIndex: decimal(row.senderIndex, 'sender index'), recipientIndex: decimal(row.recipientIndex, 'recipient index') };
    });
    const account = value.account === null ? null : record(value.account, 'account proof');
    if (value.nextCursor !== null && (typeof value.nextCursor !== 'string' || value.nextCursor.length > 48)) throw new Error('invalid next cursor');
    return {
        certificate: hex(value.certificate, 'certificate', 1, MAX_FINALIZATION_CERTIFICATE_BYTES), headers,
        sequenceNumber: decimal(value.sequenceNumber, 'Store sequence'),
        account: account === null ? null : { location: decimal(account.location, 'account location'), proof: hex(account.proof, 'account proof', 1, MAX_PROOF_BYTES), writeHeight: decimal(account.writeHeight, 'account write height'),
            encodedOperation: hex(account.encodedOperation, 'account operation', ACCOUNT_OPERATION_BYTES, ACCOUNT_OPERATION_BYTES) },
        transactions, transactionsProof: value.transactionsProof === null ? null : hex(value.transactionsProof, 'transaction multiproof', 1, MAX_PROOF_BYTES),
        nextCursor: value.nextCursor as string | null,
    };
}

function certificateContext(material: string, indexerUrl: string): Promise<CertificateContext> {
    const genesis = material.trim().toLowerCase();
    if (!/^[0-9a-f]{88}$/.test(genesis)) throw new Error('invalid Simplex verification material');
    const key = JSON.stringify([genesis, indexerUrl.replace(/\/+$/, '')]);
    let pending = certificateInitializations.get(key);

    // Retry failed initialization and bound the number of retained contexts.
    if (!pending) {
        pending = initAccountProofWasm().then(() => ({ verifier: new EpochVerifier(fromHex(genesis)) }));
        certificateInitializations.set(key, pending);
        pending.catch(() => { if (certificateInitializations.get(key) === pending) certificateInitializations.delete(key); });
        if (certificateInitializations.size > 4) certificateInitializations.delete(certificateInitializations.keys().next().value!);
    }
    return pending;
}

function accountRequest(options: AccountBundleOptions) {
    const cursor = options.cursor == null ? null : typeof options.cursor === 'string'
        ? hex(options.cursor, 'account cursor', 8, 8) : options.cursor.slice();
    if (cursor && cursor.length !== 8) throw new Error('invalid account cursor');
    const at = options.at === undefined ? undefined : { height: u64(options.at.height, 'snapshot height', true), blockDigest: options.at.blockDigest.slice() };
    if (at && at.blockDigest.length !== 32) throw new Error('invalid snapshot digest');
    const accountLocation = options.accountLocation === undefined ? undefined : u64(options.accountLocation, 'account location');
    const expectedTxCount = options.expectedTxCount === undefined ? undefined : u64(options.expectedTxCount, 'transaction count');
    if (cursor && (!at || accountLocation === undefined || expectedTxCount === undefined)) {
        throw new Error('account pagination requires a fixed snapshot, account location and transaction count');
    }
    if (accountLocation !== undefined && !at) throw new Error('account location requires a fixed snapshot');
    if (cursor && readU64Be(cursor, 0) > expectedTxCount!) throw new Error('account cursor exceeds authenticated count');
    if (options.includeTransactions === false && cursor) throw new Error('balance-only request cannot include a cursor');
    return { ...options, account: toHex(parseAccountKeyHex(options.account)), cursor, at, accountLocation, expectedTxCount, includeTransactions: options.includeTransactions ?? true };
}

function blockRequest(options: BlockBundleOptions) {
    return { ...options, height: u64(options.height, 'block height', true), offset: u64(options.offset ?? 0n, 'block offset') };
}

function transactionRequest(options: TransactionBundleOptions) {
    return { ...options, digest: toHex(parseAccountKeyHex(options.digest)) };
}

function record(value: unknown, label: string): Record<string, unknown> {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error(`invalid ${label}`);
    return value as Record<string, unknown>;
}

function array(value: unknown, label: string, max: number): unknown[] {
    if (!Array.isArray(value) || value.length > max) throw new Error(`invalid or oversized ${label}`);
    return value;
}

function hex(value: unknown, label: string, min: number, max: number): Uint8Array {
    if (typeof value !== 'string' || value.length < min * 2 || value.length > max * 2 || !/^(?:[0-9a-f]{2})*$/.test(value)) throw new Error(`invalid or oversized ${label}`);
    return fromHex(value);
}

function decimal(value: unknown, label: string): bigint {
    if (typeof value !== 'string' || value.length > 20 || !/^(0|[1-9][0-9]*)$/.test(value)) throw new Error(`invalid ${label}`);
    return u64(BigInt(value), label);
}

function u64(value: bigint, label: string, positive = false): bigint {
    if (typeof value !== 'bigint' || value < (positive ? 1n : 0n) || value > MAX_U64) throw new Error(`invalid ${label}`);
    return value;
}
