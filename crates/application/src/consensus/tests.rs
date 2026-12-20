use super::{
    Application, Databases, StateSyncTarget, TransactionHistoryTarget, genesis_block,
    history::parent_transactions_inactivity_floor,
};
use commonware_codec::{Copying, Decode as _, DecodeExt as _, Encode, EncodeSize as _, RangeCfg};
use commonware_consensus::{
    Handoff,
    simplex::{marshal::ancestry, types::Context as SimplexContext},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    Digest, Digested, Digestible as _, Hasher as _, Signer as _, blake3,
};
use commonware_cryptography_blake3::Blake3;
use commonware_glue::stateful::{
    Application as StatefulApplication, ExecutionError, Finality, Input,
    db::{DatabaseSet, Merkleized as _, Unmerkleized as _},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::{
    journal::{
        authenticated::{Config as MerkleConfig, ResidentHeight},
        contiguous::{
            fixed::Config as FixedJournalConfig, variable::Config as VariableJournalConfig,
        },
    },
    merkle::{Family as _, mem::Mem, mmr},
    qmdb::{current::unordered::fixed::Config as FixedConfig, keyless::fixed as keyless_fixed},
    translator::EightCap,
};
use commonware_utils::{
    NZU16, NZU64, NZUsize, Participant, TryCollect, non_empty_range, ordered::Set,
};
use constantinople_auth::{
    Report, Tags,
    approval::{Certificate, Committee, Id, Secret as ApprovalSecret, Vote, subject},
    local::{COLUMN_BITS, Network, QUORUM, VALIDATORS},
    tag_bits,
};
use constantinople_mempool::{TransactionSource, mocks::StaticTransactionSource};
use constantinople_primitives::{
    Account, AccountKey, Block, BlockCfg, Header, LazySignedTransaction, Sealable, SealedBlock,
    SignedTransaction, StateSyncProof, Transaction, TransactionHistoryEntry, TransactionPublicKey,
    Wallet, approval,
    epoch::{Identity, PrivateKey},
    fixtures::{key_use, sized_block_body, wallet},
    proposal::MAXIMUM_BLOCK_SIZE,
};
use std::{num::NonZeroU64, sync::Arc, time::Duration};

type TestApp<I = TestSource> = Application<
    deterministic::Context,
    Blake3,
    blake3::Digest,
    constantinople_primitives::epoch::VoteScheme,
    Identity,
    I,
    Sequential,
>;
type TestDbs = Databases<deterministic::Context, Blake3, EightCap, Sequential>;

const TEST_TX_NS: &[u8] = b"constantinople-application-test-transactions";

fn empty_state_target() -> StateSyncTarget<blake3::Digest> {
    StateSyncTarget {
        root: StateSyncProof::initial::<Blake3>().ops_root,
        range: non_empty_range!(mmr::Location::new(0), mmr::Location::new(1)),
    }
}

fn state_config(cache: CacheRef) -> FixedConfig<EightCap, Sequential> {
    FixedConfig {
        merkle: MerkleConfig {
            partition: "verify-invalid-state-merkle-metadata".into(),
            resident_height: ResidentHeight::default(),
            replay_buffer: NZUsize!(4096),
            strategy: Sequential,
        },
        log: FixedJournalConfig {
            partition: "verify-invalid-state-log".into(),
            items_per_blob: NZU64!(1024),
            page_cache: cache,
            write_buffer: NZUsize!(4096),
            replay_buffer: NZUsize!(4096),
        },
        grafted_metadata_partition: "verify-invalid-state-grafted-metadata".into(),
        translator: EightCap,
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(1),
    }
}

fn transaction_config(cache: CacheRef) -> keyless_fixed::CompactConfig<Sequential> {
    keyless_fixed::CompactConfig {
        strategy: Sequential,
        witness: VariableJournalConfig {
            partition: "verify-invalid-transactions-witness".into(),
            items_per_section: NZU64!(1024),
            compression: None,
            codec_config: (),
            page_cache: cache,
            write_buffer: NZUsize!(4096),
            replay_buffer: NZUsize!(4096),
        },
    }
}

type TestBlock = SealedBlock<blake3::Digest, Identity, Blake3>;

/// Genesis-backed fixture shared by the propose/verify tests.
///
/// `sender` and `alt_sender` are funded at genesis so tests can execute real
/// transfers; `recipient` starts empty.
struct VerifyHarness {
    app: TestApp,
    dbs: TestDbs,
    parent: TestBlock,
    leader: PrivateKey,
    sender: Wallet,
    alt_sender: Wallet,
    recipient: Wallet,
    state_target: StateSyncTarget<blake3::Digest>,
    transaction_target: TransactionHistoryTarget<blake3::Digest>,
}

async fn batches(dbs: &TestDbs) -> <TestDbs as DatabaseSet<deterministic::Context>>::Unmerkleized {
    TestDbs::new_batches(&dbs.readers())
        .await
        .expect("open databases")
}

async fn verify_harness(context: &deterministic::Context) -> VerifyHarness {
    verify_harness_funded(context, &[]).await
}

async fn verify_harness_funded(
    context: &deterministic::Context,
    extra_accounts: &[AccountKey],
) -> VerifyHarness {
    let cache = CacheRef::new(NZU16!(16), NZUsize!(4096));
    let dbs = TestDbs::init(
        context.child("dbs"),
        (
            state_config(cache.clone()),
            transaction_config(cache.clone()),
        ),
        None,
    )
    .await;

    let leader = PrivateKey::from_seed(21);
    let sender = wallet(22);
    let recipient = wallet(23);
    let alt_sender = wallet(24);

    let (mut state_batch, transaction_batch) = batches(&dbs).await;
    let funded =
        [&sender, &alt_sender].map(|wallet| AccountKey::from_public_key(&wallet.public_key()));
    for key in funded.into_iter().chain(extra_accounts.iter().copied()) {
        state_batch = state_batch.write(
            key,
            Some(Account {
                signing: Default::default(),
                balance: 1_000_000,
                tx_count: 0,
            }),
        );
    }
    let state = state_batch.merkleize().await.expect("genesis state");
    let transactions = transaction_batch
        .merkleize()
        .await
        .expect("genesis transactions");
    let state_sync = StateSyncProof {
        ops_root: state.ops_root(),
        witness: state.ops_root_witness().clone(),
    };
    let state_target = StateSyncTarget {
        root: state.ops_root(),
        range: non_empty_range!(state.sync_boundary(), state.bounds().tip.size),
    };
    let transaction_target = TransactionHistoryTarget {
        root: transactions.root(),
        range: non_empty_range!(
            commonware_storage::mmr::Location::new(transactions.bounds().tip.size.as_u64() - 1),
            transactions.bounds().tip.size
        ),
    };
    let dbs = dbs.apply((state, transactions)).await;
    let (dbs, _, barrier) = dbs.finalize().await;
    assert!(barrier.durable().await);

    let parent = Block::<blake3::Digest, _, Blake3>::new(
        Header {
            context: SimplexContext {
                round: Round::zero(),
                leader: leader.public_key(),
                parent: (View::zero(), blake3::Digest::EMPTY),
            },
            parent: blake3::Digest::EMPTY,
            height: 0,
            timestamp: 0,
            state_root: state_sync.root::<Blake3>(),
            state_range: non_empty_range!(
                state_target.range.start().as_u64(),
                state_target.range.end().as_u64()
            ),
            transactions_root: transaction_target.root,
            next_epoch: None,
            transactions_range: non_empty_range!(0, transaction_target.range.end().as_u64()),
        },
        Vec::new(),
        state_sync,
    )
    .seal(&mut Blake3::default());
    VerifyHarness {
        app: TestApp::new(
            context.child("app"),
            Sequential,
            leader.public_key(),
            blake3::Digest::EMPTY,
            TEST_TX_NS,
            state_target.clone(),
            transaction_target.clone(),
        ),
        dbs,
        parent,
        leader,
        sender,
        alt_sender,
        recipient,
        state_target,
        transaction_target,
    }
}

type TestSource = StaticTransactionSource<blake3::Digest, Identity, Blake3>;

fn transfer(sender: &Wallet, recipient: &Wallet, value: u64) -> SignedTransaction<Blake3> {
    Transaction::new(
        sender.public_key(),
        recipient.public_key(),
        NonZeroU64::new(value).expect("test value should be non-zero"),
    )
    .seal_and_sign(sender, TEST_TX_NS, &mut Blake3::default())
    .unwrap()
}

/// Builds a child header that reuses the parent's commitments.
fn unexecuted_child_header(
    parent: &TestBlock,
    consensus_context: &SimplexContext<blake3::Digest, Identity>,
) -> Header<blake3::Digest, blake3::Digest, Identity> {
    Header {
        context: consensus_context.clone(),
        parent: *parent.seal(),
        height: 1,
        timestamp: 1,
        state_root: parent.header.state_root,
        state_range: parent.header.state_range.clone(),
        transactions_root: parent.header.transactions_root,
        next_epoch: None,
        transactions_range: parent.header.transactions_range.clone(),
    }
}

fn sized_unverified_block(
    header: Header<blake3::Digest, blake3::Digest, Identity>,
    state_sync: StateSyncProof<blake3::Digest>,
    encoded_size: usize,
) -> TestBlock {
    let body = sized_block_body(encoded_size - header.encode_size() - state_sync.encode_size());
    let block = Block {
        header,
        state_sync,
        body: body.into(),
    }
    .seal(&mut Blake3::default());
    assert_eq!(block.encode_size(), encoded_size);
    assert_eq!(block.encode().len(), encoded_size);
    block
}

#[test]
fn verify_checks_block_size_before_fetching_parent() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            parent,
            leader,
            ..
        } = Box::pin(verify_harness(&context)).await;
        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), *parent.seal()),
        };

        // Returning no parent isolates the size gate from execution. The
        // malformed lazy payloads make signature preparation inexpensive.
        for encoded_size in [
            MAXIMUM_BLOCK_SIZE - 1,
            MAXIMUM_BLOCK_SIZE,
            MAXIMUM_BLOCK_SIZE + 1,
        ] {
            let block = sized_unverified_block(
                unexecuted_child_header(&parent, &consensus_context),
                parent.state_sync.clone(),
                encoded_size,
            );
            let mut parent_polled = false;
            let result = app
                .verify_child(
                    (context.child("verify_size"), consensus_context.clone()),
                    Arc::new(block),
                    async {
                        parent_polled = true;
                        None
                    },
                    batches(&dbs).await,
                )
                .await
                .expect("execution must complete");

            assert!(result.is_none());
            assert_eq!(parent_polled, encoded_size <= MAXIMUM_BLOCK_SIZE);
        }
    });
}

#[test]
fn propose_rejects_oversized_transaction_source_output() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            parent,
            leader,
            sender,
            recipient,
            ..
        } = Box::pin(verify_harness(&context)).await;
        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), *parent.seal()),
        };

        // The application trusts its transaction source. Supply consecutive
        // affordable debits with unchecked signatures to isolate the size guard.
        let sample = transfer(&sender, &recipient, 1);
        let count = MAXIMUM_BLOCK_SIZE / SignedTransaction::<Blake3>::WOTS_MIN_SIZE + 1;
        let transactions = (0..count)
            .map(|position| {
                let mut payment =
                    Transaction::new(sender.public_key(), recipient.public_key(), NonZeroU64::MIN);
                payment.key = key_use(position as u64);
                let unsigned = payment.seal(&mut Blake3::default());
                SignedTransaction::new_unchecked(unsigned, sample.signature().clone())
            })
            .collect();
        let mut input = StaticTransactionSource::new(vec![transactions]);
        let proposed = app
            .propose_child(
                (context.child("propose_size"), consensus_context),
                Arc::new(parent),
                batches(&dbs).await,
                &mut input,
            )
            .await
            .expect("execution must complete");

        assert!(proposed.is_none());
    });
}

#[test]
fn only_the_registered_successor_can_be_finalized_at_the_boundary() {
    use constantinople_primitives::{epoch::EPOCH_LENGTH, fixtures::Committee};

    deterministic::Runner::default().start(|context| async move {
        // Use a parent one block before the end of epoch zero.
        let VerifyHarness {
            app,
            dbs,
            parent,
            leader,
            ..
        } = Box::pin(verify_harness(&context)).await;
        let mut parent = parent.into_inner();
        parent.header.height = EPOCH_LENGTH - 2;
        let parent = Arc::new(parent.seal(&mut Blake3::default()));
        let current = Committee::new(0).checkpoint;
        let next = Committee::new(1).checkpoint;
        let mut app = app.with_checkpoints(Arc::from([current, next]));
        let round = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(EPOCH_LENGTH - 1)),
            leader: leader.public_key(),
            parent: (View::new(EPOCH_LENGTH - 2), *parent.seal()),
        };

        // The proposal binds the next committee to the signed block digest.
        let proposed = app
            .propose_child(
                (context.child("propose_boundary"), round.clone()),
                parent.clone(),
                batches(&dbs).await,
                &mut TestSource::new(Vec::new()),
            )
            .await
            .expect("execution must complete")
            .unwrap()
            .block;
        assert_eq!(proposed.header.height, EPOCH_LENGTH - 1);
        assert_eq!(proposed.header.next_epoch, Some(next));

        // Reseal each candidate so the application checks the checkpoint itself.
        let wrong_root = constantinople_primitives::epoch::Checkpoint {
            root: current.root,
            ..next
        };
        for checkpoint in [Some(next), None, Some(wrong_root), Some(current)] {
            let mut block = proposed.clone().into_inner();
            block.header.next_epoch = checkpoint;
            let block = block.seal(&mut Blake3::default());
            assert_eq!(
                block.digest() == proposed.digest(),
                checkpoint == Some(next)
            );
            let verified = app
                .verify_child(
                    (context.child("verify_boundary"), round.clone()),
                    Arc::new(block),
                    std::future::ready(Some(parent.clone())),
                    batches(&dbs).await,
                )
                .await
                .expect("execution must complete");
            assert_eq!(verified.is_some(), checkpoint == Some(next));
        }
    });
}

#[test]
fn verify_and_replay_reject_invalid_constructed_state_witness() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            parent,
            leader,
            ..
        } = Box::pin(verify_harness(&context)).await;
        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), *parent.seal()),
        };
        let proposed = app
            .propose_child(
                (context.child("propose_witness"), consensus_context.clone()),
                Arc::new(parent.clone()),
                batches(&dbs).await,
                &mut TestSource::new(Vec::new()),
            )
            .await
            .expect("execution must complete")
            .expect("empty child proposes");
        assert!(proposed.block.verify_state_root());
        assert!(
            app.verify_child(
                (
                    context.child("verify_valid_witness"),
                    consensus_context.clone()
                ),
                Arc::new(proposed.block.clone()),
                std::future::ready(Some(Arc::new(parent.clone()))),
                batches(&dbs).await,
            )
            .await
            .expect("execution must complete")
            .is_some()
        );
        assert!(
            StatefulApplication::process(
                &mut app,
                (
                    context.child("replay_valid_witness"),
                    consensus_context.clone()
                ),
                ancestry::from_iter([Digested::precomputed(
                    proposed.block.clone(),
                    proposed.block.digest(),
                )]),
                batches(&dbs).await,
                Finality::Finalized,
            )
            .await
            .expect("execution must complete")
            .is_some()
        );

        // The auxiliary proof can change without changing the certified header or body.
        for corrupt_ops in [true, false] {
            let mut invalid = proposed.block.clone().into_inner();
            if corrupt_ops {
                assert_ne!(invalid.state_sync.ops_root, blake3::Digest::EMPTY);
                invalid.state_sync.ops_root = blake3::Digest::EMPTY;
            } else {
                assert_ne!(
                    invalid.state_sync.witness.grafted_root,
                    blake3::Digest::EMPTY
                );
                invalid.state_sync.witness.grafted_root = blake3::Digest::EMPTY;
            }
            assert!(!invalid.verify_state_root());
            let invalid = invalid.seal(&mut Blake3::default());
            assert_eq!(invalid.digest(), proposed.block.digest());
            assert!(
                app.verify_child(
                    (
                        context.child("verify_invalid_witness"),
                        consensus_context.clone()
                    ),
                    Arc::new(invalid.clone()),
                    std::future::ready(Some(Arc::new(parent.clone()))),
                    batches(&dbs).await,
                )
                .await
                .expect("execution must complete")
                .is_none()
            );
            assert!(
                StatefulApplication::process(
                    &mut app,
                    (
                        context.child("replay_invalid_witness"),
                        consensus_context.clone()
                    ),
                    ancestry::from_iter([Digested::precomputed(invalid.clone(), invalid.digest())]),
                    batches(&dbs).await,
                    Finality::Finalized,
                )
                .await
                .expect("execution must complete")
                .is_none()
            );
        }
    });
}

#[test]
fn verify_rejects_invalid_body() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            parent,
            leader,
            sender,
            recipient,
            ..
        } = Box::pin(verify_harness(&context)).await;

        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), *parent.seal()),
        };
        let header = unexecuted_child_header(&parent, &consensus_context);
        let payment = transfer(&sender, &recipient, 1);
        let block = Block::<blake3::Digest, _, Blake3>::new(
            header,
            vec![payment.clone(), payment],
            parent.state_sync.clone(),
        )
        .seal(&mut Blake3::default());

        let result = app
            .verify_child(
                (context.child("verify"), consensus_context),
                Arc::new(block),
                std::future::ready(Some(Arc::new(parent))),
                batches(&dbs).await,
            )
            .await
            .expect("execution must complete");

        assert!(result.is_none());
    });
}

#[test]
fn replay_rejects_invalid_body() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            parent,
            leader,
            sender,
            recipient,
            ..
        } = Box::pin(verify_harness(&context)).await;

        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), *parent.seal()),
        };

        // Both transfers spend the sender's position 0, so the body cannot settle.
        let header = unexecuted_child_header(&parent, &consensus_context);
        let payment = transfer(&sender, &recipient, 1);
        let block = Block::<blake3::Digest, _, Blake3>::new(
            header,
            vec![payment.clone(), payment],
            parent.state_sync.clone(),
        )
        .seal(&mut Blake3::default());

        // Replaying the block as finalized must reject it.
        let result = StatefulApplication::process(
            &mut app,
            (context.child("replay"), consensus_context),
            ancestry::from_iter([Digested::precomputed(block.clone(), block.digest())]),
            batches(&dbs).await,
            Finality::Finalized,
        )
        .await
        .expect("execution must complete");

        assert!(result.is_none());
    });
}

/// Replay takes the transaction-history floor from the block's header, so it
/// must reject a header whose floor lies past the block's own commit.
#[test]
fn replay_rejects_transaction_floor_past_commit() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            parent,
            leader,
            ..
        } = Box::pin(verify_harness(&context)).await;

        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), *parent.seal()),
        };

        // An empty body appends only its commit, at the parent's history size,
        // so a range starting one past it names a floor beyond the commit.
        let commit = parent.header.transactions_range.end();
        let mut header = unexecuted_child_header(&parent, &consensus_context);
        header.transactions_range = non_empty_range!(commit + 1, commit + 2);
        let block =
            Block::<blake3::Digest, _, Blake3>::new(header, Vec::new(), parent.state_sync.clone())
                .seal(&mut Blake3::default());

        // Replay must reject the floor as invalid instead of panicking.
        let result = StatefulApplication::process(
            &mut app,
            (context.child("replay"), consensus_context),
            ancestry::from_iter([Digested::precomputed(block.clone(), block.digest())]),
            batches(&dbs).await,
            Finality::Finalized,
        )
        .await
        .expect("execution must complete");

        assert!(result.is_none());
    });
}

#[test]
fn verify_rejects_missing_parent() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            parent,
            leader,
            sender,
            recipient,
            ..
        } = Box::pin(verify_harness(&context)).await;

        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), *parent.seal()),
        };
        let header = unexecuted_child_header(&parent, &consensus_context);
        let block = Block::<blake3::Digest, _, Blake3>::new(
            header,
            vec![transfer(&sender, &recipient, 1)],
            parent.state_sync.clone(),
        )
        .seal(&mut Blake3::default());

        // Signature verification dispatches before the parent resolves; a
        // parent that never arrives must still reject the block.
        let result = app
            .verify_child(
                (context.child("verify"), consensus_context),
                Arc::new(block),
                std::future::ready(None),
                batches(&dbs).await,
            )
            .await
            .expect("execution must complete");

        assert!(result.is_none());
    });
}

#[test]
fn propose_drops_inapplicable_and_refills() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            parent,
            leader,
            sender,
            alt_sender,
            recipient,
            ..
        } = Box::pin(verify_harness(&context)).await;

        context.sleep(Duration::from_millis(10)).await;

        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), *parent.seal()),
        };

        // Both candidates spend the same position. The proposer keeps the
        // first, drops the duplicate, and tops the block up from the mempool
        // toward the proposal budget. The proposed block is the applicable
        // subset plus the top-up.
        let keep = transfer(&sender, &recipient, 1);
        let duplicate = keep.clone();
        let refill = transfer(&alt_sender, &recipient, 3);
        let mut input =
            StaticTransactionSource::new(vec![vec![keep.clone(), duplicate], vec![refill.clone()]]);
        let proposed = app
            .propose_child(
                (context.child("propose"), consensus_context.clone()),
                Arc::new(parent.clone()),
                batches(&dbs).await,
                &mut input,
            )
            .await
            .expect("execution must complete")
            .expect("best-effort proposal must succeed");
        assert_eq!(
            body_digests(&proposed.block),
            vec![*keep.message_digest(), *refill.message_digest()]
        );

        // The surviving subset re-executes cleanly under all-or-nothing
        // verification.
        let accepted = app
            .verify_child(
                (context.child("verify"), consensus_context.clone()),
                Arc::new(proposed.block.clone()),
                std::future::ready(Some(Arc::new(parent))),
                batches(&dbs).await,
            )
            .await
            .expect("execution must complete")
            .expect("accepted body verifies");
        let replayed = app
            .apply_block(
                (context.child("replay"), consensus_context.clone()),
                &proposed.block,
                batches(&dbs).await,
            )
            .await
            .expect("execution must complete")
            .expect("accepted body replays");
        for execution in [&accepted, &replayed] {
            assert_eq!(execution.0.root(), proposed.merkleized.0.root());
            assert_eq!(execution.1.root(), proposed.merkleized.1.root());
        }
        let artifacts = StatefulApplication::capture(
            &mut app,
            (context.child("capture"), consensus_context),
            &proposed.block,
            &proposed.merkleized,
            dbs.readers(),
        )
        .await;
        let entries: Vec<_> = artifacts
            .transactions
            .operations
            .iter()
            .filter_map(|op| match op {
                super::TransactionHistoryOperation::<Blake3>::Append(entry) => Some(*entry),
                _ => None,
            })
            .collect();
        assert_eq!(
            entries,
            [
                TransactionHistoryEntry {
                    digest: *keep.message_digest(),
                    sender_index: 0,
                    recipient_index: 0
                },
                TransactionHistoryEntry {
                    digest: *refill.message_digest(),
                    sender_index: 0,
                    recipient_index: 1
                },
            ]
        );
        assert_eq!(
            finalized_range_root(
                &artifacts.transactions,
                proposed.block.header.transactions_range.start()
            ),
            proposed.block.header.transactions_root,
        );
    });
}

fn mac_committee() -> (Arc<Committee>, Set<Identity>, Vec<ApprovalSecret>) {
    let participants: Set<_> = (0..VALIDATORS)
        .map(|seed| PrivateKey::from_seed(seed as u64).public_key())
        .try_collect()
        .unwrap();
    let roster: Vec<_> = participants
        .iter()
        .enumerate()
        .map(|(index, identity)| {
            let tag_key = constantinople_auth::PrivateKey::from([index as u8; 32]).public_key();
            (identity.as_ref().try_into().unwrap(), tag_key)
        })
        .collect();
    let network = Network::new(&roster).unwrap();
    let secrets: Vec<_> = (0..VALIDATORS)
        .map(|index| ApprovalSecret::from_seed(index as u64))
        .collect();
    let keys = secrets.iter().map(|secret| secret.public_key()).collect();
    let committee = Arc::new(Committee::new(network, keys, true, true).unwrap());
    (committee, participants, secrets)
}

fn authorize_mac_rows(
    committee: &Committee,
    proposer: Participant,
    secrets: &[ApprovalSecret],
    rows: Vec<SignedTransaction<Blake3>>,
) -> Vec<SignedTransaction<Blake3>> {
    let local = rows[0].is_local_mac();
    let digests: Vec<Id> = rows
        .iter()
        .map(|row| row.message_digest().as_ref().try_into().unwrap())
        .collect();
    let subject = subject(committee.network(), proposer, local, &digests);
    let report = if local {
        Report::scored(&vec![6; rows.len()])
    } else {
        Report::new(&vec![true; rows.len()])
    };
    let votes = secrets
        .iter()
        .take(QUORUM)
        .enumerate()
        .map(|(index, secret)| {
            Vote::sign(
                secret,
                Participant::from_usize(index),
                &subject,
                report.clone(),
            )
        })
        .collect();
    approval::authorize(rows, Certificate::new(votes).unwrap()).unwrap()
}

#[test]
fn mac_proposal_verifies_received_evidence_and_rejects_missing_or_misbound_evidence() {
    let (committee, participants, secrets) = mac_committee();
    for local in [false, true] {
        let participants = participants.clone();
        let committee = Arc::clone(&committee);
        let secrets = secrets.clone();
        deterministic::Runner::default().start(move |context| async move {
            let leader = PrivateKey::from_seed(21).public_key();
            let proposer = Participant::from_usize(participants.position(&leader).unwrap());
            let wrong_leader = participants
                .iter()
                .find(|identity| **identity != leader)
                .cloned()
                .unwrap();
            let channel = constantinople_auth::PrivateKey::from([100; 32]).public_key();
            let mac_sender = if local {
                TransactionPublicKey::local_mac(channel, proposer)
            } else {
                TransactionPublicKey::x25519(channel)
            };
            let sender_key = AccountKey::from_public_key(&mac_sender);
            let VerifyHarness {
                app,
                dbs,
                parent,
                sender,
                recipient,
                ..
            } = Box::pin(verify_harness_funded(&context, &[sender_key])).await;
            let mut disabled = app.clone();
            let mut app = app.with_mac(Arc::clone(&committee), participants);
            let consensus_context = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(1)),
                leader,
                parent: (View::zero(), *parent.seal()),
            };
            let parent = Arc::new(parent);
            let recipient_key = AccountKey::from_public_key(&recipient.public_key());
            let mac = |nonce, value| {
                let tx = Transaction::mac(
                    mac_sender.clone(),
                    recipient_key,
                    NonZeroU64::new(value).unwrap(),
                    nonce,
                );
                SignedTransaction::new_mac(tx.seal(&mut Blake3::default()))
            };
            let keep_first = mac(1, 1);
            let keep_second = mac(2, 2);
            let legacy = transfer(&sender, &recipient, 2);
            // The first approved MAC payment is unaffordable. Its digest must travel in the
            // evidence while its transfer is omitted, including when a WOTS+C refill follows.
            let rows = vec![mac(0, 1_000_001), keep_first.clone(), keep_second.clone()];
            let approved = authorize_mac_rows(&committee, proposer, &secrets, rows);
            let mut wrong_context = consensus_context.clone();
            wrong_context.leader = wrong_leader;
            let mut wrong_input = TestSource::new(vec![approved.clone()]);
            assert!(
                app.propose_child(
                    (
                        context.child("reject_wrong_proposer"),
                        wrong_context.clone()
                    ),
                    Arc::clone(&parent),
                    batches(&dbs).await,
                    &mut wrong_input,
                )
                .await
                .unwrap()
                .is_none()
            );
            let mut input = TestSource::new(vec![approved, vec![legacy.clone()]]);
            let proposed = app
                .propose_child(
                    (context.child("propose_mac"), consensus_context.clone()),
                    Arc::clone(&parent),
                    batches(&dbs).await,
                    &mut input,
                )
                .await
                .unwrap()
                .expect("authorized MAC proposal");
            assert_eq!(
                body_digests(&proposed.block),
                vec![
                    *keep_first.message_digest(),
                    *keep_second.message_digest(),
                    *legacy.message_digest(),
                ]
            );
            assert!(proposed.block.body[0].has_approval());
            assert!(!proposed.block.body[1].has_approval());
            assert!(!proposed.block.body[2].has_approval());

            let wire =
                TestBlock::decode_cfg(proposed.block.encode(), &BlockCfg::default()).unwrap();
            assert_eq!(wire.encode_size(), proposed.block.encode_size());
            let verified = app
                .verify_child(
                    (context.child("verify_mac"), consensus_context.clone()),
                    Arc::new(wire.clone()),
                    std::future::ready(Some(Arc::clone(&parent))),
                    batches(&dbs).await,
                )
                .await
                .unwrap()
                .expect("wire approval verifies");
            let stripped = Block::new(
                wire.header.clone(),
                vec![keep_first, keep_second, legacy.clone()],
                wire.state_sync.clone(),
            )
            .seal(&mut Blake3::default());
            assert_eq!(wire.seal(), stripped.seal());
            assert_eq!(verified.0.root(), proposed.merkleized.0.root());
            assert_eq!(verified.1.root(), proposed.merkleized.1.root());
            for finalized in [&wire, &stripped] {
                let replayed = app
                    .apply_block(
                        (context.child("replay_mac"), consensus_context.clone()),
                        finalized,
                        batches(&dbs).await,
                    )
                    .await
                    .unwrap()
                    .expect("unchanged finalized transactions replay");
                assert_eq!(replayed.0.root(), verified.0.root());
                assert_eq!(replayed.1.root(), verified.1.root());
            }

            // Swap only the amounts assigned to the two MAC nonces. Both versions touch the
            // same accounts, consume the same nonces, and leave the same balances and counts.
            // The finalized transaction-history root still commits to the original payments.
            let altered = vec![mac(1, 2), mac(2, 1), legacy];
            let (transfers, digests) = super::prepare_signed(&Sequential, &altered).unwrap();
            let (state, history) = batches(&dbs).await;
            let different = super::execution::apply_prepared_body(
                state,
                history,
                mmr::Location::new(wire.header.transactions_range.start()),
                transfers,
                digests,
                Sequential,
            )
            .await
            .unwrap();
            assert_eq!(different.0.root(), verified.0.root());
            assert_ne!(different.1.root(), verified.1.root());
            let altered = Block::new(wire.header.clone(), altered, wire.state_sync.clone())
                .seal(&mut Blake3::default());
            assert_eq!(altered.seal(), wire.seal());
            assert!(
                app.apply_block(
                    (
                        context.child("reject_changed_replay"),
                        consensus_context.clone()
                    ),
                    &altered,
                    batches(&dbs).await,
                )
                .await
                .unwrap()
                .is_none()
            );
            assert!(
                disabled
                    .apply_block(
                        (context.child("reject_disabled_replay"), consensus_context),
                        &wire,
                        batches(&dbs).await,
                    )
                    .await
                    .unwrap()
                    .is_none()
            );

            let mut moved = (*wire).clone();
            moved.header.context = wrong_context;
            let moved = moved.seal(&mut Blake3::default());
            for (enabled, invalid) in [(false, wire), (true, stripped), (true, moved)] {
                let app = if enabled { &mut app } else { &mut disabled };
                assert!(
                    app.verify_child(
                        (
                            context.child("reject_approval"),
                            invalid.header.context.clone()
                        ),
                        Arc::new(invalid.clone()),
                        std::future::ready(Some(Arc::clone(&parent))),
                        batches(&dbs).await,
                    )
                    .await
                    .unwrap()
                    .is_none()
                );
            }
        });
    }
}

#[derive(Clone)]
struct SwitchOnRefill {
    inner: TestSource,
    fallback: Arc<approval::Fallback>,
    expected_filled: usize,
}

impl TransactionSource<blake3::Digest, Identity, Blake3> for SwitchOnRefill {
    async fn propose(
        &mut self,
        parent: &Header<blake3::Digest, blake3::Digest, Identity>,
        round: Round,
        filled: usize,
    ) -> Vec<LazySignedTransaction<Blake3>> {
        if filled > 0 {
            assert_eq!(filled, self.expected_filled);
            self.fallback.require_proof(false);
        }
        self.inner.propose(parent, round, filled).await
    }
}

impl commonware_consensus::Reporter for SwitchOnRefill {
    type Activity = commonware_consensus::simplex::marshal::Update<TestBlock>;

    fn report(&mut self, activity: Self::Activity) -> commonware_actor::Feedback {
        self.inner.report(activity)
    }
}

#[test]
fn coded_mac_prepare_and_candidate_verification_span_fallback() {
    deterministic::Runner::default().start(|context| async move {
        let (committee, participants, secrets) = mac_committee();
        let leader = PrivateKey::from_seed(21).public_key();
        let proposer = Participant::from_usize(participants.position(&leader).unwrap());
        let wrong_leader = participants
            .iter()
            .find(|id| **id != leader)
            .unwrap()
            .clone();
        let short_sender = TransactionPublicKey::x25519(
            constantinople_auth::PrivateKey::from([100; 32]).public_key(),
        );
        let local_sender = TransactionPublicKey::local_mac(
            constantinople_auth::PrivateKey::from([101; 32]).public_key(),
            proposer,
        );
        let funded = [&short_sender, &local_sender].map(AccountKey::from_public_key);
        let VerifyHarness {
            app,
            dbs,
            parent,
            sender,
            recipient,
            state_target,
            transaction_target,
            ..
        } = Box::pin(verify_harness_funded(&context, &funded)).await;
        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.clone(),
            parent: (View::zero(), parent.digest()),
        };
        let fallback = Arc::new(approval::Fallback::default());
        let mut disabled = app.clone();
        let mut ordinary = app.with_mac(Arc::clone(&committee), participants.clone());
        let mut cold = ordinary
            .clone()
            .with_coded_macs(Arc::new(approval::Fallback::default()));
        let mut app: TestApp<SwitchOnRefill> = Application::new(
            context.child("coded_app"),
            Sequential,
            leader,
            blake3::Digest::EMPTY,
            TEST_TX_NS,
            state_target,
            transaction_target,
        )
        .with_mac(Arc::clone(&committee), participants)
        .with_coded_macs(Arc::clone(&fallback));
        app.skip_final_refill = true;

        let mac = |sender, nonce| {
            let tx = Transaction::mac(
                sender,
                AccountKey::from_public_key(&recipient.public_key()),
                NonZeroU64::MIN,
                nonce,
            );
            SignedTransaction::new_mac(tx.seal(&mut Blake3::default()))
        };
        let first = mac(short_sender.clone(), 1);
        let second = mac(short_sender, 2);
        let local = mac(local_sender, 1);
        let wots = transfer(&sender, &recipient, 1);
        let expected = [
            *first.message_digest(),
            *local.message_digest(),
            *wots.message_digest(),
            *second.message_digest(),
        ];
        let short_bits = tag_bits(VALIDATORS as u32);
        let fields = [short_bits, COLUMN_BITS, short_bits].map(|bits| {
            let mut encoded = VALIDATORS.encode().to_vec();
            encoded.resize(encoded.len() + (VALIDATORS * bits as usize).div_ceil(8), 0);
            let cfg = (bits, RangeCfg::new(VALIDATORS..=VALIDATORS));
            Tags::decode_cfg(Copying(&encoded), &cfg).unwrap()
        });
        let tagged_first = first.clone().with_mac_fields(fields[0].clone());
        let tagged_local = local.with_mac_fields(fields[1].clone());
        let tagged_second = second.clone().with_mac_fields(fields[2].clone());
        let approve = |row| {
            authorize_mac_rows(&committee, proposer, &secrets, vec![row])
                .pop()
                .unwrap()
        };
        let approved_first = approve(first.clone());
        let approved_second = approve(second);
        let ancestry =
            || ancestry::from_iter([Digested::precomputed(parent.clone(), parent.digest())]);
        let input = |rows, expected_filled| Input {
            upstream: (),
            provider: SwitchOnRefill {
                inner: TestSource::new(rows),
                fallback: Arc::clone(&fallback),
                expected_filled,
            },
        };

        // Filtering a detached short row forces a refill even with skip_final_refill.
        // Fallback starts during that refill, with the build still using its original snapshot.
        let Handoff::Stage(fast) = StatefulApplication::prepare(
            &mut app,
            (context.child("prepare_coded"), consensus_context.clone()),
            ancestry(),
            batches(&dbs).await,
            input(
                vec![
                    vec![
                        approved_first.clone(),
                        tagged_first.clone(),
                        tagged_local.clone(),
                    ],
                    vec![wots.clone(), tagged_second],
                ],
                tagged_first.encode_size() + tagged_local.encode_size(),
            ),
        )
        .await
        .unwrap() else {
            panic!("coded proposal must stage");
        };
        assert!(fallback.requires_proof(false));
        assert!(!fallback.requires_proof(true));
        assert_eq!(body_digests(&fast.block), expected);
        for (index, fields) in [0, 1, 3].into_iter().zip(&fields) {
            assert_eq!(
                fast.block.body[index].get().unwrap().mac_fields(),
                Some(fields)
            );
        }
        assert!(fast.block.body.iter().all(|row| !row.has_approval()));
        let bare = TestBlock::decode_cfg(fast.block.encode(), &BlockCfg::default()).unwrap();
        assert_eq!(bare.digest(), fast.block.digest());
        assert!(
            bare.body
                .iter()
                .all(|row| row.get().unwrap().mac_fields().is_none())
        );

        // The next build filters stale short rows, prices the kept detached proof on refill
        // and leaves the local row coded.
        let first_refill_size = approved_first.encode_size()
            + tagged_local.encode_size()
            + approval::reservation(&[LazySignedTransaction::new(approved_first.clone())]);
        let Handoff::Stage(detached) = StatefulApplication::prepare(
            &mut app,
            (context.child("prepare_fallback"), consensus_context.clone()),
            ancestry(),
            batches(&dbs).await,
            input(
                vec![
                    vec![tagged_first, first, approved_first, tagged_local],
                    vec![wots, approved_second],
                ],
                first_refill_size,
            ),
        )
        .await
        .unwrap() else {
            panic!("fallback proposal must stage");
        };
        assert_eq!(body_digests(&detached.block), expected);
        assert!(detached.block.body[0].has_approval());
        assert_eq!(
            detached.block.body[1].get().unwrap().mac_fields(),
            Some(&fields[1])
        );
        assert!(!detached.block.body[1].has_approval());
        assert!(detached.block.body[3].has_approval());
        let proof = TestBlock::decode_cfg(detached.block.encode(), &BlockCfg::default()).unwrap();
        let mut partial = (*proof).clone();
        Arc::make_mut(&mut partial.body)[3] = bare.body[3].clone();
        let partial = partial.seal(&mut Blake3::default());
        assert_eq!(partial.digest(), proof.digest());
        let mut bad_wots = (*proof).clone();
        let mut frame = proof.body[2].encode().to_vec();
        *frame.last_mut().unwrap() ^= 1;
        Arc::make_mut(&mut bad_wots.body)[2] = LazySignedTransaction::decode(frame).unwrap();
        let bad_wots = bad_wots.seal(&mut Blake3::default());
        assert_eq!(bad_wots.digest(), proof.digest());
        let mut moved = (*bare).clone();
        moved.header.context.leader = wrong_leader;
        let moved = moved.seal(&mut Blake3::default());
        let mut before_switch = cold.clone();
        let mut after_switch = ordinary.clone().with_coded_macs(fallback);
        let coded_cases = [
            (&bare, true),
            (&proof, true),
            (&partial, false),
            (&bad_wots, false),
            (&moved, false),
        ];
        for (verifier, cases) in [
            (&mut before_switch, coded_cases.as_slice()),
            (&mut after_switch, coded_cases.as_slice()),
            (&mut ordinary, [(&bare, false), (&proof, false)].as_slice()),
            (&mut disabled, [(&bare, false), (&proof, false)].as_slice()),
        ] {
            for &(candidate, valid) in cases {
                let result = verifier
                    .verify_child(
                        (
                            context.child("verify_candidate"),
                            candidate.header.context.clone(),
                        ),
                        Arc::new(candidate.clone()),
                        std::future::ready(Some(Arc::new(parent.clone()))),
                        batches(&dbs).await,
                    )
                    .await
                    .unwrap();
                assert_eq!(result.is_some(), valid);
            }
        }

        // A fresh coded application can replay both wire blocks using finalized ancestry.
        for (wire, proposed) in [(bare, fast), (proof, detached)] {
            let replayed = StatefulApplication::process(
                &mut cold,
                (context.child("cold_replay"), consensus_context.clone()),
                ancestry::from_iter([Digested::precomputed(wire.clone(), wire.digest())]),
                batches(&dbs).await,
                Finality::Finalized,
            )
            .await
            .unwrap()
            .expect("finalized MACs replay");
            assert_eq!(replayed.0.root(), proposed.merkleized.0.root());
            assert_eq!(replayed.1.root(), proposed.merkleized.1.root());
        }
    });
}

/// A body that keeps every candidate encodes from the buffers its candidates arrived in. A body
/// that leaves a candidate out encodes from a buffer of its own, so the block does not keep the
/// dropped candidate's encoding alive.
#[test]
fn proposal_body_keeps_only_its_own_encoding_alive() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            dbs,
            parent,
            sender,
            alt_sender,
            recipient,
            ..
        } = Box::pin(verify_harness(&context)).await;
        let keep = transfer(&sender, &recipient, 1);
        let duplicate = keep.clone();
        let other = transfer(&alt_sender, &recipient, 3);

        // The duplicate consumes the position of the transfer before it, so selection drops it.
        for (candidates, kept) in [
            (vec![keep.clone(), other.clone()], vec![0, 1]),
            (vec![keep, duplicate, other], vec![0, 2]),
        ] {
            // Offer the candidates the way a transaction source serves them.
            let mut offered: Vec<_> = candidates
                .into_iter()
                .map(LazySignedTransaction::new)
                .collect();
            LazySignedTransaction::pack(&mut offered);
            let (state_batch, transaction_batch) = batches(&dbs).await;
            let execution = Box::pin(super::execution::execute_proposal(
                Sequential,
                &context,
                state_batch,
                transaction_batch,
                parent_transactions_inactivity_floor(&parent),
                &parent.header,
                Round::new(Epoch::zero(), View::new(1)),
                offered.clone(),
                &mut TestSource::new(Vec::new()),
                true,
                super::execution::MacProposalMode::Disabled,
            ))
            .await
            .expect("execution must complete");
            let body = execution.body;
            assert_eq!(body.len(), kept.len());

            // The body encodes to the bytes of its decoded values.
            let values: Vec<_> = body
                .iter()
                .map(|transaction| transaction.get().expect("body decodes").clone())
                .map(LazySignedTransaction::new)
                .collect();
            assert_eq!(body.encode(), values.encode());
            assert_eq!(body.encode_size(), execution.body_size);

            // A full selection reuses the offered buffer, and a partial one leaves it.
            let encodings: Vec<_> = body
                .iter()
                .map(LazySignedTransaction::encoded_signed_transaction)
                .collect();
            let reused = encodings.iter().zip(&kept).all(|(encoding, &index)| {
                encoding.as_ptr() == offered[index].encoded_signed_transaction().as_ptr()
            });
            assert_eq!(reused, kept.len() == offered.len());

            // Either way the body's transactions lie back to back, and once the candidates
            // are gone nothing but the body keeps their buffer alive.
            assert_eq!(encodings[0].as_ptr_range().end, encodings[1].as_ptr());
            drop((offered, body));
            let [first, last] = encodings
                .try_into()
                .expect("the body holds two transactions");
            drop(first);
            assert!(last.is_unique());
        }
    });
}

#[test]
fn prepare_stages_the_block_propose_builds() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            parent,
            leader,
            sender,
            recipient,
            ..
        } = Box::pin(verify_harness(&context)).await;
        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), *parent.seal()),
        };

        // Give both builds the same parent, parent state, and transactions.
        let transaction = transfer(&sender, &recipient, 1);
        let ancestry =
            || ancestry::from_iter([Digested::precomputed(parent.clone(), parent.digest())]);
        let input = || Input {
            upstream: (),
            provider: TestSource::new(vec![vec![transaction.clone()]]),
        };

        // Prepare must stage a block, and propose must build one from the same
        // inputs.
        let Handoff::Stage(prepared) = StatefulApplication::prepare(
            &mut app,
            (context.child("prepare"), consensus_context.clone()),
            ancestry(),
            batches(&dbs).await,
            input(),
        )
        .await
        .expect("execution must complete") else {
            panic!("prepare must stage the block it builds");
        };
        let proposed = StatefulApplication::propose(
            &mut app,
            (context.child("propose"), consensus_context),
            ancestry(),
            batches(&dbs).await,
            input(),
        )
        .await
        .expect("execution must complete")
        .expect("propose must build a block");

        // Each build reads the clock, so only the timestamps may differ.
        let mut prepared_header = prepared.block.header.clone();
        prepared_header.timestamp = proposed.block.header.timestamp;
        assert_eq!(prepared_header, proposed.block.header);
        assert_eq!(
            body_digests(&prepared.block),
            vec![*transaction.message_digest()]
        );
        assert_eq!(body_digests(&prepared.block), body_digests(&proposed.block));
    });
}

/// The outgoing leader equivocated at view 1 and its block P2 replaced the
/// parent P1 before P1 certified, so view 2 is requested on each in turn.
#[test]
fn prepare_restages_on_a_replacement_parent() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            parent: genesis,
            leader,
            sender,
            alt_sender,
            recipient,
            ..
        } = Box::pin(verify_harness(&context)).await;

        // Every build forks fresh batches from its parent's merkleized state.
        let fork = |parent: &<TestDbs as DatabaseSet<deterministic::Context>>::Merkleized| {
            <TestDbs as DatabaseSet<deterministic::Context>>::fork_batches(parent)
        };

        // Both parents are children of genesis at view 1. P1 consumes the
        // sender's position 0 and P2 does not.
        let parent_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), genesis.digest()),
        };
        let transaction = transfer(&sender, &recipient, 1);
        let p1 = app
            .propose_child(
                (context.child("propose_p1"), parent_context.clone()),
                Arc::new(genesis.clone()),
                batches(&dbs).await,
                &mut TestSource::new(vec![vec![transaction.clone()]]),
            )
            .await
            .expect("execution must complete")
            .expect("P1 must build");
        let p2 = app
            .propose_child(
                (context.child("propose_p2"), parent_context),
                Arc::new(genesis),
                batches(&dbs).await,
                &mut TestSource::new(vec![vec![transfer(&alt_sender, &recipient, 1)]]),
            )
            .await
            .expect("execution must complete")
            .expect("P2 must build");

        // Stamping P2 ahead of the local clock lets only a child of P2 take
        // its timestamp.
        let Block {
            mut header,
            state_sync,
            body,
        } = p2.block.into_inner();
        header.timestamp = 10_000;
        let p2_block = Block {
            header,
            state_sync,
            body,
        }
        .seal(&mut Blake3::default());
        let p2_state = p2.merkleized;

        // Each request for view 2 offers the payment already in P1.
        let child_context = |parent: &TestBlock| SimplexContext {
            round: Round::new(Epoch::zero(), View::new(2)),
            leader: leader.public_key(),
            parent: (View::new(1), parent.digest()),
        };
        let ancestry_of = |parent: &TestBlock| {
            ancestry::from_iter([Digested::precomputed(parent.clone(), parent.digest())])
        };
        let input = || Input {
            upstream: (),
            provider: TestSource::new(vec![vec![transaction.clone()]]),
        };

        // Both requests stage a block, the second on the replacement parent.
        let Handoff::Stage(on_p1) = StatefulApplication::prepare(
            &mut app,
            (context.child("prepare_p1"), child_context(&p1.block)),
            ancestry_of(&p1.block),
            fork(&p1.merkleized),
            input(),
        )
        .await
        .expect("execution must complete") else {
            panic!("prepare must stage a block on P1");
        };
        let Handoff::Stage(on_p2) = StatefulApplication::prepare(
            &mut app,
            (context.child("prepare_p2"), child_context(&p2_block)),
            ancestry_of(&p2_block),
            fork(&p2_state),
            input(),
        )
        .await
        .expect("execution must complete") else {
            panic!("prepare must stage a block on the replacement P2");
        };

        // Each body follows its parent's position, so only P2's child carries
        // the transfer.
        assert!(body_digests(&on_p1.block).is_empty());
        assert_eq!(
            body_digests(&on_p2.block),
            vec![*transaction.message_digest()]
        );

        // The second block extends P2 and commits to different state.
        let header = on_p2.block.header.clone();
        assert_eq!(header.context, child_context(&p2_block));
        assert_eq!(header.parent, p2_block.digest());
        assert_eq!(header.height, p2_block.header.height + 1);
        assert!(header.timestamp >= p2_block.header.timestamp);
        assert!(on_p1.block.header.timestamp < p2_block.header.timestamp);
        assert_ne!(header.state_root, on_p1.block.header.state_root);
        assert_ne!(
            header.transactions_root,
            on_p1.block.header.transactions_root
        );

        // It verifies and replays to its sync targets on P2's state.
        let accepted = app
            .verify_child(
                (context.child("verify_p2"), header.context.clone()),
                Arc::new(on_p2.block.clone()),
                std::future::ready(Some(Arc::new(p2_block.clone()))),
                fork(&p2_state),
            )
            .await
            .expect("execution must complete");
        assert!(accepted.is_some());
        let applied = StatefulApplication::process(
            &mut app,
            (context.child("apply_p2"), header.context.clone()),
            ancestry::from_iter([Digested::precomputed(
                on_p2.block.clone(),
                on_p2.block.digest(),
            )]),
            fork(&p2_state),
            Finality::Finalized,
        )
        .await
        .expect("execution must complete")
        .expect("the block must apply on P2's state");
        assert!(
            <TestDbs as DatabaseSet<deterministic::Context>>::matches_sync_targets(
                &applied,
                &<TestApp as StatefulApplication<deterministic::Context>>::sync_targets(
                    &on_p2.block
                ),
            )
        );

        // P1 already consumed the position, so the block fails on P1's state.
        let rejected = app
            .verify_child(
                (context.child("verify_p1"), header.context),
                Arc::new(on_p2.block),
                std::future::ready(Some(Arc::new(p1.block.clone()))),
                fork(&p1.merkleized),
            )
            .await
            .expect("execution must complete");
        assert!(rejected.is_none());

        // Applying P2 makes the batch forked from P1 stale before its first read.
        let discarded = fork(&p1.merkleized);
        let dbs = Box::pin(dbs.apply(p2_state)).await;
        let stale = StatefulApplication::prepare(
            &mut app,
            (context.child("stale"), child_context(&p1.block)),
            ancestry_of(&p1.block),
            discarded,
            input(),
        )
        .await;
        assert!(matches!(stale, Err(ExecutionError::Stale)));

        // Dropping the writer closes reads even on the winning fork.
        let closed = batches(&dbs).await;
        drop(dbs);
        let shutdown = StatefulApplication::prepare(
            &mut app,
            (context.child("closed"), child_context(&p2_block)),
            ancestry_of(&p2_block),
            closed,
            input(),
        )
        .await;
        assert!(matches!(shutdown, Err(ExecutionError::Closed)));
    });
}

/// The application declines to prepare without a parent. The stateful actor
/// declines an empty ancestry before calling `prepare`, so this checks the
/// application on its own.
#[test]
fn prepare_waits_without_a_parent() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            parent,
            leader,
            ..
        } = Box::pin(verify_harness(&context)).await;
        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), *parent.seal()),
        };

        // An empty ancestry offers no parent to build on, so prepare must wait.
        let prepared = StatefulApplication::prepare(
            &mut app,
            (context.child("prepare"), consensus_context),
            ancestry::from_iter(std::iter::empty::<Digested<TestBlock>>()),
            batches(&dbs).await,
            Input {
                upstream: (),
                provider: TestSource::new(Vec::new()),
            },
        )
        .await
        .expect("execution must complete");
        assert!(prepared.is_wait());
    });
}

fn finalized_range_root<Op: Encode>(
    range: &super::FinalizedRange<blake3::Digest, Op>,
    floor: u64,
) -> blake3::Digest {
    let hasher = commonware_storage::qmdb::hasher::<Blake3>();
    let mut memory =
        Mem::<mmr::Family, _>::from_components(Vec::new(), range.start, range.pinned_nodes.clone())
            .expect("captured frontier initializes the prefix");
    let mut batch = memory.new_batch();
    for operation in range.operations.iter() {
        batch = batch.add(&hasher, &operation.encode());
    }
    let batch = batch.merkleize(&memory, &hasher);
    memory.apply_batch(&batch).expect("apply captured suffix");
    assert_eq!(memory.leaves(), range.end);
    let inactive_peaks = mmr::Family::inactive_peaks(range.end, mmr::Location::new(floor));
    memory.root(&hasher, inactive_peaks).expect("captured root")
}

#[test]
fn finalized_capture_preserves_both_authenticated_ranges() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            mut dbs,
            mut parent,
            leader,
            sender,
            recipient,
            ..
        } = Box::pin(verify_harness(&context)).await;

        // The empty successor retains its parent's transaction range, so its
        // inactivity floor and append start produce different root commitments.
        for height in 1..=2 {
            context.sleep(Duration::from_millis(10)).await;
            let consensus_context = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(height)),
                leader: leader.public_key(),
                parent: (View::new(height - 1), *parent.seal()),
            };
            let transactions = if height == 1 {
                vec![transfer(&sender, &recipient, 1)]
            } else {
                Vec::new()
            };
            let mut input = StaticTransactionSource::new(vec![transactions]);
            let parent_state_end = parent.header.state_range.end();
            let parent_transaction_end = parent.header.transactions_range.end();
            let proposed = app
                .propose_child(
                    (context.child("propose"), consensus_context.clone()),
                    Arc::new(parent),
                    batches(&dbs).await,
                    &mut input,
                )
                .await
                .expect("execution must complete")
                .expect("proposal succeeds");
            let artifacts = StatefulApplication::capture(
                &mut app,
                (context.child("capture"), consensus_context),
                &proposed.block,
                &proposed.merkleized,
                dbs.readers(),
            )
            .await;
            let header = &proposed.block.header;

            assert_eq!(artifacts.state.start.as_u64(), parent_state_end);
            assert_eq!(artifacts.state.end.as_u64(), header.state_range.end());
            assert_eq!(artifacts.state.root, proposed.block.state_sync.ops_root);
            assert_eq!(artifacts.state_boundary.root, header.state_root);
            assert_eq!(
                artifacts.state_boundary.witness,
                proposed.block.state_sync.witness,
            );
            assert_eq!(
                finalized_range_root(
                    &artifacts.state,
                    proposed.merkleized.0.bounds().inactivity_floor.as_u64(),
                ),
                proposed.block.state_sync.ops_root,
            );
            assert!(proposed.block.verify_state_root());
            assert_eq!(
                artifacts.transactions.start.as_u64(),
                parent_transaction_end
            );
            assert_eq!(
                artifacts.transactions.end.as_u64(),
                header.transactions_range.end()
            );
            assert_eq!(artifacts.transactions.root, header.transactions_root);
            assert_eq!(
                finalized_range_root(&artifacts.transactions, header.transactions_range.start()),
                header.transactions_root,
            );
            assert_ne!(
                header.transactions_range.start(),
                artifacts.transactions.start.as_u64()
            );
            if height == 2 {
                assert_ne!(
                    finalized_range_root(
                        &artifacts.transactions,
                        artifacts.transactions.start.as_u64(),
                    ),
                    header.transactions_root,
                );
            }

            dbs = Box::pin(dbs.apply(proposed.merkleized)).await;
            parent = proposed.block;
        }
    });
}

#[test]
fn verify_accepts_proposed_child_and_rejects_stale_timestamp() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            leader,
            parent,
            ..
        } = Box::pin(verify_harness(&context)).await;

        // Stamp the parent ahead of the local clock, as a proposer whose clock
        // runs fast would. A child built before the local clock catches up
        // takes the parent's timestamp.
        let mut parent = parent.into_inner();
        parent.header.timestamp = 10_000;
        let parent = parent.seal(&mut Blake3::default());

        // Propose an empty child while the local clock is still behind the
        // parent.
        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), *parent.seal()),
        };
        let mut input = StaticTransactionSource::new(Vec::new());
        let proposed = app
            .propose_child(
                (context.child("propose"), consensus_context.clone()),
                Arc::new(parent.clone()),
                batches(&dbs).await,
                &mut input,
            )
            .await
            .expect("execution must complete")
            .expect("empty proposal must succeed");
        assert_eq!(proposed.block.header.timestamp, parent.header.timestamp);

        // Replaying the proposal reaches the roots its header commits to.
        let replayed = StatefulApplication::process(
            &mut app,
            (context.child("replay"), consensus_context.clone()),
            ancestry::from_iter([Digested::precomputed(
                proposed.block.clone(),
                proposed.block.digest(),
            )]),
            batches(&dbs).await,
            Finality::Finalized,
        )
        .await
        .expect("execution must complete")
        .expect("valid block replays");
        assert_eq!(replayed.0.root(), proposed.block.header.state_root);
        assert_eq!(replayed.1.root(), proposed.block.header.transactions_root);

        // The freshly proposed child verifies against the same parent.
        let accepted = app
            .verify_child(
                (context.child("verify"), consensus_context.clone()),
                Arc::new(proposed.block.clone()),
                std::future::ready(Some(Arc::new(parent.clone()))),
                batches(&dbs).await,
            )
            .await
            .expect("execution must complete");
        assert!(accepted.is_some());

        // The identical block with its timestamp rewound below the parent's is
        // rejected by the timestamp check alone.
        let Block {
            mut header,
            state_sync,
            body,
        } = proposed.block.into_inner();
        assert!(
            body.is_empty(),
            "stale block must mirror the empty proposal"
        );
        header.timestamp = parent.header.timestamp - 1;
        let stale = Block::<blake3::Digest, _, Blake3>::new(header, Vec::new(), state_sync)
            .seal(&mut Blake3::default());
        let rejected = app
            .verify_child(
                (context.child("verify_stale"), consensus_context),
                Arc::new(stale),
                std::future::ready(Some(Arc::new(parent))),
                batches(&dbs).await,
            )
            .await
            .expect("execution must complete");
        assert!(rejected.is_none());
    });
}

#[test]
fn parent_inactivity_floor_skips_the_parent_commit() {
    let leader = PrivateKey::from_seed(7);
    let payer = wallet(7);
    let recipient = wallet(8);
    let genesis_target = TransactionHistoryTarget {
        root: blake3::Digest::EMPTY,
        range: non_empty_range!(
            commonware_storage::mmr::Location::new(0),
            commonware_storage::mmr::Location::new(1)
        ),
    };
    let mut header = genesis_block::<blake3::Digest, _, Blake3>(
        &mut Blake3::default(),
        leader.public_key(),
        0,
        empty_state_target(),
        genesis_target,
    )
    .into_inner()
    .header;
    header.transactions_range = non_empty_range!(5, 10);

    let to = recipient.public_key();
    let parent = Block::<blake3::Digest, _, Blake3>::new(
        header,
        (0..3)
            .map(|position| {
                Transaction::new(
                    payer.public_key(),
                    to.clone(),
                    NonZeroU64::new(position + 1).expect("test value should be non-zero"),
                )
                .seal_and_sign(
                    &payer,
                    constantinople_primitives::TRANSACTION_NAMESPACE,
                    &mut Blake3::default(),
                )
                .unwrap()
            })
            .collect(),
        StateSyncProof::initial::<Blake3>(),
    )
    .seal(&mut Blake3::default());

    assert_eq!(
        parent_transactions_inactivity_floor(&parent),
        commonware_storage::mmr::Location::new(6)
    );
}

#[test]
fn initial_state_sync_proof_matches_native_empty_database() {
    deterministic::Runner::default().start(|context| async move {
        let cache = CacheRef::new(NZU16!(16), NZUsize!(4096));
        let dbs = TestDbs::init(
            context.child("empty_dbs"),
            (state_config(cache.clone()), transaction_config(cache)),
            None,
        )
        .await;
        let readers = dbs.readers();
        let state = readers.0.read().await.expect("open state");
        let proof = StateSyncProof::initial::<Blake3>();
        assert_eq!(proof.ops_root, state.ops_root());
        assert_eq!(proof.witness, state.ops_root_witness().clone());
        assert_eq!(proof.root::<Blake3>(), state.root());
        assert!(proof.verify::<Blake3>(&state.root()));
        assert_eq!(state.sync_boundary(), mmr::Location::new(0));
        assert_eq!(state.bounds().end, mmr::Location::new(1));

        let block = genesis_block::<blake3::Digest, _, Blake3>(
            &mut Blake3::default(),
            PrivateKey::from_seed(11).public_key(),
            0,
            StateSyncTarget {
                root: state.ops_root(),
                range: non_empty_range!(state.sync_boundary(), state.bounds().end),
            },
            TransactionHistoryTarget {
                root: blake3::Digest::EMPTY,
                range: non_empty_range!(mmr::Location::new(0), mmr::Location::new(1)),
            },
        );
        assert_eq!(block.header.state_root, state.root());
        assert_eq!(block.state_sync, proof);
    });
}

#[test]
fn genesis_block_uses_the_initialized_transaction_target() {
    let leader = PrivateKey::from_seed(11).public_key();
    let target = TransactionHistoryTarget {
        root: Blake3::hash(&[b"genesis"]),
        range: non_empty_range!(
            commonware_storage::mmr::Location::new(0),
            commonware_storage::mmr::Location::new(1)
        ),
    };

    let block = genesis_block::<blake3::Digest, _, Blake3>(
        &mut Blake3::default(),
        leader,
        0,
        empty_state_target(),
        target.clone(),
    );

    assert_eq!(block.header.transactions_root, target.root);
    assert_eq!(block.header.transactions_range, non_empty_range!(0, 1));
}

/// Digests of a sealed block's body transactions.
fn body_digests(block: &TestBlock) -> Vec<blake3::Digest> {
    block
        .body
        .iter()
        .map(|tx| {
            *tx.get()
                .expect("test bodies are materialized")
                .message_digest()
        })
        .collect()
}

/// Wraps a static source with a virtual-time delay so a test can control how
/// much of the build budget each mempool round trip consumes.
struct DelayedSource {
    context: deterministic::Context,
    delay: Duration,
    inner: TestSource,
}

// Required by `TransactionSource`'s `Reporter: Clone` supertrait; never
// invoked in these tests.
impl Clone for DelayedSource {
    fn clone(&self) -> Self {
        Self {
            context: self.context.child("clone"),
            delay: self.delay,
            inner: self.inner.clone(),
        }
    }
}

impl constantinople_mempool::TransactionSource<blake3::Digest, Identity, Blake3> for DelayedSource {
    async fn propose(
        &mut self,
        parent: &Header<blake3::Digest, blake3::Digest, Identity>,
        round: Round,
        filled: usize,
    ) -> Vec<constantinople_primitives::LazySignedTransaction<Blake3>> {
        self.context.sleep(self.delay).await;
        self.inner.propose(parent, round, filled).await
    }
}

impl commonware_consensus::Reporter for DelayedSource {
    type Activity = commonware_consensus::simplex::marshal::Update<TestBlock>;

    fn report(&mut self, activity: Self::Activity) -> commonware_actor::Feedback {
        self.inner.report(activity)
    }
}

#[test]
fn build_timeout_bounds_refill_rounds() {
    deterministic::Runner::default().start(|context| async move {
        let harness = Box::pin(verify_harness(&context)).await;
        let seed_keep = transfer(&harness.sender, &harness.recipient, 1);
        let seed_dup = seed_keep.clone();
        let refill_one = transfer(&harness.alt_sender, &harness.recipient, 3);
        let never_pulled = transfer(&harness.recipient, &harness.sender, 4);

        // Each mempool round trip burns 60ms of virtual time, so one refill
        // passes the 50ms build deadline.
        let slow = |batches| DelayedSource {
            context: context.child("slow_clock"),
            delay: Duration::from_millis(60),
            inner: StaticTransactionSource::new(batches),
        };
        let mut app: Application<
            deterministic::Context,
            Blake3,
            blake3::Digest,
            constantinople_primitives::epoch::VoteScheme,
            Identity,
            DelayedSource,
            Sequential,
        > = Application::new(
            context.child("deadline_app"),
            Sequential,
            harness.leader.public_key(),
            blake3::Digest::EMPTY,
            TEST_TX_NS,
            harness.state_target.clone(),
            harness.transaction_target.clone(),
        );

        context.sleep(Duration::from_millis(10)).await;

        // The seed pull happens before the build deadline starts; the first
        // refill (delayed 60ms) lands past the deadline, so a second refill
        // is never requested even though headroom and candidates remain.
        let mut input = slow(vec![
            vec![seed_keep.clone(), seed_dup],
            vec![refill_one.clone()],
            vec![never_pulled],
        ]);
        let ctx1 = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: harness.leader.public_key(),
            parent: (View::zero(), *harness.parent.seal()),
        };
        let proposed = app
            .propose_child(
                (context.child("propose_deadline"), ctx1),
                Arc::new(harness.parent.clone()),
                batches(&harness.dbs).await,
                &mut input,
            )
            .await
            .expect("execution must complete")
            .expect("proposal must succeed");

        assert_eq!(
            body_digests(&proposed.block),
            vec![*seed_keep.message_digest(), *refill_one.message_digest()],
            "the deadline must stop the loop after the first refill"
        );
    });
}

/// With the final refill skipped, a round that keeps every candidate ends the build without
/// another mempool request, while a round that drops a candidate still refills.
#[test]
fn skip_final_refill_ends_after_a_round_without_drops() {
    deterministic::Runner::default().start(|context| async move {
        let VerifyHarness {
            mut app,
            dbs,
            parent,
            leader,
            sender,
            alt_sender,
            recipient,
            ..
        } = Box::pin(verify_harness(&context)).await;
        context.sleep(Duration::from_millis(10)).await;
        let consensus_context = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: leader.public_key(),
            parent: (View::zero(), *parent.seal()),
        };
        let keep = transfer(&sender, &recipient, 1);
        let duplicate = keep.clone();
        let refill = transfer(&alt_sender, &recipient, 3);
        let unrequested = transfer(&recipient, &sender, 4);

        for skip in [true, false] {
            // The seed round drops the duplicate, so the build refills. The refill round keeps
            // its only candidate.
            app.skip_final_refill = skip;
            let mut input = StaticTransactionSource::new(vec![
                vec![keep.clone(), duplicate.clone()],
                vec![refill.clone()],
                vec![unrequested.clone()],
            ]);
            let mut leftover = input.clone();
            let proposed = app
                .propose_child(
                    (context.child("propose"), consensus_context.clone()),
                    Arc::new(parent.clone()),
                    batches(&dbs).await,
                    &mut input,
                )
                .await
                .expect("execution must complete")
                .expect("best-effort proposal must succeed");
            let body = body_digests(&proposed.block);
            assert_eq!(
                body[..2],
                [*keep.message_digest(), *refill.message_digest()],
                "skip_final_refill = {skip}"
            );
            if skip {
                assert_eq!(body.len(), 2);
            }

            // Only the skipping build leaves the third response unrequested.
            let remaining = constantinople_mempool::TransactionSource::propose(
                &mut leftover,
                &parent.header,
                consensus_context.round,
                0,
            )
            .await;
            let expected = if skip {
                vec![*unrequested.message_digest()]
            } else {
                Vec::new()
            };
            let remaining: Vec<_> = remaining
                .iter()
                .map(|tx| {
                    *tx.get()
                        .expect("remaining transaction must decode")
                        .message_digest()
                })
                .collect();
            assert_eq!(remaining, expected, "skip_final_refill = {skip}");
        }
    });
}
