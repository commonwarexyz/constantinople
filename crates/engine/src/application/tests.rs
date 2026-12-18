use super::EngineApplication;
use crate::block::{EngineBlock, EngineCommitment};
use commonware_consensus::{
    Block as _, CertifiableBlock as _, Handoff, Heightable as _,
    simplex::{marshal::ancestry, types::Context},
    types::{Epoch, Height, Round, View},
};
use commonware_cryptography::{Digest as _, Digested, Digestible as _, Signer as _, blake3};
use commonware_glue::stateful::{
    Application as StatefulApplication, Input,
    db::{DatabaseSet as _, Merkleized as _, Unmerkleized as _},
};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic};
use commonware_storage::{
    journal::{
        authenticated::{Config as MerkleConfig, ResidentHeight},
        contiguous::{
            fixed::Config as FixedJournalConfig, variable::Config as VariableJournalConfig,
        },
    },
    qmdb::{current::unordered::fixed::Config as FixedConfig, keyless::fixed as keyless_fixed},
    translator::EightCap,
};
use commonware_utils::{NZU16, NZU64, NZUsize, non_empty_range};
use constantinople_application::consensus::{
    Application, Databases, FinalizedHookFn, FinalizedTransactionsHookFn, StateSyncTarget,
    TransactionHistoryTarget,
};
use constantinople_mempool::mocks::StaticTransactionSource;
use constantinople_primitives::{
    Account, AccountKey, Block, Header, Nonce, Sealable, StateSyncProof,
    epoch::{Identity, PrivateKey},
};
use std::sync::{Arc, Mutex};

type TestCommitment = EngineCommitment<blake3::Blake3, Identity>;
type TestBlock = EngineBlock<blake3::Blake3, Identity>;
type TestHook = FinalizedHookFn<TestCommitment, blake3::Blake3, Identity>;
type TestTransactionsHook = FinalizedTransactionsHookFn<TestCommitment, blake3::Blake3, Identity>;
type TestApp = EngineApplication<
    deterministic::Context,
    blake3::Blake3,
    Identity,
    constantinople_primitives::epoch::VoteTree,
    StaticTransactionSource<TestCommitment, Identity, blake3::Blake3>,
    Sequential,
>;
type TestDbs = Databases<deterministic::Context, blake3::Blake3, EightCap, Sequential>;
type TestBatches =
    <TestDbs as commonware_glue::stateful::db::DatabaseSet<deterministic::Context>>::Merkleized;

async fn commit(dbs: TestDbs, batches: TestBatches) -> TestDbs {
    let dbs = dbs.apply(batches).await;
    let (dbs, _, barrier) = dbs.finalize().await;
    assert!(barrier.durable().await);
    dbs
}

async fn fixture(context: &deterministic::Context) -> (TestApp, TestDbs, TestBatches, TestBlock) {
    let cache = CacheRef::new(NZU16!(16), NZUsize!(4096));
    let state_config = FixedConfig {
        merkle: MerkleConfig {
            partition: "hook-state-merkle-metadata".into(),
            resident_height: ResidentHeight::default(),
            replay_buffer: NZUsize!(4096),
            strategy: Sequential,
        },
        log: FixedJournalConfig {
            partition: "hook-state-log".into(),
            items_per_blob: NZU64!(1024),
            page_cache: cache.clone(),
            write_buffer: NZUsize!(4096),
            replay_buffer: NZUsize!(4096),
        },
        grafted_metadata_partition: "hook-state-grafted-metadata".into(),
        translator: EightCap,
        init_cache: Some(NZUsize!(1024)),
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(1),
    };
    let transaction_config = keyless_fixed::CompactConfig {
        strategy: Sequential,
        witness: VariableJournalConfig {
            partition: "hook-transactions-witness".into(),
            items_per_section: NZU64!(1024),
            compression: None,
            codec_config: (),
            page_cache: cache,
            write_buffer: NZUsize!(4096),
            replay_buffer: NZUsize!(4096),
        },
    };
    let dbs = TestDbs::init(
        context.child("dbs"),
        (state_config, transaction_config),
        None,
    )
    .await;

    let (state, transactions) = TestDbs::new_batches(&dbs.readers())
        .await
        .expect("open databases");
    let state = state
        .write(
            AccountKey::from([1; 32]),
            Some(Account {
                signing: Default::default(),
                balance: 1,
                nonce: Nonce::default(),
                tx_count: 0,
            }),
        )
        .merkleize()
        .await
        .expect("merkleize state");
    let transactions = transactions.merkleize().await.expect("merkleize history");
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
    let block = Block::new(
        Header {
            context: Context {
                round: Round::zero(),
                leader: PrivateKey::from_seed(1).public_key(),
                parent: (View::zero(), TestCommitment::default()),
            },
            parent: blake3::Digest::EMPTY,
            height: 0,
            timestamp: 0,
            state_root: state.root(),
            state_range: non_empty_range!(
                state.sync_boundary().as_u64(),
                state.bounds().tip.size.as_u64()
            ),
            transactions_root: transactions.root(),
            next_epoch: None,
            transactions_range: non_empty_range!(0, transactions.bounds().tip.size.as_u64()),
        },
        Vec::new(),
        StateSyncProof {
            ops_root: state.ops_root(),
            witness: state.ops_root_witness().clone(),
        },
    )
    .seal(&mut blake3::Blake3::default())
    .into();
    let inner = Application::new(
        context.child("app"),
        Sequential,
        PrivateKey::from_seed(1).public_key(),
        TestCommitment::default(),
        b"engine-finalized-hook-test",
        state_target,
        transaction_target,
    );
    let app = TestApp::new(inner, None, None);
    (app, dbs, (state, transactions), block)
}

#[test]
fn finalized_hook_shares_the_engine_block_allocation() {
    deterministic::Runner::default().start(|context| async move {
        let (mut app, dbs, batches, block) = fixture(&context).await;
        let expected = block.inner_shared();
        let observed = Arc::new(Mutex::new(None));
        let hook_observed = observed.clone();
        let hook_expected = expected.clone();
        let hook: TestHook = Arc::new(move |shared, artifacts| {
            let observed = hook_observed.clone();
            let expected = hook_expected.clone();
            Box::pin(async move {
                assert!(Arc::ptr_eq(&shared, &expected));
                assert_eq!(artifacts.state.root, shared.state_sync.ops_root);
                assert_eq!(artifacts.state_boundary.root, shared.header.state_root);
                assert_eq!(artifacts.state_boundary.witness, shared.state_sync.witness);
                assert!(shared.verify_state_root());
                assert_eq!(artifacts.transactions.root, shared.header.transactions_root);
                assert!(!artifacts.state.operations.is_empty());

                // Retaining the wrapper after the callback also checks owned delivery.
                let wrapped = TestBlock::from(shared);
                assert!(Arc::ptr_eq(&wrapped.inner_shared(), &expected));
                *observed.lock().expect("observation lock") = Some(wrapped);
            })
        });
        app = TestApp::new(app.inner, Some(hook), None);
        let captured = app
            .capture(
                (context.child("capture"), block.context()),
                &block,
                &batches,
                dbs.readers(),
            )
            .await;
        assert!(captured.artifacts.is_some());
        assert!(captured.transactions.is_none());
        let dbs = Box::pin(commit(dbs, batches)).await;

        // The hook must survive application cloning and finish before finalized returns.
        app.clone()
            .finalized(
                (context.child("finalized"), block.context()),
                &block,
                captured,
                dbs.readers(),
            )
            .await;
        let retained = observed
            .lock()
            .expect("observation lock")
            .take()
            .expect("hook awaited");
        assert!(Arc::ptr_eq(&retained.inner_shared(), &expected));
    });
}

#[test]
fn transactions_hook_observes_only_the_transaction_range() {
    deterministic::Runner::default().start(|context| async move {
        let (app, dbs, batches, block) = fixture(&context).await;
        let observed = Arc::new(Mutex::new(None));
        let hook_observed = observed.clone();
        let hook: TestTransactionsHook = Arc::new(move |shared, transactions| {
            *hook_observed.lock().expect("observation lock") = Some((shared, transactions));
        });
        let mut app = TestApp::new(app.inner, None, Some(hook));

        // Without the full hook, no state artifacts are captured.
        let captured = app
            .capture(
                (context.child("capture"), block.context()),
                &block,
                &batches,
                dbs.readers(),
            )
            .await;
        assert!(captured.artifacts.is_none());
        assert!(captured.transactions.is_some());
        let dbs = Box::pin(commit(dbs, batches)).await;
        app.clone()
            .finalized(
                (context.child("finalized"), block.context()),
                &block,
                captured,
                dbs.readers(),
            )
            .await;

        // The hook receives the shared block and the exact range its header commits to.
        let (shared, transactions) = observed
            .lock()
            .expect("observation lock")
            .take()
            .expect("hook ran");
        assert!(Arc::ptr_eq(&shared, &block.inner_shared()));
        assert_eq!(transactions.root, shared.header.transactions_root);
        assert_eq!(
            transactions.end.as_u64(),
            shared.header.transactions_range.end()
        );
        assert_eq!(
            transactions.start.as_u64() + transactions.operations.len() as u64,
            transactions.end.as_u64()
        );
    });
}

#[test]
fn capture_is_disabled_without_a_hook() {
    deterministic::Runner::default().start(|context| async move {
        let (mut app, dbs, batches, block) = fixture(&context).await;
        let captured = app
            .capture(
                (context.child("capture"), block.context()),
                &block,
                &batches,
                dbs.readers(),
            )
            .await;
        assert!(captured.artifacts.is_none());
        assert!(captured.transactions.is_none());
        let dbs = Box::pin(commit(dbs, batches)).await;
        app.finalized(
            (context.child("finalized"), block.context()),
            &block,
            captured,
            dbs.readers(),
        )
        .await;
    });
}

#[test]
fn prepare_forwards_the_inner_stage() {
    deterministic::Runner::default().start(|context| async move {
        // Build the fixture and a round-one context whose parent is the genesis
        // view.
        let (mut app, dbs, _, genesis) = fixture(&context).await;
        let consensus_context = Context {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: genesis.context().leader,
            parent: (View::zero(), TestCommitment::default()),
        };

        // The trait's default declines, so a staged block shows that the
        // wrapper forwarded the inner application's decision with its
        // converted block.
        let prepared = app
            .prepare(
                (context.child("prepare"), consensus_context),
                ancestry::from_iter([Digested::precomputed(genesis.clone(), genesis.digest())]),
                TestDbs::new_batches(&dbs.readers())
                    .await
                    .expect("open databases"),
                Input {
                    upstream: (),
                    provider: StaticTransactionSource::new(Vec::new()),
                },
            )
            .await
            .expect("execution must complete");
        let Handoff::Stage(prepared) = prepared else {
            panic!("the wrapper must forward the inner application's staged block");
        };

        // The staged block extends genesis at height one.
        assert_eq!(prepared.block.parent(), genesis.digest());
        assert_eq!(prepared.block.height(), Height::new(1));
    });
}
