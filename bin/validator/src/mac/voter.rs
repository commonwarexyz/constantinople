use super::Request;
use commonware_codec::Encode as _;
use commonware_cryptography::blake3::Digest;
use commonware_formatting::hex;
use commonware_parallel::Strategy;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_storage::{Context, journal::contiguous::fixed::Config};
use commonware_utils::{NZU16, NZU64, NZUsize, Participant};
use constantinople_auth::{
    PrivateKey, PublicKey, Report, SharedKeys, Verdicts,
    approval::{Committee, Id, MAX_BATCH, subject},
    local::{COLUMN_BITS, Node, VALIDATORS, store::Scores},
    tag_bits,
};
use constantinople_primitives::TRANSACTION_NAMESPACE;
use std::{num::NonZeroUsize, sync::Arc};

/// The only writer to this validator's approval journals.
pub(super) struct Voter<E: Context> {
    committee: Arc<Committee>,
    keys: SharedKeys,
    short_bits: u32,
    verdicts: Option<Verdicts<E, Digest>>,
    local: Option<Local<E>>,
}

struct Local<E: Context> {
    node: Arc<Node>,
    scores: Scores<E, Digest>,
}

struct Batch {
    request: Request,
    local: bool,
    senders: Vec<PublicKey>,
    subject: Id,
}

impl Batch {
    fn validate(
        request: Request,
        committee: &Committee,
        short_bits: u32,
        limit: usize,
    ) -> Option<Self> {
        let proposer = request.proposer;
        let count = request.transactions.len();
        if usize::from(proposer) >= VALIDATORS
            || !(1..=limit).contains(&count)
            || request.fields.len() != count
        {
            return None;
        }

        let local = request.transactions[0].is_local_mac();
        let bits = if local { COLUMN_BITS } else { short_bits };
        if !committee.supports(local) || request.fields.bits() != bits {
            return None;
        }

        let mut senders = Vec::with_capacity(count);
        let mut digests = Vec::with_capacity(count);
        for transaction in request.transactions.iter() {
            if !transaction.is_mac() {
                return None;
            }
            let sender = transaction.value().sender()?;
            let user = if local {
                let (user, designated) = sender.as_local_mac()?;
                if designated != proposer {
                    return None;
                }
                user
            } else {
                sender.as_x25519()?
            };
            senders.push(user);
            // The transaction decoder seals the canonical body. The wire does
            // not carry a separately supplied digest.
            digests.push(transaction.message_digest().0);
        }
        let subject = subject(committee.network(), proposer, local, &digests);
        Some(Self {
            request,
            local,
            senders,
            subject,
        })
    }
}

impl<E: Context> Voter<E> {
    pub(super) async fn open(
        context: E,
        me: Participant,
        secret: PrivateKey,
        local: Option<Arc<Node>>,
        committee: Arc<Committee>,
        prefix: &str,
        key_cache_size: NonZeroUsize,
    ) -> Self {
        assert!(usize::from(me) < VALIDATORS, "invalid MAC voter ordinal");
        assert_eq!(committee.supports(true), local.is_some());
        let network = committee.network();
        let config = |role| Config {
            partition: format!("{prefix}_mac_voter_{role}_{}_{me}", hex(network.as_bytes())),
            items_per_blob: NZU64!(1_048_576),
            page_cache: CacheRef::new(NZU16!(8192), NZUsize!(512)),
            write_buffer: NZUsize!(1024 * 1024),
            replay_buffer: NZUsize!(8 * 1024 * 1024),
        };
        let verdicts = if committee.supports(false) {
            Some(
                Verdicts::init(context.child("short_verdicts"), config("short_verdicts"))
                    .await
                    .expect("MAC verdict store must open"),
            )
        } else {
            None
        };
        let local = if let Some(node) = local {
            assert_eq!(node.me(), me);
            assert_eq!(node.network(), network);
            let scores = Scores::init(context.child("local_scores"), config("local_scores"))
                .await
                .expect("local MAC score store must open");
            Some(Local { node, scores })
        } else {
            None
        };
        Self {
            committee,
            keys: SharedKeys::new(secret, key_cache_size),
            short_bits: tag_bits(VALIDATORS as u32),
            verdicts,
            local,
        }
    }

    pub(super) fn score_count(&self) -> u64 {
        self.local.as_ref().map_or(0, |local| local.scores.size())
    }

    /// Validate all envelopes before checking tags. Keep their original order
    /// when resolving duplicate local digests and when assembling replies.
    pub(super) async fn reports(
        &mut self,
        requests: Vec<Request>,
        strategy: &impl Strategy,
    ) -> Vec<Option<(Id, Report)>> {
        self.resolve(requests, strategy, MAX_BATCH).await
    }

    /// Block columns are constructed from a local RS reconstruction, never a
    /// peer-supplied transaction list. They span a whole mode in the block.
    pub(super) async fn block_reports(
        &mut self,
        requests: Vec<Request>,
        strategy: &impl Strategy,
    ) -> Vec<Option<(Id, Report)>> {
        self.resolve(requests, strategy, constantinople_auth::MAX_ENTRIES)
            .await
    }

    async fn resolve(
        &mut self,
        requests: Vec<Request>,
        strategy: &impl Strategy,
        limit: usize,
    ) -> Vec<Option<(Id, Report)>> {
        let batches: Vec<_> = requests
            .into_iter()
            .map(|request| Batch::validate(request, &self.committee, self.short_bits, limit))
            .collect();

        let local_scores = if let Some(Local { node, scores }) = &mut self.local {
            let entries: Vec<_> = batches
                .iter()
                .flatten()
                .filter(|batch| batch.local)
                .flat_map(|batch| {
                    let request = &batch.request;
                    request
                        .transactions
                        .iter()
                        .zip(batch.senders.iter().copied())
                        .enumerate()
                        .map(move |(position, (transaction, user))| {
                            (
                                *transaction.message_digest(),
                                (request, position, transaction, user),
                            )
                        })
                })
                .collect();
            if !entries.is_empty() {
                // Encode the message and evaluate the field only for a fresh
                // digest. Scores::resolve makes all first scores durable at once.
                scores
                    .resolve(
                        strategy,
                        entries,
                        |(request, position, transaction, user)| {
                            let field =
                                request.fields.get(position).expect("validated field count");
                            node.score(request.proposer, user, &transaction.encode(), &field)
                        },
                    )
                    .await
                    .expect("local MAC score store must persist first scores")
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        let mut remaining = local_scores.as_slice();
        let mut reports = Vec::with_capacity(batches.len());
        for batch in batches {
            let Some(batch) = batch else {
                reports.push(None);
                continue;
            };
            let report = if batch.local {
                let (scores, rest) = remaining.split_at(batch.senders.len());
                remaining = rest;
                Report::scored(scores)
            } else {
                self.short_report(&batch, strategy).await
            };
            reports.push(Some((batch.subject, report)));
        }
        reports
    }

    async fn short_report(&mut self, batch: &Batch, strategy: &impl Strategy) -> Report {
        let request = &batch.request;
        let proposer = request.proposer;
        let keys = self
            .keys
            .resolve(TRANSACTION_NAMESPACE, &batch.senders, strategy);
        let work = keys
            .into_iter()
            .zip(request.transactions.iter())
            .enumerate();
        let entries = strategy.map_collect_vec(work, |(position, (key, transaction))| {
            let digest = *transaction.message_digest();
            let matches = key.is_some_and(|key| {
                let field = request.fields.get(position).expect("validated field count");
                field == key.tag.tag(proposer, digest.as_ref(), self.short_bits)
            });
            (digest, matches)
        });
        let verdicts = self
            .verdicts
            .as_mut()
            .expect("short MACs are enabled")
            .check(proposer, entries)
            .await
            .expect("MAC verdict store must record rejections");
        Report::new(&verdicts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_actor::{Feedback, Unreliable};
    use commonware_codec::{Copying, Decode, DecodeExt as _, EncodeSize as _, RangeCfg};
    use commonware_cryptography::Signer as _;
    use commonware_cryptography_blake3::Blake3;
    use commonware_p2p::{CheckedSender, LimitedSender, Recipients};
    use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
    use commonware_runtime::{
        IoBuf, IoBufs, Runner as _, Supervisor as _, deterministic,
        mocks::{DelayedSyncContext, PendingSyncs},
    };
    use commonware_utils::test_rng;
    use constantinople_auth::{
        SharedKey, Tag, Tags,
        approval::Secret,
        local::{CAP, Network, NodeKeys, Request as EnrollmentRequest, Wallet},
    };
    use constantinople_primitives::{
        AccountKey, Sealable as _, SignedTransaction, Transaction, TransactionPublicKey,
        epoch::Identity,
    };
    use futures::FutureExt as _;
    use std::{num::NonZeroU64, pin::pin, sync::OnceLock};

    const PROPOSER: Participant = Participant::new(7);
    const VOTER: Participant = Participant::new(13);

    // Record the actual network sends, with no automatic delivery or acknowledgements.
    type Packet = (Vec<Identity>, IoBuf);

    #[derive(Clone, Default)]
    struct Capture(Arc<commonware_utils::sync::Mutex<Vec<Packet>>>);

    impl LimitedSender for Capture {
        type Name = Identity;
        type Checked<'a> = Dispatch;
        fn check(&mut self, to: Recipients<Identity>) -> Result<Dispatch, std::time::SystemTime> {
            let names = match to {
                Recipients::One(peer) => vec![peer],
                Recipients::Some(peers) => peers,
                _ => panic!("unexpected broadcast"),
            };
            Ok(Dispatch(self.clone(), names))
        }
    }

    struct Dispatch(Capture, Vec<Identity>);

    impl CheckedSender for Dispatch {
        type Name = Identity;
        fn recipients(&self) -> Vec<Identity> {
            self.1.clone()
        }
        fn send(self, bytes: impl Into<IoBufs> + Send, _: bool) -> Unreliable<Feedback> {
            self.0.0.lock().push((self.1, bytes.into().coalesce()));
            Unreliable::new(Feedback::Ok)
        }
    }

    struct Fixture {
        committee: Arc<Committee>,
        channels: Vec<PrivateKey>,
        nodes: Vec<Arc<Node>>,
        user: PublicKey,
        keys: Vec<SharedKey>,
        wallet: Wallet,
    }

    fn fixture() -> &'static Fixture {
        static FIXTURE: OnceLock<Fixture> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let mut rng = test_rng();
            let user = PrivateKey::random(&mut rng);
            let channels: Vec<_> = (0..VALIDATORS)
                .map(|_| PrivateKey::random(&mut rng))
                .collect();
            let roster: Vec<_> = channels
                .iter()
                .enumerate()
                .map(|(ordinal, channel)| ([ordinal as u8; 32], channel.public_key()))
                .collect();
            let network = Network::new(&roster).unwrap();
            let keys: Vec<_> = roster
                .iter()
                .map(|(_, channel)| user.with_validator(TRANSACTION_NAMESPACE, channel).unwrap())
                .collect();
            let nodes: Vec<_> = NodeKeys::generate(&mut rng)
                .into_iter()
                .enumerate()
                .map(|(ordinal, keys)| {
                    Arc::new(Node::new(network, Participant::from_usize(ordinal), keys))
                })
                .collect();
            let credentials = nodes
                .iter()
                .zip(&channels)
                .zip(&keys)
                .map(|((node, channel), key)| {
                    let user = user.public_key();
                    let issuer = node.me();
                    let request = EnrollmentRequest::new(network, issuer, PROPOSER, user, key);
                    let issuer_key = channel.with_user(TRANSACTION_NAMESPACE, &user).unwrap();
                    let reply = node.issue(&request, &issuer_key).unwrap();
                    request.open(network, issuer, key, &reply).unwrap()
                })
                .collect();
            let approvals = (0..VALIDATORS)
                .map(|ordinal| {
                    Secret::decode(Copying(&[ordinal as u8; 32]))
                        .unwrap()
                        .public_key()
                })
                .collect();
            let committee = Arc::new(Committee::new(network, approvals, true, true).unwrap());
            Fixture {
                committee,
                channels,
                nodes,
                user: user.public_key(),
                keys,
                wallet: Wallet::new(network, PROPOSER, user.public_key(), credentials),
            }
        })
    }

    impl Fixture {
        async fn open<E: Context>(&self, context: E, me: Participant) -> Voter<E> {
            let ordinal = usize::from(me);
            Voter::open(
                context.child("issuer").with_attribute("ordinal", me),
                me,
                self.channels[ordinal].clone(),
                Some(self.nodes[ordinal].clone()),
                self.committee.clone(),
                "test",
                NZUsize!(2),
            )
            .await
        }

        fn transaction(&self, local: bool, nonce: u64) -> SignedTransaction<Blake3> {
            let sender = if local {
                TransactionPublicKey::local_mac(self.user, PROPOSER)
            } else {
                TransactionPublicKey::x25519(self.user)
            };
            payment(sender, nonce)
        }

        fn local_fields(&self, transaction: &SignedTransaction<Blake3>) -> Tags {
            self.wallet
                .submit(
                    &self.keys[usize::from(PROPOSER)],
                    (),
                    &transaction.encode(),
                    transaction.message_digest().as_ref(),
                )
                .authenticator
                .column_fields()
        }

        fn short_tag(
            &self,
            transaction: &SignedTransaction<Blake3>,
            voter: Participant,
            proposer: Participant,
        ) -> Tag {
            self.keys[usize::from(voter)].tag.tag(
                proposer,
                transaction.message_digest().as_ref(),
                short_bits(),
            )
        }
    }

    fn short_bits() -> u32 {
        tag_bits(VALIDATORS as u32)
    }

    fn payment(sender: TransactionPublicKey, nonce: u64) -> SignedTransaction<Blake3> {
        SignedTransaction::new_mac(
            Transaction::mac(sender, AccountKey::from([9; 32]), NonZeroU64::MIN, nonce)
                .seal(&mut Blake3::default()),
        )
    }

    fn fields(bits: u32, tags: impl IntoIterator<Item = Tag>) -> Tags {
        let mut fields = Tags::new(bits);
        fields.extend(tags);
        fields
    }

    fn changed(original: &Tags) -> Tags {
        let mut bytes = original.encode().to_vec();
        bytes[original.len().encode_size()] ^= 1;
        Tags::decode_cfg(bytes, &(original.bits(), RangeCfg::new(..=MAX_BATCH))).unwrap()
    }

    fn request(
        proposer: Participant,
        transactions: Vec<SignedTransaction<Blake3>>,
        fields: Tags,
    ) -> Request {
        Request {
            proposer,
            transactions: Arc::new(transactions),
            fields,
        }
    }

    #[test]
    fn reports_cover_the_columns_of_all_fifty_real_issuers() {
        let f = fixture();
        let local = f.transaction(true, 1);
        let original = f.transaction(false, 1);
        let low_order = payment(TransactionPublicKey::x25519([0; 32].into()), 1);
        use crate::mac::{Broadcast, COLUMN};
        use commonware_codec::ReadExt as _;
        let columns = f.local_fields(&local);
        let short = fields(
            short_bits(),
            (0..VALIDATORS).map(|i| f.short_tag(&original, Participant::from_usize(i), PROPOSER)),
        );
        let original = Broadcast::prepare(
            vec![(original, short.clone()), (low_order, short)],
            PROPOSER,
            &f.committee,
            &Sequential,
        )
        .unwrap();
        let local = Broadcast::prepare(vec![(local, columns)], PROPOSER, &f.committee, &Sequential)
            .unwrap();
        deterministic::Runner::default().start(|ctx| async move {
            for ordinal in 0..VALIDATORS {
                let me = Participant::from_usize(ordinal);
                let mut voter = f.open(ctx.child("voter"), me).await;
                let requests = [&original, &local]
                    .into_iter()
                    .map(|batch| {
                        let mut wire = batch.message(ordinal).coalesce();
                        assert_eq!(u8::read(&mut wire).unwrap(), COLUMN);
                        assert!(Request::decode(PROPOSER, wire.slice(..wire.len() - 1)).is_none());
                        let decoded = Request::decode(PROPOSER, wire).unwrap();
                        assert_eq!(*decoded.transactions, batch.transactions);
                        decoded
                    })
                    .collect();
                let expected = [
                    Some((original.id, Report::new(&[true, false]))),
                    Some((local.id, Report::scored(&[CAP]))),
                ];
                assert_eq!(voter.reports(requests, &Sequential).await, expected);
            }
        });
    }

    #[test]
    fn collector_replaces_a_misbound_vote_and_charges_the_exact_certificate() {
        use crate::mac::{Broadcast, Columns, Inbox, Pending, Proposer, QUORUM, RETRY, dispersal};
        use commonware_runtime::{
            telemetry::metrics::{MetricsExt as _, histogram::Buckets},
            tokio as runtime,
        };
        use commonware_utils::ordered::{Quorum as _, Set};
        use constantinople_auth::approval::Vote;
        use constantinople_primitives::{LazySignedTransaction, approval};
        use futures::poll;

        let f = fixture();
        let tx = f.transaction(true, 1);
        let upload = vec![(tx.clone(), f.local_fields(&tx))];
        let id = subject(
            f.committee.network(),
            PROPOSER,
            true,
            &[tx.message_digest().0],
        );
        // One peer replies with a real signature for a different batch.
        // The other eight absent peers need never respond.
        let mut votes = (0..=QUORUM)
            .map(|i| {
                let key = Secret::decode(Copying(&[i as u8; 32])).unwrap();
                let signed = if i == QUORUM - 1 { &[0; 32] } else { &id };
                Vote::sign(
                    &key,
                    Participant::from_usize(i),
                    signed,
                    Report::scored(&[CAP]),
                )
            })
            .collect::<Vec<_>>();
        let replacement = votes.pop().unwrap();
        let identities = (0..VALIDATORS)
            .map(|i| Identity::decode(Copying(&[i as u8; 32])).unwrap())
            .collect::<Vec<_>>();
        let direct =
            Broadcast::prepare(upload.clone(), PROPOSER, &f.committee, &Sequential).unwrap();
        let sender = Capture::default();
        runtime::Runner::default().start(|ctx| async move {
            let exact = tx.encode_size() + approval::MIN_RESERVATION;
            let mut proposer = Proposer {
                me: PROPOSER,
                peers: Set::from_iter_dedup(identities),
                sender,
                committee: f.committee.clone(),
                pending: Pending::default(),
                inbox: Arc::new(Inbox {
                    columns: commonware_utils::sync::Mutex::new(Columns::new(4)),
                    available: Default::default(),
                    depth: ctx.gauge("depth", "Queue size"),
                    dropped: ctx.counter("dropped", "Queue drops"),
                }),
                strategy: Sequential,
                limit: tokio::sync::Semaphore::new(1),
                transaction_budget: exact,
                quorum_duration: ctx.histogram("duration", "Approval time", Buckets::NETWORK),
                resends: ctx.counter("resends", "Retries"),
                timeouts: ctx.counter("timeouts", "Timeouts"),
                transport: crate::mac::dispersal::Metrics::new(&ctx),
            };
            for budget in [exact - 1, exact] {
                proposer.transaction_budget = budget;
                let mut collect = pin!(proposer.authorize(upload.clone()));
                assert!(poll!(&mut collect).is_pending());
                let initial = std::mem::take(&mut *proposer.sender.0.lock());
                assert_eq!(initial.len(), VALIDATORS);
                assert_eq!(initial[0].0.len(), 7);
                assert_eq!(initial[0].1.as_ref()[0], dispersal::BODY);
                assert_eq!(initial[0].1.as_ref()[1], PROPOSER.get() as u8);
                assert_eq!(&initial[0].1.as_ref()[2..], &direct.common.as_ref()[1..]);
                for (to, msg) in &initial[1..] {
                    let [peer] = to.as_slice() else {
                        panic!("column was shared")
                    };
                    let ordinal = proposer.peers.index(peer).unwrap();
                    assert_ne!(ordinal, PROPOSER);
                    assert_eq!(msg.as_ref()[0], dispersal::FIELD);
                    assert_eq!(
                        &msg.as_ref()[33..],
                        direct.columns[usize::from(ordinal)].as_ref()
                    );
                }
                for vote in votes.iter().rev() {
                    proposer.pending.deliver(vote.signer, &id, vote.clone());
                }
                assert!(poll!(&mut collect).is_pending(), "only 40 votes verify");
                if budget == exact {
                    // Withhold the last needed report. A missing intermediary
                    // must not be needed to reconstruct the retry.
                    tokio::time::sleep(RETRY).await;
                    assert!(poll!(&mut collect).is_pending());
                    let retries = std::mem::take(&mut *proposer.sender.0.lock());
                    assert_eq!(retries.len(), VALIDATORS - QUORUM);
                    for (to, wire) in retries {
                        let [peer] = to.as_slice() else {
                            panic!("retry was shared")
                        };
                        let i = usize::from(proposer.peers.index(peer).unwrap());
                        assert!(i >= QUORUM);
                        assert_eq!(wire.as_ref(), direct.message(i).coalesce().as_ref());
                    }
                }
                proposer
                    .pending
                    .deliver(replacement.signer, &id, replacement.clone());
                let result = collect.await;
                if budget < exact {
                    assert_eq!(
                        result.unwrap_err(),
                        axum::http::StatusCode::PAYLOAD_TOO_LARGE
                    );
                } else {
                    let mut body = result
                        .unwrap()
                        .into_iter()
                        .map(LazySignedTransaction::new)
                        .collect::<Vec<_>>();
                    assert!(approval::attach(&mut body));
                    assert!(approval::verify(
                        TRANSACTION_NAMESPACE,
                        &body,
                        &f.committee,
                        PROPOSER,
                        &Sequential
                    ));
                }
            }
        });
    }

    #[test]
    fn local_group_syncs_first_scores_once_and_recovers_them() {
        let f = fixture();
        let build = || {
            let a = f.transaction(true, 1);
            let b = f.transaction(true, 2);
            let a_tag = f.local_fields(&a).get(usize::from(VOTER)).unwrap();
            let b_tag = f.local_fields(&b).get(usize::from(VOTER)).unwrap();
            (a, b, a_tag, b_tag)
        };
        let ((), checkpoint) =
            deterministic::Runner::default().start_and_recover(|ctx| async move {
                let pending = PendingSyncs::default();
                pending.unblock();
                let context = DelayedSyncContext {
                    inner: ctx,
                    pending: pending.clone(),
                };
                let mut voter = f.open(context, VOTER).await;
                let (a, b, a_tag, b_tag) = build();
                let bad_a = changed(&fields(COLUMN_BITS, [a_tag]));
                let bad_b = changed(&fields(COLUMN_BITS, [b_tag]));
                let original = f.transaction(false, 3);
                let original_tag = f.short_tag(&original, VOTER, PROPOSER);
                let changed_a = bad_a.get(0).unwrap();
                let requests = vec![
                    request(VOTER, vec![a.clone()], bad_a),
                    request(
                        PROPOSER,
                        vec![a.clone(), original.clone()],
                        fields(COLUMN_BITS, [changed_a, changed_a]),
                    ),
                    request(PROPOSER, vec![b.clone()], bad_b),
                    request(
                        PROPOSER,
                        vec![original],
                        fields(short_bits(), [original_tag]),
                    ),
                    request(
                        PROPOSER,
                        vec![a.clone(), b, a],
                        fields(COLUMN_BITS, [a_tag, b_tag, changed_a]),
                    ),
                ];

                let workers = Rayon::new(ThreadPoolBuilder::new(NZUsize!(3))).unwrap();
                pending.arm();
                let mut group = pin!(voter.reports(requests, &workers));
                assert!(group.as_mut().now_or_never().is_none());
                assert_eq!(pending.calls(), 1);
                pending.unblock();
                let reports = group.await;
                // The journal sync flushes the data then persists its watermark.
                assert_eq!(pending.calls(), 2);
                assert!(reports[0].is_none());
                assert!(reports[1].is_none());
                assert_eq!(reports[2].as_ref().unwrap().1, Report::scored(&[CAP - 1]));
                assert_eq!(reports[3].as_ref().unwrap().1, Report::new(&[true]));
                assert_eq!(
                    reports[4].as_ref().unwrap().1,
                    Report::scored(&[CAP, CAP - 1, CAP])
                );
            });
        deterministic::Runner::from(checkpoint).start(|ctx| async move {
            let mut voter = f.open(ctx, VOTER).await;
            let (a, b, a_tag, b_tag) = build();
            let bad_a = changed(&fields(COLUMN_BITS, [a_tag])).get(0).unwrap();
            let retry = request(PROPOSER, vec![b, a], fields(COLUMN_BITS, [b_tag, bad_a]));
            let reports = voter.reports(vec![retry], &Sequential).await;
            assert_eq!(
                reports[0].as_ref().unwrap().1,
                Report::scored(&[CAP - 1, CAP])
            );
        });
    }

    #[test]
    fn malformed_requests_cannot_pin_short_verdicts() {
        let f = fixture();
        let transaction = f.transaction(false, 1);
        let tag = f.short_tag(&transaction, VOTER, PROPOSER);
        let good = fields(short_bits(), [tag]);
        let bad = changed(&good);
        let ((), checkpoint) = deterministic::Runner::default().start_and_recover(|ctx| async {
            let mut voter = f.open(ctx, VOTER).await;
            let ordinary = constantinople_primitives::Wallet::new([0; 32])
                .sign_reserved(0, AccountKey::from([1; 32]), NonZeroU64::MIN)
                .unwrap();
            let request_with = |fields| request(PROPOSER, vec![transaction.clone()], fields);
            let requests = vec![
                request(PROPOSER, vec![], Tags::new(short_bits())),
                request_with(Tags::new(short_bits())),
                request_with(fields(COLUMN_BITS, [tag])),
                request(
                    Participant::from_usize(VALIDATORS),
                    vec![transaction.clone()],
                    bad.clone(),
                ),
                request(
                    PROPOSER,
                    vec![transaction.clone(); MAX_BATCH + 1],
                    fields(short_bits(), std::iter::repeat_n(tag, MAX_BATCH + 1)),
                ),
                request(
                    PROPOSER,
                    vec![transaction.clone(), ordinary],
                    fields(short_bits(), [bad.get(0).unwrap(), tag]),
                ),
                request_with(good.clone()),
                request_with(bad.clone()),
            ];
            let reports = voter.reports(requests, &Sequential).await;
            assert!(reports[..6].iter().all(Option::is_none));
            assert_eq!(reports[6].as_ref().unwrap().1, Report::new(&[true]));
            assert_eq!(reports[7].as_ref().unwrap().1, Report::new(&[false]));
            assert_eq!(
                reports[6].as_ref().unwrap().0,
                reports[7].as_ref().unwrap().0
            );
        });
        deterministic::Runner::from(checkpoint).start(|ctx| async move {
            let mut voter = f.open(ctx, VOTER).await;
            let other = Participant::new(8);
            let other_tag = f.short_tag(&transaction, VOTER, other);
            let requests = vec![
                request(PROPOSER, vec![transaction.clone()], good),
                request(other, vec![transaction], fields(short_bits(), [other_tag])),
            ];
            let reports = voter.reports(requests, &Sequential).await;
            assert_eq!(reports[0].as_ref().unwrap().1, Report::new(&[false]));
            assert_eq!(reports[1].as_ref().unwrap().1, Report::new(&[true]));
        });
    }
}
