//! Authentication and request bounds for tagged HTTP submissions.

use super::{
    LocalAdmission,
    local::{Authenticated, Slot},
};
use axum::{body::Bytes, http::StatusCode};
use commonware_codec::{Decode, Encode, EncodeSize, FixedSize, RangeCfg, Read, ReadExt};
use commonware_cryptography::{Hasher, blake3};
use commonware_parallel::Strategy;
use commonware_runtime::{
    Metrics,
    telemetry::metrics::{Counter, Histogram, MetricsExt as _, histogram::Buckets},
};
use commonware_utils::Participant;
use constantinople_auth::{
    Mac, PrivateKey, SharedKeys, Submission, Tags, approval::MAX_BATCH, local, tag_bits,
};
use constantinople_primitives::{
    SignedTransaction, TRANSACTION_NAMESPACE, Transaction, TransactionPublicKey,
    approval::MIN_RESERVATION,
};
use std::{num::NonZeroUsize, sync::Arc};
use tokio::sync::{Semaphore, oneshot};

pub(super) const MAX_BATCH_LENGTH_PREFIX_BYTES: usize = 5;
pub(super) const MAC_TRANSACTION_BYTES: usize = Transaction::<blake3::Digest>::MAC_SIZE;

/// What a validator needs to admit transactions authenticated by tags.
pub struct Admission {
    /// This validator's index in the primary roster.
    pub validator: Participant,
    /// Number of primary validators.
    pub validators: u32,
    /// This validator's X25519 secret.
    pub secret: PrivateKey,
    /// Number of senders whose shared key is cached.
    pub key_cache_size: NonZeroUsize,
    /// Whether this validator accepts original MAC submissions.
    pub mac_enabled: bool,
    /// Present on primaries provisioned for local admission.
    pub local_mac: Option<LocalAdmission>,
}

pub(super) type TaggedTransactions<H> = Vec<(SignedTransaction<H>, Tags)>;

pub(super) struct Admitted<H: Hasher> {
    pub transactions: TaggedTransactions<H>,
    pub receipt: Option<oneshot::Receiver<bool>>,
}

pub(super) struct Timings {
    pub ingress_wait: Histogram,
    pub authenticate: Histogram,
    pub receipt: Histogram,
    pub to_pool: Histogram,
    pub to_finality: Histogram,
    pub precheck_full: Counter,
    pub authorization_unavailable: Counter,
    pub mailbox_full: Counter,
    pub pool_refused: Counter,
}

impl Timings {
    fn new(context: &impl Metrics) -> Self {
        Self {
            ingress_wait: context.histogram(
                "ingress_wait_duration",
                "Seconds waiting for a MAC ingress worker permit",
                Buckets::NETWORK,
            ),
            authenticate: context.histogram(
                "authenticate_duration",
                "MAC batch decode, channel authentication and screening in seconds",
                Buckets::NETWORK,
            ),
            receipt: context.histogram(
                "receipt_duration",
                "Seconds from completed screening until its durable decision",
                Buckets::NETWORK,
            ),
            to_pool: context.histogram(
                "request_to_pool_duration",
                "Seconds from a buffered MAC request to pool acceptance",
                Buckets::NETWORK,
            ),
            to_finality: context.histogram(
                "pool_to_finality_duration",
                "Seconds from MAC pool acceptance until the applied block report",
                Buckets::NETWORK,
            ),
            precheck_full: context.counter(
                "precheck_full",
                "MAC requests refused by the background capacity precheck",
            ),
            authorization_unavailable: context.counter(
                "authorization_unavailable",
                "MAC requests refused while collecting authenticated reports",
            ),
            mailbox_full: context.counter(
                "mailbox_full",
                "MAC requests refused before reaching the pool actor",
            ),
            pool_refused: context.counter("pool_refused", "MAC batches refused by the pool actor"),
        }
    }
}

pub(super) struct Admitter {
    pub timings: Timings,
    admission: Admission,
    keys: SharedKeys,
    enrollment: Arc<Semaphore>,
}

impl Admitter {
    pub(super) fn new(admission: Admission, context: &impl Metrics) -> Arc<Self> {
        assert!(admission.validator.get() < admission.validators);
        if let Some(local) = &admission.local_mac {
            assert_eq!(local.node.me(), admission.validator);
            assert_eq!(admission.validators as usize, local::VALIDATORS);
        }
        let keys = SharedKeys::new(admission.secret.clone(), admission.key_cache_size);
        Arc::new(Self {
            timings: Timings::new(context),
            admission,
            keys,
            enrollment: Arc::new(Semaphore::new(1)),
        })
    }

    pub(super) const fn validators(&self) -> usize {
        self.admission.validators as usize
    }

    pub(super) fn max_submission_bytes(&self, budget: usize) -> usize {
        max_submission_request_bytes(
            budget,
            self.admission.validators,
            self.admission.local_mac.is_some(),
        )
    }

    pub(super) fn submission_header(
        &self,
        body: &[u8],
        budget: usize,
    ) -> Result<(usize, bool), StatusCode> {
        let mut input = commonware_codec::Copying(body);
        let count = usize::read_cfg(&mut input, &RangeCfg::new(1..))
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if count > max_submissions(budget) {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        // Bound allocation using the actual body length as well as the block budget.
        let minimum = 1
            + MAC_TRANSACTION_BYTES
            + Tags::encoded_size(tag_bits(self.admission.validators), self.validators())
            + Mac::SIZE;
        if count > input.0.len() / minimum {
            return Err(StatusCode::BAD_REQUEST);
        }
        // Only classify the first sender here. The worker checks every
        // authenticated proposer, kind and designation before it screens.
        Participant::read(&mut input).map_err(|_| StatusCode::BAD_REQUEST)?;
        let first = TransactionPublicKey::read(&mut input).map_err(|_| StatusCode::BAD_REQUEST)?;
        Ok((count, first.is_local_mac()))
    }

    pub(super) async fn reserve_local(&self) -> Result<Slot, StatusCode> {
        self.admission
            .local_mac
            .as_ref()
            .ok_or(StatusCode::BAD_REQUEST)?
            .reserve()
            .await
    }

    /// Authenticate the whole batch before screening or recording any local row.
    pub(super) fn admit_all<H: Hasher>(
        &self,
        submissions: Vec<Submission<SignedTransaction<H>>>,
        slot: Option<Slot>,
        strategy: &impl Strategy,
    ) -> Result<Admitted<H>, StatusCode> {
        let is_local = submissions
            .first()
            .ok_or(StatusCode::BAD_REQUEST)?
            .transaction
            .is_local_mac();
        let local = if is_local {
            Some(
                self.admission
                    .local_mac
                    .as_ref()
                    .ok_or(StatusCode::BAD_REQUEST)?,
            )
        } else if self.admission.mac_enabled {
            None
        } else {
            return Err(StatusCode::BAD_REQUEST);
        };
        let me = self.admission.validator;
        let senders = submissions
            .iter()
            .map(|submission| {
                if submission.proposer != me || !submission.transaction.is_mac() {
                    return None;
                }
                let sender = submission.transaction.value().sender()?;
                if is_local {
                    let (user, proposer) = sender.as_local_mac()?;
                    return (proposer == me).then_some(user);
                }
                sender.as_x25519()
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(StatusCode::BAD_REQUEST)?;
        let keys = self.keys.resolve(TRANSACTION_NAMESPACE, &senders, strategy);
        let receipt = if let Some(local) = local {
            let rows = strategy.try_map_collect_vec(
                submissions.iter().zip(senders).zip(keys),
                |((submission, user), key)| -> Result<_, StatusCode> {
                    let key = key.ok_or(StatusCode::BAD_REQUEST)?;
                    let digest = submission.transaction.message_digest().as_ref();
                    submission
                        .verify_channel(local.node.network(), me, &key, digest)
                        .map_err(|_| StatusCode::BAD_REQUEST)?;
                    let digest = digest.try_into().map_err(|_| StatusCode::BAD_REQUEST)?;
                    Ok(Authenticated {
                        submission,
                        user,
                        digest,
                    })
                },
            )?;
            Some(local.screen(slot.ok_or(StatusCode::BAD_REQUEST)?, rows, strategy))
        } else {
            strategy.try_map_collect_vec(submissions.iter().zip(keys), |(submission, key)| {
                let key = key.ok_or(StatusCode::BAD_REQUEST)?;
                let digest = submission.transaction.message_digest().as_ref();
                submission
                    .admit(me, &key, digest, self.validators())
                    .map_err(|_| StatusCode::BAD_REQUEST)
            })?;
            None
        };
        let transactions = submissions
            .into_iter()
            .map(|submission| {
                let tags = if is_local {
                    submission.authenticator.column_fields()
                } else {
                    submission.authenticator
                };
                (submission.transaction, tags)
            })
            .collect();
        Ok(Admitted {
            transactions,
            receipt,
        })
    }

    pub(super) async fn enroll(
        self: Arc<Self>,
        body: Bytes,
        strategy: &impl Strategy,
    ) -> Result<Bytes, StatusCode> {
        let node = self
            .admission
            .local_mac
            .as_ref()
            .ok_or(StatusCode::NOT_FOUND)?
            .node
            .clone();
        let permit = self
            .enrollment
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let worker = strategy.clone();
        let (result, reply) = oneshot::channel();
        drop(strategy.spawn(body.len(), move |_| {
            let _permit = permit;
            let issue = || {
                let cfg = (RangeCfg::new(1..=local::MAX_ENROLL), ());
                let requests = Vec::<local::Request>::decode_cfg(body, &cfg)
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                let replies = worker.try_map_collect_vec(requests.iter(), |request| {
                    // One-off enrollments must not evict active transaction keys.
                    let key = self
                        .admission
                        .secret
                        .with_user(TRANSACTION_NAMESPACE, &request.user())
                        .ok_or(StatusCode::BAD_REQUEST)?;
                    node.issue(request, &key).ok_or(StatusCode::BAD_REQUEST)
                })?;
                Ok(replies.encode())
            };
            let _ = result.send(issue());
        }));
        reply.await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    }
}

/// Maximum HTTP body for tagged transactions within the block transaction budget.
pub fn max_submission_request_bytes(
    max_batch_bytes: usize,
    validators: u32,
    local_macs: bool,
) -> usize {
    let bits = if local_macs && validators as usize == local::VALIDATORS {
        local::UPLOAD_BITS
    } else {
        tag_bits(validators)
    };
    // The local authenticator sentinel and the fixed roster size both encode
    // in one byte, so the same tag size calculation applies to either format.
    let row = MAC_TRANSACTION_BYTES
        + Participant::new(validators.saturating_sub(1)).encode_size()
        + Tags::encoded_size(bits, validators as usize)
        + Mac::SIZE;
    max_submissions(max_batch_bytes)
        .saturating_mul(row)
        .saturating_add(MAX_BATCH_LENGTH_PREFIX_BYTES)
}

fn max_submissions(max_batch_bytes: usize) -> usize {
    (max_batch_bytes.saturating_sub(MIN_RESERVATION) / MAC_TRANSACTION_BYTES).min(MAX_BATCH)
}
