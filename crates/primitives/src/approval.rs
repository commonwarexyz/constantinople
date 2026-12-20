//! Attaches committee approval for an ordered MAC batch to its surviving transactions.
//!
//! The first survivor carries the original count, omitted positions and their digests,
//! and the certificate. The remaining survivors carry only their canonical transactions.

use crate::{
    LazySignedTransaction, SignedTransaction, auth::verify_signatures, verify_transaction_batch,
};
use bytes::{Bytes, BytesMut};
use commonware_codec::{Buf, DecodeExt, EncodeSize, Error, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_utils::Participant;
use constantinople_auth::{
    Tags,
    approval::{Certificate, Committee, Id, MAX_BATCH},
    local::VALIDATORS,
};
use std::{
    collections::HashSet,
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};

/// Maximum number of MAC transactions a block may apply.
pub const MAX_BLOCK_MACS: usize = constantinople_auth::MAX_ENTRIES;

/// Which MAC modes must carry detached proofs in future local proposals.
///
/// Each mode switches independently and irreversibly for the lifetime of this value.
#[derive(Debug, Default)]
pub struct Fallback(AtomicU8);

impl Fallback {
    /// Switches one mode to detached proofs and returns whether this call switched it.
    pub fn require_proof(&self, local: bool) -> bool {
        let bit = FallbackSnapshot::bit(local);
        self.0.fetch_or(bit, Ordering::AcqRel) & bit == 0
    }

    /// Whether newly admitted rows in this mode need detached authorization.
    pub fn requires_proof(&self, local: bool) -> bool {
        self.snapshot().requires_proof(local)
    }

    /// Captures both modes for the lifetime of one proposal build.
    pub fn snapshot(&self) -> FallbackSnapshot {
        FallbackSnapshot(self.0.load(Ordering::Acquire))
    }
}

/// Detached proof requirements captured for one proposal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FallbackSnapshot(u8);

impl FallbackSnapshot {
    const ALL: Self = Self(0b11);

    const fn bit(local: bool) -> u8 {
        1 << local as u8
    }

    /// Whether this proposal needs detached proofs for rows of this mode.
    pub const fn requires_proof(self, local: bool) -> bool {
        self.0 & Self::bit(local) != 0
    }

    /// Counts the detached proof and expanded frame-prefix bytes in this selection.
    pub fn reservation<H: Hasher>(self, body: &[LazySignedTransaction<H>]) -> usize {
        if self == Self::default() {
            return 0;
        }
        let Some(groups) = selections(body, self) else {
            return 0;
        };
        let mac_size = SignedTransaction::<H>::MIN_SIZE;
        groups
            .iter()
            .map(|group| {
                let proof = group.proof_size();
                proof + (mac_size + proof).encode_size() - mac_size.encode_size()
            })
            .sum()
    }

    /// Attaches proofs to the heads of selected batches in modes that require them.
    pub fn attach<H: Hasher>(self, body: &mut [LazySignedTransaction<H>]) -> bool {
        let Some(groups) = selections(body, self) else {
            return false;
        };
        if groups.iter().map(|group| group.rows.len()).sum::<usize>() > MAX_BLOCK_MACS {
            return false;
        }
        let proofs: Vec<_> = groups
            .iter()
            .map(|group| (group.rows.start, group.encode(body)))
            .collect();
        for (index, proof) in proofs {
            body[index].approval = Some(Arc::new(proof));
        }
        true
    }
}

const HEADER_SIZE: usize = 2 * u16::SIZE;
const OMITTED_SIZE: usize = u16::SIZE + <Id as FixedSize>::SIZE;
pub(crate) const MIN_PROOF_SIZE: usize = HEADER_SIZE + Certificate::MIN_ENCODED_SIZE;
// A block proof has a tighter limit than a standalone certificate, whose reports can
// describe much larger inputs. The cap includes space for omitted rows as well as votes.
pub(crate) const MAX_PROOF_SIZE: usize =
    HEADER_SIZE + (MAX_BATCH - 1) * OMITTED_SIZE + Certificate::MAX_BATCH_ENCODED_SIZE;

// Every supported proof expands the head MAC frame's length prefix
// from one byte to three bytes, including the smallest all-approval case.
const PREFIX_GROWTH: usize = 2;
const _: () = assert!(MIN_PROOF_SIZE >= 1 << 14 && MAX_PROOF_SIZE + 127 < 1 << 21);

/// Minimum pool space to reserve for a MAC batch before collecting reports.
pub const MIN_RESERVATION: usize = MIN_PROOF_SIZE + PREFIX_GROWTH;

/// Extra pool space needed by a complete batch with this certificate.
/// Selection can replace a dropped transaction with a smaller positional digest.
pub fn full_reservation(certificate: &Certificate) -> usize {
    HEADER_SIZE + certificate.encode_size() + PREFIX_GROWTH
}

const _: () = assert!(MAX_BATCH <= u16::MAX as usize);

struct Batch {
    digests: Vec<Id>,
    certificate: Certificate,
}

/// A transaction's position in its admitted detached-approval batch.
#[derive(Clone)]
pub(crate) struct BatchAuthorization {
    batch: Arc<Batch>,
    position: u16,
}

/// Private in-memory MAC metadata attached on the proposer and never written to the wire.
#[derive(Clone)]
pub(crate) enum Authorization {
    /// Position in an admitted detached-approval batch.
    Batch(BatchAuthorization),
    /// Proposer-only private MAC fields for single RS-coded blocks.
    Fields(Arc<Tags>),
}

impl Authorization {
    pub(crate) const fn batch(&self) -> Option<&BatchAuthorization> {
        match self {
            Self::Batch(batch) => Some(batch),
            Self::Fields(_) => None,
        }
    }

    pub(crate) fn mac_fields(&self) -> Option<&Tags> {
        match self {
            Self::Batch(_) => None,
            Self::Fields(fields) => Some(fields),
        }
    }
}

fn digest<H: Hasher>(tx: &SignedTransaction<H>) -> Option<Id> {
    tx.message_digest().as_ref().try_into().ok()
}

/// Stages a homogeneous, fully approved batch from authenticated reports for pool admission.
/// The caller must have authenticated the reports for these rows before calling this function.
/// The resulting tokens are used only to assemble proofs. Block verification authenticates the
/// certificate against the chain's committee and the elected proposer.
pub fn authorize<H: Hasher>(
    mut rows: Vec<SignedTransaction<H>>,
    certificate: Certificate,
) -> Option<Vec<SignedTransaction<H>>> {
    let count = rows.len();
    if !(1..=MAX_BATCH).contains(&count)
        || certificate.encode_size() > Certificate::MAX_BATCH_ENCODED_SIZE
    {
        return None;
    }
    let local = rows[0].is_local_mac();
    let mut digests = Vec::with_capacity(count);
    let mut seen = HashSet::with_capacity(count);
    let mut hasher = H::default();
    for tx in &rows {
        if !tx.is_mac() || tx.is_local_mac() != local || tx.authorization.is_some() {
            return None;
        }
        let digest = digest(tx)?;
        if tx.value().hash_slow(&mut hasher).as_ref() != digest.as_slice() || !seen.insert(digest) {
            return None;
        }
        digests.push(digest);
    }
    if !certificate
        .outcomes(local, count)
        .into_iter()
        .all(|yes| yes)
    {
        return None;
    }

    let batch = Arc::new(Batch {
        digests,
        certificate,
    });
    for (position, tx) in rows.iter_mut().enumerate() {
        tx.authorization = Some(Authorization::Batch(BatchAuthorization {
            batch: Arc::clone(&batch),
            position: position as u16,
        }));
    }
    Some(rows)
}

struct Selection<'a> {
    batch: &'a Arc<Batch>,
    rows: Range<usize>,
    last_position: u16,
}

impl Selection<'_> {
    fn proof_size(&self) -> usize {
        let omitted = self.batch.digests.len() - self.rows.len();
        HEADER_SIZE + omitted * OMITTED_SIZE + self.batch.certificate.encode_size()
    }

    fn encode<H: Hasher>(&self, body: &[LazySignedTransaction<H>]) -> Bytes {
        let count = self.batch.digests.len();
        let mut proof = BytesMut::with_capacity(self.proof_size());
        (count as u16).write(&mut proof);
        ((count - self.rows.len()) as u16).write(&mut proof);
        if count != self.rows.len() {
            let mut positions = body[self.rows.clone()]
                .iter()
                .map(|row| {
                    row.get()
                        .and_then(SignedTransaction::batch_authorization)
                        .expect("selection holds only authorized rows")
                        .position
                })
                .peekable();
            for (position, digest) in self.batch.digests.iter().enumerate() {
                let position = position as u16;
                if positions.next_if_eq(&position).is_none() {
                    (position, *digest).write(&mut proof);
                }
            }
        }
        self.batch.certificate.write(&mut proof);
        proof.freeze()
    }
}

fn selections<H: Hasher>(
    body: &[LazySignedTransaction<H>],
    fallback: FallbackSnapshot,
) -> Option<Vec<Selection<'_>>> {
    let mut groups: Vec<Selection<'_>> = Vec::new();
    let mut seen = HashSet::new();
    let detached = |tx: &SignedTransaction<H>| {
        fallback == FallbackSnapshot::ALL || fallback.requires_proof(tx.is_local_mac())
    };
    for (index, row) in body.iter().enumerate() {
        if row.has_approval() {
            return None;
        }
        let tx = row.get()?;
        let Some(BatchAuthorization { batch, position }) = tx.batch_authorization() else {
            if tx.is_mac() && detached(tx) {
                return None;
            }
            continue;
        };
        if !detached(tx) {
            return None;
        }
        let current = groups
            .last_mut()
            .filter(|group| group.rows.end == index && Arc::ptr_eq(group.batch, batch));
        if let Some(group) = current {
            if group.last_position >= *position {
                return None;
            }
            group.rows.end += 1;
            group.last_position = *position;
        } else {
            if !seen.insert(Arc::as_ptr(batch)) {
                return None;
            }
            groups.push(Selection {
                batch,
                rows: index..index + 1,
                last_position: *position,
            });
        }
    }
    Some(groups)
}

/// Counts bytes added by detached proofs and their expanded lazy frame prefixes.
/// `batch` contains eligible transactions in proposal order, with each MAC batch contiguous.
/// Ordinary lazy frame prefixes and the enclosing collection count are priced by the caller.
pub fn reservation<H: Hasher>(batch: &[LazySignedTransaction<H>]) -> usize {
    FallbackSnapshot::ALL.reservation(batch)
}

/// Attaches detached proofs to the heads of the selected MAC batches.
/// Returns `false` on missing authorization, broken batch order or invalid framing.
pub fn attach<H: Hasher>(body: &mut [LazySignedTransaction<H>]) -> bool {
    FallbackSnapshot::ALL.attach(body)
}

struct Proof {
    count: usize,
    omitted: Vec<(u16, Id)>,
    certificate: Certificate,
}

impl Read for Proof {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        if !(MIN_PROOF_SIZE..=MAX_PROOF_SIZE).contains(&buf.remaining()) {
            return Err(Error::InvalidLength(buf.remaining()));
        }
        let count = usize::from(u16::read(buf)?);
        let omitted_count = usize::from(u16::read(buf)?);
        if !(1..=MAX_BATCH).contains(&count) || omitted_count >= count {
            return Err(Error::Invalid(
                "ApprovalProof",
                "invalid original or omitted count",
            ));
        }
        let certificate_size = buf
            .remaining()
            .checked_sub(omitted_count * OMITTED_SIZE)
            .ok_or(Error::EndOfBuffer)?;
        if certificate_size < Certificate::MIN_ENCODED_SIZE {
            return Err(Error::EndOfBuffer);
        }
        if certificate_size > Certificate::MAX_BATCH_ENCODED_SIZE {
            return Err(Error::InvalidLength(certificate_size));
        }
        let mut omitted = Vec::with_capacity(omitted_count);
        for _ in 0..omitted_count {
            let position = u16::read(buf)?;
            if usize::from(position) >= count
                || omitted
                    .last()
                    .is_some_and(|(previous, _)| *previous >= position)
            {
                return Err(Error::Invalid("ApprovalProof", "invalid omitted position"));
            }
            omitted.push((position, Id::read(buf)?));
        }
        Ok(Self {
            count,
            omitted,
            certificate: Certificate::read(buf)?,
        })
    }
}

/// Verifies WOTS+C signatures and detached committee approvals in the transaction body.
/// Every MAC transfer must be an approved surviving row of exactly one authenticated batch.
/// Independently authenticated groups for the same original batch may keep disjoint rows.
pub fn verify<H: Hasher>(
    namespace: &[u8],
    body: &[LazySignedTransaction<H>],
    committee: &Committee,
    proposer: Participant,
    strategy: &impl Strategy,
) -> bool {
    if !body.iter().any(LazySignedTransaction::has_approval) {
        return verify_transaction_batch(namespace, body, strategy);
    }
    verify_with_signatures(namespace, body, committee, proposer, strategy, false)
}

fn verify_with_signatures<H: Hasher>(
    namespace: &[u8],
    body: &[LazySignedTransaction<H>],
    committee: &Committee,
    proposer: Participant,
    strategy: &impl Strategy,
    coded: bool,
) -> bool {
    let mut wots = Vec::new();
    verify_mac_body(
        body,
        committee,
        proposer,
        strategy,
        coded,
        |tx| wots.push(tx),
        |_, _| {},
    )
    .is_some()
        && (wots.is_empty() || verify_signatures(namespace, &wots, |tx| Some(*tx), strategy))
}

fn mac_digest<H: Hasher>(
    row: &LazySignedTransaction<H>,
    tx: &SignedTransaction<H>,
    local: bool,
    proposer: Participant,
    coded: bool,
) -> Option<Id> {
    if coded
        && (row.payload_size() != SignedTransaction::<H>::MIN_SIZE
            || !tx.value().valid_action()
            || (!local && tx.value().sender()?.as_x25519().is_none()))
    {
        return None;
    }
    if local && tx.value().sender()?.as_local_mac()?.1 != proposer {
        return None;
    }
    digest(tx)
}

fn verify_mac_body<'a, H: Hasher>(
    mut body: &'a [LazySignedTransaction<H>],
    committee: &Committee,
    proposer: Participant,
    strategy: &impl Strategy,
    coded: bool,
    mut wots: impl FnMut(&'a SignedTransaction<H>),
    mut bare: impl FnMut(bool, &'a SignedTransaction<H>),
) -> Option<()> {
    let mut survivors = HashSet::new();
    let mut modes = [None; 2];

    while let Some(head) = body.first() {
        let tx = head.get()?;
        if !tx.is_mac() {
            if head.has_approval() {
                return None;
            }
            wots(tx);
            body = &body[1..];
            continue;
        }

        let local = tx.is_local_mac();
        if !committee.supports(local) || (coded && usize::from(proposer) >= VALIDATORS) {
            return None;
        }
        let has_proof = head.has_approval();
        if *modes[usize::from(local)].get_or_insert(has_proof) != has_proof {
            return None;
        }
        let Some(proof_bytes) = head.approval.as_deref() else {
            if !coded
                || survivors.len() >= MAX_BLOCK_MACS
                || !survivors.insert(mac_digest(head, tx, local, proposer, coded)?)
            {
                return None;
            }
            bare(local, tx);
            body = &body[1..];
            continue;
        };
        let proof = Proof::decode(proof_bytes.clone()).ok()?;
        let kept = proof.count - proof.omitted.len();
        if survivors.len() + kept > MAX_BLOCK_MACS {
            return None;
        }
        let group = body.get(..kept)?;
        let mut rows = group.iter().enumerate();
        let mut omitted = proof.omitted.iter().peekable();
        let mut digests = Vec::with_capacity(proof.count);
        for position in 0..proof.count {
            if let Some((_, digest)) = omitted.next_if(|(slot, _)| usize::from(*slot) == position) {
                digests.push(*digest);
                continue;
            }
            let (index, row) = rows.next()?;
            let tx = if index == 0 { tx } else { row.get()? };
            if (index != 0 && row.has_approval()) || !tx.is_mac() || tx.is_local_mac() != local {
                return None;
            }
            let digest = mac_digest(row, tx, local, proposer, coded)?;
            if !survivors.insert(digest) {
                return None;
            }
            digests.push(digest);
        }
        if !proof.omitted.is_empty() {
            let mut unique = HashSet::with_capacity(proof.count);
            if !digests.iter().all(|digest| unique.insert(digest)) {
                return None;
            }
        }
        // Only a locally admitted row can carry this token. Reconstruct the
        // complete signed order (including the omitted rows) and compare the
        // exact certificate before reusing the collector's signature checks.
        // The admission constructor required every original row to pass.
        if tx.batch_authorization().is_some_and(|auth| {
            auth.batch.certificate == proof.certificate
                && auth
                    .batch
                    .certificate
                    .authenticated_for(committee, proposer, local, &digests)
        }) {
            body = &body[kept..];
            continue;
        }
        let outcomes = proof
            .certificate
            .verify(committee, proposer, local, &digests, strategy)?;
        let mut omitted = proof.omitted.into_iter().peekable();
        for (position, approved) in outcomes.into_iter().enumerate() {
            let kept = omitted
                .next_if(|(slot, _)| usize::from(*slot) == position)
                .is_none();
            if kept && !approved {
                return None;
            }
        }
        body = &body[kept..];
    }

    Some(())
}

/// Verifies WOTS+C signatures, detached proofs and bare MAC structure in a coded block body.
///
/// Each MAC mode uses either bare rows or fully authenticated detached batches. All MAC rows
/// use an enabled mode, have unique digests and count toward [`MAX_BLOCK_MACS`]. Local rows must
/// designate the elected proposer.
///
/// # Security
///
/// Bare rows require an additional gate with 41 authenticated voter reports before follower
/// notarization.
pub fn verify_coded<H: Hasher>(
    namespace: &[u8],
    body: &[LazySignedTransaction<H>],
    committee: &Committee,
    proposer: Participant,
    strategy: &impl Strategy,
) -> bool {
    verify_with_signatures(namespace, body, committee, proposer, strategy, true)
}

/// Checks MAC structure and authenticates all detached proofs in a coded block.
///
/// Returns bare rows in body order within each mode, with short first and local second.
/// Bare rows still need coded authorization. WOTS+C signature verification belongs to
/// candidate verification and is outside this gate.
pub fn coded_groups<H: Hasher>(
    body: &[LazySignedTransaction<H>],
    committee: &Committee,
    proposer: Participant,
    strategy: &impl Strategy,
) -> Option<[Vec<SignedTransaction<H>>; 2]> {
    let mut groups = [Vec::new(), Vec::new()];
    verify_mac_body(
        body,
        committee,
        proposer,
        strategy,
        true,
        |_| {},
        |local, tx| groups[usize::from(local)].push(tx.clone()),
    )?;
    Some(groups)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AccountKey, Sealable, Sealed, TRANSACTION_NAMESPACE, Transaction, TransactionPublicKey,
        Wallet, verify_transactions,
    };
    use commonware_codec::{Copying, DecodeRangeExt, Encode};
    use commonware_cryptography::Signer;
    use commonware_cryptography_blake3::Blake3;
    use commonware_parallel::Sequential;
    use constantinople_auth::{
        PrivateKey, Report,
        approval::{Secret, Vote, subject},
        local::{Network, QUORUM, VALIDATORS},
    };
    use std::{num::NonZeroU64, sync::OnceLock};

    type Tx = SignedTransaction<Blake3>;
    type Lazy = LazySignedTransaction<Blake3>;
    const PROPOSER: Participant = Participant::new(7);

    fn committee() -> &'static (Committee, Vec<Secret>) {
        static KEYS: OnceLock<(Committee, Vec<Secret>)> = OnceLock::new();
        KEYS.get_or_init(|| {
            let roster: Vec<_> = (0..VALIDATORS)
                .map(|index| {
                    let mut identity = [0; 32];
                    identity[31] = index as u8;
                    (identity, PrivateKey::from(identity).public_key())
                })
                .collect();
            let network = Network::new(&roster).unwrap();
            let secrets: Vec<_> = (0..VALIDATORS)
                .map(|index| Secret::decode(Copying(&[index as u8; 32])).unwrap())
                .collect();
            let keys = secrets.iter().map(Signer::public_key).collect();
            (Committee::new(network, keys, true, true).unwrap(), secrets)
        })
    }

    fn certificate(rows: &[Tx], approvals: &[bool]) -> Certificate {
        certificate_from(rows, approvals, 0)
    }

    fn certificate_from(rows: &[Tx], approvals: &[bool], first_signer: usize) -> Certificate {
        let (committee, secrets) = committee();
        let local = rows[0].is_local_mac();
        let digests: Vec<_> = rows.iter().map(|tx| digest(tx).unwrap()).collect();
        let subject = subject(committee.network(), PROPOSER, local, &digests);
        let report = Report::new(approvals);
        let votes = secrets
            .iter()
            .enumerate()
            .skip(first_signer)
            .take(QUORUM)
            .map(|(signer, key)| {
                Vote::sign(
                    key,
                    Participant::from_usize(signer),
                    &subject,
                    report.clone(),
                )
                .authenticate(committee, &subject)
                .unwrap()
            })
            .collect();
        Certificate::from_verified(votes).unwrap()
    }

    fn mac(local: bool, nonce: u64, proposer: Participant) -> Tx {
        let sender = if local {
            TransactionPublicKey::local_mac([3; 32].into(), proposer)
        } else {
            TransactionPublicKey::x25519([3; 32].into())
        };
        let tx = Transaction::mac(sender, AccountKey::from([4; 32]), NonZeroU64::MIN, nonce);
        Tx::new_mac(tx.seal(&mut Blake3::default()))
    }

    fn wots() -> Tx {
        Wallet::new([5; 32])
            .sign_reserved(0, AccountKey::from([6; 32]), NonZeroU64::MIN)
            .unwrap()
    }

    fn accepted(body: &[Lazy]) -> bool {
        verify(
            TRANSACTION_NAMESPACE,
            body,
            &committee().0,
            PROPOSER,
            &Sequential,
        )
    }

    fn select(rows: &[Tx], indices: &[usize]) -> Vec<Lazy> {
        indices
            .iter()
            .map(|&index| Lazy::new(rows[index].clone()))
            .collect()
    }

    #[test]
    fn filtered_mac_groups_round_trip_with_unchanged_wots_and_exact_reservation() {
        let wots = Lazy::new(wots());
        let wots_bytes = wots.encode();
        let mut certificates = 0;
        let mut body = Vec::new();
        for local in [false, true] {
            let raw: Vec<_> = (0..5).map(|nonce| mac(local, nonce, PROPOSER)).collect();
            let cert = certificate(&raw, &[true; 5]);
            certificates += cert.encode_size();
            let initial = full_reservation(&cert);
            assert_eq!(initial, MIN_RESERVATION);
            let rows = authorize(raw.clone(), cert).unwrap();
            for (authorized, bare) in rows.iter().zip(&raw) {
                assert_eq!(authorized, bare);
                assert_eq!(authorized.encode(), bare.encode());
            }
            let mut full = select(&rows, &[0, 1, 2, 3, 4]);
            let extra = reservation(&full);
            assert_eq!(extra, initial);
            let original_size: usize = full.iter().map(EncodeSize::encode_size).sum();
            assert!(attach(&mut full));
            assert_eq!(
                full.iter().map(EncodeSize::encode_size).sum::<usize>(),
                original_size + extra
            );
            let proof = Proof::decode(full[0].approval.as_deref().unwrap().clone()).unwrap();
            assert!(proof.omitted.is_empty());
            assert!(accepted(&full));

            body.extend(select(&rows, &[1, 3]));
            if !local {
                body.push(wots.clone());
            }
        }

        assert!(body.iter().all(|tx| !tx.has_approval()));
        assert!(!accepted(&body));
        let extra = reservation(&body);
        let original_size = body.encode_size();
        assert!(attach(&mut body));
        assert_eq!(body.encode_size(), original_size + extra);
        assert_eq!(body[2].encode(), wots_bytes);
        assert_eq!(body[2], wots);
        assert_eq!(body[0].encoded_signed_transaction().len(), 81);
        assert_eq!(body[3].encoded_signed_transaction().len(), 81);
        assert_eq!(
            body.iter().map(Lazy::has_approval).collect::<Vec<_>>(),
            [true, false, false, true, false]
        );
        assert_eq!(
            extra,
            certificates + 2 * (HEADER_SIZE + 3 * OMITTED_SIZE + 2)
        );
        assert!(accepted(&body));
        assert!(!verify_transaction_batch(
            TRANSACTION_NAMESPACE,
            &body,
            &Sequential
        ));

        Lazy::pack(&mut body);
        let wire = body.encode();
        let decoded = Vec::<Lazy>::decode_range(wire.clone(), 0..=5).unwrap();
        assert_eq!(decoded.encode(), wire);
        assert!(accepted(&decoded));
        let detached = decoded[0].clone().into_value().unwrap();
        assert!(detached.authorization.is_none());
        assert!(!verify_transactions(
            TRANSACTION_NAMESPACE,
            &[detached],
            &Sequential
        ));
        assert!(!accepted(&[Lazy::new(
            decoded[0].clone().into_value().unwrap()
        )]));
    }

    #[test]
    fn uncovered_reordered_substituted_or_replayed_rows_fail_verification() {
        let raw: Vec<_> = (0..3).map(|nonce| mac(false, nonce, PROPOSER)).collect();
        let cert = certificate(&raw, &[true; 3]);
        let rows = authorize(raw, cert).unwrap();
        let mut body = select(&rows, &[0, 1, 2]);
        assert!(attach(&mut body));
        assert!(accepted(&body));
        assert!(!verify(
            TRANSACTION_NAMESPACE,
            &body,
            &committee().0,
            Participant::new(8),
            &Sequential
        ));

        let mut reordered = body.clone();
        reordered.swap(1, 2);
        assert!(!accepted(&reordered));
        assert!(!attach(&mut select(&rows, &[0, 2, 1])));
        assert!(!attach(&mut select(&rows, &[0, 0])));
        let mut split = vec![
            Lazy::new(rows[0].clone()),
            Lazy::new(wots()),
            Lazy::new(rows[2].clone()),
        ];
        assert!(!attach(&mut split));

        let mut substituted = body.clone();
        substituted[1] = Lazy::new(mac(false, 3, PROPOSER));
        assert!(!accepted(&substituted));
        substituted[1] = Lazy::new(mac(true, 1, PROPOSER));
        assert!(!accepted(&substituted));
        let mut surplus = body.clone();
        surplus.push(Lazy::new(mac(false, 4, PROPOSER)));
        assert!(!accepted(&surplus));
        let mut uncovered = body.clone();
        uncovered[0].approval = None;
        assert!(!accepted(&uncovered));

        let mut replayed = body.clone();
        replayed.extend(body);
        assert!(!accepted(&replayed));
    }

    #[test]
    fn same_batch_certificates_allow_only_disjoint_survivors() {
        let raw: Vec<_> = (0..3).map(|nonce| mac(true, nonce, PROPOSER)).collect();
        let cert = certificate(&raw, &[true; 3]);
        let other_cert = certificate_from(&raw, &[true; 3], 1);
        assert_ne!(cert, other_cert);
        let rows = authorize(raw.clone(), cert).unwrap();
        let other_rows = authorize(raw, other_cert).unwrap();

        let mut body = select(&rows, &[0]);
        body.push(Lazy::new(wots()));
        body.extend(select(&other_rows, &[1, 2]));
        assert!(attach(&mut body));
        assert!(accepted(&body));
        let decoded = Vec::<Lazy>::decode_range(body.encode(), 0..=4).unwrap();
        assert!(accepted(&decoded));

        let mut damaged = decoded;
        let mut proof = damaged[2].approval.as_deref().unwrap().to_vec();
        *proof.last_mut().unwrap() ^= 1;
        damaged[2].approval = Some(Arc::new(Bytes::from(proof)));
        assert!(!accepted(&damaged));

        let mut overlap = select(&rows, &[0]);
        overlap.extend(select(&other_rows, &[0, 1]));
        assert!(attach(&mut overlap));
        assert!(!accepted(&overlap));
    }

    #[test]
    fn proof_rejects_damaged_positions_digests_and_signatures() {
        let raw: Vec<_> = (0..5).map(|nonce| mac(true, nonce, PROPOSER)).collect();
        let cert = certificate(&raw, &[true; 5]);
        let rows = authorize(raw, cert).unwrap();
        let mut body = select(&rows, &[1, 3]);
        assert!(attach(&mut body));
        assert!(accepted(&body));

        let valid = body[0].approval.clone().unwrap();
        for (offset, byte) in [
            (HEADER_SIZE + 1, 5),
            (HEADER_SIZE + OMITTED_SIZE + 1, 0),
            (HEADER_SIZE + u16::SIZE, valid[HEADER_SIZE + u16::SIZE] ^ 1),
            (valid.len() - 1, valid[valid.len() - 1] ^ 1),
        ] {
            let mut mutated = valid.to_vec();
            mutated[offset] = byte;
            body[0].approval = Some(Arc::new(Bytes::from(mutated)));
            assert!(!accepted(&body));
            let decoded = Vec::<Lazy>::decode_range(body.encode(), 0..=2).unwrap();
            assert!(!accepted(&decoded));
        }
        body[0].approval = Some(valid.clone());
        body[1].approval = Some(valid);
        assert!(!accepted(&body));

        let raw = vec![mac(true, 0, Participant::new(8))];
        let cert = certificate(&raw, &[true]);
        let mut wrong_proposer = select(&authorize(raw, cert).unwrap(), &[0]);
        assert!(attach(&mut wrong_proposer));
        assert!(!accepted(&wrong_proposer));
    }

    #[test]
    fn negative_outcomes_must_be_omitted_from_the_wire() {
        let raw: Vec<_> = (0..3).map(|nonce| mac(false, nonce, PROPOSER)).collect();
        let cert = certificate(&raw, &[true, false, true]);
        assert!(authorize(raw.clone(), cert.clone()).is_none());

        let mut full = select(&raw, &[0, 1, 2]);
        let mut proof = Vec::new();
        3u16.write(&mut proof);
        0u16.write(&mut proof);
        cert.write(&mut proof);
        full[0].approval = Some(Arc::new(Bytes::from(proof)));
        assert!(!accepted(&full));

        let mut filtered = select(&raw, &[0, 2]);
        let mut proof = Vec::new();
        3u16.write(&mut proof);
        1u16.write(&mut proof);
        (1u16, digest(&raw[1]).unwrap()).write(&mut proof);
        cert.write(&mut proof);
        filtered[0].approval = Some(Arc::new(Bytes::from(proof)));
        assert!(accepted(&filtered));

        assert!(authorize(vec![raw[0].clone(); 3], cert.clone()).is_none());
        assert!(authorize(vec![raw[0].clone(), mac(true, 1, PROPOSER)], cert.clone()).is_none());
        assert!(authorize(Vec::<Tx>::new(), cert.clone()).is_none());
        assert!(authorize(vec![raw[0].clone(); MAX_BATCH + 1], cert).is_none());

        let cert = certificate(&raw, &[true; 3]);
        let replacement = mac(false, 3, PROPOSER).value().clone();
        let mut tampered = raw.clone();
        tampered[1] = Tx::new_mac(Sealed::new_unchecked(replacement, *raw[1].message_digest()));
        assert!(authorize(tampered, cert).is_none());
    }

    #[test]
    fn lazy_reader_rejects_illegal_frame_lengths_before_consuming_payload() {
        let mac = Lazy::new(mac(false, 0, PROPOSER));
        let bytes = mac.encoded_signed_transaction();
        assert_eq!(bytes.len(), 81);
        assert!(!Lazy::decode(mac.encode()).unwrap().has_approval());

        for len in [82, 81 + MIN_PROOF_SIZE - 1, 81 + MAX_PROOF_SIZE + 1] {
            let mut wire = BytesMut::new();
            len.write(&mut wire);
            wire.extend_from_slice(&bytes);
            wire.resize(wire.len() + len - bytes.len(), 0);
            assert!(Lazy::read(&mut wire).is_err());
            assert_eq!(wire.len(), len);
        }

        let mut wots = Lazy::new(wots());
        wots.approval = Some(Arc::new(Bytes::from_static(
            &[0; MIN_PROOF_SIZE + Tx::MAX_SIZE],
        )));
        let payload_size =
            wots.encoded_signed_transaction().len() + wots.approval.as_ref().unwrap().len();
        let mut wire = wots.encode();
        assert!(Lazy::read(&mut wire).is_err());
        assert_eq!(wire.len(), payload_size);
        assert!(!accepted(&[wots]));
    }

    fn committee_with_modes(macs: bool, local_macs: bool) -> Committee {
        let (base, secrets) = committee();
        let keys = secrets.iter().map(Signer::public_key).collect();
        Committee::new(base.network(), keys, macs, local_macs).unwrap()
    }

    fn sample_tags(seed: u8, bits: u32) -> Tags {
        let mut tags = Tags::with_capacity(bits, 3);
        for slot in 0..3 {
            let key = PrivateKey::from([seed.wrapping_add(slot); 32]);
            let shared = key
                .with_validator(b"coded-test", &key.public_key())
                .unwrap();
            let tag = shared
                .tag
                .tag(Participant::new(u32::from(slot)), &[seed; 32], bits);
            tags.push(&tag);
        }
        tags
    }

    fn accepted_coded(body: &[Lazy]) -> bool {
        verify_coded(
            TRANSACTION_NAMESPACE,
            body,
            &committee().0,
            PROPOSER,
            &Sequential,
        )
    }

    #[test]
    fn coded_body_keeps_proposer_fields_through_pack_filter_and_reorder_with_zero_reservation() {
        let short_tags0 = sample_tags(0x10, 21);
        let short_tags1 = sample_tags(0x20, 21);
        let local_tags0 = sample_tags(0x30, 96);
        let local_tags1 = sample_tags(0x40, 96);

        let bare_short0 = mac(false, 0, PROPOSER);
        let bare_local1 = mac(true, 1, PROPOSER);
        let wots_row = Lazy::new(wots());
        let wots_wire = wots_row.encode();

        let mut offered = vec![
            Lazy::new(bare_short0.clone().with_mac_fields(short_tags0.clone())),
            Lazy::new(mac(false, 1, PROPOSER).with_mac_fields(short_tags1)),
            Lazy::new(mac(true, 0, PROPOSER).with_mac_fields(local_tags0)),
            Lazy::new(bare_local1.clone().with_mac_fields(local_tags1.clone())),
        ];
        let short0_ptr = core::ptr::from_ref(offered[0].get().unwrap().mac_fields().unwrap());
        let local1_ptr = core::ptr::from_ref(offered[3].get().unwrap().mac_fields().unwrap());

        // Coded MACs require zero detached reservation and refuse detached attach.
        assert_eq!(reservation(&offered), 0);
        assert!(!attach(&mut offered));
        assert!(offered.iter().all(|row| !row.has_approval()));

        // Mempool packs canonical bytes; proposer filters, reorders with WOTS+C, and repacks.
        Lazy::pack(&mut offered);
        let mut body = vec![offered[3].clone(), wots_row, offered[0].clone()];
        drop(offered);
        Lazy::pack(&mut body);

        assert_eq!(reservation(&body), 0);
        assert!(!attach(&mut body));
        assert!(body.iter().all(|row| !row.has_approval()));
        assert_eq!(body[0].encoded_signed_transaction().len(), 81);
        assert_eq!(body[0].encode_size(), 82);
        assert_eq!(body[0].encode()[0], 81);
        assert_eq!(body[1].encode(), wots_wire);
        assert_eq!(body[2].encoded_signed_transaction().len(), 81);
        assert_eq!(body[2].encode_size(), 82);
        assert_eq!(body[2].encode()[0], 81);

        // Private fields survive packing, filtering, and reordering via Arc without leaking.
        let kept_local = body[0].get().unwrap();
        let kept_short = body[2].get().unwrap();
        assert_eq!(kept_local.mac_fields(), Some(&local_tags1));
        assert_eq!(kept_short.mac_fields(), Some(&short_tags0));
        assert!(core::ptr::eq(kept_local.mac_fields().unwrap(), local1_ptr));
        assert!(core::ptr::eq(kept_short.mac_fields().unwrap(), short0_ptr));
        assert_eq!(kept_local, &bare_local1);
        assert_eq!(kept_short, &bare_short0);
        assert_eq!(kept_local.message_digest(), bare_local1.message_digest());
        assert_eq!(kept_short.message_digest(), bare_short0.message_digest());
        assert_eq!(format!("{kept_local:?}"), format!("{bare_local1:?}"));
        assert_eq!(format!("{kept_short:?}"), format!("{bare_short0:?}"));
        assert!(body[1].get().unwrap().mac_fields().is_none());

        // Bare coded MACs are accepted only by verify_coded, never by verify or WOTS batch.
        assert!(accepted_coded(&body));
        assert!(!accepted(&body));
        assert!(!verify_transaction_batch(
            TRANSACTION_NAMESPACE,
            &body,
            &Sequential
        ));

        // Wire round trip keeps the canonical bytes and drops all proposer-only private fields.
        let wire = body.encode();
        let decoded = Vec::<Lazy>::decode_range(wire.clone(), 0..=3).unwrap();
        assert_eq!(decoded.encode(), wire);
        assert_eq!(decoded, body);
        assert_eq!(reservation(&decoded), 0);
        for row in &decoded {
            assert!(!row.has_approval());
            assert!(row.get().unwrap().mac_fields().is_none());
        }
        assert!(accepted_coded(&decoded));
        assert!(!accepted(&decoded));
        assert!(!verify_transaction_batch(
            TRANSACTION_NAMESPACE,
            &decoded,
            &Sequential
        ));
    }

    #[test]
    fn verify_coded_enforces_modes_proposer_uniqueness_and_aggregate_cap() {
        let wots_only = vec![Lazy::new(wots())];
        let short_only = vec![Lazy::new(mac(false, 0, PROPOSER))];
        let local_only = vec![Lazy::new(mac(true, 0, PROPOSER))];
        let mixed = vec![
            Lazy::new(mac(false, 0, PROPOSER)),
            Lazy::new(wots()),
            Lazy::new(mac(true, 1, PROPOSER)),
        ];

        // Disabled deployment accepts empty and WOTS-only bodies, rejects all MAC rows.
        let disabled = committee_with_modes(false, false);
        assert!(verify_coded::<Blake3>(
            TRANSACTION_NAMESPACE,
            &[],
            &disabled,
            PROPOSER,
            &Sequential
        ));
        assert!(verify_coded(
            TRANSACTION_NAMESPACE,
            &wots_only,
            &disabled,
            PROPOSER,
            &Sequential
        ));
        assert!(!verify_coded(
            TRANSACTION_NAMESPACE,
            &short_only,
            &disabled,
            PROPOSER,
            &Sequential
        ));
        assert!(!verify_coded(
            TRANSACTION_NAMESPACE,
            &local_only,
            &disabled,
            PROPOSER,
            &Sequential
        ));

        // Mode-specific committees accept only their enabled MAC mode.
        let short_committee = committee_with_modes(true, false);
        assert!(verify_coded(
            TRANSACTION_NAMESPACE,
            &short_only,
            &short_committee,
            PROPOSER,
            &Sequential
        ));
        assert!(!verify_coded(
            TRANSACTION_NAMESPACE,
            &local_only,
            &short_committee,
            PROPOSER,
            &Sequential
        ));
        assert!(!verify_coded(
            TRANSACTION_NAMESPACE,
            &mixed,
            &short_committee,
            PROPOSER,
            &Sequential
        ));

        let local_committee = committee_with_modes(false, true);
        assert!(verify_coded(
            TRANSACTION_NAMESPACE,
            &local_only,
            &local_committee,
            PROPOSER,
            &Sequential
        ));
        assert!(!verify_coded(
            TRANSACTION_NAMESPACE,
            &short_only,
            &local_committee,
            PROPOSER,
            &Sequential
        ));
        assert!(!verify_coded(
            TRANSACTION_NAMESPACE,
            &mixed,
            &local_committee,
            PROPOSER,
            &Sequential
        ));

        // Wrong local proposer and out-of-roster proposer are rejected.
        let wrong_local = vec![Lazy::new(mac(true, 0, Participant::new(8)))];
        assert!(!accepted_coded(&wrong_local));
        assert!(!verify_coded(
            TRANSACTION_NAMESPACE,
            &local_only,
            &committee().0,
            Participant::new(8),
            &Sequential
        ));
        assert!(!verify_coded(
            TRANSACTION_NAMESPACE,
            &short_only,
            &committee().0,
            Participant::new(VALIDATORS as u32),
            &Sequential
        ));

        // Duplicate MAC digests fail whether adjacent or separated by WOTS+C rows.
        for local in [false, true] {
            let row = Lazy::new(mac(local, 9, PROPOSER));
            assert!(!accepted_coded(&[row.clone(), row.clone()]));
            assert!(!accepted_coded(&[row.clone(), Lazy::new(wots()), row]));
        }

        // Aggregate MAX_BLOCK_MACS holds across mixed short and local MAC rows.
        let short_sender = TransactionPublicKey::x25519([3; 32].into());
        let local_sender = TransactionPublicKey::local_mac([3; 32].into(), PROPOSER);
        let recipient = AccountKey::from([4; 32]);
        let half = MAX_BLOCK_MACS / 2;
        let capped: Vec<_> = (0..=MAX_BLOCK_MACS)
            .map(|index| {
                let sender = if index < half {
                    short_sender.clone()
                } else {
                    local_sender.clone()
                };
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&(index as u64).to_be_bytes());
                let tx = Transaction::mac(sender, recipient, NonZeroU64::MIN, index as u64);
                Lazy::new(Tx::new_mac(Sealed::new_unchecked(tx, id.into())))
            })
            .collect();
        assert!(accepted_coded(&capped[..MAX_BLOCK_MACS]));
        assert!(!accepted_coded(&capped));
    }

    #[test]
    fn application_checks_wots_signatures_in_coded_bodies() {
        let valid_wots = wots();
        let valid_mixed = vec![
            Lazy::new(mac(false, 0, PROPOSER)),
            Lazy::new(valid_wots.clone()),
            Lazy::new(mac(true, 1, PROPOSER)),
        ];
        assert!(accepted_coded(&valid_mixed));
        assert!(!verify_coded(
            b"wrong-namespace",
            &valid_mixed,
            &committee().0,
            PROPOSER,
            &Sequential
        ));

        // Mutating a WOTS+C signature byte in a mixed coded body fails verification.
        let mut bad_wots_bytes = valid_wots.encode().to_vec();
        *bad_wots_bytes.last_mut().unwrap() ^= 1;
        let mut bad_wots_frame = Vec::new();
        bad_wots_bytes.len().write(&mut bad_wots_frame);
        bad_wots_frame.extend_from_slice(&bad_wots_bytes);
        let bad_wots = Lazy::decode(Bytes::from(bad_wots_frame)).unwrap();
        let invalid_wots = [
            Lazy::new(mac(false, 0, PROPOSER)),
            bad_wots,
            Lazy::new(mac(true, 1, PROPOSER)),
        ];
        assert!(!accepted_coded(&invalid_wots));
        assert!(coded_groups(&invalid_wots, &committee().0, PROPOSER, &Sequential).is_some());

        // A malformed deferred frame (zero payment value) in a mixed body fails.
        let mut malformed_bytes = mac(false, 2, PROPOSER).encode().to_vec();
        malformed_bytes[65..73].fill(0);
        let mut malformed_frame = Vec::new();
        malformed_bytes.len().write(&mut malformed_frame);
        malformed_frame.extend_from_slice(&malformed_bytes);
        let malformed = Lazy::decode(Bytes::from(malformed_frame)).unwrap();
        assert!(!accepted_coded(&[
            Lazy::new(mac(true, 0, PROPOSER)),
            malformed,
        ]));

        // Both verification paths accept fully detached groups.
        let raw: Vec<_> = (0..2).map(|nonce| mac(true, nonce, PROPOSER)).collect();
        let cert = certificate(&raw, &[true; 2]);
        assert!(!raw[0].has_mac_authorization());
        assert!(!valid_wots.has_mac_authorization());
        let rows = authorize(raw.clone(), cert.clone()).unwrap();
        assert!(rows[0].has_mac_authorization());
        assert!(rows[0].mac_fields().is_none());
        let mut detached = select(&rows, &[0, 1]);
        assert!(attach(&mut detached));
        assert!(accepted(&detached));
        assert!(accepted_coded(&detached));
        let detached_wire = Vec::<Lazy>::decode_range(detached.encode(), 0..=2).unwrap();
        assert!(accepted(&detached_wire));
        assert!(accepted_coded(&detached_wire));
        assert_eq!(
            coded_groups(&detached_wire, &committee().0, PROPOSER, &Sequential).unwrap(),
            [Vec::new(), Vec::new()]
        );

        // Detached evidence on a WOTS+C frame is also rejected by verify_coded.
        let mut tainted_wots = Lazy::new(valid_wots);
        tainted_wots.approval = detached[0].approval.clone();
        assert!(!accepted_coded(core::slice::from_ref(&tainted_wots)));
        assert!(coded_groups(&[tainted_wots], &committee().0, PROPOSER, &Sequential).is_none());

        // A transaction with private MAC fields cannot enter detached authorize.
        let with_fields = vec![
            raw[0].clone().with_mac_fields(sample_tags(1, 96)),
            raw[1].clone(),
        ];
        assert!(authorize(with_fields, cert).is_none());
    }

    #[test]
    fn fallback_latches_each_mode_independently() {
        let fallback = Fallback::default();
        let initial = fallback.snapshot();
        assert!(fallback.require_proof(false));
        let short_only = fallback.snapshot();
        assert!(!fallback.require_proof(false));
        assert!(!fallback.requires_proof(true));
        assert!(fallback.require_proof(true));
        assert!(!fallback.require_proof(true));
        assert!(!initial.requires_proof(false));
        assert!(!initial.requires_proof(true));
        assert!(short_only.requires_proof(false));
        assert!(!short_only.requires_proof(true));
        assert!(fallback.requires_proof(false));
        assert!(fallback.requires_proof(true));
    }

    #[test]
    fn coded_groups_return_ordered_bare_rows_and_require_complete_valid_proofs_per_mode() {
        for local in [false, true] {
            let raw: Vec<_> = (0..3).map(|nonce| mac(local, nonce, PROPOSER)).collect();
            let cert = certificate(&raw, &[true; 3]);
            let rows = authorize(raw, cert).unwrap();
            let first_bare = mac(!local, 8, PROPOSER);
            let last_bare = mac(!local, 7, PROPOSER);
            let mut body = vec![Lazy::new(first_bare.clone()), Lazy::new(wots())];
            body.extend(select(&rows, &[0, 2]));
            body.push(Lazy::new(last_bare.clone()));

            let fallback = Fallback::default();
            assert!(fallback.require_proof(local));
            let snapshot = fallback.snapshot();
            let bare_size = body.encode_size();
            let reservation = snapshot.reservation(&body);
            assert!(reservation > MIN_RESERVATION);
            assert!(snapshot.attach(&mut body));
            assert_eq!(body.encode_size(), bare_size + reservation);
            assert!(body[2].has_approval());
            assert_eq!(body.iter().filter(|row| row.has_approval()).count(), 1);

            let body = Vec::<Lazy>::decode_range(body.encode(), 0..=5).unwrap();
            let groups = |rows: &[Lazy]| coded_groups(rows, &committee().0, PROPOSER, &Sequential);
            let groups_found = groups(&body).unwrap();
            assert!(groups_found[usize::from(local)].is_empty());
            assert_eq!(groups_found[usize::from(!local)], [first_bare, last_bare]);
            assert!(accepted_coded(&body));
            assert!(!accepted(&body));

            for index in [0, body.len()] {
                let mut incomplete = body.clone();
                incomplete.insert(index, Lazy::new(mac(local, 3, PROPOSER)));
                assert!(groups(&incomplete).is_none());
                assert!(!accepted_coded(&incomplete));
            }
            let mut wrong_subject = body.clone();
            wrong_subject[3] = Lazy::new(mac(local, 4, PROPOSER));
            assert!(groups(&wrong_subject).is_none());
            assert!(!accepted_coded(&wrong_subject));

            let mut tampered = body.clone();
            let mut bytes = tampered[2].approval.as_deref().unwrap().to_vec();
            *bytes.last_mut().unwrap() ^= 1;
            tampered[2].approval = Some(Arc::new(Bytes::from(bytes)));
            assert!(groups(&tampered).is_none());
            assert!(!accepted_coded(&tampered));

            let mut duplicate = body;
            duplicate.push(duplicate[0].clone());
            assert!(groups(&duplicate).is_none());
        }
    }

    #[test]
    #[should_panic(expected = "detached approval authorization")]
    fn with_mac_fields_rejects_detached_authorized_transaction() {
        let raw = vec![mac(true, 0, PROPOSER)];
        let cert = certificate(&raw, &[true]);
        let authorized = authorize(raw, cert).unwrap().pop().unwrap();
        let _ = authorized.with_mac_fields(sample_tags(7, 96));
    }
}
