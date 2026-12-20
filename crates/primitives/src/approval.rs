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
use constantinople_auth::approval::{Certificate, Committee, Id, MAX_BATCH};
use std::{collections::HashSet, fmt, ops::Range, sync::Arc};

/// Maximum number of MAC transactions a block may apply.
pub const MAX_BLOCK_MACS: usize = constantinople_auth::MAX_ENTRIES;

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

/// A transaction's position in its admitted batch. This token is never written to the wire.
#[derive(Clone)]
pub(crate) struct Authorization {
    batch: Arc<Batch>,
    position: u16,
}

impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authorization")
            .field("position", &self.position)
            .finish_non_exhaustive()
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
        tx.authorization = Some(Authorization {
            batch: Arc::clone(&batch),
            position: position as u16,
        });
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
                        .and_then(|tx| tx.authorization.as_ref())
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

fn selections<H: Hasher>(body: &[LazySignedTransaction<H>]) -> Option<Vec<Selection<'_>>> {
    let mut groups: Vec<Selection<'_>> = Vec::new();
    let mut seen = HashSet::new();
    for (index, row) in body.iter().enumerate() {
        if row.has_approval() {
            return None;
        }
        let tx = row.get()?;
        let Some(authorization) = &tx.authorization else {
            if tx.is_mac() {
                return None;
            }
            continue;
        };
        let Authorization { batch, position } = authorization;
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
    let Some(groups) = selections(batch) else {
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

/// Attaches detached proofs to the heads of the selected MAC batches.
/// Returns `false` on missing authorization, broken batch order or invalid framing.
pub fn attach<H: Hasher>(body: &mut [LazySignedTransaction<H>]) -> bool {
    let Some(groups) = selections(body) else {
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
    verify_mixed(namespace, body, committee, proposer, strategy).is_some()
}

fn verify_mixed<H: Hasher>(
    namespace: &[u8],
    mut body: &[LazySignedTransaction<H>],
    committee: &Committee,
    proposer: Participant,
    strategy: &impl Strategy,
) -> Option<()> {
    let mut survivors = HashSet::new();
    let mut wots = Vec::new();

    while let Some(head) = body.first() {
        let tx = head.get()?;
        if !tx.is_mac() {
            if head.has_approval() {
                return None;
            }
            wots.push(tx);
            body = &body[1..];
            continue;
        }

        let local = tx.is_local_mac();
        if !committee.supports(local) {
            return None;
        }
        let proof_bytes = head.approval.as_deref()?;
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
            let tx = row.get()?;
            if (index != 0 && row.has_approval()) || !tx.is_mac() || tx.is_local_mac() != local {
                return None;
            }
            if local && tx.value().sender()?.as_local_mac()?.1 != proposer {
                return None;
            }
            let digest = digest(tx)?;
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
        if tx.authorization.as_ref().is_some_and(|auth| {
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

    verify_signatures(namespace, &wots, |tx| Some(*tx), strategy).then_some(())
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
}
