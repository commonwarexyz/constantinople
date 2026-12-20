//! Public authorization for homogeneous batches of short or local MAC transactions.

use crate::{
    MAX_ENTRIES, Report,
    local::{Network, QUORUM, VALIDATORS},
    mixed_status,
};
use bytes::{Buf as _, BufMut};
use commonware_codec::{Buf, EncodeSize, Error, FixedSize, Input, Read, ReadExt, Write};
use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey, PublicKey, Signature};
use commonware_parallel::Strategy;
use commonware_utils::Participant;
use std::sync::Arc;

const BATCH_DOMAIN: &str = "constantinople mac approval batch v1";
const VOTE_DOMAIN: &[u8] = b"constantinople mac approval vote v1";
const CODED_VOTE_DOMAIN: &[u8] = b"constantinople coded mac report v1";

/// Maximum number of original entries an approval certificate can cover.
pub const MAX_BATCH: usize = 16_384;

/// Report signing key, independently generated for each committee member.
pub type Secret = PrivateKey<FnDsa512>;
/// Report verification key.
pub type Public = PublicKey<FnDsa512>;
/// A transaction digest or an approval subject digest.
pub type Id = [u8; 32];

/// Fixed report-verification roster and enabled MAC modes for one deployment.
#[derive(Clone, Debug)]
pub struct Committee {
    network: Network,
    keys: Arc<[Public]>,
    macs: bool,
    local_macs: bool,
}

impl Committee {
    /// Requires one distinct report-verification key per consensus ordinal, in order.
    pub fn new(network: Network, keys: Vec<Public>, macs: bool, local_macs: bool) -> Option<Self> {
        if keys.len() != VALIDATORS
            || keys
                .iter()
                .enumerate()
                .any(|(index, key)| keys[..index].contains(key))
        {
            return None;
        }
        Some(Self {
            network,
            keys: keys.into(),
            macs,
            local_macs,
        })
    }

    /// Network committed to by every batch subject.
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Whether the deployment accepts this MAC mode.
    pub const fn supports(&self, local: bool) -> bool {
        if local { self.local_macs } else { self.macs }
    }
}

/// Commits to the network, proposer, MAC mode, and ordered original transaction digests.
pub fn subject(network: Network, proposer: Participant, local: bool, digests: &[Id]) -> Id {
    let mut hash = blake3::Hasher::new_derive_key(BATCH_DOMAIN);
    hash.update(network.as_bytes())
        .update(&proposer.get().to_be_bytes())
        .update(&[u8::from(local)])
        .update(&(digests.len() as u64).to_be_bytes())
        .update(digests.as_flattened());
    *hash.finalize().as_bytes()
}

/// Derive a report subject for one mode in an exact coded proposal. The batch
/// subject binds the deployment, elected proposer, mode, count and ordered
/// digests. The commitment additionally binds the other rows, coding root,
/// round, leader and parent, even when all MAC rows happen to be identical.
pub fn coded_subject(commitment: &[u8], batch: &Id) -> Id {
    let mut hash = blake3::Hasher::new_derive_key("constantinople coded mac proposal v1");
    hash.update(batch).update(commitment);
    *hash.finalize().as_bytes()
}

/// A validator's independently signed report on one batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Vote {
    /// Consensus ordinal of the report signer.
    pub signer: Participant,
    /// Report over the original transaction order.
    pub report: Report,
    signature: Signature<FnDsa512>,
}

impl Vote {
    /// Upper bound for one honest report in the coded proposal protocol.
    ///
    /// Compact sparse partial-score reports are emitted only when strictly smaller
    /// than the dense five-bit encoding, so this bound remains valid for every form.
    pub fn coded_limit(count: usize) -> usize {
        // Signer, at most three header bytes, five bits per row, signature.
        1 + 3 + (5 * count.min(MAX_ENTRIES)).div_ceil(8) + Signature::<FnDsa512>::SIZE
    }

    /// Sign a positive or negative report only after the first decision is durable.
    ///
    /// Dense partial-score reports are compacted into the coded-only sparse form
    /// whenever that encoding is strictly smaller on the wire.
    pub fn sign_coded(secret: &Secret, signer: Participant, id: &Id, report: Report) -> Self {
        let report = report.into_coded();
        let signature = secret.sign(CODED_VOTE_DOMAIN, &vote_message(signer, id, &report));
        Self {
            signer,
            report,
            signature,
        }
    }

    /// Check a report in the coded-block domain. A detached vote cannot be
    /// substituted even if its caller supplies the same subject bytes.
    pub fn verify_coded(&self, committee: &Committee, id: &Id) -> bool {
        committee
            .keys
            .get(usize::from(self.signer))
            .is_some_and(|key| {
                key.verify(
                    CODED_VOTE_DOMAIN,
                    &vote_message(self.signer, id, &self.report),
                    &self.signature,
                )
            })
    }

    /// Read a coded-block vote, accepting compact sparse partial-score reports
    /// that the detached [`Vote`] decoder rejects.
    pub fn read_coded(buf: &mut impl Buf) -> Result<Self, Error> {
        read_vote(buf, true)
    }

    /// Decode a complete coded-block vote, rejecting any trailing bytes.
    pub fn decode_coded(buf: impl Input) -> Result<Self, Error> {
        let mut buf = buf.into();
        let vote = Self::read_coded(&mut buf)?;
        let remaining = buf.remaining();
        if remaining > 0 {
            return Err(Error::ExtraData(remaining));
        }
        Ok(vote)
    }

    /// Maximum encoded size produced by the report constructors for a supported batch.
    /// A transport with a smaller certificate budget can cap incoming votes at this size.
    pub const MAX_BATCH_ENCODED_SIZE: usize = {
        // A scored report has a varint header and five bits per entry. A Boolean
        // report uses the shorter of its list and bitmap encodings.
        let header = ((2 * (MAX_ENTRIES + 1) + MAX_BATCH).ilog2() as usize + 1).div_ceil(7);
        let report = header + (5 * MAX_BATCH).div_ceil(8);
        1 + report + Signature::<FnDsa512>::SIZE
    };

    /// Signs a report for a batch subject under the given signer ordinal.
    pub fn sign(secret: &Secret, signer: Participant, subject: &Id, report: Report) -> Self {
        let report = report.into_detached();
        let signature = secret.sign(VOTE_DOMAIN, &vote_message(signer, subject, &report));
        Self {
            signer,
            report,
            signature,
        }
    }

    /// Verifies this report under the key at its signer ordinal.
    pub fn verify(&self, committee: &Committee, subject: &Id) -> bool {
        !self.report.is_coded_only()
            && committee
                .keys
                .get(usize::from(self.signer))
                .is_some_and(|key| {
                    key.verify(
                        VOTE_DOMAIN,
                        &vote_message(self.signer, subject, &self.report),
                        &self.signature,
                    )
                })
    }

    /// Consume an authenticated vote so neither its signer nor its report can
    /// change while the collector waits for the remaining signers.
    pub fn authenticate(self, committee: &Committee, subject: &Id) -> Option<VerifiedVote> {
        self.verify(committee, subject).then(|| VerifiedVote {
            vote: self,
            check: Check {
                keys: committee.keys.clone(),
                subject: *subject,
            },
        })
    }
}

/// Local verification result. There is deliberately no wire decoder for this type.
pub struct VerifiedVote {
    vote: Vote,
    check: Check,
}

#[derive(Clone, Debug)]
struct Check {
    keys: Arc<[Public]>,
    subject: Id,
}

fn vote_message(signer: Participant, subject: &Id, report: &Report) -> Vec<u8> {
    let mut message =
        Vec::with_capacity(subject.len() + signer.encode_size() + report.encode_size());
    subject.write(&mut message);
    signer.write(&mut message);
    report.write(&mut message);
    message
}

impl Write for Vote {
    fn write(&self, buf: &mut impl BufMut) {
        self.signer.write(buf);
        self.report.write(buf);
        self.signature.write(buf);
    }
}

impl EncodeSize for Vote {
    fn encode_size(&self) -> usize {
        self.signer.encode_size() + self.report.encode_size() + self.signature.encode_size()
    }
}

fn read_vote(buf: &mut impl Buf, allow_coded: bool) -> Result<Vote, Error> {
    let signer = Participant::read(buf)?;
    if usize::from(signer) >= VALIDATORS {
        return Err(Error::Invalid("ApprovalVote", "signer out of range"));
    }
    let report = if allow_coded {
        Report::read_coded(buf)?
    } else {
        Report::read(buf)?
    };
    Ok(Vote {
        signer,
        report,
        signature: Signature::read(buf)?,
    })
}

impl Read for Vote {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        read_vote(buf, false)
    }
}

/// Exactly one quorum of report votes, in strictly increasing signer order.
#[derive(Clone, Debug)]
pub struct Certificate {
    votes: Vec<Vote>,
    checked: Option<Check>,
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.votes == other.votes
    }
}

impl Eq for Certificate {}

impl Certificate {
    /// Encoded size of a certificate with all empty reports.
    pub const MIN_ENCODED_SIZE: usize = 1 + QUORUM * (1 + 1 + Signature::<FnDsa512>::SIZE);

    /// Maximum encoded size when the collector limits each vote to [`Vote::MAX_BATCH_ENCODED_SIZE`].
    pub const MAX_BATCH_ENCODED_SIZE: usize = 1 + QUORUM * Vote::MAX_BATCH_ENCODED_SIZE;

    /// Maximum standalone encoded size, including reports with a wrong batch-relative shape.
    pub const MAX_ENCODED_SIZE: usize = {
        // The largest report rejects every position as a list of one-byte gaps. A longer
        // gap costs at most one byte per skipped position. The count header is a varint.
        let header = ((MAX_ENTRIES << 1).ilog2() as usize + 1).div_ceil(7);
        let report = MAX_ENTRIES + header;
        1 + QUORUM * (1 + report + Signature::<FnDsa512>::SIZE)
    };

    /// Constructs a certificate from 41 votes with distinct, ordered committee ordinals.
    pub fn new(votes: Vec<Vote>) -> Option<Self> {
        if votes.len() != QUORUM
            || !votes.windows(2).all(|pair| pair[0].signer < pair[1].signer)
            || usize::from(votes.last()?.signer) >= VALIDATORS
        {
            return None;
        }
        Some(Self {
            votes,
            checked: None,
        })
    }

    /// Form a quorum only from votes checked for the same subject and key roster.
    pub fn from_verified(mut votes: Vec<VerifiedVote>) -> Option<Self> {
        let check = votes.first()?.check.clone();
        if votes
            .iter()
            .any(|v| !Arc::ptr_eq(&v.check.keys, &check.keys) || v.check.subject != check.subject)
        {
            return None;
        }
        votes.sort_unstable_by_key(|v| v.vote.signer);
        let mut certificate = Self::new(votes.into_iter().map(|v| v.vote).collect())?;
        certificate.checked = Some(check);
        Some(certificate)
    }

    /// True only for the exact in-memory quorum authenticated by this deployment.
    /// Decoding a certificate always discards the local verification result.
    pub fn authenticated_for(
        &self,
        committee: &Committee,
        proposer: Participant,
        local: bool,
        digests: &[Id],
    ) -> bool {
        self.checked.as_ref().is_some_and(|check| {
            committee.supports(local)
                && usize::from(proposer) < VALIDATORS
                && (1..=MAX_BATCH).contains(&digests.len())
                && Arc::ptr_eq(&check.keys, &committee.keys)
                && check.subject == subject(committee.network(), proposer, local, digests)
        })
    }

    /// Authenticates each vote over the original batch and returns its transaction outcomes.
    /// The caller must supply the proposer authorized by the enclosing consensus context.
    /// A signed report whose shape differs from the original batch contributes zero.
    pub fn verify(
        &self,
        committee: &Committee,
        proposer: Participant,
        local: bool,
        digests: &[Id],
        strategy: &impl Strategy,
    ) -> Option<Vec<bool>> {
        if !committee.supports(local)
            || usize::from(proposer) >= VALIDATORS
            || !(1..=MAX_BATCH).contains(&digests.len())
        {
            return None;
        }
        let subject = subject(committee.network(), proposer, local, digests);
        strategy
            .try_map_collect_vec(self.votes.iter(), |vote| {
                vote.verify(committee, &subject).then_some(()).ok_or(())
            })
            .ok()?;
        Some(self.outcomes(local, digests.len()))
    }

    /// Computes outcomes when every report has already been verified for this batch.
    /// Counts outside the supported batch size return an empty vector.
    pub fn outcomes(&self, local: bool, count: usize) -> Vec<bool> {
        if !(1..=MAX_BATCH).contains(&count) {
            return Vec::new();
        }
        self.reduce(local, count)
    }

    /// Reduce a quorum of already authenticated block reports. Every position
    /// must pass. A malformed signed report occupies its slot and scores zero.
    pub fn all_approved(&self, local: bool, count: usize) -> bool {
        (1..=MAX_ENTRIES).contains(&count)
            && (self.votes.iter().all(|vote| vote.report.is_empty())
                || self.reduce(local, count).into_iter().all(|ok| ok))
    }

    fn reduce(&self, local: bool, count: usize) -> Vec<bool> {
        // The empty report explicitly approves every position. Avoid expanding
        // the same score vector 41 times on the usual all-approval path.
        if self.votes.iter().all(|vote| vote.report.is_empty()) {
            return vec![true; count];
        }
        mixed_status(
            self.votes.iter().map(|vote| &vote.report),
            VALIDATORS as u32,
            &vec![local; count],
        )
    }
}

impl Write for Certificate {
    fn write(&self, buf: &mut impl BufMut) {
        (QUORUM as u8).write(buf);
        for vote in &self.votes {
            vote.write(buf);
        }
    }
}

impl EncodeSize for Certificate {
    fn encode_size(&self) -> usize {
        1 + self
            .votes
            .iter()
            .map(EncodeSize::encode_size)
            .sum::<usize>()
    }
}

impl Read for Certificate {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        if usize::from(u8::read(buf)?) != QUORUM {
            return Err(Error::Invalid("ApprovalCertificate", "wrong vote count"));
        }
        let votes = Vote::read_vec(buf, QUORUM, &())?;
        Self::new(votes).ok_or(Error::Invalid(
            "ApprovalCertificate",
            "signers must be strictly increasing",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PrivateKey as ChannelSecret, local::CAP};
    use commonware_codec::{Copying, DecodeExt as _, Encode as _, varint::UInt};
    use commonware_cryptography::Signer;
    use commonware_parallel::Sequential;

    fn test_network(generation: u8) -> Network {
        let roster: Vec<_> = (0..VALIDATORS)
            .map(|ordinal| {
                let mut bytes = [ordinal as u8; 32];
                bytes[0] = generation;
                let channel = ChannelSecret::from(bytes).public_key();
                (bytes, channel)
            })
            .collect();
        Network::new(&roster).unwrap()
    }

    #[test]
    fn certificate_authenticates_the_entire_ordered_batch() {
        let network = test_network(0);
        let secrets: Vec<_> = (0..VALIDATORS)
            .map(|signer| Secret::decode(Copying(&[signer as u8; 32])).unwrap())
            .collect();
        let keys: Vec<_> = secrets.iter().map(Signer::public_key).collect();
        assert!(Committee::new(network, keys[..VALIDATORS - 1].to_vec(), true, true).is_none());
        let mut duplicated_keys = keys.clone();
        duplicated_keys[1] = keys[0].clone();
        assert!(Committee::new(network, duplicated_keys, true, true).is_none());

        let committee = Committee::new(network, keys.clone(), true, true).unwrap();
        let proposer = Participant::new(7);
        let digests = [[1; 32], [2; 32]];
        let short_subject = subject(network, proposer, false, &digests);
        let local_subject = subject(network, proposer, true, &digests);
        let id = coded_subject(b"commitment one", &short_subject);
        let signer = Participant::new(0);
        let report = Report::new(&[true, true]);
        let detached = Vote::sign(&secrets[0], signer, &id, report.clone());
        let coded = Vote::sign_coded(&secrets[0], signer, &id, report);
        assert!(coded.verify_coded(&committee, &id));
        assert!(!detached.verify_coded(&committee, &id));
        assert!(!coded.verify(&committee, &id));
        for other in [
            coded_subject(b"commitment two", &short_subject),
            coded_subject(b"commitment one", &local_subject),
            coded_subject(
                b"commitment one",
                &subject(network, proposer, false, &[digests[1], digests[0]]),
            ),
        ] {
            assert!(!coded.verify_coded(&committee, &other));
        }

        for (local, id) in [(false, short_subject), (true, local_subject)] {
            let votes = secrets[..QUORUM]
                .iter()
                .enumerate()
                .map(|(signer, key)| {
                    let report = match (local, signer) {
                        // A mismatched scored report contributes zero in both modes.
                        (_, 0) => Report::scored(&[CAP, CAP, 1]),
                        (false, _) => Report::new(&[signer <= 19, signer <= 18]),
                        (true, 1..=11) => Report::scored(&[CAP, CAP]),
                        (true, 12) => Report::scored(&[17, 16]),
                        (true, _) => Report::scored(&[0, 0]),
                    };
                    Vote::sign(key, Participant::from_usize(signer), &id, report)
                })
                .collect();
            let cert = Certificate::new(votes).unwrap();
            let encoded = cert.encode();
            let verified = cert
                .votes
                .iter()
                .rev()
                .cloned()
                .map(|v| v.authenticate(&committee, &id).unwrap())
                .collect();
            let checked = Certificate::from_verified(verified).unwrap();
            assert_eq!(checked, cert);
            assert_eq!(checked.encode(), encoded);
            assert!(checked.authenticated_for(&committee.clone(), proposer, local, &digests));
            assert!(!checked.authenticated_for(&committee, proposer, !local, &digests));
            assert!(!checked.authenticated_for(&committee, Participant::new(8), local, &digests));
            assert!(!checked.authenticated_for(
                &committee,
                proposer,
                local,
                &[digests[1], digests[0]]
            ));
            let mut other = keys.clone();
            other.swap(0, 1);
            let other = Committee::new(network, other, true, true).unwrap();
            assert!(!checked.authenticated_for(&other, proposer, local, &digests));
            assert!(
                !Certificate::decode(checked.encode())
                    .unwrap()
                    .authenticated_for(&committee, proposer, local, &digests)
            );
            let mut mixed: Vec<_> = cert
                .votes
                .iter()
                .cloned()
                .map(|v| v.authenticate(&committee, &id).unwrap())
                .collect();
            mixed[0] = Vote::sign(&secrets[0], Participant::new(0), &[7; 32], Report::empty())
                .authenticate(&committee, &[7; 32])
                .unwrap();
            assert!(Certificate::from_verified(mixed).is_none());
            assert_eq!(encoded.len(), cert.encode_size());
            assert_eq!(Certificate::decode(Copying(&encoded)).unwrap(), cert);
            assert_eq!(cert.outcomes(local, digests.len()), [true, false]);
            assert_eq!(
                cert.verify(&committee, proposer, local, &digests, &Sequential),
                Some(vec![true, false]),
            );
            assert!(
                cert.verify(&committee, proposer, !local, &digests, &Sequential)
                    .is_none()
            );
            assert!(
                cert.verify(&committee, proposer, local, &[], &Sequential)
                    .is_none()
            );
            assert!(
                cert.verify(&committee, proposer, local, &digests[..1], &Sequential)
                    .is_none()
            );
            assert!(
                cert.verify(
                    &committee,
                    proposer,
                    local,
                    &[digests[1], digests[0]],
                    &Sequential
                )
                .is_none()
            );
            assert!(
                cert.verify(
                    &committee,
                    Participant::new(8),
                    local,
                    &digests,
                    &Sequential
                )
                .is_none()
            );
            assert!(
                cert.verify(
                    &committee,
                    Participant::from_usize(VALIDATORS),
                    local,
                    &digests,
                    &Sequential
                )
                .is_none()
            );

            if local {
                continue;
            }

            let same_roster_elsewhere =
                Committee::new(test_network(1), keys.clone(), true, true).unwrap();
            assert!(
                cert.verify(
                    &same_roster_elsewhere,
                    proposer,
                    local,
                    &digests,
                    &Sequential
                )
                .is_none()
            );
            let disabled = Committee::new(network, keys.clone(), false, true).unwrap();
            assert!(
                cert.verify(&disabled, proposer, local, &digests, &Sequential)
                    .is_none()
            );

            let mut permuted_keys = keys.clone();
            permuted_keys.swap(0, VALIDATORS - 1);
            let permuted = Committee::new(network, permuted_keys, true, true).unwrap();
            assert!(
                cert.verify(&permuted, proposer, local, &digests, &Sequential)
                    .is_none()
            );
            let mut relocated = cert.votes[0].clone();
            relocated.signer = Participant::from_usize(VALIDATORS - 1);
            assert!(!relocated.verify(&permuted, &id));

            let mut wrong_domain = cert.votes[0].clone();
            wrong_domain.signature = secrets[0].sign(
                b"another protocol",
                &vote_message(wrong_domain.signer, &id, &wrong_domain.report),
            );
            assert!(!wrong_domain.verify(&committee, &id));

            let mut tampered = cert.clone();
            tampered.votes[QUORUM - 1].report = Report::empty();
            assert!(
                tampered
                    .verify(&committee, proposer, local, &digests, &Sequential)
                    .is_none()
            );

            let mut broken_signature = encoded.to_vec();
            *broken_signature.last_mut().unwrap() ^= 1;
            let decoded = Certificate::decode(broken_signature).unwrap();
            assert!(
                decoded
                    .verify(&committee, proposer, local, &digests, &Sequential)
                    .is_none()
            );

            let oversized = vec![[0; 32]; MAX_BATCH + 1];
            assert!(
                cert.verify(&committee, proposer, local, &oversized, &Sequential)
                    .is_none()
            );
        }
    }

    #[test]
    fn certificate_rejects_invalid_signer_sets_and_encoding() {
        let votes: Vec<_> = (0..QUORUM)
            .map(|signer| Vote {
                signer: Participant::from_usize(signer),
                report: Report::empty(),
                signature: Signature::decode(vec![0; Signature::<FnDsa512>::SIZE]).unwrap(),
            })
            .collect();
        assert!(Certificate::new(votes[..QUORUM - 1].to_vec()).is_none());
        let cert = Certificate::new(votes).unwrap();
        let mut wrong = cert.votes.clone();
        wrong[1].signer = wrong[0].signer;
        assert!(Certificate::new(wrong).is_none());
        let mut wrong = cert.votes.clone();
        wrong.swap(0, 1);
        assert!(Certificate::new(wrong).is_none());
        let mut wrong = cert.votes.clone();
        wrong[QUORUM - 1].signer = Participant::from_usize(VALIDATORS);
        assert!(Vote::decode(wrong[QUORUM - 1].encode()).is_err());
        assert!(Certificate::new(wrong).is_none());

        let encoded = cert.encode();
        assert_eq!(encoded.len(), Certificate::MIN_ENCODED_SIZE);
        assert!(Certificate::decode(Copying(&encoded[..encoded.len() - 1])).is_err());
        let mut wrong = encoded.to_vec();
        wrong[0] -= 1;
        assert!(Certificate::decode(wrong).is_err());
        let mut wrong = encoded.to_vec();
        wrong[1 + cert.votes[0].encode_size()] = 0;
        assert!(Certificate::decode(wrong).is_err());

        let mut largest_report = UInt((MAX_ENTRIES as u64) << 1).encode().to_vec();
        largest_report.resize(largest_report.len() + MAX_ENTRIES, 0);
        let mut largest_vote = cert.votes[0].clone();
        largest_vote.report = Report::decode(largest_report).unwrap();
        assert_eq!(
            Certificate::MAX_ENCODED_SIZE,
            1 + QUORUM * largest_vote.encode_size(),
        );

        let mut largest_batch_vote = cert.votes[0].clone();
        largest_batch_vote.report = Report::scored(&vec![1; MAX_BATCH]);
        assert_eq!(
            largest_batch_vote.encode_size(),
            Vote::MAX_BATCH_ENCODED_SIZE,
        );
    }

    #[test]
    fn coded_vote_compacts_sparse_97k_and_detached_decoder_rejects_it() {
        let network = test_network(2);
        let secrets: Vec<_> = (0..VALIDATORS)
            .map(|signer| Secret::decode(Copying(&[signer as u8; 32])).unwrap())
            .collect();
        let keys: Vec<_> = secrets.iter().map(Signer::public_key).collect();
        let committee = Committee::new(network, keys, true, true).unwrap();
        let proposer = Participant::new(3);
        let batch = subject(network, proposer, true, &[[9; 32]]);
        let id = coded_subject(b"coded sparse commitment", &batch);
        let signer = Participant::new(5);

        let entries = 97_000;
        let mut scores = vec![CAP; entries];
        scores[entries - 1] = 18;
        let dense_report = Report::scored(&scores);
        let dense_vote = Vote::sign(&secrets[5], signer, &batch, dense_report.clone());
        assert_eq!(
            dense_vote.encode_size(),
            1 + 3 + (entries * 5).div_ceil(8) + Signature::<FnDsa512>::SIZE
        );
        assert_eq!(dense_vote.encode_size(), Vote::coded_limit(entries));

        // Vote::sign_coded transforms the dense report into the coded-only sparse form.
        let coded = Vote::sign_coded(&secrets[5], signer, &id, dense_report);
        let encoded = coded.encode();
        assert_eq!(encoded.len(), coded.encode_size());
        assert_eq!(encoded.len(), 1 + 8 + Signature::<FnDsa512>::SIZE);
        assert!(encoded.len() < Vote::coded_limit(entries));

        // Coded decoder roundtrips and verifies; detached decoders reject it.
        let decoded = Vote::decode_coded(encoded.clone()).unwrap();
        assert_eq!(decoded, coded);
        assert!(decoded.verify_coded(&committee, &id));
        assert!(!decoded.verify(&committee, &id));
        assert!(Vote::decode(encoded.clone()).is_err());
        assert!(Report::decode(coded.report.encode()).is_err());

        // Trailing bytes and out-of-range signer fail decode_coded.
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(Vote::decode_coded(trailing).is_err());
        let mut bad_signer = encoded.to_vec();
        bad_signer[0] = VALIDATORS as u8;
        assert!(Vote::decode_coded(bad_signer).is_err());

        // Flipping bit 1 of the entry byte turns score 18 into valid score 16,
        // which still decodes cleanly as sparse but must fail coded verification.
        let mut tampered = encoded.to_vec();
        tampered[5] ^= 0x02;
        let tampered_vote = Vote::decode_coded(tampered).unwrap();
        assert!(!tampered_vote.verify_coded(&committee, &id));

        // Detached Certificate::decode rejects any vote carrying a coded-only report.
        let mut cert_votes: Vec<_> = (0..QUORUM)
            .map(|s| {
                Vote::sign(
                    &secrets[s],
                    Participant::from_usize(s),
                    &batch,
                    Report::empty(),
                )
            })
            .collect();
        cert_votes[5] = coded.clone();
        let coded_cert = Certificate::new(cert_votes).unwrap();
        assert!(Certificate::decode(coded_cert.encode()).is_err());

        // Passing a coded sparse report into detached Vote::sign restores exact detached wire.
        let re_detached = Vote::sign(&secrets[5], signer, &batch, coded.report.clone());
        assert_eq!(re_detached.encode(), dense_vote.encode());
        assert_eq!(Vote::decode(re_detached.encode()).unwrap(), dense_vote);
        assert!(re_detached.verify(&committee, &batch));

        // Even an in-memory VOTE_DOMAIN signature over a coded-only report is rejected by verify.
        let forged_detached = Vote {
            signer,
            report: coded.report,
            signature: secrets[5].sign(VOTE_DOMAIN, &vote_message(signer, &batch, &decoded.report)),
        };
        assert!(!forged_detached.verify(&committee, &batch));
        assert!(!forged_detached.verify_coded(&committee, &batch));
        assert!(Vote::decode(forged_detached.encode()).is_err());
    }

    #[test]
    fn coded_quorum_reduces_97k_sparse_reports_at_226_threshold() {
        let network = test_network(3);
        let secrets: Vec<_> = (0..VALIDATORS)
            .map(|signer| Secret::decode(Copying(&[signer as u8; 32])).unwrap())
            .collect();
        let keys: Vec<_> = secrets.iter().map(Signer::public_key).collect();
        let committee = Committee::new(network, keys, true, true).unwrap();
        let proposer = Participant::new(1);
        let batch = subject(network, proposer, true, &[[4; 32]]);
        let id = coded_subject(b"coded 97k quorum", &batch);

        let entries = 97_000;
        let mut one_18 = vec![CAP; entries];
        one_18[entries - 1] = 18;
        let report_18 = Report::scored(&one_18);

        // Honest 9-disagreement case: 9 sparse votes + 32 empty votes, all <= coded_limit.
        let votes: Vec<_> = (0..QUORUM)
            .map(|s| {
                let report = if s < 9 {
                    report_18.clone()
                } else {
                    Report::empty()
                };
                let vote = Vote::sign_coded(&secrets[s], Participant::from_usize(s), &id, report);
                assert!(vote.encode_size() < Vote::coded_limit(entries));
                let decoded = Vote::decode_coded(vote.encode()).unwrap();
                assert!(decoded.verify_coded(&committee, &id));
                decoded
            })
            .collect();
        assert!(
            Certificate::new(votes.clone())
                .unwrap()
                .all_approved(true, entries)
        );

        // Duplicate signer cannot form a quorum.
        let mut dup = votes;
        dup[1].signer = dup[0].signer;
        assert!(Certificate::new(dup).is_none());

        // Exact 226 vs 225 boundary over 97k entries using sparse + rejected reports.
        let mut reject_last = vec![true; entries];
        reject_last[entries - 1] = false;
        let rejected = Report::new(&reject_last);
        let mut one_17 = vec![CAP; entries];
        one_17[entries - 1] = 17;
        let mut one_16 = vec![CAP; entries];
        one_16[entries - 1] = 16;

        let make_quorum = |score_11: Report| -> Certificate {
            let votes = (0..QUORUM)
                .map(|s| {
                    let report = if s < 11 {
                        Report::empty()
                    } else if s == 11 {
                        score_11.clone()
                    } else {
                        rejected.clone()
                    };
                    let vote =
                        Vote::sign_coded(&secrets[s], Participant::from_usize(s), &id, report);
                    Vote::decode_coded(vote.encode()).unwrap()
                })
                .collect();
            Certificate::new(votes).unwrap()
        };
        let mut at_226 = make_quorum(Report::scored(&one_17));
        assert!(at_226.all_approved(true, entries));
        assert!(!make_quorum(Report::scored(&one_16)).all_approved(true, entries));

        // Wrong-shape sparse report in slot 0 contributes zero and drops 226 to 207.
        let mut wrong_len = vec![CAP; entries - 1];
        wrong_len[0] = 18;
        at_226.votes[0] = Vote::sign_coded(
            &secrets[0],
            Participant::new(0),
            &id,
            Report::scored(&wrong_len),
        );
        assert!(!at_226.all_approved(true, entries));

        // Short-tag mode: score 18 in sparse reports is NOT a full approval.
        let small = 10;
        let mut partial_short = vec![CAP; small];
        partial_short[0] = 18;
        let short_votes: Vec<_> = (0..QUORUM)
            .map(|s| {
                let report = if s < 18 {
                    Report::empty()
                } else {
                    Report::scored(&partial_short)
                };
                let vote = Vote::sign_coded(&secrets[s], Participant::from_usize(s), &id, report);
                Vote::decode_coded(vote.encode()).unwrap()
            })
            .collect();
        assert!(
            !Certificate::new(short_votes.clone())
                .unwrap()
                .all_approved(false, small)
        );
        let mut pass_short = short_votes;
        pass_short[18] = Vote::sign_coded(&secrets[18], Participant::new(18), &id, Report::empty());
        assert!(
            Certificate::new(pass_short)
                .unwrap()
                .all_approved(false, small)
        );
    }

    #[test]
    fn coded_limit_bounds_every_canonical_coded_vote_shape() {
        let secret = Secret::decode(Copying(&[7; 32])).unwrap();
        let signer = Participant::new(0);
        let id = [3; 32];

        assert!(
            Vote::sign_coded(&secret, signer, &id, Report::empty()).encode_size()
                <= Vote::coded_limit(0)
        );
        for count in [1, 2, 3, 4, 10, 1_000, 97_000, MAX_ENTRIES] {
            let limit = Vote::coded_limit(count);
            assert!(Vote::sign_coded(&secret, signer, &id, Report::empty()).encode_size() <= limit);
            let mut one_zero = vec![true; count];
            one_zero[count - 1] = false;
            assert!(
                Vote::sign_coded(&secret, signer, &id, Report::new(&one_zero)).encode_size()
                    <= limit
            );
            assert!(
                Vote::sign_coded(&secret, signer, &id, Report::new(&vec![false; count]))
                    .encode_size()
                    <= limit
            );
            let mut one_partial = vec![CAP; count];
            one_partial[count - 1] = 18;
            let sparse_vote = Vote::sign_coded(&secret, signer, &id, Report::scored(&one_partial));
            assert!(sparse_vote.encode_size() <= limit);
            assert_eq!(
                Vote::decode_coded(sparse_vote.encode()).unwrap(),
                sparse_vote
            );
            if count <= 1_000 || count == MAX_ENTRIES {
                let dense_vote =
                    Vote::sign_coded(&secret, signer, &id, Report::scored(&vec![1; count]));
                assert_eq!(dense_vote.encode_size(), limit);
                assert_eq!(Vote::decode_coded(dense_vote.encode()).unwrap(), dense_vote);
            }
        }
    }
}
