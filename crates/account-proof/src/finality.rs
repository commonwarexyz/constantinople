//! Finality for a client that trusts a single WOTS+C super root.
//!
//! ```text
//!   checkpoint[e] + quorum proof -> signed coding commitment
//!   commitment.block            == BLAKE3(header)
//!   header at last height of e  -> checkpoint[e + 1]
//! ```

use commonware_codec::{Copying, DecodeExt, Read, ReadExt};
use commonware_coding_reed_solomon::ReedSolomon;
use commonware_consensus::{
    simplex::types::{Finalization, Subject},
    types::{Round, coding::Commitment as Coded},
};
use commonware_cryptography::{Hasher, blake3::Digest};
use commonware_cryptography_blake3::Blake3;
use commonware_parallel::Sequential;
use constantinople_primitives::{
    Header, SealedBlock, SignedTransaction, TRANSACTION_NAMESPACE,
    epoch::{CODED_MAC_NAMESPACE, Checkpoint, EPOCH_LENGTH, Identity, LightVerifier, is_boundary},
};

/// The commitment carries three digests and the coding parameters. Decoding
/// it needs the block digest type but never constructs a block.
pub type Commitment = Coded<SealedBlock<Digest, Identity, Blake3>, ReedSolomon<Blake3>, Blake3>;
pub type ExecutionHeader = Header<Commitment, Digest, Identity>;
pub type Certificate = Finalization<LightVerifier, Commitment>;

/// A signed proposal and the execution header bound to its payload.
pub struct Verified {
    pub round: Round,
    pub digest: Digest,
    pub header: ExecutionHeader,
}

/// Decode only the routing hint. Trust it after checking the entire certificate.
pub fn certificate_epoch(bytes: &[u8]) -> Option<u64> {
    Some(Round::read(&mut Copying(bytes)).ok()?.epoch().get())
}

/// Check an ancestor against the digest committed by its child.
pub fn authenticated_header(bytes: &[u8], digest: &Digest) -> Option<ExecutionHeader> {
    if bytes.len() > 512 || Blake3::hash(&[bytes]) != *digest {
        return None;
    }
    let header = ExecutionHeader::decode(Copying(bytes)).ok()?;
    let epoch = header.height / EPOCH_LENGTH;
    if header.height == 0
        || header.context.round.epoch().get() != epoch
        || header.timestamp > 7_258_118_400_000
        || header.context.parent.1.block() != header.parent
    {
        return None;
    }

    // A successor is mandatory at the last height and forbidden everywhere else.
    let boundary = is_boundary(header.height);
    if boundary != header.next_epoch.is_some()
        || header
            .next_epoch
            .is_some_and(|next| next.epoch != epoch + 1)
    {
        return None;
    }
    Some(header)
}

/// The voting domain a deployment signs in.
///
/// A checkpoint does not encode its domain, so the client pins it together with its trusted
/// genesis and keeps it across every handoff. Never take it from a certificate, header or
/// indexer response, and never retry a rejected proof in another domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    /// Default deployments.
    Consensus,
    /// Single-distribution coded MAC deployments.
    CodedMacs,
}

impl Domain {
    fn verifier(self, checkpoint: &Checkpoint) -> Option<LightVerifier> {
        match self {
            Self::Consensus => checkpoint.verifier(),
            Self::CodedMacs => checkpoint.verifier_with_namespace(CODED_MAC_NAMESPACE),
        }
    }
}

/// Verify a Simplex finalization and the full certified header from Exoware.
pub fn verify_finalization(checkpoint: Checkpoint, bytes: &[u8]) -> Option<Verified> {
    verify_finalization_in(Domain::Consensus, checkpoint, bytes)
}

/// Verify a finalization signed in the caller's pinned `domain`.
pub fn verify_finalization_in(
    domain: Domain,
    checkpoint: Checkpoint,
    bytes: &[u8],
) -> Option<Verified> {
    // The trusted committee size bounds signature counts and proof paths.
    if bytes.len() > 1024 * 1024 {
        return None;
    }
    let verifier = domain.verifier(&checkpoint)?;
    let mut input = Copying(bytes);
    let proof = Certificate::read_cfg(&mut input, &(checkpoint.participants as usize)).ok()?;
    let round = proof.round();
    if round.epoch().get() != checkpoint.epoch || round.view().is_zero() {
        return None;
    }

    // The signed proposal and the stored header both name the same commitment.
    let commitment = Commitment::read(&mut input).ok()?;
    if commitment != proof.proposal.payload {
        return None;
    }
    let digest = commitment.block();
    let header = authenticated_header(input.0, &digest)?;
    if header.context.round.epoch() != round.epoch()
        || header
            .next_epoch
            .is_some_and(|next| next.participants != checkpoint.participants)
    {
        return None;
    }

    // The boundary may be proposed again in a later view of the same epoch.
    if !verifier.verify_proof(
        Subject::Finalize {
            proposal: &proof.proposal,
        },
        &proof.certificate.certificate,
        &proof.certificate.proof,
        &Sequential,
    ) {
        return None;
    }
    Some(Verified {
        round,
        digest,
        header,
    })
}

/// Authenticate the full signed message before exposing its fields.
pub fn verify_transaction(bytes: &[u8]) -> Option<SignedTransaction<Blake3>> {
    let tx = SignedTransaction::<Blake3>::decode(Copying(bytes)).ok()?;
    tx.verify_signature(TRANSACTION_NAMESPACE).then_some(tx)
}

#[cfg(test)]
mod tests;
