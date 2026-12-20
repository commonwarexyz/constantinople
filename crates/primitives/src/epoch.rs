//! The validator roster stays fixed. Every epoch has fresh WOTS+C voting keys.
//!
//! ```text
//!   full validator   sorted (SLH-DSA identity, voting roots) for each epoch
//!   boundary header  next epoch number, super root and participant count
//!   light client     one trusted checkpoint and a proof for each later boundary
//! ```

use bytes::{Buf as _, BufMut};
use commonware_codec::{Buf, Error, FixedSize, RangeCfg, Read, ReadExt, Write};
use commonware_consensus::{simplex::scheme::wots_c, types::Epoch};
use commonware_cryptography::{
    Hasher, PublicKey, Secret,
    certificate::{Provider, Scoped},
};
use commonware_cryptography_blake3::Blake3;
use commonware_cryptography_slh_dsa::{self as slh, SlhDsaBlake3_128f};
pub use commonware_cryptography_wots_c::consensus::{Epoch2p10Roots4 as VoteTree, EpochConfig};
use commonware_cryptography_wots_c::{
    WotsCBlake3W256,
    consensus::{EpochRoots, EpochSuperRoot, EpochSuperTree, EpochTree},
};
use commonware_parallel::Sequential;
use commonware_utils::ordered::{BiMap, Set};
use std::sync::Arc;
pub type Identity = slh::PublicKey<SlhDsaBlake3_128f>;
pub type PrivateKey = slh::PrivateKey<SlhDsaBlake3_128f>;
pub type VoteScheme<P = Identity, V = VoteTree> = wots_c::Scheme<P, WotsCBlake3W256, V>;
pub type LightVerifier<P = Identity, V = VoteTree> = wots_c::LightVerifier<P, WotsCBlake3W256, V>;
pub type Roster<P = Identity, V = VoteTree> = BiMap<P, EpochRoots<WotsCBlake3W256, V>>;
pub type SuperTree<P = Identity, V = VoteTree> = EpochSuperTree<P, WotsCBlake3W256, V>;

/// In this namespace every follower checks a quorum of reports on the
/// reconstructed payment body before it can notarize a MAC proposal.
pub const CODED_MAC_NAMESPACE: &[u8] = b"constantinople_CONSENSUS_coded_mac_v2";
pub const CONSENSUS_NAMESPACE: &[u8] = b"constantinople_CONSENSUS";
/// Two votes per successful view leave half of the tree for retries and skipped views.
pub const EPOCH_LENGTH: u64 = 256;
/// Keep a full committee's votes and signer paths inside a 1 MiB proof.
pub const MAX_PARTICIPANTS: u32 = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "arbitrary"), derive(arbitrary::Arbitrary))]
pub struct Checkpoint {
    pub epoch: u64,
    pub root: EpochSuperRoot,
    pub participants: u32,
}

impl Checkpoint {
    pub const fn boundary(&self) -> Option<u64> {
        boundary_height(self.epoch)
    }

    pub fn verifier(&self) -> Option<LightVerifier> {
        self.verifier_with_namespace(CONSENSUS_NAMESPACE)
    }

    /// Build a verifier for a deployment with a caller-pinned voting domain.
    pub fn verifier_with_namespace(&self, namespace: &[u8]) -> Option<LightVerifier> {
        if !(1..=MAX_PARTICIPANTS).contains(&self.participants) {
            return None;
        }
        LightVerifier::<Identity, VoteTree>::new(namespace, self.root, self.participants)
    }
}

impl FixedSize for Checkpoint {
    const SIZE: usize = u64::SIZE + EpochSuperRoot::SIZE + u32::SIZE;
}

impl Write for Checkpoint {
    fn write(&self, buf: &mut impl BufMut) {
        self.epoch.write(buf);
        self.root.write(buf);
        self.participants.write(buf);
    }
}

impl Read for Checkpoint {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let checkpoint = Self {
            epoch: u64::read(buf)?,
            root: EpochSuperRoot::read(buf)?,
            participants: u32::read(buf)?,
        };
        if !(1..=MAX_PARTICIPANTS).contains(&checkpoint.participants)
            || checkpoint.boundary().is_none()
        {
            return Err(Error::Invalid(
                "Checkpoint",
                "invalid epoch or committee size",
            ));
        }
        Ok(checkpoint)
    }
}

/// Epoch zero includes genesis at height zero.
pub const fn boundary_height(epoch: u64) -> Option<u64> {
    match epoch.checked_add(1) {
        Some(next) => match next.checked_mul(EPOCH_LENGTH) {
            Some(end) => Some(end - 1),
            None => None,
        },
        None => None,
    }
}

pub const fn is_boundary(height: u64) -> bool {
    height % EPOCH_LENGTH == EPOCH_LENGTH - 1
}

/// The block at the end of epoch e introduces the verifier for e + 1.
pub fn handoff(checkpoints: &[Checkpoint], height: u64) -> Option<Checkpoint> {
    if !is_boundary(height) {
        return None;
    }
    checkpoints
        .get(usize::try_from(height / EPOCH_LENGTH + 1).ok()?)
        .copied()
}

/// Private voting material held only by one primary validator.
pub type VoteSeed = Secret<[u8; 32]>;

pub(crate) fn derive<P: PublicKey>(
    seed: &VoteSeed,
    identity: &P,
    epoch: u64,
) -> ([u8; 32], [u8; 16]) {
    let id = epoch.to_be_bytes();
    let key = seed.expose(|s| {
        Blake3::hash(&[
            b"constantinople/votes/w256/seed/v1",
            s,
            identity.as_ref(),
            &id,
        ])
    });
    let label = Blake3::hash(&[b"constantinople/votes/label/v1", key.as_ref()]);
    (
        key.0,
        *label.first_chunk().expect("digest contains a label"),
    )
}

/// Registers one validator's public roots without releasing its private seed.
pub fn roots<P: PublicKey, V: EpochConfig>(
    seed: &VoteSeed,
    identity: &P,
    epoch: u64,
) -> EpochRoots<WotsCBlake3W256, V> {
    let (key, label) = derive(seed, identity, epoch);
    EpochTree::build(key, label).roots()
}

#[derive(Clone)]
struct Committee<P: PublicKey, V: EpochConfig> {
    roster: Roster<P, V>,
    verifier: Arc<VoteScheme<P, V>>,
    tree: SuperTree<P, V>,
}

/// All clones share the same slot counter for each signing tree.
#[derive(Clone)]
pub struct Schedule<P: PublicKey = Identity, V: EpochConfig = VoteTree> {
    committees: Arc<[Committee<P, V>]>,
    checkpoints: Arc<[Checkpoint]>,
    namespace: Arc<[u8]>,
}

impl<P: PublicKey, V: EpochConfig> Schedule<P, V> {
    pub fn new(namespace: &[u8], rosters: Vec<Roster<P, V>>) -> Option<Self> {
        let participants = u32::try_from(rosters.first()?.len()).ok()?;
        if !(1..=MAX_PARTICIPANTS).contains(&participants)
            || rosters.iter().any(|r| r.keys() != rosters[0].keys())
        {
            return None;
        }

        // An epoch may never register a signing tree a second time.
        let mut labels = std::collections::BTreeSet::new();
        let mut committees = Vec::with_capacity(rosters.len());
        let mut checkpoints = Vec::with_capacity(rosters.len());
        for (index, roster) in rosters.into_iter().enumerate() {
            if !roster.values().iter().all(|r| labels.insert(r.label)) {
                return None;
            }
            let tree = SuperTree::build(&roster, &Sequential)?;
            checkpoints.push(Checkpoint {
                epoch: index as u64,
                root: tree.root(),
                participants,
            });
            let verifier = Arc::new(VoteScheme::verifier(namespace, roster.clone()));
            committees.push(Committee {
                roster,
                verifier,
                tree,
            });
        }
        Some(Self {
            committees: committees.into(),
            checkpoints: checkpoints.into(),
            namespace: namespace.into(),
        })
    }

    pub fn participants(&self) -> &Set<P> {
        self.committees[0].roster.keys()
    }

    pub fn checkpoints(&self) -> Arc<[Checkpoint]> {
        self.checkpoints.clone()
    }

    pub fn super_tree(&self, epoch: Epoch) -> Option<&SuperTree<P, V>> {
        Some(
            &self
                .committees
                .get(usize::try_from(epoch.get()).ok()?)?
                .tree,
        )
    }

    /// Bind the local signing trees before sharing the schedule with consensus and marshal.
    /// Only restore a signer with the journals belonging to this identity.
    pub fn with_signer(mut self, identity: &P, seed: &VoteSeed) -> Option<Self> {
        for (epoch, committee) in Arc::make_mut(&mut self.committees).iter_mut().enumerate() {
            let roots = committee.roster.get_value(identity)?.clone();
            let (key, label) = derive(seed, identity, epoch as u64);
            if roots.label != label {
                return None;
            }
            let tree = EpochTree::from_roots(key, roots)?;
            committee.verifier = Arc::new(VoteScheme::signer(
                &self.namespace,
                committee.roster.clone(),
                tree,
            )?);
        }
        Some(self)
    }
}

impl<P: PublicKey, V: EpochConfig> Provider for Schedule<P, V> {
    type Scope = Epoch;
    type Verifier = VoteScheme<P, V>;

    fn scoped(&self, epoch: Epoch) -> Option<Scoped<Self::Verifier>> {
        let committee = self.committees.get(usize::try_from(epoch.get()).ok()?)?;
        Some(Scoped::full(committee.verifier.clone()))
    }

    fn certificate_codec_config_unbounded(&self) -> usize {
        self.participants().len()
    }
}

impl<P: PublicKey, V: EpochConfig> Read for Schedule<P, V> {
    type Cfg = u32;
    fn read_cfg(buf: &mut impl Buf, participants: &u32) -> Result<Self, Error> {
        Self::read_rosters(buf, participants, CONSENSUS_NAMESPACE)
    }
}

impl<P: PublicKey, V: EpochConfig> Schedule<P, V> {
    /// Decode a fresh voting schedule in the single-distribution MAC domain.
    /// A signing tree and its journal must never be reused across protocols.
    pub fn decode_coded_macs(bytes: &[u8], participants: u32) -> Result<Self, Error> {
        let mut input = commonware_codec::Copying(bytes);
        let schedule = Self::read_rosters(&mut input, &participants, CODED_MAC_NAMESPACE)?;
        if input.has_remaining() {
            return Err(Error::Invalid("Schedule", "trailing roster bytes"));
        }
        Ok(schedule)
    }

    pub fn coded_macs(&self) -> bool {
        self.namespace.as_ref() == CODED_MAC_NAMESPACE
    }

    fn read_rosters(
        buf: &mut impl Buf,
        participants: &u32,
        namespace: &[u8],
    ) -> Result<Self, Error> {
        if !(1..=MAX_PARTICIPANTS).contains(participants) {
            return Err(Error::Invalid("Schedule", "invalid committee size"));
        }
        let size = *participants as usize;
        let rosters = Vec::<Roster<P, V>>::read_cfg(
            buf,
            &(
                RangeCfg::new(1..=u16::MAX as usize),
                (RangeCfg::new(size..=size), (), ()),
            ),
        )?;
        Self::new(namespace, rosters).ok_or(Error::Invalid(
            "Schedule",
            "invalid roster or duplicate voting tree",
        ))
    }
}
