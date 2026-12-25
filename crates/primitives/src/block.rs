//! Block and header types for the Constantinople chain.
//!
//! This module defines:
//!
//! - [`Header`] - The execution header.
//! - [`Block`] - Execution payload and required consensus metadata.

use crate::{
    Account, AccountKey, LazySignedTransaction, Sealable, Sealed, SignedTransaction,
    proposal::MAXIMUM_BLOCK_SIZE,
};
use commonware_codec::{
    Buf, Encode, EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt, Write,
};
use commonware_consensus::{
    Block as ConsensusBlock, CertifiableBlock, Heightable, simplex::types::Context, types::Height,
};
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_storage::{
    mmr,
    qmdb::{
        self,
        any::{self, unordered::Update},
        current::proof::OpsRootWitness,
        value::FixedEncoding,
    },
};
use commonware_utils::{bitmap::Prunable, range::NonEmptyRange};
use std::sync::Arc;

/// A block header containing metadata, consensus context, and state commitment roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header<C, D, P>
where
    C: Digest,
    D: Digest,
    P: PublicKey,
{
    /// Consensus context required for certifiable block execution.
    pub context: Context<C, P>,
    /// The digest of the parent block.
    pub parent: D,
    /// The height of the block.
    pub height: u64,
    /// The timestamp of the block.
    pub timestamp: u64,
    /// The canonical root of the chain state after applying this block.
    pub state_root: D,
    /// The retained range needed to sync the state database.
    pub state_range: NonEmptyRange<u64>,
    /// A root of all transactions in the history, including those within this block.
    pub transactions_root: D,
    /// The next committee's trust anchor, posted only on the last block of an epoch.
    pub next_epoch: Option<crate::epoch::Checkpoint>,
    /// The active range of the transactions database.
    pub transactions_range: NonEmptyRange<u64>,
}

impl<C, D, P> Header<C, D, P>
where
    C: Digest,
    D: Digest,
    P: PublicKey,
{
    /// Hashes the encoded header to produce a digest.
    pub fn hash_slow<H: Hasher<Digest = D>>(&self, hasher: &mut H) -> D {
        hasher.update(self.encode().as_ref());
        crate::finalize_in_place(hasher)
    }
}

impl<C, D, P> Sealable for Header<C, D, P>
where
    C: Digest,
    D: Digest,
    P: PublicKey,
{
    type SealDigest = D;

    fn seal<H: Hasher<Digest = Self::SealDigest>>(self, hasher: &mut H) -> Sealed<Self, H>
    where
        Self: Sized,
    {
        let digest = self.hash_slow(hasher);
        Sealed::new_unchecked(self, digest)
    }
}

impl<C, D, P> EncodeSize for Header<C, D, P>
where
    C: Digest,
    D: Digest,
    P: PublicKey,
{
    fn encode_size(&self) -> usize {
        self.context.encode_size()
            + self.parent.encode_size()
            + self.height.encode_size()
            + self.timestamp.encode_size()
            + self.state_root.encode_size()
            + self.state_range.encode_size()
            + self.transactions_root.encode_size()
            + self.transactions_range.encode_size()
            + self.next_epoch.encode_size()
    }
}

impl<C, D, P> Write for Header<C, D, P>
where
    C: Digest,
    D: Digest,
    P: PublicKey,
{
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.context.write(buf);
        self.parent.write(buf);
        self.height.write(buf);
        self.timestamp.write(buf);
        self.state_root.write(buf);
        self.state_range.write(buf);
        self.transactions_root.write(buf);
        self.transactions_range.write(buf);
        self.next_epoch.write(buf);
    }
}

impl<C, D, P> Read for Header<C, D, P>
where
    C: Digest,
    D: Digest,
    P: PublicKey,
{
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            context: Context::read(buf)?,
            parent: D::read(buf)?,
            height: u64::read(buf)?,
            timestamp: u64::read(buf)?,
            state_root: D::read(buf)?,
            state_range: NonEmptyRange::read(buf)?,
            transactions_root: D::read(buf)?,
            transactions_range: NonEmptyRange::read(buf)?,
            next_epoch: Option::read(buf)?,
        })
    }
}

#[cfg(any(feature = "arbitrary", test))]
impl<C, D, P> arbitrary::Arbitrary<'_> for Header<C, D, P>
where
    C: Digest + for<'a> arbitrary::Arbitrary<'a>,
    D: Digest + for<'a> arbitrary::Arbitrary<'a>,
    P: PublicKey + for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            context: u.arbitrary()?,
            parent: u.arbitrary()?,
            height: u.arbitrary()?,
            timestamp: u.arbitrary()?,
            state_root: u.arbitrary()?,
            state_range: u.arbitrary()?,
            transactions_root: u.arbitrary()?,
            transactions_range: u.arbitrary()?,
            next_epoch: u.arbitrary()?,
        })
    }
}

/// Codec configuration for decoding a [`Block`].
#[derive(Clone, Debug)]
pub struct BlockCfg {
    /// Maximum number of transactions in the block body.
    pub max_transactions: RangeCfg<usize>,
}

impl Default for BlockCfg {
    fn default() -> Self {
        Self {
            max_transactions: RangeCfg::new(0..=usize::MAX),
        }
    }
}

/// Authenticates the operations root used by state sync against the header's current root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateSyncProof<D: Digest> {
    /// Operations root authenticated by `witness`.
    pub ops_root: D,
    /// Native current-root opening for the operations root.
    pub witness: OpsRootWitness<mmr::Family, D>,
}

impl<D: Digest> StateSyncProof<D> {
    /// The empty account database contains one active commit and no account updates.
    pub fn initial<H: Hasher<Digest = D>>() -> Self {
        let hasher = qmdb::hasher::<H>();
        let mut bitmap = Prunable::<32>::new();
        bitmap.push(true);
        let (chunk, bits) = bitmap.last_chunk();
        let ops_root =
            any::initial_root::<mmr::Family, Update<AccountKey, FixedEncoding<Account>>, H>();

        // The one-commit tree lies below the grafting height, so the virtual grafted root is
        // the operations root. Its active bit is committed by the partial chunk.
        Self {
            ops_root,
            witness: OpsRootWitness {
                grafted_root: ops_root,
                pending_chunk_digest: Default::default(),
                partial_chunk: Some((bits, hasher.digest(chunk))),
            },
        }
    }

    pub fn root<H: Hasher<Digest = D>>(&self) -> D {
        self.witness.root::<H>(&self.ops_root)
    }

    pub fn verify<H: Hasher<Digest = D>>(&self, root: &D) -> bool {
        self.witness.verify::<H>(&self.ops_root, root)
    }

    /// Upper bound on this proof's encoded size.
    pub fn max_encode_size() -> usize {
        Self {
            ops_root: D::EMPTY,
            witness: OpsRootWitness {
                grafted_root: D::EMPTY,
                pending_chunk_digest: Default::default(),
                partial_chunk: Some((u64::MAX, D::EMPTY)),
            },
        }
        .encode_size()
    }
}

impl<D: Digest> Write for StateSyncProof<D> {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.ops_root.write(buf);
        self.witness.write(buf);
    }
}

impl<D: Digest> Read for StateSyncProof<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            ops_root: D::read(buf)?,
            witness: OpsRootWitness::read(buf)?,
        })
    }
}

impl<D: Digest> EncodeSize for StateSyncProof<D> {
    fn encode_size(&self) -> usize {
        self.ops_root.encode_size() + self.witness.encode_size()
    }
}

/// Immutable transactions and the exact size of their block encoding.
///
/// The proposer can prepare the wire bytes while computing the state root.
/// Readers keep their individual frames and only record the byte count.
pub struct BlockBody<H: Hasher> {
    values: Arc<Vec<LazySignedTransaction<H>>>,
    wire: Option<bytes::Bytes>,
    size: usize,
}

impl<H: Hasher> Read for BlockBody<H> {
    type Cfg = RangeCfg<usize>;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let mut buf = bytes::Buf::take(buf, MAXIMUM_BLOCK_SIZE);
        let before = bytes::Buf::remaining(&buf);
        let values = LazySignedTransaction::read_body(&mut buf, cfg)?;
        Ok(Self {
            values: Arc::new(values),
            wire: None,
            size: before - bytes::Buf::remaining(&buf),
        })
    }
}

impl<H: Hasher> Write for BlockBody<H> {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        if let Some(bytes) = &self.wire {
            buf.put_slice(bytes);
        } else {
            LazySignedTransaction::write_body(&self.values, buf);
        }
    }
}

impl<H: Hasher> EncodeSize for BlockBody<H> {
    fn encode_size(&self) -> usize {
        self.size
    }
}

impl<H: Hasher> From<Vec<LazySignedTransaction<H>>> for BlockBody<H> {
    fn from(values: Vec<LazySignedTransaction<H>>) -> Self {
        // Literal frames bound the packed size. Reserve once to encode the
        // proposal in a single pass while the state and history roots run.
        let mut out = Vec::with_capacity(values.encode_size());
        LazySignedTransaction::write_body(&values, &mut out);
        Self {
            values: Arc::new(values),
            size: out.len(),
            wire: Some(bytes::Bytes::from(out)),
        }
    }
}

impl<H: Hasher> core::ops::Deref for BlockBody<H> {
    type Target = Arc<Vec<LazySignedTransaction<H>>>;

    fn deref(&self) -> &Self::Target {
        &self.values
    }
}

impl<H: Hasher> Clone for BlockBody<H> {
    fn clone(&self) -> Self {
        Self {
            values: Arc::clone(&self.values),
            wire: self.wire.clone(),
            size: self.size,
        }
    }
}

impl<H: Hasher> PartialEq for BlockBody<H> {
    fn eq(&self, other: &Self) -> bool {
        self.values == other.values
    }
}

impl<H: Hasher> core::fmt::Debug for BlockBody<H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlockBody")
            .field("count", &self.values.len())
            .field("size", &self.size)
            .finish()
    }
}

/// A block containing signed transactions and required epoch-consensus metadata.
#[derive(Debug)]
pub struct Block<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    /// The execution header.
    pub header: Header<C, H::Digest, P>,
    /// Proof material for syncing the state committed by the header.
    pub state_sync: StateSyncProof<H::Digest>,
    /// Ordered transactions included in this execution payload.
    ///
    /// Each transaction is held in a [`LazySignedTransaction`] so block
    /// decoding does not pay the per-transaction decode + seal-hash cost on the
    /// caller's thread. Materialization is typically driven in parallel at
    /// verify time via a [`commonware_parallel::Strategy`]. The list is shared
    /// behind an [`Arc`], so cloning a block copies neither the transactions
    /// nor their decoded values.
    pub body: BlockBody<H>,
}

impl<C, P, H> Clone for Block<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    fn clone(&self) -> Self {
        Self {
            header: self.header.clone(),
            state_sync: self.state_sync.clone(),
            body: self.body.clone(),
        }
    }
}

/// A sealed canonical block.
pub type SealedBlock<C, P, H> = Sealed<Block<C, P, H>, H>;

#[cfg(any(feature = "arbitrary", test))]
impl<C, P, H> arbitrary::Arbitrary<'_> for Block<C, P, H>
where
    C: Digest + for<'a> arbitrary::Arbitrary<'a>,
    P: PublicKey + for<'a> arbitrary::Arbitrary<'a>,
    H: Hasher,
    H::Digest: for<'a> arbitrary::Arbitrary<'a>,
    SignedTransaction<H>: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let body: Vec<SignedTransaction<H>> = u.arbitrary()?;
        let state_sync = StateSyncProof::initial::<H>();
        let mut header: Header<C, H::Digest, P> = u.arbitrary()?;
        header.state_root = state_sync.root::<H>();
        Ok(Self {
            header,
            state_sync,
            body: body
                .into_iter()
                .map(LazySignedTransaction::new)
                .collect::<Vec<_>>()
                .into(),
        })
    }
}

impl<C, P, H> PartialEq for Block<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    fn eq(&self, other: &Self) -> bool {
        self.header == other.header
            && self.state_sync == other.state_sync
            && self.body == other.body
    }
}

impl<C, P, H> Eq for Block<C, P, H>
where
    C: Digest,
    P: PublicKey + Eq,
    H: Hasher,
    H::Digest: Eq,
{
}

impl<C, P, H> Block<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    /// Creates a block from decoded transactions and its state-root opening.
    pub fn new(
        header: Header<C, H::Digest, P>,
        body: Vec<SignedTransaction<H>>,
        state_sync: StateSyncProof<H::Digest>,
    ) -> Self {
        Self {
            header,
            state_sync,
            body: body
                .into_iter()
                .map(LazySignedTransaction::new)
                .collect::<Vec<_>>()
                .into(),
        }
    }

    pub fn verify_state_root(&self) -> bool {
        self.state_sync.verify::<H>(&self.header.state_root)
    }
}

impl<C, P, H> EncodeSize for Block<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    fn encode_size(&self) -> usize {
        self.header.encode_size() + self.state_sync.encode_size() + self.body.encode_size()
    }
}

impl<C, P, H> Write for Block<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.header.write(buf);
        self.state_sync.write(buf);
        self.body.write(buf);
    }
}

impl<C, P, H> Read for Block<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    type Cfg = BlockCfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        // Limit this block without consuming trailing metadata from its enclosing message.
        let mut buf = bytes::Buf::take(buf, MAXIMUM_BLOCK_SIZE);
        let header = Header::read_cfg(&mut buf, &())?;
        let state_sync = StateSyncProof::read(&mut buf)?;
        if !state_sync.verify::<H>(&header.state_root) {
            return Err(CodecError::Invalid(
                "Block",
                "state sync proof does not match header",
            ));
        }
        Ok(Self {
            header,
            state_sync,
            body: BlockBody::read_cfg(&mut buf, &cfg.max_transactions)?,
        })
    }
}

impl<C, P, H> Sealable for Block<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    type SealDigest = H::Digest;

    fn seal<T: Hasher<Digest = Self::SealDigest>>(self, hasher: &mut T) -> Sealed<Self, T>
    where
        Self: Sized,
    {
        let digest = self.header.hash_slow(hasher);

        Sealed::new_unchecked(self, digest)
    }
}

impl<C, P, H> Heightable for Sealed<Block<C, P, H>, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    fn height(&self) -> Height {
        Height::new(self.header.height)
    }
}

impl<C, P, H> Heightable for Sealed<Header<C, H::Digest, P>, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    fn height(&self) -> Height {
        Height::new(self.height)
    }
}

impl<C, P, H> ConsensusBlock for Sealed<Block<C, P, H>, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    fn parent(&self) -> Self::Digest {
        self.header.parent
    }
}

impl<C, P, H> ConsensusBlock for Sealed<Header<C, H::Digest, P>, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    fn parent(&self) -> Self::Digest {
        self.parent
    }
}

impl<C, P, H> CertifiableBlock for Sealed<Block<C, P, H>, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    type Context = Context<C, P>;

    fn context(&self) -> Self::Context {
        self.header.context.clone()
    }
}

impl<C, P, H> CertifiableBlock for Sealed<Header<C, H::Digest, P>, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    type Context = Context<C, P>;

    fn context(&self) -> Self::Context {
        self.context.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epoch::{Identity, PrivateKey};
    use commonware_codec::Decode;
    use commonware_consensus::{
        simplex::types::Context,
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{Signer, blake3};
    use commonware_cryptography_blake3::Blake3;
    use commonware_math::algebra::Random;
    use commonware_utils::non_empty_range;
    use rand::{SeedableRng, rngs::StdRng};

    fn test_context() -> Context<blake3::Digest, Identity> {
        let mut rng = StdRng::from_seed([7u8; 32]);
        let leader = PrivateKey::random(&mut rng).public_key();
        Context {
            round: Round::new(Epoch::zero(), View::zero()),
            leader,
            parent: (View::zero(), blake3::Digest::EMPTY),
        }
    }

    fn test_header() -> Header<blake3::Digest, blake3::Digest, Identity> {
        Header {
            context: test_context(),
            parent: blake3::Digest::EMPTY,
            height: 42,
            timestamp: 1000,
            state_root: StateSyncProof::initial::<Blake3>().root::<Blake3>(),
            state_range: non_empty_range!(0, 1),
            transactions_root: blake3::Digest::EMPTY,
            next_epoch: None,
            transactions_range: non_empty_range!(0, 1),
        }
    }

    #[test]
    fn header_codec_roundtrip() {
        let header = test_header();

        let mut buf = Vec::with_capacity(header.encode_size());
        header.write(&mut buf);

        let decoded = Header::<blake3::Digest, blake3::Digest, Identity>::decode_cfg(buf, &())
            .expect("decoding should succeed");
        assert_eq!(decoded, header);
    }

    #[test]
    fn header_encode_size_matches_written() {
        let header = test_header();
        let expected = header.encode_size();

        let mut buf = Vec::new();
        header.write(&mut buf);
        assert_eq!(buf.len(), expected);
    }

    #[test]
    fn block_codec_roundtrip_empty_body() {
        let block = Block::<blake3::Digest, Identity, Blake3>::new(
            test_header(),
            vec![],
            StateSyncProof::initial::<Blake3>(),
        );

        let mut buf = Vec::with_capacity(block.encode_size());
        block.write(&mut buf);

        let decoded =
            Block::<blake3::Digest, Identity, Blake3>::decode_cfg(buf, &BlockCfg::default())
                .expect("decoding should succeed");
        assert_eq!(decoded, block);
    }

    #[test]
    fn block_decode_authenticates_state_sync_proof() {
        type TestBlock = Block<blake3::Digest, Identity, Blake3>;
        let block = TestBlock::new(
            test_header(),
            Vec::new(),
            StateSyncProof::initial::<Blake3>(),
        );
        assert!(block.verify_state_root());

        let mut wrong_ops = block.clone();
        wrong_ops.state_sync.ops_root = blake3::Digest::EMPTY;
        let mut wrong_witness = block.clone();
        wrong_witness.state_sync.witness.grafted_root = blake3::Digest::EMPTY;
        let mut wrong_root = block.clone();
        wrong_root.header.state_root = blake3::Digest::EMPTY;
        for invalid in [wrong_ops, wrong_witness, wrong_root] {
            assert!(!invalid.verify_state_root());
            assert!(TestBlock::decode_cfg(invalid.encode(), &BlockCfg::default()).is_err());
        }

        let header_bytes = block.header.encode_size();
        let proof_bytes = block.state_sync.encode_size();
        let encoded = block.encode();
        assert_eq!(&encoded[..header_bytes], block.header.encode().as_ref());
        for end in header_bytes..header_bytes + proof_bytes {
            assert!(TestBlock::decode_cfg(encoded.slice(..end), &BlockCfg::default()).is_err());
        }
    }

    #[test]
    fn state_sync_proof_size_bound_covers_chunk_shapes() {
        let mut proof = StateSyncProof::initial::<Blake3>();
        for partial in [
            None,
            Some((1, blake3::Digest::EMPTY)),
            Some((u64::MAX, blake3::Digest::EMPTY)),
        ] {
            proof.witness.partial_chunk = partial;
            assert!(proof.encode_size() <= StateSyncProof::<blake3::Digest>::max_encode_size());
        }
        assert_eq!(
            proof.encode_size(),
            StateSyncProof::<blake3::Digest>::max_encode_size(),
        );
    }

    #[test]
    fn cloned_block_shares_body_and_preserves_deferred_wire_bytes() {
        type TestBlock = Block<blake3::Digest, Identity, Blake3>;

        // The block can retain a framed payment even when the witness is invalid.
        let mut encoded = test_header().encode().to_vec();
        StateSyncProof::initial::<Blake3>().write(&mut encoded);
        let body = vec![crate::fixtures::malformed_payment(core::num::NonZeroU64::MIN); 2];
        LazySignedTransaction::write_body(&body, &mut encoded);
        let block = TestBlock::decode_cfg(encoded.clone(), &BlockCfg::default()).unwrap();
        let weak = Arc::downgrade(&block.body);

        // A clone shares the body allocation and encodes the original bytes.
        let cloned = block.clone();
        assert!(Arc::ptr_eq(&block.body, &cloned.body));
        assert_eq!(block.body.as_ptr(), cloned.body.as_ptr());
        assert_eq!(cloned.encode().as_ref(), encoded.as_slice());

        // The body outlives the original block, still fails to decode, and
        // still encodes the original bytes. It is freed with the last clone.
        drop(block);
        assert_eq!(weak.strong_count(), 1);
        for transaction in cloned.body.iter() {
            assert!(transaction.get().is_none());
        }
        assert_eq!(cloned.encode().as_ref(), encoded.as_slice());
        drop(cloned);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn constructed_block_clones_share_materialized_transactions() {
        // Build a block from one signed transaction.
        let signer = crate::Wallet::new([31; 32]);
        let key = signer.public_key();
        let transaction =
            crate::Transaction::<blake3::Digest>::new(key, key, core::num::NonZeroU64::MIN)
                .seal_and_sign(
                    &signer,
                    crate::TRANSACTION_NAMESPACE,
                    &mut Blake3::default(),
                )
                .unwrap();
        let block = Block::new(
            test_header(),
            vec![transaction],
            StateSyncProof::initial::<Blake3>(),
        );

        // A clone shares the body and its decoded transactions.
        let cloned = block.clone();
        assert!(Arc::ptr_eq(&block.body, &cloned.body));
        assert!(core::ptr::eq(
            block.body[0].get().unwrap(),
            cloned.body[0].get().unwrap()
        ));
        assert_eq!(block.encode(), cloned.encode());
    }

    #[test]
    fn packed_block_encodes_like_a_block_built_from_values() {
        type TestBlock = Block<blake3::Digest, Identity, Blake3>;

        // Mix an opening, its successor and a reset in one packed block.
        let wallet = crate::Wallet::new([3; 32]);
        let to = wallet.public_key();
        let pay = |position| {
            wallet
                .sign_reserved(position, to, core::num::NonZeroU64::MIN)
                .unwrap()
        };
        let transactions = vec![pay(0), pay(8), wallet.reset().unwrap()];
        let expected = TestBlock::new(
            test_header(),
            transactions.clone(),
            StateSyncProof::initial::<Blake3>(),
        );
        let encoded = expected.encode();

        // Pack the same body, as a transaction source does before a proposal takes it.
        let mut body: Vec<_> = transactions
            .into_iter()
            .map(LazySignedTransaction::new)
            .collect();
        LazySignedTransaction::pack(&mut body);
        let packed = TestBlock {
            header: test_header(),
            state_sync: StateSyncProof::initial::<Blake3>(),
            body: body.into(),
        };

        // The packed block has the same bytes, size and digest, so its erasure-coded shards
        // and the block other validators decode are the same too.
        assert_eq!(packed.encode(), encoded);
        assert_eq!(packed.encode_size(), encoded.len());
        assert_eq!(packed, expected);
        assert_eq!(
            packed.clone().seal(&mut Blake3::default()).seal(),
            expected.clone().seal(&mut Blake3::default()).seal()
        );
        let decoded = TestBlock::decode_cfg(packed.encode(), &BlockCfg::default()).unwrap();
        assert_eq!(decoded, expected);
        assert_eq!(decoded.encode(), encoded);
    }

    fn encoded_block_with_size(size: usize) -> Vec<u8> {
        let mut encoded = test_header().encode().to_vec();
        StateSyncProof::initial::<Blake3>().write(&mut encoded);
        let body = crate::fixtures::sized_block_body(size - encoded.len());
        LazySignedTransaction::write_body(&body, &mut encoded);
        encoded
    }

    #[test]
    fn block_codec_enforces_encoded_size_limit() {
        type TestBlock = Block<blake3::Digest, Identity, Blake3>;

        for size in [MAXIMUM_BLOCK_SIZE - 1, MAXIMUM_BLOCK_SIZE] {
            let mut encoded = encoded_block_with_size(size);
            encoded.extend_from_slice(&[1, 2, 3, 4]);
            let mut reader = bytes::Bytes::from(encoded);
            let block = TestBlock::read_cfg(&mut reader, &BlockCfg::default())
                .expect("a block within the consensus limit should decode");
            assert_eq!(block.encode_size(), size);
            assert_eq!(reader.as_ref(), &[1, 2, 3, 4]);
        }

        let encoded = encoded_block_with_size(MAXIMUM_BLOCK_SIZE + 1);
        assert!(TestBlock::decode_cfg(encoded, &BlockCfg::default()).is_err());
    }

    #[test]
    fn block_encode_size_matches_written() {
        let block = Block::<blake3::Digest, Identity, Blake3>::new(
            test_header(),
            vec![],
            StateSyncProof::initial::<Blake3>(),
        );
        let expected = block.encode_size();

        let mut buf = Vec::new();
        block.write(&mut buf);
        assert_eq!(buf.len(), expected);
    }

    #[test]
    fn block_decode_consumes_wallet_proof_bytes() {
        let signer = crate::Wallet::new([9; 32]);
        let signed = crate::Transaction::new(
            signer.public_key(),
            signer.public_key(),
            core::num::NonZeroU64::MIN,
        )
        .seal_and_sign(
            &signer,
            crate::TRANSACTION_NAMESPACE,
            &mut Blake3::default(),
        )
        .unwrap();
        let block = Block::<blake3::Digest, Identity, Blake3>::new(
            test_header(),
            vec![signed],
            StateSyncProof::initial::<Blake3>(),
        );

        let encoded = block.encode();
        let mut reader = encoded;
        let _decoded =
            <Block<blake3::Digest, Identity, Blake3> as commonware_codec::Read>::read_cfg(
                &mut reader,
                &BlockCfg::default(),
            )
            .expect("block should decode");

        assert!(reader.is_empty(), "block decoder left trailing bytes");
    }
}
