//! Reports and the authorization status of an ordered batch.

use crate::local::{CAP, QUORUM, THRESHOLD, VALIDATORS};
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error, Read, Write, varint::UInt};
use commonware_utils::{Faults, N5f1};

/// Largest number of MAC transactions of one block a report can cover.
///
/// A report is decoded without a configuration, so this bounds what a vote can make a
/// validator allocate. The block budget keeps blocks below it.
pub const MAX_ENTRIES: usize = 1 << 18;

// The two Boolean forms use headers 0 through 2 * MAX_ENTRIES + 1. A dense
// report uses SCORE_HEADER + length, with exactly one five-bit field per entry.
// Coded-only sparse partial-score reports use SPARSE_SCORE_HEADER + length,
// followed by an entry count and ordered (gap << SCORE_BITS) | score varints
// for entries below CAP. Detached decoders reject this header range.
const SCORE_HEADER: u64 = ((MAX_ENTRIES as u64) + 1) << 1;
const SPARSE_SCORE_HEADER: u64 = SCORE_HEADER + MAX_ENTRIES as u64 + 1;
const SCORE_BITS: usize = 5;
const SCORE_MASK: u32 = (1 << SCORE_BITS) - 1;

/// A validator's report on each MAC transaction of a block.
///
/// Boolean reports encode rejected positions or a bitmap. A report with any partial
/// score uses five bits per transaction on the detached wire, or a compact coded-only
/// sparse gap-and-score encoding when strictly smaller in coded votes. A validator
/// signs the encoding it sends.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Report(Form);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Form {
    /// The rejected positions, in increasing order. Every other position is approved.
    Rejected(Vec<u32>),
    /// Bit `j` (most significant first) is set iff position `j` is approved. Unused bits
    /// of the last byte are zero.
    Bitmap { len: usize, bits: Vec<u8> },
    /// Scores packed most significant field first, with zero low padding in the last byte.
    Scores { len: usize, bits: Vec<u8> },
    /// Coded-only sparse partial scores for a block of `len` entries: strictly increasing
    /// `(position, score)` pairs with `position < len`, `score < CAP`, at least one partial
    /// score in `1..CAP`, and a wire size strictly smaller than dense [`Form::Scores`].
    /// Unlisted positions score [`CAP`].
    SparseScores { len: usize, entries: Vec<(u32, u8)> },
}

impl Report {
    /// The report that rejects nothing. Votes that are not for a block carry it.
    pub const fn empty() -> Self {
        Self(Form::Rejected(Vec::new()))
    }

    /// Whether this is [`Report::empty`].
    pub const fn is_empty(&self) -> bool {
        matches!(&self.0, Form::Rejected(rejected) if rejected.is_empty())
    }

    /// The report with the given verdict (`true` to approve) for each position, in the
    /// shorter of its two encodings.
    ///
    /// # Panics
    ///
    /// Panics if there are more than [`MAX_ENTRIES`] verdicts.
    pub fn new(verdicts: &[bool]) -> Self {
        assert!(verdicts.len() <= MAX_ENTRIES, "too many entries");
        let rejected = Self(Form::Rejected(
            verdicts
                .iter()
                .enumerate()
                .filter(|(_, approved)| !**approved)
                .map(|(position, _)| position as u32)
                .collect(),
        ));
        let bitmap_size =
            UInt(((verdicts.len() as u64) << 1) | 1).encode_size() + verdicts.len().div_ceil(8);
        if rejected.encode_size() <= bitmap_size {
            return rejected;
        }

        let mut bits = vec![0u8; verdicts.len().div_ceil(8)];
        for (position, _) in verdicts
            .iter()
            .enumerate()
            .filter(|(_, approved)| **approved)
        {
            bits[position / 8] |= 0x80 >> (position % 8);
        }
        Self(Form::Bitmap {
            len: verdicts.len(),
            bits,
        })
    }

    /// The report with the given score for each position. The scores 0 and 19
    /// correspond to a rejection and a full approval.
    ///
    /// # Panics
    ///
    /// Panics if there are more than [`MAX_ENTRIES`] scores or any score exceeds 19.
    pub fn scored(scores: &[u8]) -> Self {
        assert!(scores.len() <= MAX_ENTRIES, "too many entries");
        assert!(
            scores.iter().all(|score| *score <= CAP),
            "score out of range"
        );
        if scores.iter().all(|score| matches!(*score, 0 | CAP)) {
            let verdicts: Vec<_> = scores.iter().map(|score| *score == CAP).collect();
            return Self::new(&verdicts);
        }

        let len = scores.len();
        let mut bits = vec![0u8; (len * SCORE_BITS).div_ceil(8)];
        for (position, score) in scores.iter().enumerate() {
            let bit = position * SCORE_BITS;
            let shift = bit % 8;
            let high = score << (8 - SCORE_BITS);
            bits[bit / 8] |= high >> shift;
            if shift > 8 - SCORE_BITS {
                bits[bit / 8 + 1] |= high << (8 - shift);
            }
        }
        Self(Form::Scores { len, bits })
    }

    /// The score for each of the `entries` MAC transactions of a block.
    ///
    /// Returns `None` if the report does not fit a block with that many entries.
    pub fn scores(&self, entries: usize) -> Option<Vec<u8>> {
        self.map_scores(entries, |score| score)
    }

    /// The verdict for each of the `entries` MAC transactions of a block.
    ///
    /// Only a full approval counts as `true`.
    ///
    /// Returns `None` if the report does not fit such a block: it has another number of
    /// bits, or rejects a position the block does not have. Such a report is malformed
    /// and counts as rejecting everything.
    pub fn verdicts(&self, entries: usize) -> Option<Vec<bool>> {
        self.map_scores(entries, |score| score == CAP)
    }

    /// Whether this report uses a coded-only wire encoding.
    pub(crate) const fn is_coded_only(&self) -> bool {
        matches!(self.0, Form::SparseScores { .. })
    }

    /// Convert a dense partial-score report into the coded-only sparse form when
    /// that encoding is strictly smaller on the wire.
    pub(crate) fn into_coded(self) -> Self {
        let Form::Scores { len, bits } = self.0 else {
            return self;
        };
        let dense_size = dense_scores_size(len);
        let header_size = UInt(SPARSE_SCORE_HEADER + len as u64).encode_size();
        let mut entries = Vec::new();
        let mut entries_bytes = 0usize;
        let mut next = 0u32;
        for position in 0..len {
            let score = packed_score(&bits, position);
            if score == CAP {
                continue;
            }
            let pos = position as u32;
            let packed = ((pos - next) << SCORE_BITS) | u32::from(score);
            entries_bytes += UInt(packed).encode_size();
            // Even with a one-byte count prefix, sparse cannot beat dense.
            if header_size + 1 + entries_bytes >= dense_size {
                return Self(Form::Scores { len, bits });
            }
            entries.push((pos, score));
            next = pos + 1;
        }
        let sparse_size = header_size + UInt(entries.len() as u64).encode_size() + entries_bytes;
        if sparse_size < dense_size {
            Self(Form::SparseScores { len, entries })
        } else {
            Self(Form::Scores { len, bits })
        }
    }

    /// Convert a coded-only sparse report back into the detached dense score form.
    pub(crate) fn into_detached(self) -> Self {
        let Form::SparseScores { len, entries } = self.0 else {
            return self;
        };
        let mut scores = vec![CAP; len];
        for (position, score) in entries {
            scores[position as usize] = score;
        }
        Self::scored(&scores)
    }

    /// Read a report for the coded-block protocol, accepting the compact sparse
    /// partial-score form in addition to the detached forms.
    pub(crate) fn read_coded(buf: &mut impl Buf) -> Result<Self, Error> {
        Self::read_with_coded(buf, true)
    }

    fn fits(&self, entries: usize) -> bool {
        if entries > MAX_ENTRIES {
            return false;
        }
        match &self.0 {
            Form::Rejected(rejected) => rejected
                .last()
                .is_none_or(|&last| (last as usize) < entries),
            Form::Bitmap { len, .. }
            | Form::Scores { len, .. }
            | Form::SparseScores { len, .. } => *len == entries,
        }
    }

    fn for_each_below_cap(&self, entries: usize, mut f: impl FnMut(usize, u8)) {
        match &self.0 {
            Form::Rejected(rejected) => {
                for &position in rejected {
                    f(position as usize, 0);
                }
            }
            Form::SparseScores {
                entries: sparse, ..
            } => {
                for &(position, score) in sparse {
                    f(position as usize, score);
                }
            }
            Form::Bitmap { bits, .. } => {
                for position in 0..entries {
                    if bits[position / 8] & (0x80 >> (position % 8)) == 0 {
                        f(position, 0);
                    }
                }
            }
            Form::Scores { bits, .. } => {
                for position in 0..entries {
                    let score = packed_score(bits, position);
                    if score != CAP {
                        f(position, score);
                    }
                }
            }
        }
    }

    fn map_scores<T: Copy>(&self, entries: usize, map: impl Fn(u8) -> T) -> Option<Vec<T>> {
        if !self.fits(entries) {
            return None;
        }
        let mut scores = vec![map(CAP); entries];
        self.for_each_below_cap(entries, |position, score| {
            scores[position] = map(score);
        });
        Some(scores)
    }

    fn read_with_coded(buf: &mut impl Buf, allow_coded: bool) -> Result<Self, Error> {
        let header = UInt::<u64>::read_cfg(buf, &())?.0;
        if header >= SPARSE_SCORE_HEADER {
            if !allow_coded {
                return Err(Error::Invalid("Report", "invalid score count"));
            }
            return Self::read_sparse_scores(buf, header);
        }
        if header >= SCORE_HEADER {
            let len = header - SCORE_HEADER;
            if len == 0 || len > MAX_ENTRIES as u64 {
                return Err(Error::Invalid("Report", "invalid score count"));
            }
            let len = len as usize;
            let bits = read_bits(buf, len * SCORE_BITS)?;
            let mut partial = false;
            for position in 0..len {
                let score = packed_score(&bits, position);
                if score > CAP {
                    return Err(Error::Invalid("Report", "score out of range"));
                }
                partial |= !matches!(score, 0 | CAP);
            }
            if !partial {
                return Err(Error::Invalid("Report", "no partial scores"));
            }
            return Ok(Self(Form::Scores { len, bits }));
        }

        let len = (header >> 1) as usize;
        if header & 1 == 0 {
            let mut rejected = Vec::with_capacity(len.min(buf.remaining()));
            let mut next = 0u64;
            for _ in 0..len {
                let gap = UInt::<u32>::read_cfg(buf, &())?.0;
                let position = next + u64::from(gap);
                if position >= MAX_ENTRIES as u64 {
                    return Err(Error::Invalid("Report", "position out of range"));
                }
                rejected.push(position as u32);
                next = position + 1;
            }
            return Ok(Self(Form::Rejected(rejected)));
        }

        let bits = read_bits(buf, len)?;
        Ok(Self(Form::Bitmap { len, bits }))
    }

    fn read_sparse_scores(buf: &mut impl Buf, header: u64) -> Result<Self, Error> {
        let len = header - SPARSE_SCORE_HEADER;
        if len == 0 || len > MAX_ENTRIES as u64 {
            return Err(Error::Invalid("Report", "invalid score count"));
        }
        let len = len as usize;
        let dense_size = dense_scores_size(len);
        let mut encoded_size = UInt(header).encode_size();
        let count = UInt::<u64>::read_cfg(buf, &())?.0;
        encoded_size = encoded_size.saturating_add(UInt(count).encode_size());
        // Each sparse entry consumes at least one byte, and the sparse encoding
        // must be strictly smaller than the dense form for the same length.
        if count == 0
            || count >= len as u64
            || count >= dense_size.saturating_sub(encoded_size) as u64
        {
            return Err(Error::Invalid("Report", "invalid sparse score count"));
        }
        let count = count as usize;
        let mut entries = Vec::with_capacity(count.min(buf.remaining()));
        let mut next = 0u64;
        let mut partial = false;
        for _ in 0..count {
            let packed = UInt::<u32>::read_cfg(buf, &())?.0;
            encoded_size += UInt(packed).encode_size();
            if encoded_size >= dense_size {
                return Err(Error::Invalid("Report", "sparse report is not smaller"));
            }
            let score = (packed & SCORE_MASK) as u8;
            if score >= CAP {
                return Err(Error::Invalid("Report", "score out of range"));
            }
            let gap = packed >> SCORE_BITS;
            let position = next + u64::from(gap);
            if position >= len as u64 {
                return Err(Error::Invalid("Report", "position out of range"));
            }
            partial |= score != 0;
            entries.push((position as u32, score));
            next = position + 1;
        }
        if !partial {
            return Err(Error::Invalid("Report", "no partial scores"));
        }
        Ok(Self(Form::SparseScores { len, entries }))
    }
}

fn dense_scores_size(len: usize) -> usize {
    UInt(SCORE_HEADER + len as u64).encode_size() + (len * SCORE_BITS).div_ceil(8)
}

const fn packed_score(bits: &[u8], position: usize) -> u8 {
    let bit = position * SCORE_BITS;
    let shift = bit % 8;
    let mut high = bits[bit / 8] << shift;
    if shift > 8 - SCORE_BITS {
        high |= bits[bit / 8 + 1] >> (8 - shift);
    }
    high >> (8 - SCORE_BITS)
}

/// Determines short-tag authorization for every position in a batch.
///
/// A position needs at least `2f + 1` approvals from distinct authenticated
/// signers. The certificate in the block fixes the report set.
pub fn status<'a>(
    reports: impl IntoIterator<Item = &'a Report>,
    validators: u32,
    entries: usize,
) -> Vec<bool> {
    let threshold = short_tag_threshold(validators);
    let mut base = 0u32;
    let mut deficit = vec![0u32; entries];
    for report in reports {
        if !report.fits(entries) {
            continue;
        }
        base += 1;
        report.for_each_below_cap(entries, |position, _| deficit[position] += 1);
    }
    deficit
        .into_iter()
        .map(|lost| base - lost >= threshold)
        .collect()
}

/// Determines the status of a block with both legacy and projected MAC transactions.
///
/// Reports must come from distinct authenticated signers in increasing signer order.
/// A legacy entry needs `2f + 1` full approvals. A projected entry needs a
/// supported committee and a quorum, and sums scores from the first quorum of
/// signers. A report with the wrong shape contributes zero in its original slot.
pub fn mixed_status<'a>(
    reports: impl IntoIterator<Item = &'a Report>,
    validators: u32,
    projected: &[bool],
) -> Vec<bool> {
    if validators == 0 {
        return vec![false; projected.len()];
    }
    if !projected.contains(&true) {
        return status(reports, validators, projected.len());
    }
    let entries = projected.len();
    let legacy_threshold = short_tag_threshold(validators);
    let supports_projected = validators as usize == VALIDATORS;
    let mut base_legacy = 0u32;
    let mut base_projected = 0u32;
    let mut deficit = vec![0u32; entries];
    let mut report_count = 0usize;
    for report in reports {
        let count_score = supports_projected && report_count < QUORUM;
        report_count += 1;
        if !report.fits(entries) {
            continue;
        }
        base_legacy += 1;
        if count_score {
            base_projected += u32::from(CAP);
        }
        report.for_each_below_cap(entries, |position, score| {
            if projected[position] {
                if count_score {
                    deficit[position] += u32::from(CAP - score);
                }
            } else {
                deficit[position] += 1;
            }
        });
    }

    let valid_quorum = supports_projected && (QUORUM..=VALIDATORS).contains(&report_count);
    deficit
        .into_iter()
        .zip(projected)
        .map(|(lost, is_projected)| {
            if *is_projected {
                valid_quorum && base_projected - lost >= THRESHOLD
            } else {
                base_legacy - lost >= legacy_threshold
            }
        })
        .collect()
}

fn short_tag_threshold(validators: u32) -> u32 {
    2 * N5f1::max_faults(validators) + 1
}

impl Write for Report {
    fn write(&self, buf: &mut impl BufMut) {
        match &self.0 {
            Form::Rejected(rejected) => {
                UInt((rejected.len() as u64) << 1).write(buf);
                // Gaps: every sequence of them is an increasing list of positions.
                let mut next = 0u32;
                for position in rejected {
                    UInt(position - next).write(buf);
                    next = position + 1;
                }
            }
            Form::Bitmap { len, bits } => {
                UInt(((*len as u64) << 1) | 1).write(buf);
                buf.put_slice(bits);
            }
            Form::Scores { len, bits } => {
                UInt(SCORE_HEADER + *len as u64).write(buf);
                buf.put_slice(bits);
            }
            Form::SparseScores { len, entries } => {
                UInt(SPARSE_SCORE_HEADER + *len as u64).write(buf);
                UInt(entries.len() as u64).write(buf);
                let mut next = 0u32;
                for &(position, score) in entries {
                    UInt(((position - next) << SCORE_BITS) | u32::from(score)).write(buf);
                    next = position + 1;
                }
            }
        }
    }
}

impl EncodeSize for Report {
    fn encode_size(&self) -> usize {
        match &self.0 {
            Form::Rejected(rejected) => {
                let mut size = UInt((rejected.len() as u64) << 1).encode_size();
                let mut next = 0u32;
                for position in rejected {
                    size += UInt(position - next).encode_size();
                    next = position + 1;
                }
                size
            }
            Form::Bitmap { len, bits } => UInt(((*len as u64) << 1) | 1).encode_size() + bits.len(),
            Form::Scores { len, bits } => {
                UInt(SCORE_HEADER + *len as u64).encode_size() + bits.len()
            }
            Form::SparseScores { len, entries } => {
                let mut size = UInt(SPARSE_SCORE_HEADER + *len as u64).encode_size()
                    + UInt(entries.len() as u64).encode_size();
                let mut next = 0u32;
                for &(position, score) in entries {
                    size +=
                        UInt(((position - next) << SCORE_BITS) | u32::from(score)).encode_size();
                    next = position + 1;
                }
                size
            }
        }
    }
}

impl Read for Report {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        Self::read_with_coded(buf, false)
    }
}

fn read_bits(buf: &mut impl Buf, len: usize) -> Result<Vec<u8>, Error> {
    let bytes = len.div_ceil(8);
    if buf.remaining() < bytes {
        return Err(Error::EndOfBuffer);
    }
    let mut bits = vec![0; bytes];
    buf.copy_to_slice(&mut bits);
    if !len.is_multiple_of(8) && bits[bytes - 1] & (0xff >> (len % 8)) != 0 {
        return Err(Error::Invalid("Report", "non-zero padding"));
    }
    Ok(bits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Buf as _;
    use commonware_codec::{DecodeExt, Encode, Input};

    fn roundtrip(report: &Report) {
        let encoded = report.encode();
        assert_eq!(encoded.len(), report.encode_size());
        assert_eq!(&Report::decode(encoded).unwrap(), report);
    }

    #[test]
    fn empty_report_is_one_byte() {
        let report = Report::empty();
        assert!(report.is_empty());
        assert_eq!(report.encode().as_ref(), &[0]);
        assert_eq!(report.verdicts(0), Some(vec![]));
        assert_eq!(report.verdicts(3), Some(vec![true; 3]));
        roundtrip(&report);
    }

    #[test]
    fn approving_everything_is_the_empty_report() {
        assert_eq!(Report::new(&[true; 1000]), Report::empty());
        assert_eq!(Report::new(&[]), Report::empty());
    }

    #[test]
    fn few_rejections_use_the_list() {
        let mut verdicts = vec![true; 5000];
        for position in [0, 1, 300, 4999] {
            verdicts[position] = false;
        }
        let report = Report::new(&verdicts);
        assert!(matches!(&report.0, Form::Rejected(r) if r == &[0, 1, 300, 4999]));
        // Header, then the gaps 0, 0, 298 and 4698.
        assert_eq!(report.encode_size(), 1 + 1 + 1 + 2 + 2);
        assert_eq!(report.verdicts(5000), Some(verdicts));
        roundtrip(&report);
    }

    #[test]
    fn many_rejections_use_the_bitmap() {
        let verdicts: Vec<bool> = (0..1001).map(|position| position % 3 == 0).collect();
        let report = Report::new(&verdicts);
        assert!(matches!(&report.0, Form::Bitmap { len: 1001, .. }));
        assert_eq!(report.encode_size(), 2 + 126);
        assert_eq!(report.verdicts(1001), Some(verdicts));
        assert!(!report.is_empty());
        roundtrip(&report);

        let nothing = Report::new(&[false; 64]);
        assert!(matches!(&nothing.0, Form::Bitmap { len: 64, .. }));
        assert_eq!(nothing.verdicts(64), Some(vec![false; 64]));
        roundtrip(&nothing);
    }

    #[test]
    fn a_report_for_another_block_is_malformed() {
        let list = Report::new(&[true, true, false]);
        assert!(matches!(&list.0, Form::Rejected(_)));
        assert_eq!(list.verdicts(2), None);
        assert_eq!(list.verdicts(3), Some(vec![true, true, false]));
        // The list does not say how many entries it covers.
        assert_eq!(list.verdicts(4), Some(vec![true, true, false, true]));

        let bitmap = Report::new(&[false; 64]);
        assert_eq!(bitmap.verdicts(63), None);
        assert_eq!(bitmap.verdicts(65), None);
    }

    #[test]
    fn decode_rejects_malformed_encodings() {
        // Non-zero padding in a bitmap of three bits.
        assert!(Report::decode(vec![(3 << 1) | 1, 0b1110_0000]).is_ok());
        assert!(Report::decode(vec![(3 << 1) | 1, 0b1111_0000]).is_err());
        // Truncated bitmap and truncated list.
        assert!(Report::decode(vec![(9 << 1) | 1, 0xff]).is_err());
        assert!(Report::decode(vec![2 << 1, 0]).is_err());
        // Trailing bytes.
        assert!(Report::decode(vec![0, 0]).is_err());

        // A position past the largest block.
        let mut encoded = UInt(1u64 << 1).encode().to_vec();
        UInt(MAX_ENTRIES as u32).write(&mut encoded);
        assert!(Report::decode(encoded).is_err());
        let mut encoded = UInt(1u64 << 1).encode().to_vec();
        UInt(MAX_ENTRIES as u32 - 1).write(&mut encoded);
        assert!(Report::decode(encoded).is_ok());
    }

    #[test]
    fn largest_report_roundtrips() {
        let verdicts: Vec<bool> = (0..MAX_ENTRIES).map(|position| position % 2 == 0).collect();
        let report = Report::new(&verdicts);
        assert_eq!(report.encode_size(), 3 + MAX_ENTRIES / 8);
        roundtrip(&report);
    }

    #[test]
    fn boolean_scores_preserve_the_legacy_wire() {
        let few_rejections = [CAP, CAP, 0];
        let many_rejections = [0; 64];
        for scores in [&[][..], &[CAP; 1000], &few_rejections, &many_rejections] {
            let verdicts: Vec<_> = scores.iter().map(|score| *score == CAP).collect();
            let report = Report::scored(scores);
            assert_eq!(report.encode(), Report::new(&verdicts).encode());
            assert_eq!(report.scores(scores.len()).as_deref(), Some(scores));
            roundtrip(&report);
        }
        assert_eq!(Report::scored(&[CAP; 1000]).encode().as_ref(), &[0]);
        assert_eq!(Report::empty().scores(MAX_ENTRIES + 1), None);
    }

    #[test]
    fn scores_use_five_bits_in_transaction_order() {
        let report = Report::scored(&[0, 1, 18, 19]);
        // Also pinned by the explorer decoder tests.
        assert_eq!(
            report.encode().as_ref(),
            &[0x86, 0x80, 0x20, 0x00, 0x65, 0x30]
        );
        assert_eq!(report.scores(4), Some(vec![0, 1, 18, 19]));
        assert_eq!(report.verdicts(4), Some(vec![false, false, false, true]));
        assert_eq!(report.scores(3), None);
        assert_eq!(report.scores(5), None);
        roundtrip(&report);

        let scores: Vec<_> = (0..=CAP).cycle().take(MAX_ENTRIES).collect();
        let largest = Report::scored(&scores);
        assert_eq!(largest.encode_size(), 3 + 5 * MAX_ENTRIES / 8);
        assert_eq!(largest.scores(MAX_ENTRIES), Some(scores));
        roundtrip(&largest);
    }

    #[test]
    #[should_panic(expected = "too many entries")]
    fn too_many_scores_cannot_be_constructed() {
        Report::scored(&vec![1; MAX_ENTRIES + 1]);
    }

    #[test]
    #[should_panic(expected = "score out of range")]
    fn out_of_range_scores_cannot_be_constructed() {
        Report::scored(&[1, CAP + 1]);
    }

    #[test]
    fn decode_rejects_malformed_scores() {
        // Supply a complete, otherwise legal score payload for the first
        // unsupported count so truncation cannot mask a missing limit.
        assert!(Report::decode(UInt(SCORE_HEADER).encode()).is_err());
        let count = MAX_ENTRIES + 1;
        let mut over = UInt(SCORE_HEADER + count as u64).encode().to_vec();
        let start = over.len();
        over.resize(start + (count * SCORE_BITS).div_ceil(8), 0);
        over[start] = 1 << 3; // One partial score followed by zero scores.
        assert!(Report::decode(over).is_err());
        assert!(Report::decode(UInt(SCORE_HEADER + MAX_ENTRIES as u64).encode()).is_err());

        let header = UInt(SCORE_HEADER + 1).encode();
        for data in [0b0000_1001, 0b1010_0000, 0, CAP << 3] {
            // Nonzero padding, score above CAP, and Boolean-only dense forms.
            let mut encoded = header.to_vec();
            encoded.push(data);
            assert!(Report::decode(encoded).is_err());
        }
    }

    #[test]
    fn mixed_status_scores_the_first_quorum_in_signer_order() {
        let mut reports: Vec<_> = (0..VALIDATORS)
            .map(|signer| {
                let projected = if signer < 11 || signer == QUORUM {
                    CAP
                } else {
                    0
                };
                let [at_threshold, below_threshold] = if signer == 11 {
                    [17, 16]
                } else {
                    [projected; 2]
                };
                let legacy = if signer < 18 { CAP } else { 18 };
                let last_legacy = if signer == QUORUM { CAP } else { legacy };
                Report::scored(&[at_threshold, below_threshold, legacy, last_legacy])
            })
            .collect();
        let projected = [true, true, false, false];
        let validators = VALIDATORS as u32;
        assert_eq!(
            mixed_status(&reports[..QUORUM - 1], validators, &projected),
            [false, false, false, false],
        );
        assert_eq!(
            mixed_status(&reports[..QUORUM], validators, &projected),
            [true, false, false, false],
        );
        assert_eq!(
            mixed_status(&reports, validators, &projected),
            [true, false, false, true],
        );
        assert_eq!(
            mixed_status(&reports, validators - 1, &projected),
            [false, false, false, true],
        );
        assert_eq!(
            mixed_status(&reports, 0, &projected),
            [false, false, false, false],
        );
        assert_eq!(status(&reports, validators, 4), [false, false, false, true]);

        reports.push(Report::empty());
        assert_eq!(
            mixed_status(&reports, validators, &projected),
            [false, false, true, true],
        );
        reports.pop();

        // The first report has the wrong length. Score zero in its original slot.
        reports[0] = Report::scored(&[1]);
        assert_eq!(
            mixed_status(&reports, validators, &projected),
            [false, false, false, false],
        );
    }

    /// `approving[j]` of `n` reports approve entry `j`; the others reject it.
    fn reports(n: usize, approving: &[usize]) -> Vec<Report> {
        (0..n)
            .map(|validator| {
                let verdicts: Vec<bool> =
                    approving.iter().map(|count| validator < *count).collect();
                Report::new(&verdicts)
            })
            .collect()
    }

    #[test]
    fn status_needs_2f_plus_1_approvals() {
        // n = 6, f = 1: a quorum holds five reports and three must approve.
        let reports = reports(5, &[5, 3, 2, 0]);
        assert_eq!(status(&reports, 6, 4), vec![true, true, false, false]);

        // n = 16, f = 3: thirteen votes and seven must approve.
        let reports = self::reports(13, &[7, 6]);
        assert_eq!(status(&reports, 16, 2), vec![true, false]);
    }

    #[test]
    fn status_counts_a_malformed_report_as_rejecting_everything() {
        let mut reports = reports(5, &[3, 3]);
        assert_eq!(status(&reports, 6, 2), vec![true, true]);

        // One approving report now covers three entries instead of two.
        reports[0] = Report::new(&[false, false, false, false, false, false, false, false, true]);
        assert!(matches!(&reports[0].0, Form::Bitmap { .. }));
        assert_eq!(status(&reports, 6, 2), vec![false, false]);

        // A list that rejects a position the block does not have.
        let mut reports = self::reports(5, &[3, 3]);
        reports[0] = Report(Form::Rejected(vec![2]));
        assert_eq!(status(&reports, 6, 2), vec![false, false]);
    }

    #[test]
    fn status_of_a_block_without_entries_is_empty() {
        let reports = vec![Report::empty(); 5];
        assert_eq!(status(&reports, 6, 0), Vec::<bool>::new());
    }

    #[test]
    fn no_report_approves_nothing() {
        assert_eq!(status(&[], 6, 2), vec![false, false]);
    }

    fn decode_coded_report(bytes: impl Input) -> Result<Report, Error> {
        let mut buf = bytes.into();
        let report = Report::read_coded(&mut buf)?;
        let remaining = buf.remaining();
        if remaining > 0 {
            return Err(Error::ExtraData(remaining));
        }
        Ok(report)
    }

    fn encode_sparse_raw(len: u64, count: u64, packed_entries: &[u32]) -> Vec<u8> {
        let mut out = UInt(SPARSE_SCORE_HEADER + len).encode().to_vec();
        UInt(count).write(&mut out);
        for &packed in packed_entries {
            UInt(packed).write(&mut out);
        }
        out
    }

    #[test]
    fn sparse_coded_one_changed_score_in_97k_is_compact_and_roundtrips() {
        let entries = 97_000;
        let dense_size = 3 + (entries * SCORE_BITS).div_ceil(8);
        assert_eq!(dense_size, 60_628);

        for (index, expected_bytes) in [(0, 5), (48_500, 7), (entries - 1, 8)] {
            let mut scores = vec![CAP; entries];
            scores[index] = CAP - 1;
            let dense = Report::scored(&scores);
            assert!(matches!(&dense.0, Form::Scores { len, .. } if *len == entries));
            assert_eq!(dense.encode_size(), dense_size);

            let sparse = dense.clone().into_coded();
            assert!(sparse.is_coded_only());
            assert!(
                matches!(&sparse.0, Form::SparseScores { len, entries: list } if *len == entries && list == &[(index as u32, CAP - 1)])
            );
            let encoded = sparse.encode();
            assert_eq!(encoded.len(), expected_bytes);
            assert_eq!(encoded.len(), sparse.encode_size());
            assert_eq!(decode_coded_report(encoded.clone()).unwrap(), sparse);
            assert!(Report::decode(encoded).is_err());

            assert_eq!(sparse.scores(entries), Some(scores));
            let verdicts = sparse.verdicts(entries).unwrap();
            assert!(!verdicts[index]);
            assert_eq!(verdicts.iter().filter(|ok| !**ok).count(), 1);
            assert_eq!(sparse.into_detached().encode(), dense.encode());
        }

        // Largest supported block with one partial score at the final index.
        let mut max_scores = vec![CAP; MAX_ENTRIES];
        max_scores[MAX_ENTRIES - 1] = 18;
        let dense_max = Report::scored(&max_scores);
        let sparse_max = dense_max.clone().into_coded();
        assert!(sparse_max.is_coded_only());
        assert_eq!(sparse_max.encode_size(), 8);
        assert_eq!(
            decode_coded_report(sparse_max.encode()).unwrap(),
            sparse_max
        );
        assert!(Report::decode(sparse_max.encode()).is_err());
        assert_eq!(sparse_max.scores(MAX_ENTRIES), Some(max_scores));
        assert_eq!(sparse_max.into_detached().encode(), dense_max.encode());
    }

    #[test]
    fn sparse_coded_handles_skips_adjacent_gaps_and_size_crossover() {
        // Adjacent positions (gap = 0) and skips straddling every varint width.
        let len = 100_000;
        let anomalies = [
            (0usize, 0u8),
            (1, 18),
            (2, 1),
            (6, 17),      // gap = 3 (1 byte)
            (11, 2),      // gap = 4 (2 bytes)
            (523, 18),    // gap = 511 (2 bytes)
            (1_036, 0),   // gap = 512 (3 bytes)
            (17_420, 18), // gap = 16_383 (3 bytes)
            (33_805, 5),  // gap = 16_384 (3 bytes)
            (99_341, 18), // gap = 65_535 (3 bytes)
            (99_999, 18), // final position
        ];
        let mut scores = vec![CAP; len];
        for &(pos, score) in &anomalies {
            scores[pos] = score;
        }
        let dense = Report::scored(&scores);
        let sparse = dense.clone().into_coded();
        assert!(sparse.is_coded_only());
        assert!(sparse.encode_size() < dense.encode_size());
        let encoded = sparse.encode();
        assert_eq!(encoded.len(), sparse.encode_size());
        assert_eq!(decode_coded_report(encoded.clone()).unwrap(), sparse);
        assert!(Report::decode(encoded).is_err());
        assert_eq!(sparse.scores(len), Some(scores));

        // Crossover: len = 3 dense is 5 B, sparse is 5 B -> stays dense.
        let stay_dense = Report::scored(&[18, CAP, CAP]).into_coded();
        assert!(!stay_dense.is_coded_only());
        assert_eq!(stay_dense.encode_size(), 5);

        // len = 4 dense is 6 B, sparse with one entry is 5 B -> uses sparse.
        let go_sparse = Report::scored(&[CAP, CAP, CAP, 18]).into_coded();
        assert!(go_sparse.is_coded_only());
        assert_eq!(go_sparse.encode_size(), 5);
        assert_eq!(decode_coded_report(go_sparse.encode()).unwrap(), go_sparse);

        // Golden detached vector [0, 1, 18, 19] has 3 anomalies -> stays dense unchanged.
        let golden = Report::scored(&[0, 1, 18, 19]);
        assert_eq!(golden.clone().into_coded().encode(), golden.encode());

        // Heavy dense report stays dense without bloating.
        let heavy = Report::scored(&vec![18; 1_000]);
        assert_eq!(heavy.clone().into_coded(), heavy);

        // Count varint crossing 127 -> 128 (count prefix grows from 1 B to 2 B):
        // With 128 adjacent anomalies at 1 B each, header(3) + count(2) + 128 = 133 B.
        // At len = 208, dense = 3 + ceil(1040 / 8) = 133 B -> must stay dense.
        // At len = 209, dense = 3 + ceil(1045 / 8) = 134 B -> uses sparse.
        let mut s208 = vec![CAP; 208];
        s208[..128].fill(18);
        let r208 = Report::scored(&s208);
        assert_eq!(r208.encode_size(), 133);
        assert!(!r208.into_coded().is_coded_only());

        let mut s209 = vec![CAP; 209];
        s209[..128].fill(18);
        let r209 = Report::scored(&s209);
        assert_eq!(r209.encode_size(), 134);
        let c209 = r209.into_coded();
        assert!(c209.is_coded_only());
        assert_eq!(c209.encode_size(), 133);
        assert_eq!(decode_coded_report(c209.encode()).unwrap(), c209);

        // Boolean-only reports never enter SparseScores under into_coded.
        let bool_only = Report::scored(&[0, CAP, CAP, CAP, CAP]);
        assert_eq!(bool_only.clone().into_coded().encode(), bool_only.encode());
    }

    #[test]
    fn sparse_coded_shape_and_malformed_encodings_are_rejected() {
        let mut base = vec![CAP; 10];
        base[0] = 18;
        let sparse = Report::scored(&base).into_coded();
        assert!(sparse.is_coded_only());
        assert_eq!(sparse.scores(10), Some(base));
        assert_eq!(sparse.scores(9), None);
        assert_eq!(sparse.scores(11), None);
        assert_eq!(sparse.verdicts(9), None);
        assert_eq!(sparse.verdicts(11), None);
        assert_eq!(sparse.scores(MAX_ENTRIES + 1), None);

        // Detached decoder rejects valid coded-only sparse wire.
        assert!(Report::decode(sparse.encode()).is_err());

        // len == 0 and len == MAX_ENTRIES + 1 (with complete legal payload).
        assert!(decode_coded_report(encode_sparse_raw(0, 1, &[18])).is_err());
        assert!(decode_coded_report(encode_sparse_raw(MAX_ENTRIES as u64 + 1, 1, &[18])).is_err());

        // count == 0 and count == len.
        assert!(decode_coded_report(encode_sparse_raw(10, 0, &[])).is_err());
        assert!(decode_coded_report(encode_sparse_raw(10, 10, &[18; 10])).is_err());

        // Non-canonical sparse encodings whose byte size >= dense size.
        // len = 3: dense = 5 B, sparse = 5 B.
        assert!(decode_coded_report(encode_sparse_raw(3, 1, &[18])).is_err());
        // len = 6: dense = 7 B, sparse with gap 4 (2 B) + gap 0 (1 B) = 7 B.
        assert!(
            decode_coded_report(encode_sparse_raw(6, 2, &[(4 << SCORE_BITS) | 18, 18])).is_err()
        );
        // len = 208 with 128 adjacent anomalies: dense = 133 B, sparse = 133 B.
        assert!(decode_coded_report(encode_sparse_raw(208, 128, &[18; 128])).is_err());

        // Score == CAP (19) and score > CAP (20, 31) rejected even beside a legal partial score.
        for bad_score in [u32::from(CAP), u32::from(CAP) + 1, SCORE_MASK] {
            let wire = encode_sparse_raw(10, 2, &[18, bad_score]);
            assert!(decode_coded_report(wire).is_err());
        }

        // Position out of range: direct jump to len, and second entry stepping past len.
        assert!(decode_coded_report(encode_sparse_raw(10, 1, &[(10 << SCORE_BITS) | 18])).is_err());
        // First entry at pos 5 (next becomes 6), second entry gap = 4 -> pos = 10 >= 10.
        assert!(
            decode_coded_report(encode_sparse_raw(
                10,
                2,
                &[(5 << SCORE_BITS) | 18, (4 << SCORE_BITS) | 18],
            ))
            .is_err()
        );
        // Same with gap = 3 -> pos = 9 < 10 succeeds, proving the boundary is exact.
        assert!(
            decode_coded_report(encode_sparse_raw(
                10,
                2,
                &[(5 << SCORE_BITS) | 18, (3 << SCORE_BITS) | 18],
            ))
            .is_ok()
        );

        // All-zero sparse scores (Boolean-only) rejected.
        assert!(decode_coded_report(encode_sparse_raw(20, 2, &[0, 5 << SCORE_BITS])).is_err());

        // Truncated count / entries and trailing byte.
        assert!(decode_coded_report(UInt(SPARSE_SCORE_HEADER + 10).encode()).is_err());
        assert!(decode_coded_report(encode_sparse_raw(10, 2, &[18])).is_err());
        let mut trailing = sparse.encode().to_vec();
        trailing.push(0);
        assert!(decode_coded_report(trailing).is_err());

        // Non-canonical LEB128 varint for entry 18 (overlong two-byte encoding).
        let mut overlong = UInt(SPARSE_SCORE_HEADER + 10).encode().to_vec();
        UInt(1u64).write(&mut overlong);
        overlong.extend_from_slice(&[0x80 | 18, 0x00]);
        assert!(decode_coded_report(overlong).is_err());
    }

    #[test]
    fn sparse_and_mixed_status_reduction_matches_scores_0_18_19_and_226_threshold() {
        // Positions:
        // 0: local hitting exact 226 via 11*19 + 17 (with 0s elsewhere)
        // 1: local hitting 225 via 11*19 + 16 (and signer 41 scores 19 -> still fails!)
        // 2: local hitting exact 226 via 12*18 + 10 (all partial 18s + 10)
        // 3: local hitting 225 via 12*18 + 9
        // 4: short-tag with 18 full approvals (19) + 1 score-18 -> fails (< 19 full)
        // 5: short-tag with 18 full approvals in first 41 + 1 full approval at signer 41 -> passes
        // 6..16: local all-19 padding so partial reports encode sparsely
        let len = 16;
        let mut projected = vec![true; len];
        projected[4] = false;
        projected[5] = false;

        let mut dense_reports = Vec::with_capacity(VALIDATORS);
        let mut sparse_reports = Vec::with_capacity(VALIDATORS);
        for signer in 0..VALIDATORS {
            let mut row = vec![CAP; len];
            row[0] = if signer < 11 {
                CAP
            } else if signer == 11 {
                17
            } else {
                0
            };
            row[1] = if signer < 11 || signer == QUORUM {
                CAP
            } else if signer == 11 {
                16
            } else {
                0
            };
            row[2] = if signer < 12 {
                18
            } else if signer == 12 {
                10
            } else {
                0
            };
            row[3] = if signer < 12 {
                18
            } else if signer == 12 {
                9
            } else {
                0
            };
            row[4] = if signer < 18 {
                CAP
            } else if signer == 18 {
                18 // Partial score 18 must NOT count as a short-tag approval.
            } else {
                0
            };
            row[5] = if signer < 18 || signer == QUORUM {
                CAP
            } else {
                18
            };
            let dense = Report::scored(&row);
            let coded = dense.clone().into_coded();
            dense_reports.push(dense);
            sparse_reports.push(coded);
        }
        assert!(sparse_reports.iter().any(Report::is_coded_only));

        let mut expected = vec![true; len];
        expected[1] = false;
        expected[3] = false;
        expected[4] = false;

        assert_eq!(
            mixed_status(&sparse_reports, VALIDATORS as u32, &projected),
            expected
        );
        assert_eq!(
            mixed_status(&dense_reports, VALIDATORS as u32, &projected),
            expected
        );

        // First 41 only: position 5 loses signer 41's full approval and turns false.
        let mut expected_quorum = expected.clone();
        expected_quorum[5] = false;
        assert_eq!(
            mixed_status(&sparse_reports[..QUORUM], VALIDATORS as u32, &projected),
            expected_quorum
        );

        // Wrong-shape sparse report in slot 0 contributes zero in its original slot.
        let mut wrong_shape = vec![CAP; len - 1];
        wrong_shape[0] = 18;
        let bad = Report::scored(&wrong_shape).into_coded();
        assert!(bad.is_coded_only());
        let mut with_bad = sparse_reports.clone();
        with_bad[0] = bad;
        let reduced = mixed_status(&with_bad, VALIDATORS as u32, &projected);
        assert!(!reduced[0]);
        assert!(!reduced[2]);
        assert!(!reduced[5]);
        assert!(reduced[6]);
        assert_eq!(
            reduced,
            mixed_status(
                with_bad
                    .iter()
                    .cloned()
                    .map(Report::into_detached)
                    .collect::<Vec<_>>()
                    .iter(),
                VALIDATORS as u32,
                &projected,
            )
        );
    }
}
