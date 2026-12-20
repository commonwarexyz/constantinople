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
const SCORE_HEADER: u64 = ((MAX_ENTRIES as u64) + 1) << 1;
const SCORE_BITS: usize = 5;

/// A validator's report on each MAC transaction of a block.
///
/// Boolean reports encode rejected positions or a bitmap. A report with any partial
/// score uses five bits per transaction. A validator signs the encoding it sends.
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

    fn map_scores<T: Copy>(&self, entries: usize, map: impl Fn(u8) -> T) -> Option<Vec<T>> {
        if entries > MAX_ENTRIES {
            return None;
        }
        match &self.0 {
            Form::Rejected(rejected) => {
                if rejected
                    .last()
                    .is_some_and(|last| *last as usize >= entries)
                {
                    return None;
                }
                let mut scores = vec![map(CAP); entries];
                for position in rejected {
                    scores[*position as usize] = map(0);
                }
                Some(scores)
            }
            Form::Bitmap { len, bits } => (*len == entries).then(|| {
                (0..entries)
                    .map(|position| {
                        let approved = bits[position / 8] & (0x80 >> (position % 8)) != 0;
                        map(if approved { CAP } else { 0 })
                    })
                    .collect()
            }),
            Form::Scores { len, bits } => (*len == entries).then(|| {
                (0..entries)
                    .map(|position| map(packed_score(bits, position)))
                    .collect()
            }),
        }
    }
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
    let mut approvals = vec![0u32; entries];
    for report in reports {
        let Some(verdicts) = report.verdicts(entries) else {
            continue;
        };
        for (count, approved) in approvals.iter_mut().zip(verdicts) {
            *count += u32::from(approved);
        }
    }
    approvals
        .into_iter()
        .map(|count| count >= threshold)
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
    let legacy_threshold = short_tag_threshold(validators);
    let supports_projected = validators as usize == VALIDATORS;
    let mut votes = vec![0u32; projected.len()];
    let mut report_count = 0;
    for report in reports {
        let count_score = supports_projected && report_count < QUORUM;
        report_count += 1;
        let Some(scores) = report.scores(projected.len()) else {
            continue;
        };
        for ((sum, is_projected), score) in votes.iter_mut().zip(projected).zip(scores) {
            if *is_projected {
                if count_score {
                    *sum += u32::from(score);
                }
            } else {
                *sum += u32::from(score == CAP);
            }
        }
    }

    let valid_quorum = supports_projected && (QUORUM..=VALIDATORS).contains(&report_count);
    votes
        .into_iter()
        .zip(projected)
        .map(|(sum, is_projected)| {
            if *is_projected {
                valid_quorum && sum >= THRESHOLD
            } else {
                sum >= legacy_threshold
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
        }
    }
}

impl Read for Report {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        let header = UInt::<u64>::read_cfg(buf, &())?.0;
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
    use commonware_codec::{DecodeExt, Encode};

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
}
