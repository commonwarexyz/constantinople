//! Fixed public binary maps of the ordinary projected local-admission profile.
//!
//! This is the 20-bit suite without omissions: three output planes over 32 positions,
//! a 20-bit selector embedded into four six-bit blocks under a parity constraint, and a
//! 32-bit checksum formed by four pairs over `GF(16)`. A `u128` holds one vector of
//! plane bits, with position `j` of plane `t` at bit `32 * t + j`. Bits from 96 up
//! are ignored.
//!
//! Every table is derived at compile time from its definition. The tests pin each one,
//! and the scores, to vectors from the reference implementation.

use super::CAP;

/// Bits of the hidden selector.
const SELECTOR: usize = 20;

/// Public rows, or positions, per issuer.
const POSITIONS: usize = 32;

/// Output bits per branch at each position.
const PLANES: usize = 3;

/// Rows of one six-bit block of the four-block code.
const LOCAL: [u32; 8] = [1, 2, 4, 8, 16, 32, 15, 60];

/// Basis of the kernel of the parity checks `(17, 34, 52, 24)` on the XOR of the four
/// blocks, selected by the last two selector bits.
const KERNEL: [u32; 2] = [0x1d, 0x26];

/// Degree of the checksum field.
const DEGREE: u32 = 4;

/// `x^4 + x + 1`, defining the checksum field.
const POLYNOMIAL: u32 = 0x13;

/// Projected public rows `G0 * E`: bit `i` of row `j` is the coefficient of selector
/// bit `i` in the choice at position `j`.
pub(super) const ROWS: [u32; POSITIONS] = rows();

/// The checksum as 32 parity masks over the plane bits, one per checksum bit.
const CHECKS: [u128; 32] = checks();

const _: () = assert!(2 * DEGREE * 4 == u32::BITS && CAP as usize <= SELECTOR);

/// Embeds a selector into 24 bits: three free blocks, and a fourth block that is their
/// XOR plus a kernel element of the parity checks.
const fn embed(selector: u32) -> u32 {
    let free = selector & 0x3ffff;
    let mut extra = 0;
    if (selector >> 18) & 1 == 1 {
        extra ^= KERNEL[0];
    }
    if (selector >> 19) & 1 == 1 {
        extra ^= KERNEL[1];
    }
    let last = extra ^ ((free ^ (free >> 6) ^ (free >> 12)) & 0x3f);
    free | (last << 18)
}

const fn rows() -> [u32; POSITIONS] {
    let mut rows = [0; POSITIONS];
    let mut j = 0;
    while j < POSITIONS {
        let row = LOCAL[j % 8] << (6 * (j / 8));
        let mut i = 0;
        while i < SELECTOR {
            rows[j] |= parity(row & embed(1 << i)) << i;
            i += 1;
        }
        j += 1;
    }
    rows
}

/// Multiplies in `GF(16)`, polynomial basis with the constant coefficient first.
const fn multiply(mut a: u32, b: u32) -> u32 {
    let mut product = 0;
    let mut i = 0;
    while i < DEGREE {
        if (b >> i) & 1 == 1 {
            product ^= a;
        }
        a <<= 1;
        if a >> DEGREE != 0 {
            a ^= POLYNOMIAL;
        }
        i += 1;
    }
    product
}

/// The checksum column of plane bit `32 * t + 8 * b + j` is the pair
/// `(y, j * y)` with `y = (8 + j) * x^t`, placed in byte `b`.
const fn column(bit: usize) -> u32 {
    let (plane, block, j) = (bit / POSITIONS, (bit % POSITIONS) / 8, (bit % 8) as u32);
    let y = multiply(8 + j, 1 << plane);
    (y | (multiply(j, y) << DEGREE)) << (2 * DEGREE as usize * block)
}

const fn checks() -> [u128; 32] {
    let mut checks = [0; 32];
    let mut bit = 0;
    while bit < POSITIONS * PLANES {
        let column = column(bit);
        let mut k = 0;
        while k < 32 {
            checks[k] |= (((column >> k) & 1) as u128) << bit;
            k += 1;
        }
        bit += 1;
    }
    checks
}

const fn parity(word: u32) -> u32 {
    word.count_ones() & 1
}

/// The 32-bit checksum `W u` of the plane bits `u`.
///
/// Constant time: a fixed sequence of masks, popcounts and shifts, without branches or
/// secret-dependent memory access.
pub(super) const fn checksum(bits: u128) -> u32 {
    let mut sum = 0;
    let mut k = 0;
    while k < CHECKS.len() {
        sum |= ((bits & CHECKS[k]).count_ones() & 1) << k;
        k += 1;
    }
    sum
}

/// The choices `D = G s` of a selector: bit `j` is the parity of `ROWS[j] & s`.
///
/// Constant time, like [`checksum`]. Selector bits from 20 up are ignored.
pub(super) const fn choices(selector: u32) -> u32 {
    let mut choices = 0;
    let mut j = 0;
    while j < POSITIONS {
        choices |= parity(ROWS[j] & selector) << j;
        j += 1;
    }
    choices
}

/// The score `max(0, CAP - rank T)` of an error in the forwarded plane bits, where
/// `T` sends a selector `s` to `checksum(error & D)` with the choices `D` repeated
/// in each plane.
///
/// Branches on the error, which the voter knows.
pub(super) const fn score(error: u128) -> u8 {
    CAP.saturating_sub(rank(error))
}

/// Rank of `T`. Row `k` of `T` sums the public rows of the positions that an odd
/// number of planes select under checksum mask `k`.
const fn rank(error: u128) -> u8 {
    // Reduced rows, indexed by their leading bit.
    let mut basis = [0u32; SELECTOR];
    let mut rank = 0;
    let mut k = 0;
    while k < CHECKS.len() {
        let selected = error & CHECKS[k];
        let mut positions =
            (selected ^ (selected >> POSITIONS) ^ (selected >> (2 * POSITIONS))) as u32;
        let mut row = 0;
        while positions != 0 {
            row ^= ROWS[positions.trailing_zeros() as usize];
            positions &= positions - 1;
        }
        while row != 0 {
            let lead = (u32::BITS - 1 - row.leading_zeros()) as usize;
            if basis[lead] == 0 {
                basis[lead] = row;
                rank += 1;
                break;
            }
            row ^= basis[lead];
        }
        k += 1;
    }
    rank
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rows `G` of `projected.matrix(20, 0)` in the reference.
    const REFERENCE_ROWS: [u32; 32] = [
        0x00001, 0x00002, 0x00004, 0x00008, 0x00010, 0x00020, 0x0000f, 0x0003c, 0x00040, 0x00080,
        0x00100, 0x00200, 0x00400, 0x00800, 0x003c0, 0x00f00, 0x01000, 0x02000, 0x04000, 0x08000,
        0x10000, 0x20000, 0x0f000, 0x3c000, 0x41041, 0x82082, 0xc4104, 0x48208, 0x50410, 0xa0820,
        0x4f3cf, 0x7cf3c,
    ];

    /// Columns `W` of `projected.matrix(20, 0)` in the reference, by plane bit.
    const REFERENCE_COLUMNS: [u32; 96] = [
        0x00000008, 0x00000099, 0x0000007a, 0x000000eb, 0x0000005c, 0x000000cd, 0x0000002e,
        0x000000bf, 0x00000800, 0x00009900, 0x00007a00, 0x0000eb00, 0x00005c00, 0x0000cd00,
        0x00002e00, 0x0000bf00, 0x00080000, 0x00990000, 0x007a0000, 0x00eb0000, 0x005c0000,
        0x00cd0000, 0x002e0000, 0x00bf0000, 0x08000000, 0x99000000, 0x7a000000, 0xeb000000,
        0x5c000000, 0xcd000000, 0x2e000000, 0xbf000000, 0x00000003, 0x00000011, 0x000000e7,
        0x000000f5, 0x000000ab, 0x000000b9, 0x0000004f, 0x0000005d, 0x00000300, 0x00001100,
        0x0000e700, 0x0000f500, 0x0000ab00, 0x0000b900, 0x00004f00, 0x00005d00, 0x00030000,
        0x00110000, 0x00e70000, 0x00f50000, 0x00ab0000, 0x00b90000, 0x004f0000, 0x005d0000,
        0x03000000, 0x11000000, 0xe7000000, 0xf5000000, 0xab000000, 0xb9000000, 0x4f000000,
        0x5d000000, 0x00000006, 0x00000022, 0x000000fe, 0x000000da, 0x00000075, 0x00000051,
        0x0000008d, 0x000000a9, 0x00000600, 0x00002200, 0x0000fe00, 0x0000da00, 0x00007500,
        0x00005100, 0x00008d00, 0x0000a900, 0x00060000, 0x00220000, 0x00fe0000, 0x00da0000,
        0x00750000, 0x00510000, 0x008d0000, 0x00a90000, 0x06000000, 0x22000000, 0xfe000000,
        0xda000000, 0x75000000, 0x51000000, 0x8d000000, 0xa9000000,
    ];

    /// `projected.embed(20, 1 << i)` in the reference.
    const REFERENCE_EMBEDDING: [u32; 20] = [
        0x40001, 0x80002, 0x100004, 0x200008, 0x400010, 0x800020, 0x40040, 0x80080, 0x100100,
        0x200200, 0x400400, 0x800800, 0x41000, 0x82000, 0x104000, 0x208000, 0x410000, 0x820000,
        0x740000, 0x980000,
    ];

    /// Plane bits and their reference checksums `linear(u, W)`.
    const CHECKSUMS: [(u128, u32); 6] = [
        (0xa419ef613fb306a6413492e3, 0x321ff905),
        (0x759ed52ca94ec3cf6c323147, 0x319e30a2),
        (0xbbcb5514333aa8756df910f6, 0x09cf4dd1),
        (0x670d4d7e01d45d0b6bbec3d4, 0x9c5a5aff),
        (0x809f36e00e270184c57371e0, 0x49be4c93),
        (0x3b7423529f07a87a96a91891, 0x2c33d388),
    ];

    /// Selectors and their reference choices.
    const CHOICES: [(u32, u32); 6] = [
        (0x81552, 0xa04115d2),
        (0x9ae06, 0x421af886),
        (0x8b50b, 0x72cb54cb),
        (0x902c9, 0xf490cb89),
        (0xdb018, 0xf85b0058),
        (0x960e6, 0x15160326),
    ];

    /// The two errors of Projected.md, local tuple `(1, 1, 1, 2, 1, 2, 0, 0)` in every
    /// block with word 0 zeroed in every block (aligned) or word `b` zeroed in block
    /// `b` (shifted): error, reference checksum, rank and score.
    const ALIGNED: (u128, u32, u8, u8) = (0x2828282816161616, 0xf3f3f3f3, 17, 2);
    const SHIFTED: (u128, u32, u8, u8) = (0x2028282817131516, 0x0e8162f3, 20, 0);

    /// Errors with their reference rank and score: zero, sparse, confined to one or two
    /// blocks, to one plane, and dense.
    const SCORES: [(u128, u8, u8); 23] = [
        (0x000000000000000000000000, 0, 19),
        (0x000000000000000000000001, 1, 18),
        (0x000000000000002000000000, 1, 18),
        (0x800000000000000000000000, 1, 18),
        (0x000000200000002000000020, 1, 18),
        (0x000000000000002000000020, 1, 18),
        (0x0000001400000096000000b6, 5, 14),
        (0x0000a0000000f00000008300, 4, 15),
        (0x00d1000000a8000000190000, 6, 13),
        (0x860000001b000000e3000000, 6, 13),
        (0x0000367c0000564f0000a757, 12, 7),
        (0x00d340000085340000958300, 11, 8),
        (0x1d53000011c600003d870000, 11, 8),
        (0x0000000000000000002d0094, 7, 12),
        (0x0000000000d9007b00000000, 8, 11),
        (0x00af00e10000000000000000, 8, 11),
        (0xc1958c8d7e05d9d2211feccb, 20, 0),
        (0xdd8d488be7576dd20c40fb8c, 20, 0),
        (0xf96587e36fe3b330bc591af9, 20, 0),
        (0x000014010000000000000000, 3, 16),
        (0x000000400000020001000020, 4, 15),
        (0x240008000000000010000004, 5, 14),
        (0x000004000000010061004000, 6, 13),
    ];

    const PLANE_BITS: u128 = (1 << 96) - 1;

    /// Repeats choices in each plane, as the proposer masks the forwarded bits.
    const fn spread(choices: u32) -> u128 {
        let choices = choices as u128;
        choices | (choices << 32) | (choices << 64)
    }

    /// Deterministic test words (SplitMix64).
    fn words(mut state: u64) -> impl FnMut() -> u128 {
        let mut next = move || {
            state = state.wrapping_add(0x9e3779b97f4a7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
            z ^ (z >> 31)
        };
        move || (u128::from(next()) << 64 | u128::from(next())) & PLANE_BITS
    }

    /// Rank of a list of words, by a path independent of [`rank`].
    fn naive_rank(mut rows: Vec<u32>) -> u8 {
        let mut rank = 0;
        for bit in 0..32 {
            let Some(pivot) = rows.iter().position(|row| (row >> bit) & 1 == 1) else {
                continue;
            };
            let pivot = rows.swap_remove(pivot);
            for row in &mut rows {
                if (*row >> bit) & 1 == 1 {
                    *row ^= pivot;
                }
            }
            rank += 1;
        }
        rank
    }

    /// The map `T` evaluated on the selector basis through the proposer's forward check.
    fn images(error: u128) -> Vec<u32> {
        (0..SELECTOR)
            .map(|i| checksum(error & spread(choices(1 << i))))
            .collect()
    }

    #[test]
    fn tables_match_reference() {
        assert_eq!(ROWS, REFERENCE_ROWS);
        for (i, expected) in REFERENCE_EMBEDDING.iter().enumerate() {
            assert_eq!(embed(1 << i), *expected);
        }
        for (bit, expected) in REFERENCE_COLUMNS.iter().enumerate() {
            assert_eq!(column(bit), *expected);
            assert_eq!(checksum(1 << bit), *expected);
        }
    }

    #[test]
    fn embedding_satisfies_parity() {
        const CHECKS: [u32; 4] = [17, 34, 52, 24];
        let blocks = |x: u32| (x ^ (x >> 6) ^ (x >> 12) ^ (x >> 18)) & 0x3f;
        for selector in 0..1 << SELECTOR {
            let embedded = embed(selector);
            assert_eq!(embedded & 0x3ffff, selector & 0x3ffff);
            assert!(CHECKS.iter().all(|&h| parity(blocks(embedded) & h) == 0));
        }
        // The projected selector map is injective.
        assert_eq!(naive_rank(REFERENCE_ROWS.to_vec()), SELECTOR as u8);
    }

    #[test]
    fn checksum_vectors() {
        for (bits, expected) in CHECKSUMS {
            assert_eq!(checksum(bits), expected);
            assert_eq!(checksum(bits | !PLANE_BITS), expected);
        }
        assert_eq!(checksum(ALIGNED.0), ALIGNED.1);
        assert_eq!(checksum(SHIFTED.0), SHIFTED.1);
    }

    #[test]
    fn choice_vectors() {
        for (selector, expected) in CHOICES {
            assert_eq!(choices(selector), expected);
            assert_eq!(choices(selector | !0 << SELECTOR), expected);
        }
        for i in 0..SELECTOR {
            let column = choices(1 << i);
            for (j, row) in ROWS.iter().enumerate() {
                assert_eq!((column >> j) & 1, (row >> i) & 1);
            }
        }
    }

    #[test]
    fn maps_are_linear() {
        let mut next = words(1);
        for _ in 0..1000 {
            let (a, b) = (next(), next());
            assert_eq!(checksum(a ^ b), checksum(a) ^ checksum(b));
            let (s, t) = (a as u32 & 0xfffff, b as u32 & 0xfffff);
            assert_eq!(choices(s ^ t), choices(s) ^ choices(t));
        }
        assert_eq!(checksum(0), 0);
        assert_eq!(choices(0), 0);
    }

    #[test]
    fn score_vectors() {
        for (error, expected, points) in SCORES {
            assert_eq!(rank(error), expected, "{error:#x}");
            assert_eq!(score(error), points, "{error:#x}");
            assert_eq!(score(error | !PLANE_BITS), points);
        }
        for (error, _, expected, points) in [ALIGNED, SHIFTED] {
            assert_eq!(rank(error), expected);
            assert_eq!(score(error), points);
        }
    }

    #[test]
    fn score_is_rank_of_forward_check() {
        let mut next = words(2);
        let errors = SCORES
            .iter()
            .map(|case| case.0)
            .chain([ALIGNED.0, SHIFTED.0])
            // Random words thinned to sparse and block-confined errors.
            .chain((0..3000).map(|n| match n % 3 {
                0 => next() & next() & next() & next(),
                1 => next() & (0xff_0000_00ff_0000_00ff << (8 * (n % 4))),
                _ => next(),
            }));
        for error in errors {
            let rank = naive_rank(images(error));
            assert_eq!(super::rank(error), rank, "{error:#x}");
            assert_eq!(score(error), CAP.saturating_sub(rank));
        }
    }

    #[test]
    fn checksum_solutions_match_rank() {
        // Count selectors that pass the proposer's check for a zero, a feasible and
        // an infeasible checksum offset, enumerating all selectors in Gray order.
        for (error, _, expected, _) in [ALIGNED, SHIFTED] {
            let basis = images(error);
            let feasible = basis.iter().copied().find(|&image| image != 0).unwrap();
            let infeasible = (0..32)
                .map(|k| 1 << k)
                .find(|&offset| {
                    let mut extended = basis.clone();
                    extended.push(offset);
                    naive_rank(extended) > expected
                })
                .unwrap();
            let mut counts = [0u32; 3];
            let mut image = 0;
            for n in 0u32..1 << SELECTOR {
                if n != 0 {
                    image ^= basis[n.trailing_zeros() as usize];
                }
                for (count, target) in counts.iter_mut().zip([0, feasible, infeasible]) {
                    *count += u32::from(image == target);
                }
            }
            let solutions = 1 << (SELECTOR as u8 - expected);
            assert_eq!(counts, [solutions, solutions, 0]);
            // The accumulated image matches a direct evaluation at the final selector.
            let last = (1u32 << SELECTOR) - 1;
            let gray = last ^ (last >> 1);
            assert_eq!(image, checksum(error & spread(choices(gray))));
        }
    }
}
