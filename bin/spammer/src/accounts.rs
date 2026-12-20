//! Each submitter keeps its own ring while every payment in it finalizes.

use commonware_parallel::Strategy;
use constantinople_auth::{PrivateKey, PublicKey, SharedKey, local::Wallet as LocalWallet};
use constantinople_primitives::{AccountKey, TRANSACTION_NAMESPACE, TransactionPublicKey, Wallet};
use rand::{Rng, RngExt};

/// Fresh wallet seeds keep restarts independent even with reproducible batch sizes.
pub fn generate_accounts(count: usize, strategy: &impl Strategy) -> Vec<Wallet> {
    let indices: Vec<_> = (0..count).collect();
    strategy.map_collect_vec(indices, |_| {
        Wallet::new(commonware_utils::sys_rng().random())
    })
}

/// The keys one sender shares with the primaries in consensus participant order.
pub struct TaggedAccount {
    pub sender: TransactionPublicKey,
    pub address: AccountKey,
    pub keys: Vec<SharedKey>,
}

/// Derives all 50 shared keys once per fresh account, before issuing transactions.
pub fn generate_tagged_accounts(
    strategy: &impl Strategy,
    count: u32,
    validators: &[PublicKey],
) -> Vec<TaggedAccount> {
    strategy.map_collect_vec(0..count, |_| {
        let secret = PrivateKey::random(&mut commonware_utils::sys_rng());
        let sender = TransactionPublicKey::x25519(secret.public_key());
        let address = AccountKey::from_public_key(&sender);
        let keys = validators
            .iter()
            .map(|validator| {
                secret
                    .with_validator(TRANSACTION_NAMESPACE, validator)
                    .expect("validator tag key must not be a low-order point")
            })
            .collect();
        TaggedAccount {
            sender,
            address,
            keys,
        }
    })
}

/// Holds the credentials and channel key for this account's designated proposer.
pub struct LocalAccount {
    pub sender: TransactionPublicKey,
    pub address: AccountKey,
    pub key: SharedKey,
    pub wallet: LocalWallet,
}

/// Selects a seed range large enough for every submitter account.
pub fn resolve_seed_offset(
    configured: Option<u64>,
    accounts_per_submitter: u32,
    submitters: usize,
    rng: &mut impl Rng,
) -> u64 {
    let submitters = u64::try_from(submitters).expect("submitter count must fit in u64");
    let total_accounts = u64::from(accounts_per_submitter)
        .checked_mul(submitters)
        .expect("total account count overflow");
    assert!(total_accounts > 0, "need at least one spam account");

    let max_seed_offset = u64::MAX - (total_accounts - 1);
    configured.map_or_else(
        || rng.random_range(0..=max_seed_offset),
        |seed_offset| {
            assert!(
                seed_offset <= max_seed_offset,
                "seed offset does not leave room for every spam account"
            );
            seed_offset
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restarts_use_fresh_accounts() {
        let first = generate_accounts(2, &commonware_parallel::Sequential);
        let second = generate_accounts(2, &commonware_parallel::Sequential);
        assert_ne!(first[0].public_key(), first[1].public_key());
        assert_ne!(first[0].public_key(), second[0].public_key());
    }

    #[test]
    fn explicit_seed_offset_is_deterministic() {
        let mut rng = commonware_utils::test_rng();
        let seed_offset = resolve_seed_offset(Some(42), 10, 4, &mut rng);

        assert_eq!(seed_offset, 42);
    }

    #[test]
    fn fresh_seed_offsets_change_between_starts() {
        let mut rng = commonware_utils::test_rng();
        let first = resolve_seed_offset(None, 10, 4, &mut rng);
        let second = resolve_seed_offset(None, 10, 4, &mut rng);

        assert_ne!(first, second);
    }

    #[test]
    fn explicit_seed_offset_can_use_the_last_seed() {
        let mut rng = commonware_utils::test_rng();
        let seed_offset = resolve_seed_offset(Some(u64::MAX - 5), 2, 3, &mut rng);
        assert_eq!(seed_offset + 5, u64::MAX);
    }

    #[test]
    fn random_seed_offset_leaves_room_for_every_account() {
        let mut rng = commonware_utils::test_rng();
        let accounts_per_submitter = 10;
        let submitters = 4;
        let seed_offset = resolve_seed_offset(None, accounts_per_submitter, submitters, &mut rng);
        let total_accounts = u64::from(accounts_per_submitter)
            * u64::try_from(submitters).expect("submitter count must fit");
        let max_seed_offset = u64::MAX - (total_accounts - 1);
        let last_seed = seed_offset
            .checked_add(total_accounts - 1)
            .expect("selected range must fit");

        assert!(seed_offset <= max_seed_offset);
        assert_eq!(last_seed - seed_offset, total_accounts - 1);
    }

    #[test]
    #[should_panic(expected = "seed offset does not leave room for every spam account")]
    fn explicit_seed_offset_rejects_account_range_overflow() {
        let mut rng = commonware_utils::test_rng();
        resolve_seed_offset(Some(u64::MAX - 4), 2, 3, &mut rng);
    }
}
