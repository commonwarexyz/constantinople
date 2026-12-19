//! SQL metadata tables for finalized blocks, transactions, and account history.
//!
//! Primary keys identify immutable Store rows. Each account-state operation
//! gets its own row keyed by account and operation location. Transaction rows
//! record their containing height and QMDB location.

use datafusion::{
    arrow::datatypes::{DataType, TimeUnit},
    error::Result as DataFusionResult,
};
use exoware_sdk::PrefixedStoreClient;
use exoware_sql::{KvSchema, TableColumnConfig};

/// Name of the SQL table carrying finalized block summaries.
pub const BLOCK_META_TABLE: &str = "block_meta";

/// Name of the SQL table that records one row per finalized transaction.
pub const TX_META_TABLE: &str = "tx_meta";
/// Name of the SQL table that indexes account transaction activity.
pub const TX_ACTIVITY_TABLE: &str = "tx_activity";
/// Name of the SQL table that records one row per account-state QMDB operation.
pub const ACCOUNT_META_TABLE: &str = "account_meta";

// ---------- block_meta columns ----------

/// `block_meta`: finalized block height (primary key, big-endian sortable).
pub const BLOCK_META_HEIGHT: &str = "height";
/// `block_meta`: 32-byte block digest, fixed-size binary.
pub const BLOCK_META_DIGEST: &str = "digest";
/// `block_meta`: number of transactions contained in the block.
pub const BLOCK_META_TX_COUNT: &str = "tx_count";
/// `block_meta`: root of the transaction-history QMDB operation log at this block.
pub const BLOCK_META_TRANSACTIONS_ROOT: &str = "transactions_root";
/// `block_meta`: latest transaction-history QMDB operation location at this block.
pub const BLOCK_META_TRANSACTIONS_TIP: &str = "transactions_tip";
/// `block_meta`: simplex consensus view that finalized the block.
pub const BLOCK_META_VIEW: &str = "view";
/// `block_meta`: finalization timestamp in microseconds since the Unix epoch.
pub const BLOCK_META_FINALIZED_TS: &str = "finalized_ts";

// ---------- tx_meta columns ----------

/// `tx_meta`: 32-byte transaction digest, fixed-size binary.
pub const TX_META_DIGEST: &str = "tx_digest";
/// `tx_meta`: transaction-history QMDB operation location for this digest.
pub const TX_META_QMDB_LOCATION: &str = "qmdb_location";
/// `tx_meta`: encoded signed transaction bytes.
pub const TX_META_BODY: &str = "body";
/// `tx_meta`: finalized block height containing this transaction.
pub const TX_META_HEIGHT: &str = "height";

/// `tx_meta`: authenticated sender account-history index.
pub const TX_META_SENDER_INDEX: &str = "sender_index";
/// `tx_meta`: authenticated recipient account-history index.
pub const TX_META_RECIPIENT_INDEX: &str = "recipient_index";

// ---------- tx_activity columns ----------

/// `tx_activity`: active account key (primary key first column).
pub const TX_ACTIVITY_ACCOUNT: &str = "account";
/// `tx_activity`: finalized block height.
pub const TX_ACTIVITY_HEIGHT: &str = "height";
/// `tx_activity`: transaction index within the finalized block.
pub const TX_ACTIVITY_INDEX: &str = "index";
/// `tx_activity`: role of this account in the transaction (`0` sender, `1` receiver).
pub const TX_ACTIVITY_ROLE: &str = "role";
/// `tx_activity`: 32-byte transaction digest, fixed-size binary.
pub const TX_ACTIVITY_DIGEST: &str = "tx_digest";
/// `tx_activity`: other account involved in the transfer.
pub const TX_ACTIVITY_COUNTERPARTY: &str = "counterparty";
/// `tx_activity`: transfer value.
pub const TX_ACTIVITY_VALUE: &str = "value";
/// `tx_activity`: sender nonce.
pub const TX_ACTIVITY_NONCE: &str = "nonce";
/// `tx_activity`: transaction-history QMDB operation location, copied from `tx_meta`.
pub const TX_ACTIVITY_QMDB_LOCATION: &str = "qmdb_location";

/// `tx_activity`: authenticated index in this account's history.
pub const TX_ACTIVITY_ACCOUNT_INDEX: &str = "account_index";

// ---------- account_meta columns ----------

/// `account_meta`: account key (primary key first column), fixed-size binary.
pub const ACCOUNT_META_ACCOUNT: &str = "account";
/// `account_meta`: indexed account balance.
pub const ACCOUNT_META_BALANCE: &str = "balance";
/// `account_meta`: indexed account nonce base.
pub const ACCOUNT_META_NONCE_BASE: &str = "nonce_base";
/// `account_meta`: indexed account run-ahead nonce bitmap.
pub const ACCOUNT_META_NONCE_BITMAP: &str = "nonce_bitmap";
/// `account_meta`: account-state QMDB operation location (primary key second column).
pub const ACCOUNT_META_QMDB_LOCATION: &str = "qmdb_location";

/// `account_meta`: authenticated count of this account's transactions.
pub const ACCOUNT_META_TX_COUNT: &str = "tx_count";
/// `account_meta`: block that appended this state operation.
pub const ACCOUNT_META_WRITE_HEIGHT: &str = "write_height";

/// Build the metadata-store [`KvSchema`] for every SQL table.
pub fn build_meta_schema(client: PrefixedStoreClient) -> DataFusionResult<KvSchema> {
    KvSchema::new(client)
        .table(
            BLOCK_META_TABLE,
            vec![
                TableColumnConfig::new(BLOCK_META_HEIGHT, DataType::UInt64, false),
                TableColumnConfig::new(BLOCK_META_DIGEST, DataType::FixedSizeBinary(32), false),
                TableColumnConfig::new(BLOCK_META_TX_COUNT, DataType::UInt64, false),
                TableColumnConfig::new(
                    BLOCK_META_TRANSACTIONS_ROOT,
                    DataType::FixedSizeBinary(32),
                    false,
                ),
                TableColumnConfig::new(BLOCK_META_TRANSACTIONS_TIP, DataType::UInt64, false),
                TableColumnConfig::new(BLOCK_META_VIEW, DataType::UInt64, false),
                TableColumnConfig::new(
                    BLOCK_META_FINALIZED_TS,
                    DataType::Timestamp(TimeUnit::Microsecond, None),
                    false,
                ),
            ],
            vec![BLOCK_META_HEIGHT.to_string()],
            vec![],
        )?
        .table(
            TX_META_TABLE,
            vec![
                TableColumnConfig::new(TX_META_DIGEST, DataType::FixedSizeBinary(32), false),
                TableColumnConfig::new(TX_META_QMDB_LOCATION, DataType::UInt64, false),
                TableColumnConfig::new(TX_META_BODY, DataType::Binary, false),
                TableColumnConfig::new(TX_META_HEIGHT, DataType::UInt64, false),
                TableColumnConfig::new(TX_META_SENDER_INDEX, DataType::UInt64, false),
                TableColumnConfig::new(TX_META_RECIPIENT_INDEX, DataType::UInt64, false),
            ],
            vec![TX_META_DIGEST.to_string()],
            vec![],
        )?
        .table(
            TX_ACTIVITY_TABLE,
            vec![
                TableColumnConfig::new(TX_ACTIVITY_ACCOUNT, DataType::FixedSizeBinary(32), false),
                TableColumnConfig::new(TX_ACTIVITY_HEIGHT, DataType::UInt64, false),
                TableColumnConfig::new(TX_ACTIVITY_INDEX, DataType::UInt64, false),
                TableColumnConfig::new(TX_ACTIVITY_ROLE, DataType::UInt64, false),
                TableColumnConfig::new(TX_ACTIVITY_DIGEST, DataType::FixedSizeBinary(32), false),
                TableColumnConfig::new(
                    TX_ACTIVITY_COUNTERPARTY,
                    DataType::FixedSizeBinary(32),
                    false,
                ),
                TableColumnConfig::new(TX_ACTIVITY_VALUE, DataType::UInt64, false),
                TableColumnConfig::new(TX_ACTIVITY_NONCE, DataType::UInt64, false),
                TableColumnConfig::new(TX_ACTIVITY_QMDB_LOCATION, DataType::UInt64, false),
                TableColumnConfig::new(TX_ACTIVITY_ACCOUNT_INDEX, DataType::UInt64, false),
            ],
            vec![
                TX_ACTIVITY_ACCOUNT.to_string(),
                TX_ACTIVITY_ACCOUNT_INDEX.to_string(),
            ],
            vec![],
        )?
        .table(
            ACCOUNT_META_TABLE,
            vec![
                TableColumnConfig::new(ACCOUNT_META_ACCOUNT, DataType::FixedSizeBinary(32), false),
                TableColumnConfig::new(ACCOUNT_META_BALANCE, DataType::UInt64, false),
                TableColumnConfig::new(ACCOUNT_META_NONCE_BASE, DataType::UInt64, false),
                TableColumnConfig::new(ACCOUNT_META_NONCE_BITMAP, DataType::UInt64, false),
                TableColumnConfig::new(ACCOUNT_META_QMDB_LOCATION, DataType::UInt64, false),
                TableColumnConfig::new(ACCOUNT_META_TX_COUNT, DataType::UInt64, false),
                TableColumnConfig::new(ACCOUNT_META_WRITE_HEIGHT, DataType::UInt64, false),
            ],
            vec![
                ACCOUNT_META_ACCOUNT.to_string(),
                ACCOUNT_META_QMDB_LOCATION.to_string(),
            ],
            vec![],
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use exoware_sql::SqlContext;

    /// `build_meta_schema` must register all metadata tables onto a fresh
    /// `SqlContext` without error.
    #[test]
    fn schema_registers_into_sql_context() {
        let client = crate::namespaces::sql_meta_client(&exoware_sdk::StoreClient::new(
            "http://127.0.0.1:0",
        ))
        .expect("sql metadata client");
        let ctx = SqlContext::new(client.clone());
        let schema = build_meta_schema(client).expect("build schema");
        ctx.register_schema(schema).expect("register");

        // All tables must be visible to the catalog after registration.
        let tables = ctx
            .datafusion()
            .catalog("datafusion")
            .expect("default catalog")
            .schema("public")
            .expect("default schema")
            .table_names();
        assert!(
            tables.iter().any(|t| t == BLOCK_META_TABLE),
            "block_meta missing: {tables:?}"
        );
        assert!(
            tables.iter().any(|t| t == TX_META_TABLE),
            "tx_meta missing: {tables:?}"
        );
        assert!(
            tables.iter().any(|t| t == TX_ACTIVITY_TABLE),
            "tx_activity missing: {tables:?}"
        );
        assert!(
            tables.iter().any(|t| t == ACCOUNT_META_TABLE),
            "account_meta missing: {tables:?}"
        );
    }

    /// The string constants must remain stable so the explorer can rely on
    /// them without an out-of-band agreement.
    #[test]
    fn table_and_column_names_are_stable() {
        assert_eq!(BLOCK_META_TABLE, "block_meta");
        assert_eq!(TX_META_TABLE, "tx_meta");
        assert_eq!(TX_ACTIVITY_TABLE, "tx_activity");
        assert_eq!(ACCOUNT_META_TABLE, "account_meta");
        assert_eq!(BLOCK_META_HEIGHT, "height");
        assert_eq!(BLOCK_META_DIGEST, "digest");
        assert_eq!(BLOCK_META_TX_COUNT, "tx_count");
        assert_eq!(BLOCK_META_TRANSACTIONS_ROOT, "transactions_root");
        assert_eq!(BLOCK_META_TRANSACTIONS_TIP, "transactions_tip");
        assert_eq!(BLOCK_META_VIEW, "view");
        assert_eq!(BLOCK_META_FINALIZED_TS, "finalized_ts");
        assert_eq!(TX_META_DIGEST, "tx_digest");
        assert_eq!(TX_META_QMDB_LOCATION, "qmdb_location");
        assert_eq!(TX_META_BODY, "body");
        assert_eq!(TX_META_HEIGHT, "height");
        assert_eq!(TX_ACTIVITY_ACCOUNT, "account");
        assert_eq!(TX_ACTIVITY_HEIGHT, "height");
        assert_eq!(TX_ACTIVITY_INDEX, "index");
        assert_eq!(TX_ACTIVITY_ROLE, "role");
        assert_eq!(TX_ACTIVITY_DIGEST, "tx_digest");
        assert_eq!(TX_ACTIVITY_COUNTERPARTY, "counterparty");
        assert_eq!(TX_ACTIVITY_VALUE, "value");
        assert_eq!(TX_ACTIVITY_NONCE, "nonce");
        assert_eq!(TX_ACTIVITY_QMDB_LOCATION, "qmdb_location");
        assert_eq!(ACCOUNT_META_ACCOUNT, "account");
        assert_eq!(ACCOUNT_META_BALANCE, "balance");
        assert_eq!(ACCOUNT_META_NONCE_BASE, "nonce_base");
        assert_eq!(ACCOUNT_META_NONCE_BITMAP, "nonce_bitmap");
        assert_eq!(ACCOUNT_META_QMDB_LOCATION, "qmdb_location");
    }
}
