#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg, doc_auto_cfg))]

mod keys;
pub use keys::{ChannelKey, Mac, PrivateKey, PublicKey, SharedKey};

pub mod approval;
pub mod local;

mod shared;
pub use shared::SharedKeys;

mod tag;
pub use tag::{SECURITY_BITS, TRANSACTIONS_LOG2, Tag, TagKey, Tags, tag_bits};

mod submission;
pub use submission::{Rejection, Submission};

mod report;
pub use report::{MAX_ENTRIES, Report, mixed_status, status};

mod verdicts;
pub use commonware_storage::journal::contiguous::fixed::Config as VerdictsConfig;
pub use verdicts::Verdicts;
