//! Records, encodings and merge rules of the Freenet CAS protocol.
//!
//! This crate is compiled into the control contracts as well as the client, so
//! what a contract accepts and what the client produces cannot disagree. The
//! flip side: **a change here usually changes the contract WASM, and with it
//! the address of every contract built from it.** `scripts/check-contracts.sh`
//! reports when that has happened.

mod batch;
mod cbor;
mod content_id;
#[cfg(feature = "contract")]
pub mod contract;
mod descriptor;
mod error;
mod inbox;
mod manifest;
mod operator;
mod outbox;
mod provider_ref;
mod reseeds;
mod sign;
mod state;

pub use batch::Batch;
pub use cbor::{from_canonical, to_canonical};
pub use content_id::{algo, ContentId, Root, Shape};
pub use descriptor::{Claim, DescriptorV1};
pub use ed25519_dalek::SigningKey;
pub use error::Error;
pub use inbox::{InboxParams, InboxState, Pin, MAX_PINS};
pub use manifest::{ManifestV1, DEFAULT_CHUNK_SIZE};
pub use operator::Operator;
pub use outbox::{
    account_id, OutboxParams, OutboxState, Receipt, Status, MAX_RECEIPTS, MAX_TEXT_BYTES,
};
pub use provider_ref::ProviderRef;
pub use reseeds::{Reseed, ReseedsParams, ReseedsState, Work, Worker, MAX_RESEEDS};
pub use state::ControlState;

/// 32 bytes that encode as a CBOR byte string.
pub type Bytes32 = serde_bytes::ByteArray<32>;
/// 64 bytes that encode as a CBOR byte string.
pub type Bytes64 = serde_bytes::ByteArray<64>;

pub type Result<T> = std::result::Result<T, Error>;

/// The public half of `key`, as it appears in records and contract params.
pub fn public_key(key: &SigningKey) -> Bytes32 {
    Bytes32::new(key.verifying_key().to_bytes())
}
