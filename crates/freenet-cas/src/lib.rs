//! Content-addressed storage on Freenet: a provider that keeps blobs on disk,
//! and the customer side that uploads, pins and recovers them.

pub mod contracts;
pub mod customer;
pub mod files;
pub mod node;
pub mod provider;
pub mod store;
