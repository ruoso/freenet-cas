//! Content-addressed storage on Freenet: a provider that keeps blobs on disk,
//! and the customer side that uploads, pins and recovers them.

pub mod contracts;
pub mod customer;
pub mod files;
pub mod node;
pub mod provider;
pub mod store;

/// Seconds since the Unix epoch.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
