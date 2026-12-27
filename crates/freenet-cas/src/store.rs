//! Blobs on disk, one file each, named by content ID.

use std::path::PathBuf;

use anyhow::{ensure, Result};

use crate::files;

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, digest: &[u8; 32]) -> PathBuf {
        let name = hex::encode(digest);
        self.dir.join("blake3").join(&name[..2]).join(name)
    }

    /// Read a blob. Bytes that no longer match their name count as missing, so
    /// a damaged file is fetched again instead of being served or promised.
    pub fn get(&self, digest: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        let path = self.path(digest);
        let bytes = files::read_optional(&path)?;
        Ok(bytes.filter(|bytes| {
            let intact = blake3::hash(bytes) == *digest;
            if !intact {
                tracing::error!("{} is corrupt", path.display());
            }
            intact
        }))
    }

    pub fn put(&self, digest: &[u8; 32], bytes: &[u8]) -> Result<()> {
        ensure!(
            blake3::hash(bytes) == *digest,
            "bytes do not match their digest"
        );
        files::write_atomic(&self.path(digest), bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_hides_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let digest = *blake3::hash(b"hello").as_bytes();

        assert_eq!(store.get(&digest).unwrap(), None);
        assert!(store.put(&digest, b"other").is_err());
        store.put(&digest, b"hello").unwrap();
        assert_eq!(store.get(&digest).unwrap().unwrap(), b"hello");

        std::fs::write(store.path(&digest), b"hellp").unwrap();
        assert_eq!(store.get(&digest).unwrap(), None);
        store.put(&digest, b"hello").unwrap();
        assert!(store.get(&digest).unwrap().is_some());
    }
}
