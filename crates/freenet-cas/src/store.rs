//! Blobs on disk, one file each, named by content ID.

use std::{collections::HashMap, fs, path::PathBuf};

use anyhow::{ensure, Context, Result};

use crate::files;

/// Disk space that storing blobs leaves free, so that receipts and epochs can
/// always be written.
const RESERVE: u64 = 256 << 20;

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

    fn staging(&self) -> PathBuf {
        self.dir.join("incoming")
    }

    /// Start storing a set of blobs that is kept whole or not at all. Only one
    /// set may be open at a time; this removes what an interrupted one left.
    pub fn stage(&self) -> Result<Staged<'_>> {
        let dir = self.staging();
        if dir.exists() {
            fs::remove_dir_all(&dir).with_context(|| format!("clearing {}", dir.display()))?;
        }
        Ok(Staged {
            store: self,
            blobs: HashMap::new(),
        })
    }
}

/// Blobs written to disk but not part of the store until [`Staged::commit`].
/// Dropping this deletes them.
pub struct Staged<'a> {
    store: &'a Store,
    /// Size of each blob.
    blobs: HashMap<[u8; 32], u64>,
}

impl Staged<'_> {
    /// The size of a blob in this set.
    pub fn size(&self, digest: &[u8; 32]) -> Option<u64> {
        self.blobs.get(digest).copied()
    }

    pub fn put(&mut self, digest: &[u8; 32], bytes: &[u8]) -> Result<()> {
        ensure!(
            blake3::hash(bytes) == *digest,
            "bytes do not match their digest"
        );
        let dir = self.store.staging();
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let disk = rustix::fs::statvfs(&dir)?;
        let size = bytes.len() as u64;
        ensure!(
            disk.f_bavail.saturating_mul(disk.f_frsize) >= RESERVE.saturating_add(size),
            "the disk is full: less than {} MiB would be left",
            RESERVE >> 20
        );
        files::write_atomic(&dir.join(hex::encode(digest)), bytes)?;
        self.blobs.insert(*digest, size);
        Ok(())
    }

    /// Move the blobs into the store. A crash part way leaves some of them
    /// there, which storing the same set again completes.
    pub fn commit(self) -> Result<()> {
        for digest in self.blobs.keys() {
            let staged = self.store.staging().join(hex::encode(digest));
            files::rename(&staged, &self.store.path(digest))?;
        }
        Ok(())
    }
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        // On failure, `stage` tries again.
        let _ = fs::remove_dir_all(self.store.staging());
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
        let put = |bytes: &[u8]| {
            let mut staged = store.stage()?;
            staged.put(&digest, bytes)?;
            staged.commit()
        };
        assert!(put(b"other").is_err());
        put(b"hello").unwrap();
        assert_eq!(store.get(&digest).unwrap().unwrap(), b"hello");

        std::fs::write(store.path(&digest), b"hellp").unwrap();
        assert_eq!(store.get(&digest).unwrap(), None);
        put(b"hello").unwrap();
        assert!(store.get(&digest).unwrap().is_some());
    }

    #[test]
    fn an_abandoned_set_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let digest = *blake3::hash(b"hello").as_bytes();

        let mut staged = store.stage().unwrap();
        staged.put(&digest, b"hello").unwrap();
        assert_eq!(staged.size(&digest), Some(5));
        assert_eq!(store.get(&digest).unwrap(), None);
        drop(staged);
        assert!(!store.staging().exists());

        // As after a crash.
        fs::create_dir_all(store.staging()).unwrap();
        fs::write(store.staging().join("junk"), b"junk").unwrap();
        store.stage().unwrap().commit().unwrap();
        assert!(!store.staging().exists());
    }
}
