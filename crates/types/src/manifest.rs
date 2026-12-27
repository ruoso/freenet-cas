use serde::{Deserialize, Serialize};

const VERSION: u8 = 1;

use crate::{
    error::{ensure, Error},
    Bytes32, Result,
};

/// 1 MiB, the same as freenet-git, so equal inputs give equal chunks.
pub const DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;

/// Lists the chunks of a large blob.
///
/// Encoded with bincode, not CBOR: this is freenet-git's
/// `ChunkedPackManifestV1` byte for byte, and must stay so.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestV1 {
    pub version: u8,
    pub chunk_size: u32,
    pub total_size: u64,
    pub chunk_count: u32,
    /// Encoded as byte strings, so bincode writes a length before each one.
    pub chunk_hashes: Vec<Bytes32>,
}

impl ManifestV1 {
    /// Describe a blob already split into `chunk_size` chunks.
    pub fn new(chunk_size: u32, total_size: u64, chunk_hashes: Vec<[u8; 32]>) -> Result<Self> {
        let chunk_count = u32::try_from(chunk_hashes.len()).map_err(|_| Error::Invalid {
            what: "manifest",
            why: "too many chunks",
        })?;
        let manifest = Self {
            version: VERSION,
            chunk_size,
            total_size,
            chunk_count,
            chunk_hashes: chunk_hashes.into_iter().map(Bytes32::new).collect(),
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn encode(&self) -> Vec<u8> {
        bincode::serialize(self).expect("manifests always serialize")
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let manifest: Self =
            bincode::deserialize(bytes).map_err(|e| Error::Encoding(e.to_string()))?;
        manifest.validate()?;
        // `bincode::deserialize` ignores trailing bytes.
        if manifest.encode() == bytes {
            Ok(manifest)
        } else {
            Err(Error::NotCanonical)
        }
    }

    /// Exact length of chunk `index`.
    pub fn chunk_len(&self, index: usize) -> u64 {
        let size = u64::from(self.chunk_size);
        self.total_size
            .saturating_sub(size.saturating_mul(index as u64))
            .min(size)
    }

    fn validate(&self) -> Result<()> {
        let what = "manifest";
        ensure(self.version == VERSION, what, "unknown version")?;
        ensure(self.chunk_size > 0, what, "zero chunk size")?;
        ensure(self.total_size > 0, what, "no content")?;
        ensure(
            self.chunk_count as usize == self.chunk_hashes.len()
                && self.total_size.div_ceil(u64::from(self.chunk_size))
                    == u64::from(self.chunk_count),
            what,
            "chunk count does not match the sizes",
        )
    }
}
