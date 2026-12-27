use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::{
    error::{ensure, Error},
    Result,
};

/// Content digest algorithm codes. Plain hashes use their multihash code.
pub mod algo {
    pub const SHA2_256: u16 = 0x12;
    pub const BLAKE3: u16 = 0x1e;
}

/// Longest digest accepted for an algorithm this version does not know.
const MAX_DIGEST_BYTES: usize = 64;

/// A typed digest naming immutable bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContentId {
    pub algo: u16,
    pub digest: ByteBuf,
    /// Byte length, present exactly when the native ID carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

impl ContentId {
    pub fn blake3(digest: [u8; 32]) -> Self {
        Self {
            algo: algo::BLAKE3,
            digest: ByteBuf::from(digest),
            size: None,
        }
    }

    pub fn blake3_of(bytes: &[u8]) -> Self {
        Self::blake3(*blake3::hash(bytes).as_bytes())
    }

    /// The digest, if this is a BLAKE3 ID.
    pub fn as_blake3(&self) -> Option<[u8; 32]> {
        (self.algo == algo::BLAKE3)
            .then(|| self.digest.as_slice().try_into().ok())
            .flatten()
    }

    /// Check the shape of the ID. Unknown algorithms are allowed (with a length
    /// bound), so assigning a new code does not re-key the control contracts.
    pub fn validate(&self) -> Result<()> {
        let what = "content ID";
        match self.algo {
            algo::BLAKE3 => {
                ensure(self.digest.len() == 32, what, "wrong digest length")?;
                // One blob must have one ID, or it could be pinned twice.
                ensure(self.size.is_none(), what, "blake3 IDs carry no size")
            }
            algo::SHA2_256 => {
                ensure(self.digest.len() == 32, what, "wrong digest length")?;
                ensure(self.size.is_some(), what, "sha2-256 IDs need a size")
            }
            _ => ensure(
                (1..=MAX_DIGEST_BYTES).contains(&self.digest.len()),
                what,
                "wrong digest length",
            ),
        }
    }

    /// Which of `2^shard_bits` shards or pages this ID belongs to: the first
    /// `shard_bits` bits of the digest.
    pub fn shard(&self, shard_bits: u8) -> u16 {
        debug_assert!(shard_bits <= 16);
        let byte = |i: usize| self.digest.get(i).copied().unwrap_or(0);
        let prefix = u16::from_be_bytes([byte(0), byte(1)]);
        prefix.checked_shr(16 - u32::from(shard_bits)).unwrap_or(0)
    }
}

/// Whether a root is one blob, or a manifest standing for itself and its chunks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Shape {
    Blob,
    Manifest,
}

/// What a pin or receipt covers. The text form, `blob:blake3:<hex>` or
/// `manifest:blake3:<hex>`, is a convention of this client, not of the RFC.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Root {
    pub id: ContentId,
    pub shape: Shape,
}

impl fmt::Display for Root {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shape = match self.shape {
            Shape::Blob => "blob",
            Shape::Manifest => "manifest",
        };
        let digest = hex::encode(&self.id.digest);
        match self.id.algo {
            algo::BLAKE3 => write!(f, "{shape}:blake3:{digest}"),
            other => write!(f, "{shape}:{other:#x}:{digest}"),
        }
    }
}

impl FromStr for Root {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bad = |why| Error::Invalid { what: "root", why };
        let (shape, id) = s
            .split_once(':')
            .ok_or(bad("expected blob:blake3:<hex> or manifest:blake3:<hex>"))?;
        let shape = match shape {
            "blob" => Shape::Blob,
            "manifest" => Shape::Manifest,
            _ => return Err(bad("shape must be blob or manifest")),
        };
        let digest = id
            .strip_prefix("blake3:")
            .ok_or(bad("only blake3 is supported"))?;
        let mut bytes = [0; 32];
        hex::decode_to_slice(digest, &mut bytes)
            .map_err(|_| bad("digest must be 64 hex digits"))?;
        Ok(Self {
            id: ContentId::blake3(bytes),
            shape,
        })
    }
}
