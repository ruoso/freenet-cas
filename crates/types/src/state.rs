use serde::{de::DeserializeOwned, Serialize};

use crate::{cbor::to_canonical, Result};

/// The state of a control contract.
///
/// `merge` must be a join: associative, commutative and idempotent over
/// verified states. A delta is itself a (partial) state, so applying one is
/// just another merge and needs no separate rules.
pub trait ControlState: Clone + Serialize + DeserializeOwned {
    type Params;
    type Summary: Serialize + DeserializeOwned;

    fn parse_params(bytes: &[u8]) -> Result<Self::Params>;
    /// Check every signature, bound and ordering rule.
    fn verify(&self, params: &Self::Params) -> Result<()>;
    fn merge(self, other: Self) -> Self;
    fn summarize(&self) -> Self::Summary;
    /// What a holder of `theirs` lacks, or `None` if merging `self` into it
    /// would change nothing.
    fn delta(&self, theirs: &Self::Summary) -> Option<Self>;
}

/// Orders competing versions of one record: higher `seq` wins, and the hash
/// settles a tie the same way on every peer.
pub(crate) type Rank = (u64, crate::Bytes32);

pub(crate) fn rank<T: Serialize>(seq: u64, record: &T) -> Rank {
    (seq, hash(record))
}

pub(crate) fn hash<T: Serialize>(record: &T) -> crate::Bytes32 {
    crate::Bytes32::new(*blake3::hash(&to_canonical(record)).as_bytes())
}
