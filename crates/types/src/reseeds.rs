use std::{cmp::Ordering, collections::BTreeMap};

use serde::{Deserialize, Serialize};

use crate::{
    error::{ensure, Error},
    state::{hash, ControlState, Rank},
    Batch, Bytes32, ContentId, Operator, Result, SigningKey,
};

/// Requests kept per shard and batch: those with the most work.
pub const MAX_RESEEDS: usize = 256;

const BATCH: &str = "reseeds-batch";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReseedsParams {
    pub provider_pk: Bytes32,
    pub shard: u16,
}

impl ReseedsParams {
    /// `provider_pk ‖ shard (u16 BE)`
    pub fn to_bytes(self) -> Vec<u8> {
        [&self.provider_pk[..], &self.shard.to_be_bytes()].concat()
    }

    pub fn batch(&self, operator_key: &SigningKey, operator: Operator, epoch: u64) -> Batch {
        Batch::new(operator_key, operator, epoch, BATCH, &self.to_bytes())
    }
}

/// Ask the provider to PUT a root back into the network. Anyone may.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reseed {
    pub root: ContentId,
    pub blob_code: Bytes32,
    /// Chosen by the requester to make [`Work`] small.
    pub nonce: u64,
}

/// `BLAKE3(batch.sig ‖ BLAKE3(canonical([root, blob_code])) ‖ nonce (u64 BE))`
///
/// The smallest values are kept when a shard is full. Finding a small one takes
/// computation, so crowding a reader out costs `MAX_RESEEDS` times what the
/// reader spends, in every batch.
pub type Work = [u8; 32];

/// Tries nonces for one request.
pub struct Worker {
    prefix: blake3::Hasher,
}

impl Worker {
    pub fn new(batch: &Batch, root: &ContentId, blob_code: &Bytes32) -> Self {
        let mut prefix = blake3::Hasher::new();
        prefix.update(&batch.sig[..]);
        prefix.update(&hash(&(root, blob_code))[..]);
        Self { prefix }
    }

    pub fn work(&self, nonce: u64) -> Work {
        let mut hasher = self.prefix.clone();
        hasher.update(&nonce.to_be_bytes());
        *hasher.finalize().as_bytes()
    }
}

impl Reseed {
    pub fn work(&self, batch: &Batch) -> Work {
        Worker::new(batch, &self.root, &self.blob_code).work(self.nonce)
    }

    fn target(&self) -> Bytes32 {
        hash(&(&self.root, &self.blob_code))
    }
}

/// Requests made in the current batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReseedsState {
    pub batch: Batch,
    /// Strictly ascending by work; at most one per root and blob code.
    pub requests: Vec<Reseed>,
}

impl ReseedsState {
    pub fn new(batch: Batch, requests: Vec<Reseed>) -> Self {
        let mut state = Self { batch, requests };
        state.normalize();
        state
    }

    /// Keep the best request per target, then the best `MAX_RESEEDS` of those.
    fn normalize(&mut self) {
        let mut by_target: BTreeMap<Bytes32, (Work, Reseed)> = BTreeMap::new();
        for request in std::mem::take(&mut self.requests) {
            let work = request.work(&self.batch);
            let target = request.target();
            if by_target.get(&target).is_none_or(|(w, _)| work < *w) {
                by_target.insert(target, (work, request));
            }
        }
        let mut best: Vec<_> = by_target.into_values().collect();
        best.sort_by_key(|(work, _)| *work);
        best.truncate(MAX_RESEEDS);
        self.requests = best.into_iter().map(|(_, r)| r).collect();
    }
}

impl ControlState for ReseedsState {
    type Params = ReseedsParams;
    /// The batch, and the target and work of each request held.
    type Summary = ((Rank, Rank), Vec<(Bytes32, Bytes32)>);

    fn parse_params(bytes: &[u8]) -> Result<ReseedsParams> {
        let bytes: [u8; 34] = bytes.try_into().map_err(|_| Error::Invalid {
            what: "re-seed queue params",
            why: "expected 34 bytes",
        })?;
        let mut provider_pk = [0; 32];
        provider_pk.copy_from_slice(&bytes[..32]);
        Ok(ReseedsParams {
            provider_pk: Bytes32::new(provider_pk),
            shard: u16::from_be_bytes([bytes[32], bytes[33]]),
        })
    }

    fn verify(&self, params: &ReseedsParams) -> Result<()> {
        let what = "re-seed queue";
        ensure(
            self.requests.len() <= MAX_RESEEDS,
            what,
            "too many requests",
        )?;
        self.requests.iter().try_for_each(|r| r.root.validate())?;
        self.batch
            .verify(&params.provider_pk, BATCH, &params.to_bytes())?;
        ensure(
            Self::new(self.batch.clone(), self.requests.clone()) == *self,
            what,
            "requests out of order or repeated",
        )
    }

    fn merge(mut self, other: Self) -> Self {
        match self.batch.rank().cmp(&other.batch.rank()) {
            Ordering::Greater => self,
            Ordering::Less => other,
            Ordering::Equal => {
                self.requests.extend(other.requests);
                self.normalize();
                self
            }
        }
    }

    fn summarize(&self) -> Self::Summary {
        let request = |r: &Reseed| (r.target(), Bytes32::new(r.work(&self.batch)));
        (
            self.batch.rank(),
            self.requests.iter().map(request).collect(),
        )
    }

    fn delta(&self, (their_batch, theirs): &Self::Summary) -> Option<Self> {
        match self.batch.rank().cmp(their_batch) {
            Ordering::Greater => Some(self.clone()),
            Ordering::Less => None,
            Ordering::Equal => {
                let bound = theirs.get(MAX_RESEEDS - 1).map(|(_, work)| *work);
                let known: BTreeMap<_, _> = theirs.iter().copied().collect();
                let better = |r: &&Reseed| {
                    let work = Bytes32::new(r.work(&self.batch));
                    known.get(&r.target()).is_none_or(|w| work < *w)
                        && bound.is_none_or(|b| work < b)
                };
                let requests: Vec<_> = self.requests.iter().filter(better).cloned().collect();
                (!requests.is_empty()).then(|| Self {
                    batch: self.batch.clone(),
                    requests,
                })
            }
        }
    }
}
