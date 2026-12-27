use std::{cmp::Ordering, collections::BTreeMap};

use serde::{Deserialize, Serialize};

use crate::{
    error::{ensure, Error},
    public_key, sign,
    state::{hash, rank, ControlState, Rank},
    Bytes32, Bytes64, ContentId, Operator, Result, Root, Shape, SigningKey,
};

/// Requests kept per shard and epoch: those with the smallest hashes.
pub const MAX_ENTRIES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboxParams {
    pub provider_pk: Bytes32,
    pub shard: u16,
}

impl InboxParams {
    /// `provider_pk ‖ shard (u16 BE)`
    pub fn to_bytes(self) -> Vec<u8> {
        [&self.provider_pk[..], &self.shard.to_be_bytes()].concat()
    }
}

/// The provider's current epoch. Advancing it discards the processed batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEpoch {
    pub epoch: u64,
    pub sig: Bytes64,
}

impl SignedEpoch {
    /// The signature covers the inbox params. Otherwise anyone could replay one
    /// shard's epoch on another and discard requests nobody had processed.
    pub fn new(operator: &SigningKey, params: InboxParams, epoch: u64) -> Self {
        let mut signed = Self {
            epoch,
            sig: Bytes64::new([0; 64]),
        };
        signed.sig = sign::sign(operator, "epoch", &params.to_bytes(), &signed);
        signed
    }

    fn rank(&self) -> Rank {
        rank(self.epoch, self)
    }
}

/// Ask the provider to PUT a root back into the network. Unsigned: any reader
/// may send one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reseed {
    pub epoch: u64,
    pub root: ContentId,
    pub blob_code: Bytes32,
}

/// A customer's request that the provider hold a root. Pinning a root again
/// renews it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub epoch: u64,
    pub root: ContentId,
    pub shape: Shape,
    pub blob_code: Bytes32,
    pub account_pk: Bytes32,
    pub sig: Bytes64,
}

impl Pin {
    /// The signature covers the provider and its operator key. Otherwise anyone
    /// could copy a pin to another provider where the same key has an account,
    /// or replay it after a new operator restarts the epochs.
    pub fn new(
        account: &SigningKey,
        provider_pk: &Bytes32,
        operator_pk: &Bytes32,
        epoch: u64,
        root: &Root,
        blob_code: Bytes32,
    ) -> Self {
        let mut pin = Self {
            epoch,
            root: root.id.clone(),
            shape: root.shape,
            blob_code,
            account_pk: public_key(account),
            sig: Bytes64::new([0; 64]),
        };
        pin.sig = sign::sign(account, "pin", &pin_context(provider_pk, operator_pk), &pin);
        pin
    }

    pub fn root(&self) -> Root {
        Root {
            id: self.root.clone(),
            shape: self.shape,
        }
    }
}

fn pin_context(provider_pk: &Bytes32, operator_pk: &Bytes32) -> Vec<u8> {
    [&provider_pk[..], &operator_pk[..]].concat()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InboxEntry {
    Reseed(Reseed),
    Pin(Pin),
}

impl InboxEntry {
    pub fn epoch(&self) -> u64 {
        match self {
            Self::Reseed(r) => r.epoch,
            Self::Pin(p) => p.epoch,
        }
    }

    fn verify(&self, provider_pk: &Bytes32, operator_pk: &Bytes32) -> Result<()> {
        match self {
            Self::Reseed(r) => r.root.validate(),
            Self::Pin(p) => {
                p.root.validate()?;
                let context = pin_context(provider_pk, operator_pk);
                sign::verify(&p.account_pk, "pin", &context, p, &p.sig)
            }
        }
    }
}

/// The current batch: an operator, its epoch, and the requests made in it.
///
/// Every entry belongs to exactly this batch, which bounds the state. A request
/// therefore travels together with the operator and epoch it answers to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxState {
    pub operator: Operator,
    pub epoch: SignedEpoch,
    /// Strictly ascending by hash.
    pub entries: Vec<InboxEntry>,
}

impl InboxState {
    pub fn new(operator: Operator, epoch: SignedEpoch, entries: Vec<InboxEntry>) -> Self {
        let mut state = Self {
            operator,
            epoch,
            entries,
        };
        state.normalize();
        state
    }

    /// Batches are ordered by operator first, so a new one may restart epochs.
    fn batch(&self) -> (Rank, u64) {
        (self.operator.rank(), self.epoch.epoch)
    }

    fn normalize(&mut self) {
        let epoch = self.epoch.epoch;
        let by_hash: BTreeMap<Bytes32, InboxEntry> = std::mem::take(&mut self.entries)
            .into_iter()
            .filter(|e| e.epoch() == epoch)
            .map(|e| (hash(&e), e))
            .collect();
        self.entries = by_hash.into_values().take(MAX_ENTRIES).collect();
    }
}

impl ControlState for InboxState {
    type Params = InboxParams;
    /// The operator, the epoch and the hashes of the entries held.
    type Summary = (Rank, Rank, Vec<Bytes32>);

    fn parse_params(bytes: &[u8]) -> Result<InboxParams> {
        let bytes: [u8; 34] = bytes.try_into().map_err(|_| Error::Invalid {
            what: "inbox params",
            why: "expected 34 bytes",
        })?;
        let mut provider_pk = [0; 32];
        provider_pk.copy_from_slice(&bytes[..32]);
        Ok(InboxParams {
            provider_pk: Bytes32::new(provider_pk),
            shard: u16::from_be_bytes([bytes[32], bytes[33]]),
        })
    }

    fn verify(&self, params: &InboxParams) -> Result<()> {
        let what = "inbox";
        ensure(self.entries.len() <= MAX_ENTRIES, what, "too many entries")?;
        ensure(
            self.entries.iter().all(|e| e.epoch() == self.epoch.epoch),
            what,
            "entry from another epoch",
        )?;
        let hashes: Vec<_> = self.entries.iter().map(hash).collect();
        ensure(
            hashes.windows(2).all(|w| w[0] < w[1]),
            what,
            "entries out of order",
        )?;
        self.operator.verify(&params.provider_pk)?;
        sign::verify(
            &self.operator.operator_pk,
            "epoch",
            &params.to_bytes(),
            &self.epoch,
            &self.epoch.sig,
        )?;
        self.entries
            .iter()
            .try_for_each(|e| e.verify(&params.provider_pk, &self.operator.operator_pk))
    }

    fn merge(mut self, other: Self) -> Self {
        match self.batch().cmp(&other.batch()) {
            Ordering::Greater => self,
            Ordering::Less => other,
            Ordering::Equal => {
                if other.epoch.rank() > self.epoch.rank() {
                    self.epoch = other.epoch;
                }
                self.entries.extend(other.entries);
                self.normalize();
                self
            }
        }
    }

    fn summarize(&self) -> Self::Summary {
        (
            self.operator.rank(),
            self.epoch.rank(),
            self.entries.iter().map(hash).collect(),
        )
    }

    fn delta(&self, (operator, epoch, their_entries): &Self::Summary) -> Option<Self> {
        let theirs = (*operator, epoch.0);
        if self.batch() < theirs {
            return None;
        }
        let same_batch = self.batch() == theirs;
        // A full shard takes only entries that beat its largest hash.
        let cutoff = (same_batch && their_entries.len() >= MAX_ENTRIES)
            .then(|| their_entries.iter().max())
            .flatten();
        let entries: Vec<_> = self
            .entries
            .iter()
            .filter(|e| {
                let h = hash(*e);
                !(same_batch && their_entries.contains(&h)) && cutoff.is_none_or(|max| h < *max)
            })
            .cloned()
            .collect();
        (!same_batch || self.epoch.rank() > *epoch || !entries.is_empty()).then(|| Self {
            operator: self.operator.clone(),
            epoch: self.epoch.clone(),
            entries,
        })
    }
}
