use std::{cmp::Ordering, collections::BTreeMap};

use serde::{Deserialize, Serialize};

use crate::{
    error::{ensure, Error},
    public_key, sign,
    state::{hash, ControlState, Rank},
    Batch, Bytes32, Bytes64, ContentId, Operator, Result, Root, Shape, SigningKey,
};

/// Pins kept per batch: those with the smallest hashes.
pub const MAX_PINS: usize = 256;

const BATCH: &str = "inbox-batch";

/// One inbox per customer. Only that customer can write to it, so nobody else
/// can crowd out its requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboxParams {
    pub provider_pk: Bytes32,
    pub account_pk: Bytes32,
}

impl InboxParams {
    /// `provider_pk ‖ account_pk`
    pub fn to_bytes(self) -> Vec<u8> {
        [&self.provider_pk[..], &self.account_pk[..]].concat()
    }

    pub fn batch(&self, operator_key: &SigningKey, operator: Operator, epoch: u64) -> Batch {
        Batch::new(operator_key, operator, epoch, BATCH, &self.to_bytes())
    }
}

/// A customer's request that the provider hold a root. Pinning a root again
/// renews it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub root: ContentId,
    pub shape: Shape,
    pub blob_code: Bytes32,
    pub sig: Bytes64,
}

impl Pin {
    /// The signature covers the batch, and through it the provider and its
    /// operator key. Otherwise anyone could replay a pin later or elsewhere.
    pub fn new(account: &SigningKey, batch: &Batch, root: &Root, blob_code: Bytes32) -> Self {
        let mut pin = Self {
            root: root.id.clone(),
            shape: root.shape,
            blob_code,
            sig: Bytes64::new([0; 64]),
        };
        pin.sig = sign::sign(account, "pin", &batch.sig[..], &pin);
        debug_assert!(pin.verify(&public_key(account), batch).is_ok());
        pin
    }

    pub fn root(&self) -> Root {
        Root {
            id: self.root.clone(),
            shape: self.shape,
        }
    }

    fn verify(&self, account_pk: &Bytes32, batch: &Batch) -> Result<()> {
        self.root.validate()?;
        sign::verify(account_pk, "pin", &batch.sig[..], self, &self.sig)
    }
}

/// The pins one customer made in the current batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxState {
    pub batch: Batch,
    /// Strictly ascending by hash.
    pub pins: Vec<Pin>,
}

impl InboxState {
    pub fn new(batch: Batch, pins: Vec<Pin>) -> Self {
        let mut state = Self { batch, pins };
        state.normalize();
        state
    }

    fn normalize(&mut self) {
        let pins = std::mem::take(&mut self.pins);
        let by_hash: BTreeMap<Bytes32, Pin> = pins.into_iter().map(|p| (hash(&p), p)).collect();
        self.pins = by_hash.into_values().take(MAX_PINS).collect();
    }
}

impl ControlState for InboxState {
    type Params = InboxParams;
    /// The batch and the hashes of the pins held.
    type Summary = ((Rank, Rank), Vec<Bytes32>);

    fn parse_params(bytes: &[u8]) -> Result<InboxParams> {
        let bytes: [u8; 64] = bytes.try_into().map_err(|_| Error::Invalid {
            what: "inbox params",
            why: "expected 64 bytes",
        })?;
        let (mut provider_pk, mut account_pk) = ([0; 32], [0; 32]);
        provider_pk.copy_from_slice(&bytes[..32]);
        account_pk.copy_from_slice(&bytes[32..]);
        Ok(InboxParams {
            provider_pk: Bytes32::new(provider_pk),
            account_pk: Bytes32::new(account_pk),
        })
    }

    fn verify(&self, params: &InboxParams) -> Result<()> {
        let what = "inbox";
        ensure(self.pins.len() <= MAX_PINS, what, "too many pins")?;
        let hashes: Vec<_> = self.pins.iter().map(hash).collect();
        ensure(
            hashes.windows(2).all(|w| w[0] < w[1]),
            what,
            "pins out of order",
        )?;
        self.batch
            .verify(&params.provider_pk, BATCH, &params.to_bytes())?;
        self.pins
            .iter()
            .try_for_each(|p| p.verify(&params.account_pk, &self.batch))
    }

    fn merge(mut self, other: Self) -> Self {
        match self.batch.rank().cmp(&other.batch.rank()) {
            Ordering::Greater => self,
            Ordering::Less => other,
            Ordering::Equal => {
                self.pins.extend(other.pins);
                self.normalize();
                self
            }
        }
    }

    fn summarize(&self) -> Self::Summary {
        (self.batch.rank(), self.pins.iter().map(hash).collect())
    }

    fn delta(&self, (their_batch, their_pins): &Self::Summary) -> Option<Self> {
        match self.batch.rank().cmp(their_batch) {
            Ordering::Greater => Some(self.clone()),
            Ordering::Less => None,
            Ordering::Equal => {
                // Pins above everything in a full inbox would be dropped again.
                let bound = their_pins.get(MAX_PINS - 1);
                let new = |p: &&Pin| {
                    let hash = hash(*p);
                    their_pins.binary_search(&hash).is_err() && bound.is_none_or(|b| hash < *b)
                };
                let pins: Vec<_> = self.pins.iter().filter(new).cloned().collect();
                (!pins.is_empty()).then(|| Self {
                    batch: self.batch.clone(),
                    pins,
                })
            }
        }
    }
}
