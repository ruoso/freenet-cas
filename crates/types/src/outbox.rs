use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    error::{ensure, Error},
    sign,
    state::{hash, rank, ControlState, Rank},
    Bytes32, Bytes64, ContentId, Operator, Result, Shape, SigningKey, VERSION,
};

/// Limit on each free-text field of a receipt.
pub const MAX_TEXT_BYTES: usize = 256;

/// `BLAKE3(account_pk)`
pub fn account_id(account_pk: &Bytes32) -> Bytes32 {
    Bytes32::new(*blake3::hash(&account_pk[..]).as_bytes())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboxParams {
    pub provider_pk: Bytes32,
    pub account_id: Bytes32,
}

impl OutboxParams {
    /// `provider_pk ‖ account_id`
    pub fn to_bytes(self) -> Vec<u8> {
        [&self.provider_pk[..], &self.account_id[..]].concat()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Held,
    Rejected { reason: String },
    Released,
}

/// The provider's signed answer about one root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub version: u8,
    pub seq: u64,
    pub provider_pk: Bytes32,
    pub account_id: Bytes32,
    pub root: ContentId,
    pub shape: Shape,
    pub label: String,
    /// Unix seconds. Contracts have no clock, so readers judge this.
    pub not_after: u64,
    pub status: Status,
    pub sig: Bytes64,
}

impl Receipt {
    /// Fill in `sig` from the operator key.
    pub fn sign(mut self, operator_key: &SigningKey) -> Self {
        self.sig = sign::sign(operator_key, "receipt", &[], &self);
        self
    }

    /// Whether this is a promise still in force at `now` (Unix seconds).
    pub fn is_live(&self, now: u64) -> bool {
        self.status == Status::Held && now < self.not_after
    }

    fn rank(&self) -> Rank {
        rank(self.seq, self)
    }
}

/// All current receipts for one account.
///
/// A newer operator replaces the whole state, which also lets a provider drop
/// old receipts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxState {
    pub operator: Operator,
    /// One per root, strictly ascending by the hash of the root.
    pub receipts: Vec<Receipt>,
}

impl OutboxState {
    pub fn new(operator: Operator, receipts: Vec<Receipt>) -> Self {
        let mut state = Self { operator, receipts };
        state.normalize();
        state
    }

    pub fn receipt(&self, root: &ContentId) -> Option<&Receipt> {
        self.receipts.iter().find(|r| r.root == *root)
    }

    fn normalize(&mut self) {
        let mut by_root: BTreeMap<Bytes32, Receipt> = BTreeMap::new();
        for receipt in std::mem::take(&mut self.receipts) {
            let key = hash(&receipt.root);
            if by_root.get(&key).is_none_or(|r| receipt.rank() > r.rank()) {
                by_root.insert(key, receipt);
            }
        }
        self.receipts = by_root.into_values().collect();
    }
}

impl ControlState for OutboxState {
    type Params = OutboxParams;
    /// The operator, and the rank of the receipt held for each root hash.
    type Summary = (Rank, Vec<(Bytes32, Rank)>);

    fn parse_params(bytes: &[u8]) -> Result<OutboxParams> {
        let bytes: [u8; 64] = bytes.try_into().map_err(|_| Error::Invalid {
            what: "outbox params",
            why: "expected 64 bytes",
        })?;
        let (mut provider_pk, mut account_id) = ([0; 32], [0; 32]);
        provider_pk.copy_from_slice(&bytes[..32]);
        account_id.copy_from_slice(&bytes[32..]);
        Ok(OutboxParams {
            provider_pk: Bytes32::new(provider_pk),
            account_id: Bytes32::new(account_id),
        })
    }

    fn verify(&self, params: &OutboxParams) -> Result<()> {
        self.operator.verify(&params.provider_pk)?;
        let roots: Vec<_> = self.receipts.iter().map(|r| hash(&r.root)).collect();
        ensure(
            roots.windows(2).all(|w| w[0] < w[1]),
            "outbox",
            "receipts out of order",
        )?;
        for r in &self.receipts {
            let what = "receipt";
            ensure(r.version == VERSION, what, "unknown version")?;
            ensure(r.provider_pk == params.provider_pk, what, "wrong provider")?;
            ensure(r.account_id == params.account_id, what, "wrong account")?;
            ensure(r.label.len() <= MAX_TEXT_BYTES, what, "label too long")?;
            if let Status::Rejected { reason } = &r.status {
                ensure(reason.len() <= MAX_TEXT_BYTES, what, "reason too long")?;
            }
            r.root.validate()?;
            sign::verify(&self.operator.operator_pk, "receipt", &[], r, &r.sig)?;
        }
        Ok(())
    }

    fn merge(mut self, other: Self) -> Self {
        match self.operator.rank().cmp(&other.operator.rank()) {
            std::cmp::Ordering::Greater => self,
            std::cmp::Ordering::Less => other,
            std::cmp::Ordering::Equal => {
                self.receipts.extend(other.receipts);
                self.normalize();
                self
            }
        }
    }

    fn summarize(&self) -> Self::Summary {
        let receipts = self
            .receipts
            .iter()
            .map(|r| (hash(&r.root), r.rank()))
            .collect();
        (self.operator.rank(), receipts)
    }

    fn delta(&self, (their_operator, their_receipts): &Self::Summary) -> Option<Self> {
        let ours = self.operator.rank();
        if ours < *their_operator {
            return None;
        }
        if ours > *their_operator {
            return Some(self.clone());
        }
        let theirs: BTreeMap<_, _> = their_receipts.iter().map(|(k, v)| (k, v)).collect();
        let receipts: Vec<_> = self
            .receipts
            .iter()
            .filter(|r| theirs.get(&hash(&r.root)).is_none_or(|t| r.rank() > **t))
            .cloned()
            .collect();
        (!receipts.is_empty()).then(|| Self {
            operator: self.operator.clone(),
            receipts,
        })
    }
}
