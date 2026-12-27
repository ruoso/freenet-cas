use serde::{Deserialize, Serialize};

use crate::{
    error::{ensure, Error},
    sign,
    state::{hash, rank, ControlState, Rank},
    Bytes32, Bytes64, ContentId, Operator, Result, Shape, SigningKey,
};

/// Limit on each free-text field of a receipt.
pub const MAX_TEXT_BYTES: usize = 256;
/// Receipts one page can hold.
pub const MAX_RECEIPTS: usize = 1024;

/// `BLAKE3(account_pk)`
pub fn account_id(account_pk: &Bytes32) -> Bytes32 {
    Bytes32::new(*blake3::hash(&account_pk[..]).as_bytes())
}

/// One page of an account's receipts: those for roots in shard `page`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboxParams {
    pub provider_pk: Bytes32,
    pub account_id: Bytes32,
    pub page: u16,
}

impl OutboxParams {
    /// `provider_pk ‖ account_id ‖ page (u16 BE)`
    pub fn to_bytes(self) -> Vec<u8> {
        [
            &self.provider_pk[..],
            &self.account_id[..],
            &self.page.to_be_bytes(),
        ]
        .concat()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    /// The provider will restore the root on request until `not_after`.
    Held,
    /// The provider does not hold the root. `note` says why.
    Rejected,
    /// The provider no longer holds the root, at the customer's request.
    Released,
}

/// The provider's latest answer about one root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub root: ContentId,
    pub shape: Shape,
    pub status: Status,
    /// Unix seconds. For `Held`, when the promise ends; otherwise, when the
    /// answer was given. Contracts have no clock, so readers judge this.
    pub not_after: u64,
    /// The `seq` of the page that first carried this answer.
    pub seq: u64,
    /// The provider's name for the service.
    pub label: String,
    /// Why a pin was rejected, or a renewal declined. Otherwise empty.
    pub note: String,
}

impl Receipt {
    /// Whether this is a promise still in force at `now` (Unix seconds).
    pub fn is_live(&self, now: u64) -> bool {
        self.status == Status::Held && now < self.not_after
    }
}

/// A page of receipts, signed as a whole.
///
/// The provider is the only writer, so a newer page simply replaces an older
/// one. That lets it drop receipts, and costs one signature check however many
/// there are. A saved page is evidence of every promise on it: it carries the
/// operator key that signed it and the provider's signature on that key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxState {
    pub operator: Operator,
    pub seq: u64,
    /// One per root, strictly ascending by the hash of the root.
    pub receipts: Vec<Receipt>,
    /// By the operator key.
    pub sig: Bytes64,
}

impl OutboxState {
    pub fn new(
        operator_key: &SigningKey,
        params: &OutboxParams,
        operator: Operator,
        seq: u64,
        mut receipts: Vec<Receipt>,
    ) -> Self {
        receipts.sort_by_cached_key(|r| hash(&r.root));
        let mut page = Self {
            operator,
            seq,
            receipts,
            sig: Bytes64::new([0; 64]),
        };
        page.sig = sign::sign(operator_key, "outbox", &params.to_bytes(), &page);
        page
    }

    pub fn receipt(&self, root: &ContentId) -> Option<&Receipt> {
        self.receipts.iter().find(|r| r.root == *root)
    }

    fn rank(&self) -> (Rank, Rank) {
        (self.operator.rank(), rank(self.seq, self))
    }
}

impl ControlState for OutboxState {
    type Params = OutboxParams;
    type Summary = (Rank, Rank);

    fn parse_params(bytes: &[u8]) -> Result<OutboxParams> {
        let bytes: [u8; 66] = bytes.try_into().map_err(|_| Error::Invalid {
            what: "outbox params",
            why: "expected 66 bytes",
        })?;
        let (mut provider_pk, mut account_id) = ([0; 32], [0; 32]);
        provider_pk.copy_from_slice(&bytes[..32]);
        account_id.copy_from_slice(&bytes[32..64]);
        Ok(OutboxParams {
            provider_pk: Bytes32::new(provider_pk),
            account_id: Bytes32::new(account_id),
            page: u16::from_be_bytes([bytes[64], bytes[65]]),
        })
    }

    fn verify(&self, params: &OutboxParams) -> Result<()> {
        let what = "outbox";
        ensure(
            self.receipts.len() <= MAX_RECEIPTS,
            what,
            "too many receipts",
        )?;
        let roots: Vec<_> = self.receipts.iter().map(|r| hash(&r.root)).collect();
        ensure(
            roots.windows(2).all(|w| w[0] < w[1]),
            what,
            "receipts out of order",
        )?;
        for r in &self.receipts {
            r.root.validate()?;
            ensure(r.label.len() <= MAX_TEXT_BYTES, what, "label too long")?;
            ensure(r.note.len() <= MAX_TEXT_BYTES, what, "note too long")?;
        }
        self.operator.verify(&params.provider_pk)?;
        sign::verify(
            &self.operator.operator_pk,
            "outbox",
            &params.to_bytes(),
            self,
            &self.sig,
        )
    }

    fn merge(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }

    fn summarize(&self) -> Self::Summary {
        self.rank()
    }

    fn delta(&self, theirs: &Self::Summary) -> Option<Self> {
        (self.rank() > *theirs).then(|| self.clone())
    }
}
