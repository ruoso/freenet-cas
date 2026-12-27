use serde::{Deserialize, Serialize};

use crate::{
    public_key, sign,
    state::{rank, Rank},
    Bytes32, Bytes64, Result, SigningKey,
};

/// The provider's statement of which key runs its service.
///
/// The operator key signs epochs and receipts, so `provider_pk`'s own key is
/// needed only to publish the descriptor and to replace the operator key. The
/// record travels inside each state that depends on it, because a contract
/// cannot look up the descriptor on its own. A higher `seq` retires the older
/// key along with everything it signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operator {
    pub seq: u64,
    pub operator_pk: Bytes32,
    pub sig: Bytes64,
}

impl Operator {
    pub fn new(provider: &SigningKey, seq: u64, operator_pk: Bytes32) -> Self {
        let mut operator = Self {
            seq,
            operator_pk,
            sig: Bytes64::new([0; 64]),
        };
        operator.sig = sign::sign(provider, "operator", &public_key(provider)[..], &operator);
        operator
    }

    pub(crate) fn verify(&self, provider_pk: &Bytes32) -> Result<()> {
        sign::verify(provider_pk, "operator", &provider_pk[..], self, &self.sig)
    }

    pub(crate) fn rank(&self) -> Rank {
        rank(self.seq, self)
    }

    /// Whether `other` replaces this key.
    pub fn is_retired_by(&self, other: &Self) -> bool {
        self.rank() < other.rank()
    }
}
