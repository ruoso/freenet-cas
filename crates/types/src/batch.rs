use serde::{Deserialize, Serialize};

use crate::{
    sign,
    state::{rank, Rank},
    Bytes64, Operator, Result, SigningKey,
};

/// Which requests a provider is collecting: everything sent since it signed
/// this. Signing the next one discards the processed requests.
///
/// Every request belongs to exactly one batch, which bounds the state, and is
/// sent together with the batch it was made for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Batch {
    pub operator: Operator,
    /// Each operator counts its own.
    pub epoch: u64,
    /// By the operator key. Nobody else can predict it, so work done on it
    /// cannot be done in advance.
    pub sig: Bytes64,
}

impl Batch {
    /// `contract` names the kind of contract and `params` the instance.
    /// Without them, anyone could replay one queue's batch on another and
    /// discard requests nobody had processed.
    pub(crate) fn new(
        operator_key: &SigningKey,
        operator: Operator,
        epoch: u64,
        contract: &'static str,
        params: &[u8],
    ) -> Self {
        let mut batch = Self {
            operator,
            epoch,
            sig: Bytes64::new([0; 64]),
        };
        batch.sig = sign::sign(operator_key, contract, params, &batch);
        batch
    }

    pub(crate) fn verify(
        &self,
        provider_pk: &crate::Bytes32,
        contract: &'static str,
        params: &[u8],
    ) -> Result<()> {
        self.operator.verify(provider_pk)?;
        sign::verify(
            &self.operator.operator_pk,
            contract,
            params,
            self,
            &self.sig,
        )
    }

    /// Ordered by operator first, so a new one may restart the epochs.
    pub(crate) fn rank(&self) -> (Rank, Rank) {
        (self.operator.rank(), rank(self.epoch, self))
    }
}
