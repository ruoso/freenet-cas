use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::{
    cbor::to_canonical,
    error::{ensure, Error},
    public_key, sign,
    state::{rank, ControlState, Rank},
    Bytes32, Bytes64, Operator, Result, SigningKey, VERSION,
};

pub const MAX_DESCRIPTOR_BYTES: usize = 64 * 1024;

/// An informational statement about the service, never interpreted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub id: String,
    pub summary: String,
}

/// Who a provider is and where its other contracts live.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescriptorV1 {
    pub version: u8,
    pub seq: u64,
    pub provider_pk: Bytes32,
    /// The key now running the service. A state naming an older one is stale.
    pub operator: Operator,
    pub inbox_code: Bytes32,
    /// The provider has `2^shard_bits` inbox shards.
    pub shard_bits: u8,
    pub outbox_code: Bytes32,
    pub algos: Vec<u16>,
    pub blob_codes: Vec<Bytes32>,
    pub claims: Vec<Claim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms: Option<String>,
    pub extensions: BTreeMap<String, ByteBuf>,
    pub sig: Bytes64,
}

impl DescriptorV1 {
    /// Fill in `provider_pk` and `sig` from `key`.
    pub fn sign(mut self, key: &SigningKey) -> Self {
        self.provider_pk = public_key(key);
        self.sig = sign::sign(key, "descriptor", &[], &self);
        self
    }

    fn rank(&self) -> Rank {
        rank(self.seq, self)
    }
}

impl ControlState for DescriptorV1 {
    /// `provider_pk`
    type Params = Bytes32;
    type Summary = Rank;

    fn parse_params(bytes: &[u8]) -> Result<Bytes32> {
        let pk: [u8; 32] = bytes.try_into().map_err(|_| Error::Invalid {
            what: "descriptor params",
            why: "expected 32 bytes",
        })?;
        Ok(Bytes32::new(pk))
    }

    fn verify(&self, provider_pk: &Bytes32) -> Result<()> {
        let what = "descriptor";
        ensure(self.version == VERSION, what, "unknown version")?;
        ensure(self.provider_pk == *provider_pk, what, "wrong provider")?;
        ensure(self.shard_bits <= 16, what, "shard_bits above 16")?;
        ensure(
            to_canonical(self).len() <= MAX_DESCRIPTOR_BYTES,
            what,
            "too large",
        )?;
        self.operator.verify(provider_pk)?;
        sign::verify(provider_pk, "descriptor", &[], self, &self.sig)
    }

    fn merge(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }

    fn summarize(&self) -> Rank {
        self.rank()
    }

    fn delta(&self, theirs: &Rank) -> Option<Self> {
        (self.rank() > *theirs).then(|| self.clone())
    }
}
