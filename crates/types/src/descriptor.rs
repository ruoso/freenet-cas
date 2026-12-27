use std::collections::BTreeMap;

use freenet_cas_signed_record::{self as signed_record, Record};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::{
    cbor::{from_canonical, to_canonical},
    error::ensure,
    Bytes32, Error, Operator, Result, SigningKey,
};

const VERSION: u8 = 1;

/// An informational statement about the service, never interpreted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub id: String,
    pub summary: String,
}

/// How a provider works and where its other contracts live.
///
/// Published as the payload of a signed record under the provider's own key.
/// The contract holding it is frozen and does not look inside, so references to
/// a provider outlive every change to this record and the other contracts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescriptorV1 {
    pub version: u8,
    /// The key now running the service. A state naming an older one is stale.
    pub operator: Operator,
    pub inbox_code: Bytes32,
    pub reseeds_code: Bytes32,
    /// There are `2^reseeds_bits` re-seed queue shards.
    pub reseeds_bits: u8,
    pub outbox_code: Bytes32,
    /// Each account has `2^outbox_bits` outbox pages.
    pub outbox_bits: u8,
    pub algos: Vec<u16>,
    pub blob_codes: Vec<Bytes32>,
    pub claims: Vec<Claim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms: Option<String>,
    pub extensions: BTreeMap<String, ByteBuf>,
}

impl DescriptorV1 {
    /// A descriptor with only the required fields.
    pub fn new(operator: Operator) -> Self {
        Self {
            version: VERSION,
            operator,
            inbox_code: Bytes32::new([0; 32]),
            reseeds_code: Bytes32::new([0; 32]),
            reseeds_bits: 0,
            outbox_code: Bytes32::new([0; 32]),
            outbox_bits: 0,
            algos: Vec::new(),
            blob_codes: Vec::new(),
            claims: Vec::new(),
            http: None,
            terms: None,
            extensions: BTreeMap::new(),
        }
    }

    /// Sign, as the state of the provider's descriptor contract.
    pub fn sign(&self, provider: &SigningKey, seq: u64) -> Vec<u8> {
        signed_record::sign(provider, seq, &to_canonical(self))
    }

    /// Check and decode a descriptor contract's state. Also returns its `seq`.
    pub fn open(provider_pk: &Bytes32, state: &[u8]) -> Result<(u64, Self)> {
        let what = "descriptor";
        let record = Record::verify(&provider_pk[..], state)
            .map_err(|_| Error::BadSignature("descriptor"))?;
        // Looked at first, so a future version is not reported as malformed.
        let version: Version =
            ciborium::from_reader(record.payload()).map_err(|e| Error::Encoding(format!("{e}")))?;
        ensure(
            version.version == VERSION,
            what,
            "unknown version; this software may be too old for the provider",
        )?;
        let descriptor: Self = from_canonical(record.payload())?;
        ensure(descriptor.reseeds_bits <= 16, what, "reseeds_bits above 16")?;
        ensure(descriptor.outbox_bits <= 8, what, "outbox_bits above 8")?;
        descriptor.operator.verify(provider_pk)?;
        Ok((record.seq(), descriptor))
    }
}

#[derive(Deserialize)]
struct Version {
    version: u8,
}
