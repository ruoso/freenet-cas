use std::{fmt, str::FromStr};

use crate::{Bytes32, Error, Result};

const PREFIX: &str = "freenet-cas:";

/// Names a provider: `freenet-cas:<base58 provider_pk>.<base58 descriptor_code>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderRef {
    pub provider_pk: Bytes32,
    pub descriptor_code: Bytes32,
}

impl fmt::Display for ProviderRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{PREFIX}{}.{}",
            bs58::encode(&self.provider_pk[..]).into_string(),
            bs58::encode(&self.descriptor_code[..]).into_string()
        )
    }
}

impl FromStr for ProviderRef {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bad = |why| Error::Invalid {
            what: "provider reference",
            why,
        };
        let decode = |part: &str| {
            bs58::decode(part)
                .into_vec()
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok())
                .map(Bytes32::new)
                .ok_or(bad("expected two base58 32-byte values"))
        };
        let (pk, code) = s
            .strip_prefix(PREFIX)
            .ok_or(bad("must start with freenet-cas:"))?
            .split_once('.')
            .ok_or(bad("missing descriptor code"))?;
        Ok(Self {
            provider_pk: decode(pk)?,
            descriptor_code: decode(code)?,
        })
    }
}
