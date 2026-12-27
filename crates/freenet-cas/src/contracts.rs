//! The contracts this client publishes, and contract-key derivation.

use std::sync::{Arc, LazyLock};

use freenet_cas_client::Address;
use freenet_cas_types::Bytes32;
use freenet_stdlib::prelude::*;

/// A contract WASM embedded in this binary.
pub struct Code {
    code: ContractCode<'static>,
}

impl Code {
    fn new(wasm: &'static [u8]) -> Self {
        Self {
            code: ContractCode::from(wasm),
        }
    }

    pub fn hash(&self) -> Bytes32 {
        Bytes32::new(**self.code.hash())
    }

    /// This code with the given params, ready to PUT.
    pub fn with_params(&self, params: Vec<u8>) -> ContractContainer {
        ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
            Arc::new(self.code.clone()),
            Parameters::from(params),
        )))
    }
}

macro_rules! embed {
    ($name:ident, $file:literal) => {
        pub static $name: LazyLock<Code> =
            LazyLock::new(|| Code::new(include_bytes!(concat!("../contracts/", $file))));
    };
}

embed!(SIGNED_RECORD, "signed-record-v1.wasm");
embed!(INBOX, "inbox.wasm");
embed!(OUTBOX, "outbox.wasm");
embed!(RESEEDS, "reseeds.wasm");
embed!(BLOB_BLAKE3, "blob-blake3-v1.wasm");

/// The stdlib form of a contract address.
pub fn contract_key(address: &Address) -> ContractKey {
    ContractKey::from_id_and_code(
        ContractInstanceId::new(address.id),
        CodeHash::new(*address.code_hash),
    )
}

/// The key of a `blob/blake3` blob.
pub fn blob_key(digest: &[u8; 32]) -> ContractKey {
    contract_key(&Address::new(BLOB_BLAKE3.hash(), digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The binary is frozen: other bytes would give every blob a new address.
    #[test]
    fn blob_contract_is_the_frozen_binary() {
        assert_eq!(*BLOB_BLAKE3.hash(), freenet_cas_client::BLOB_BLAKE3_CODE);
    }

    /// Frozen too: its hash is part of every reference to a provider.
    #[test]
    fn signed_record_contract_is_the_frozen_binary() {
        assert_eq!(
            hex::encode(*SIGNED_RECORD.hash()),
            "2f3b32eb0c5fe1b587766d21469b54b4ea0476699a8c9e45401bfb1d27a8118d"
        );
    }

    #[test]
    fn key_derivation_matches_stdlib() {
        let params = vec![7; 32];
        assert_eq!(
            contract_key(&Address::new(INBOX.hash(), &params)),
            INBOX.with_params(params).key()
        );
    }
}
