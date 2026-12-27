//! The contracts this client publishes, and contract-key derivation.

use std::sync::{Arc, LazyLock};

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

embed!(DESCRIPTOR, "descriptor.wasm");
embed!(INBOX, "inbox.wasm");
embed!(OUTBOX, "outbox.wasm");
embed!(BLOB_BLAKE3, "blob-blake3-v1.wasm");

/// `BLAKE3(code hash ‖ params)`. Needs only the code hash, so a client can
/// address another version's contracts without having their WASM.
pub fn key(code_hash: &Bytes32, params: &[u8]) -> ContractKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&code_hash[..]);
    hasher.update(params);
    ContractKey::from_id_and_code(
        ContractInstanceId::new(*hasher.finalize().as_bytes()),
        CodeHash::new(**code_hash),
    )
}

/// The key of a `blob/blake3` blob.
pub fn blob_key(digest: &[u8; 32]) -> ContractKey {
    key(&BLOB_BLAKE3.hash(), digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The binary is frozen: other bytes would give every blob a new address.
    #[test]
    fn blob_contract_is_the_frozen_binary() {
        assert_eq!(
            hex::encode(*BLOB_BLAKE3.hash()),
            "4140e677d7715f74805d958a47c52ec13b174dcda77ccfb6fa30204f257a0a87"
        );
    }

    #[test]
    fn key_derivation_matches_stdlib() {
        let params = vec![7; 32];
        assert_eq!(key(&INBOX.hash(), &params), INBOX.with_params(params).key());
    }
}
