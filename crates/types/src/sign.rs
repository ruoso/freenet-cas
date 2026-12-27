//! Domain-separated ed25519 signatures over canonical records.

use ciborium::Value;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Serialize;

use crate::{cbor, Bytes32, Bytes64, Error, Result};

/// `"freenet-cas/v1/<name>" ‖ context ‖ canonical(record without "sig")`.
///
/// `context` binds a signature to something the record itself does not name,
/// such as the contract it was written for. Its length is fixed per name.
fn payload<T: Serialize>(name: &'static str, context: &[u8], record: &T) -> Vec<u8> {
    let mut value = cbor::to_value(record);
    if let Value::Map(fields) = &mut value {
        fields.retain(|(k, _)| k.as_text() != Some("sig"));
    }
    let mut out = format!("freenet-cas/v1/{name}").into_bytes();
    out.extend_from_slice(context);
    out.extend(cbor::encode_value(value));
    out
}

pub(crate) fn sign<T: Serialize>(
    key: &SigningKey,
    name: &'static str,
    context: &[u8],
    record: &T,
) -> Bytes64 {
    Bytes64::new(key.sign(&payload(name, context, record)).to_bytes())
}

pub(crate) fn verify<T: Serialize>(
    public_key: &Bytes32,
    name: &'static str,
    context: &[u8],
    record: &T,
    sig: &Bytes64,
) -> Result<()> {
    VerifyingKey::from_bytes(public_key)
        .and_then(|key| {
            key.verify_strict(&payload(name, context, record), &Signature::from_bytes(sig))
        })
        .map_err(|_| Error::BadSignature(name))
}
