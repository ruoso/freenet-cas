//! Canonical CBOR: RFC 8949 section 4.2.1 (shortest integers, definite
//! lengths, map keys sorted by their encoded bytes).

use ciborium::Value;
use serde::{de::DeserializeOwned, Serialize};

use crate::{Error, Result};

pub(crate) fn to_value<T: Serialize>(record: &T) -> Value {
    Value::serialized(record).expect("protocol records always serialize")
}

/// Canonically encode a value.
pub(crate) fn encode_value(mut value: Value) -> Vec<u8> {
    sort_maps(&mut value);
    encode(&value)
}

/// Canonically encode a protocol record.
pub fn to_canonical<T: Serialize>(record: &T) -> Vec<u8> {
    encode_value(to_value(record))
}

/// Decode a record, accepting only its canonical encoding.
///
/// Comparing against a re-encoding also rejects unknown fields and trailing
/// bytes, so each record has exactly one accepted byte form.
pub fn from_canonical<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let record: T = ciborium::from_reader(bytes).map_err(|e| Error::Encoding(format!("{e}")))?;
    if to_canonical(&record) == bytes {
        Ok(record)
    } else {
        Err(Error::NotCanonical)
    }
}

fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("writing to a Vec cannot fail");
    out
}

fn sort_maps(value: &mut Value) {
    match value {
        Value::Map(entries) => {
            for (_, v) in entries.iter_mut() {
                sort_maps(v);
            }
            entries.sort_by_cached_key(|(k, _)| encode(k));
        }
        Value::Array(items) => items.iter_mut().for_each(sort_maps),
        _ => {}
    }
}
