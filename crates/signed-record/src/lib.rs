//! One opaque record signed by one key, the highest sequence number winning.
//!
//! A provider's descriptor lives in this format. The contract that enforces it
//! is frozen, because its code hash is part of every reference to a provider.
//! It therefore knows nothing about descriptors, which can change freely.
//!
//! State: `sig (64) ‖ seq (u64 BE) ‖ payload`. The contract params are the
//! signer's ed25519 public key.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Largest payload the contract accepts.
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;

const DOMAIN: &[u8] = b"freenet-signed-record/v1";
const HEADER: usize = 64 + 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("signed record: params are not a public key")]
    Params,
    #[error("signed record: wrong length")]
    Length,
    #[error("signed record: bad signature")]
    Signature,
}

/// A record whose signature has been checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    bytes: &'a [u8],
}

/// Orders records: by `seq`, and between equals by hash, so that every peer
/// picks the same one. Its bytes, `seq (u64 BE) ‖ hash`, order the same way.
pub type Rank = [u8; 40];

impl<'a> Record<'a> {
    /// Check `bytes` against the contract params.
    pub fn verify(params: &[u8], bytes: &'a [u8]) -> Result<Self, Error> {
        let key: &[u8; 32] = params.try_into().map_err(|_| Error::Params)?;
        let key = VerifyingKey::from_bytes(key).map_err(|_| Error::Params)?;
        if !(HEADER..=HEADER + MAX_PAYLOAD_BYTES).contains(&bytes.len()) {
            return Err(Error::Length);
        }
        let (sig, signed) = bytes.split_at(64);
        let sig = Signature::from_slice(sig).map_err(|_| Error::Signature)?;
        key.verify_strict(&message(params, signed), &sig)
            .map_err(|_| Error::Signature)?;
        Ok(Self { bytes })
    }

    /// A record already verified, such as the contract's current state.
    pub fn trusted(bytes: &'a [u8]) -> Result<Self, Error> {
        (bytes.len() >= HEADER)
            .then_some(Self { bytes })
            .ok_or(Error::Length)
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn seq(&self) -> u64 {
        let mut seq = [0; 8];
        seq.copy_from_slice(&self.bytes[64..HEADER]);
        u64::from_be_bytes(seq)
    }

    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[HEADER..]
    }

    pub fn rank(&self) -> Rank {
        let mut rank = [0; 40];
        rank[..8].copy_from_slice(&self.bytes[64..HEADER]);
        rank[8..].copy_from_slice(blake3::hash(self.bytes).as_bytes());
        rank
    }

    /// The join of two records: the higher-ranked one.
    pub fn merge(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

fn message(params: &[u8], signed: &[u8]) -> Vec<u8> {
    [DOMAIN, params, signed].concat()
}

/// Sign a record.
pub fn sign(key: &SigningKey, seq: u64, payload: &[u8]) -> Vec<u8> {
    let signed = [&seq.to_be_bytes()[..], payload].concat();
    let params = key.verifying_key().to_bytes();
    let sig = key.sign(&message(&params, &signed)).to_bytes();
    [&sig[..], &signed].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_and_orders() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let params = key.verifying_key().to_bytes();
        let states = [(1, "b"), (2, "a"), (2, "b"), (3, "")].map(|(seq, p)| {
            let bytes = sign(&key, seq, p.as_bytes());
            let r = Record::verify(&params, &bytes).unwrap();
            assert_eq!((r.seq(), r.payload()), (seq, p.as_bytes()));
            bytes
        });
        let records = states.each_ref().map(|s| Record::trusted(s).unwrap());
        for a in records {
            for b in records {
                assert_eq!(a.merge(b), b.merge(a));
                assert!(a.merge(b).seq() == a.seq().max(b.seq()));
                for c in records {
                    assert_eq!(a.merge(b).merge(c), a.merge(b.merge(c)));
                }
            }
        }
    }

    #[test]
    fn rejects_what_the_key_did_not_sign() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let params = key.verifying_key().to_bytes();
        let other = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
        let good = sign(&key, 1, b"x");
        assert_eq!(Record::verify(&other, &good), Err(Error::Signature));
        assert_eq!(Record::verify(&params[1..], &good), Err(Error::Params));
        assert_eq!(Record::verify(&params, &good[..70]), Err(Error::Length));
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert_eq!(Record::verify(&params, &bad), Err(Error::Signature));
        }
        let large = sign(&key, 1, &vec![0; MAX_PAYLOAD_BYTES + 1]);
        assert_eq!(Record::verify(&params, &large), Err(Error::Length));
    }
}
