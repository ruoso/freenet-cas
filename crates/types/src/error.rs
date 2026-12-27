#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("malformed encoding: {0}")]
    Encoding(String),
    #[error("encoding is not canonical")]
    NotCanonical,
    #[error("bad signature on {0}")]
    BadSignature(&'static str),
    #[error("invalid {what}: {why}")]
    Invalid {
        what: &'static str,
        why: &'static str,
    },
}

/// Fail with [`Error::Invalid`] unless `ok`.
pub(crate) fn ensure(ok: bool, what: &'static str, why: &'static str) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid { what, why })
    }
}
