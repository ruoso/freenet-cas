//! Durable small files: atomic writes and signing keys.

use std::{
    fs,
    io::{ErrorKind, Write},
    path::Path,
};

use anyhow::{Context, Result};
use freenet_cas_types::SigningKey;
use tempfile::NamedTempFile;

/// The directory holding `path`; `.` for a bare file name.
pub fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

fn write_temp(path: &Path, bytes: &[u8]) -> Result<NamedTempFile> {
    let dir = parent(path);
    fs::create_dir_all(dir)?;
    // Created with mode 0600.
    let mut temp = NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

fn sync_dir(path: &Path) -> Result<()> {
    Ok(fs::File::open(parent(path))?.sync_all()?)
}

/// Replace `path` with `bytes`. After a crash the file is the old or the new
/// version, never a mix.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let write = || {
        write_temp(path, bytes)?.persist(path)?;
        sync_dir(path)
    };
    write().with_context(|| format!("writing {}", path.display()))
}

/// Move a file, replacing `to`. Durable once this returns.
pub fn rename(from: &Path, to: &Path) -> Result<()> {
    let rename = || {
        fs::create_dir_all(parent(to))?;
        fs::rename(from, to)?;
        sync_dir(to)
    };
    rename().with_context(|| format!("moving {} to {}", from.display(), to.display()))
}

/// Read a file, or `None` if it does not exist.
pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn random_seed() -> Result<[u8; 32]> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    Ok(seed)
}

fn key_text(seed: &[u8; 32]) -> Vec<u8> {
    format!("{}\n", hex::encode(seed)).into_bytes()
}

/// Generate a key and save it, readable by the owner only. Never overwrites.
pub fn create_key(path: &Path) -> Result<SigningKey> {
    let seed = random_seed()?;
    let create = || {
        write_temp(path, &key_text(&seed))?.persist_noclobber(path)?;
        sync_dir(path)
    };
    create().with_context(|| format!("creating key {}", path.display()))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Generate a key and save it over the one at `path`.
pub fn replace_key(path: &Path) -> Result<SigningKey> {
    let seed = random_seed()?;
    write_atomic(path, &key_text(&seed))?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn read_key(path: &Path) -> Result<SigningKey> {
    let read = || -> Result<SigningKey> {
        let mut seed = [0; 32];
        hex::decode_to_slice(fs::read_to_string(path)?.trim(), &mut seed)?;
        Ok(SigningKey::from_bytes(&seed))
    };
    read().with_context(|| format!("reading key {}", path.display()))
}
