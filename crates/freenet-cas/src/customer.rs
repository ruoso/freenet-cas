//! The customer and reader side: upload, and fetch with recovery.

use std::{
    io::{Read, Write},
    time::Duration,
};

use anyhow::{bail, ensure, Context, Result};
use freenet_cas_client::{Provider, Restore};
use freenet_cas_types::{ContentId, ManifestV1, Root, Shape, DEFAULT_CHUNK_SIZE};

use crate::{contracts, node::Node};

async fn put_blob(node: &mut Node, bytes: Vec<u8>) -> Result<[u8; 32]> {
    let digest = *blake3::hash(&bytes).as_bytes();
    let contract = contracts::BLOB_BLAKE3.with_params(digest.to_vec());
    node.put(contract, bytes, false).await?;
    Ok(digest)
}

/// PUT content into the network: as one blob if it fits in a chunk, and
/// otherwise as chunks and a manifest.
pub async fn upload(node: &mut Node, mut content: impl Read) -> Result<Root> {
    let mut hashes = Vec::new();
    let mut total = 0;
    loop {
        let mut chunk = Vec::new();
        content
            .by_ref()
            .take(DEFAULT_CHUNK_SIZE.into())
            .read_to_end(&mut chunk)?;
        // An empty input is a valid blob; an empty last chunk is just the end.
        if chunk.is_empty() && !hashes.is_empty() {
            break;
        }
        let len = chunk.len() as u64;
        total += len;
        hashes.push(put_blob(node, chunk).await?);
        if len < DEFAULT_CHUNK_SIZE.into() {
            break;
        }
    }
    let (digest, shape) = match hashes[..] {
        [only] => (only, Shape::Blob),
        _ => {
            let manifest = ManifestV1::new(DEFAULT_CHUNK_SIZE, total, hashes)?;
            (put_blob(node, manifest.encode()).await?, Shape::Manifest)
        }
    };
    Ok(Root {
        id: ContentId::blake3(digest),
        shape,
    })
}

/// Read one blob of a root, restoring the root first if it is missing.
async fn read_blob(
    node: &mut Node,
    digest: &[u8; 32],
    restore: &mut Option<Restore>,
) -> Result<Vec<u8>> {
    let key = contracts::blob_key(digest);
    loop {
        if let Some(bytes) = node.get(&key, false).await? {
            ensure!(
                blake3::hash(&bytes) == *digest,
                "the node returned wrong bytes for blob {}",
                hex::encode(digest)
            );
            return Ok(bytes);
        }
        let missing = || format!("blob {} is not in the network", hex::encode(digest));
        match restore {
            Some(restore) => restore.wait(node).await.with_context(missing)?,
            None => bail!("{}; name a provider to recover it", missing()),
        }
    }
}

/// Fetch a root's content, verifying every byte, and write it to `out`.
pub async fn download(
    node: &mut Node,
    root: &Root,
    provider: Option<&Provider>,
    wait: Duration,
    out: &mut impl Write,
) -> Result<()> {
    let digest = root.id.as_blake3().context("not a blake3 root")?;
    let mut restore = provider.map(|p| p.restore(root.id.clone(), wait));
    let bytes = read_blob(node, &digest, &mut restore).await?;
    if root.shape == Shape::Blob {
        out.write_all(&bytes)?;
        return Ok(());
    }
    let manifest = ManifestV1::decode(&bytes)?;
    for (i, hash) in manifest.chunk_hashes.iter().enumerate() {
        let chunk = read_blob(node, hash, &mut restore).await?;
        ensure!(
            chunk.len() as u64 == manifest.chunk_len(i),
            "chunk {i} is not the length the manifest gives"
        );
        out.write_all(&chunk)?;
    }
    Ok(())
}
