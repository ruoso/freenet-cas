//! The customer and reader side: upload, pin, and fetch with recovery.

use std::{
    io::{Read, Write},
    time::Duration,
};

use anyhow::{bail, ensure, Context, Result};
use freenet_cas_types::{
    account_id, public_key, Bytes32, ContentId, DescriptorV1, InboxEntry, InboxParams, InboxState,
    ManifestV1, OutboxParams, OutboxState, Pin, ProviderRef, Receipt, Reseed, Root, Shape,
    SigningKey, DEFAULT_CHUNK_SIZE,
};
use tokio::time::Instant;

use crate::{contracts, node::Node, unix_now};

const POLL: Duration = Duration::from_secs(1);
/// How long to wait before repeating a re-seed request.
const RESEED_AGAIN: Duration = Duration::from_secs(30);

/// A provider's verified descriptor, and the contracts it leads to.
pub struct ProviderHandle {
    descriptor: DescriptorV1,
}

impl ProviderHandle {
    pub async fn resolve(node: &mut Node, provider: &ProviderRef) -> Result<Self> {
        let params = &provider.provider_pk[..];
        let key = contracts::key(&provider.descriptor_code, params);
        let descriptor: DescriptorV1 = node
            .get_control(&key, params, false)
            .await?
            .context("the provider's descriptor was not found")?;
        ensure!(
            descriptor
                .blob_codes
                .contains(&contracts::BLOB_BLAKE3.hash()),
            "the provider does not publish blobs of a kind this client can read"
        );
        Ok(Self { descriptor })
    }

    async fn inbox(&self, node: &mut Node, root: &ContentId) -> Result<InboxState> {
        let (key, params) = self.inbox_address(root);
        let inbox: InboxState = node
            .get_control(&key, &params, true)
            .await?
            .context("the provider's inbox was not found")?;
        ensure!(
            !inbox.operator.is_retired_by(&self.descriptor.operator),
            "the provider's inbox is still under a retired operator key; try again later"
        );
        Ok(inbox)
    }

    fn inbox_address(&self, root: &ContentId) -> (freenet_stdlib::prelude::ContractKey, Vec<u8>) {
        let params = InboxParams {
            provider_pk: self.descriptor.provider_pk,
            shard: root.shard(self.descriptor.shard_bits),
        }
        .to_bytes();
        (contracts::key(&self.descriptor.inbox_code, &params), params)
    }

    async fn submit(&self, node: &mut Node, inbox: &InboxState, entry: InboxEntry) -> Result<()> {
        let root = match &entry {
            InboxEntry::Pin(p) => &p.root,
            InboxEntry::Reseed(r) => &r.root,
        };
        let (key, _) = self.inbox_address(root);
        node.update_control(
            key,
            &InboxState::new(inbox.operator.clone(), inbox.epoch.clone(), vec![entry]),
        )
        .await
    }

    /// The provider's current receipt for `root`, if any.
    pub async fn receipt(
        &self,
        node: &mut Node,
        account_id: &Bytes32,
        root: &ContentId,
    ) -> Result<Option<Receipt>> {
        let params = OutboxParams {
            provider_pk: self.descriptor.provider_pk,
            account_id: *account_id,
        }
        .to_bytes();
        let key = contracts::key(&self.descriptor.outbox_code, &params);
        let outbox: Option<OutboxState> = node.get_control(&key, &params, true).await?;
        Ok(outbox.and_then(|o| {
            // Receipts signed by a retired key promise nothing.
            (!o.operator.is_retired_by(&self.descriptor.operator))
                .then(|| o.receipt(root).cloned())
                .flatten()
        }))
    }

    /// Ask the provider to hold `root` and wait for its new receipt, which may
    /// be a rejection.
    pub async fn pin(
        &self,
        node: &mut Node,
        account: &SigningKey,
        root: &Root,
        wait: Duration,
    ) -> Result<Receipt> {
        let deadline = Instant::now() + wait;
        let id = account_id(&public_key(account));
        let before = self
            .receipt(node, &id, &root.id)
            .await?
            .map_or(0, |r| r.seq);
        let mut asked_in = None;
        loop {
            // An epoch can end before the provider has seen a late request, so
            // ask again in each new epoch until an answer appears.
            let inbox = self.inbox(node, &root.id).await?;
            // Read after the inbox: the provider answers before it advances.
            if let Some(r) = self.receipt(node, &id, &root.id).await? {
                if r.seq > before {
                    return Ok(r);
                }
            }
            let batch = (inbox.operator.seq, inbox.epoch.epoch);
            if asked_in != Some(batch) {
                let pin = Pin::new(
                    account,
                    &self.descriptor.provider_pk,
                    &inbox.operator.operator_pk,
                    inbox.epoch.epoch,
                    root,
                    contracts::BLOB_BLAKE3.hash(),
                );
                self.submit(node, &inbox, InboxEntry::Pin(pin)).await?;
                asked_in = Some(batch);
            }
            if Instant::now() >= deadline {
                bail!(
                    "no answer from the provider within {wait:?}; it may be offline, \
                     not know this account, or have declined to renew a live receipt"
                );
            }
            tokio::time::sleep(POLL).await;
        }
    }

    async fn request_reseed(&self, node: &mut Node, root: &ContentId) -> Result<()> {
        let inbox = self.inbox(node, root).await?;
        let request = Reseed {
            epoch: inbox.epoch.epoch,
            root: root.clone(),
            blob_code: contracts::BLOB_BLAKE3.hash(),
        };
        self.submit(node, &inbox, InboxEntry::Reseed(request)).await
    }
}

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

/// Reads one root, asking the provider to re-seed it when a blob is missing.
struct Reader<'a> {
    node: &'a mut Node,
    root: &'a ContentId,
    provider: Option<&'a ProviderHandle>,
    deadline: Instant,
    /// When the provider was last asked. One request covers the whole root.
    asked: Option<Instant>,
}

impl Reader<'_> {
    async fn blob(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let key = contracts::blob_key(digest);
        loop {
            if let Some(bytes) = self.node.get(&key, false).await? {
                ensure!(
                    blake3::hash(&bytes) == *digest,
                    "the node returned wrong bytes for blob {}",
                    hex::encode(digest)
                );
                return Ok(bytes);
            }
            let missing = || format!("blob {} is not in the network", hex::encode(digest));
            let Some(provider) = self.provider else {
                bail!("{}; name a provider to recover it", missing());
            };
            if Instant::now() >= self.deadline {
                bail!("{}, and the provider did not restore it in time", missing());
            }
            if self.asked.is_none_or(|at| at.elapsed() >= RESEED_AGAIN) {
                tracing::info!("{}; asking the provider to re-seed", missing());
                provider.request_reseed(self.node, self.root).await?;
                self.asked = Some(Instant::now());
            }
            tokio::time::sleep(POLL).await;
        }
    }
}

/// Fetch a root's content, verifying every byte, and write it to `out`.
pub async fn download(
    node: &mut Node,
    root: &Root,
    provider: Option<&ProviderHandle>,
    wait: Duration,
    out: &mut impl Write,
) -> Result<()> {
    let digest = root.id.as_blake3().context("not a blake3 root")?;
    let mut reader = Reader {
        node,
        root: &root.id,
        provider,
        deadline: Instant::now() + wait,
        asked: None,
    };
    let bytes = reader.blob(&digest).await?;
    if root.shape == Shape::Blob {
        out.write_all(&bytes)?;
        return Ok(());
    }
    let manifest = ManifestV1::decode(&bytes)?;
    for (i, hash) in manifest.chunk_hashes.iter().enumerate() {
        let chunk = reader.blob(hash).await?;
        ensure!(
            chunk.len() as u64 == manifest.chunk_len(i),
            "chunk {i} is not the length the manifest gives"
        );
        out.write_all(&chunk)?;
    }
    Ok(())
}

/// One line describing a receipt, for people.
pub fn describe(receipt: &Receipt) -> String {
    use freenet_cas_types::Status;
    match &receipt.status {
        Status::Held if receipt.is_live(unix_now()) => {
            format!("held until {} (Unix time)", receipt.not_after)
        }
        Status::Held => format!("expired at {} (Unix time)", receipt.not_after),
        Status::Rejected { reason } => format!("rejected: {reason}"),
        Status::Released => "released".to_owned(),
    }
}
