//! Misbehaving clients for `scripts/e2e.sh`:
//!
//! - `hostile cancel-reseed <provider> <root>` asks for a re-seed together with
//!   a junk request for the same root that the provider reads first.
//! - `hostile missing-chunk <provider> <account key file>` pins a manifest whose
//!   last chunk does not exist, and expects a rejection.
//!
//! `cancel-reseed` expects a provider with one inbox shard or two.

use std::{path::Path, time::Duration};

use anyhow::{bail, ensure, Context, Result};
use freenet_cas::{
    contracts::{self, contract_key},
    files,
    node::Node,
};
use freenet_cas_client::{get_state, Address, Provider};
use freenet_cas_types::{
    to_canonical, Bytes32, ContentId, DescriptorV1, InboxEntry, InboxParams, InboxState,
    ManifestV1, ProviderRef, Reseed, Root, Shape, Status,
};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [attack, provider, target] = &args[..] else {
        bail!("usage: hostile <attack> <provider> <target>");
    };
    let mut node = Node::new(std::env::var("FREENET_CAS_NODE")?, Duration::from_secs(30));
    let provider: ProviderRef = provider.parse()?;
    match attack.as_str() {
        "cancel-reseed" => cancel_reseed(&mut node, &provider, &target.parse()?).await,
        "missing-chunk" => missing_chunk(&mut node, &provider, Path::new(target)).await,
        _ => bail!("unknown attack {attack}"),
    }
}

async fn cancel_reseed(node: &mut Node, provider: &ProviderRef, root: &Root) -> Result<()> {
    let params = &provider.provider_pk[..];
    let address = Address::new(provider.descriptor_code, params);
    let descriptor: DescriptorV1 = get_state(node, &address, params)
        .await?
        .context("no descriptor")?;
    let params = InboxParams {
        provider_pk: provider.provider_pk,
        shard: root.id.shard(descriptor.shard_bits),
    }
    .to_bytes();
    let address = Address::new(descriptor.inbox_code, &params);
    let inbox: InboxState = get_state(node, &address, &params)
        .await?
        .context("no inbox")?;

    let request = |blob_code| {
        InboxEntry::Reseed(Reseed {
            epoch: inbox.epoch.epoch,
            root: root.id.clone(),
            blob_code,
        })
    };
    let position = |entry: &InboxEntry| *blake3::hash(&to_canonical(entry)).as_bytes();
    let honest = request(contracts::BLOB_BLAKE3.hash());
    let junk = (0..=u8::MAX)
        .map(|i| request(Bytes32::new([i; 32])))
        .find(|junk| position(junk) < position(&honest))
        .context("no junk request sorts first; try again")?;
    let delta = InboxState::new(inbox.operator, inbox.epoch, vec![junk, honest]);
    node.update(contract_key(&address), to_canonical(&delta))
        .await
}

async fn missing_chunk(node: &mut Node, provider: &ProviderRef, account: &Path) -> Result<()> {
    let present = vec![1; 1000];
    let digest = *blake3::hash(&present).as_bytes();
    let absent = *blake3::hash(b"never uploaded").as_bytes();
    let manifest = ManifestV1::new(1000, 2000, vec![digest, absent])?.encode();
    let root = *blake3::hash(&manifest).as_bytes();
    for (digest, bytes) in [(digest, present), (root, manifest)] {
        let contract = contracts::BLOB_BLAKE3.with_params(digest.to_vec());
        node.put(contract, bytes, false).await?;
    }
    let root = Root {
        id: ContentId::blake3(root),
        shape: Shape::Manifest,
    };
    let provider = Provider::resolve(node, provider).await?;
    let account = files::read_key(account)?;
    let receipt = provider
        .pin(node, &account, &root, Duration::from_secs(30))
        .await?;
    ensure!(
        matches!(receipt.status, Status::Rejected { .. }),
        "expected a rejection, got {receipt:?}"
    );
    Ok(())
}
