//! Misbehaving clients for `scripts/e2e.sh`:
//!
//! - `hostile cancel-reseed <provider> <root>` asks for a re-seed together with
//!   a junk request for the same root that the provider reads first.
//! - `hostile missing-chunk <provider> <account key file>` pins a manifest whose
//!   last chunk does not exist, and expects a rejection.
//! - `hostile flood <provider> <root>` keeps the re-seed queue for a root full.

use std::{path::Path, time::Duration};

use anyhow::{bail, ensure, Context, Result};
use freenet_cas::{
    contracts::{self, contract_key},
    files,
    node::Node,
};
use freenet_cas_client::{get_state, Address, Provider};
use freenet_cas_types::{
    to_canonical, Bytes32, ContentId, DescriptorV1, ManifestV1, ProviderRef, Reseed, ReseedsParams,
    ReseedsState, Root, Shape, Status, Worker, MAX_RESEEDS,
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
        "flood" => flood(&mut node, &provider, &target.parse()?).await,
        "missing-chunk" => missing_chunk(&mut node, &provider, Path::new(target)).await,
        _ => bail!("unknown attack {attack}"),
    }
}

/// The re-seed queue for `root`, and where it lives.
async fn queue(
    node: &mut Node,
    provider: &ProviderRef,
    root: &ContentId,
) -> Result<(Address, ReseedsState)> {
    let pk = provider.provider_pk;
    let address = Address::new(provider.descriptor_code, &pk[..]);
    let state = freenet_cas_client::Node::get(node, &address)
        .await?
        .context("no descriptor")?;
    let (_, descriptor) = DescriptorV1::open(&pk, &state)?;
    let params = ReseedsParams {
        provider_pk: pk,
        shard: root.shard(descriptor.reseeds_bits),
    }
    .to_bytes();
    let address = Address::new(descriptor.reseeds_code, &params);
    let state = get_state(node, &address, &params)
        .await?
        .context("no re-seed queue")?;
    Ok((address, state))
}

async fn cancel_reseed(node: &mut Node, provider: &ProviderRef, root: &Root) -> Result<()> {
    let (address, queue) = queue(node, provider, &root.id).await?;
    let request = |blob_code, nonce| Reseed {
        root: root.id.clone(),
        blob_code,
        nonce,
    };
    let honest = request(contracts::BLOB_BLAKE3.hash(), 0);
    let junk = (0..)
        .map(|nonce| request(Bytes32::new([9; 32]), nonce))
        .find(|junk| junk.work(&queue.batch) < honest.work(&queue.batch))
        .context("no junk request sorts first")?;
    let delta = ReseedsState::new(queue.batch, vec![junk, honest]);
    node.update(contract_key(&address), to_canonical(&delta))
        .await
}

/// Keep the queue for `root` full of junk, each request with ten times the work
/// a reader first puts in, until stopped.
async fn flood(node: &mut Node, provider: &ProviderRef, root: &Root) -> Result<()> {
    let mut flooded = None;
    loop {
        let (address, queue) = queue(node, provider, &root.id).await?;
        if flooded.as_ref() != Some(&queue.batch) {
            let junk = |i: usize| {
                let id = ContentId::blake3_of(&i.to_be_bytes());
                let blob_code = Bytes32::new([9; 32]);
                let worker = Worker::new(&queue.batch, &id, &blob_code);
                let nonce = (0..40_000).min_by_key(|nonce| worker.work(*nonce));
                Reseed {
                    root: id,
                    blob_code,
                    nonce: nonce.unwrap_or(0),
                }
            };
            let requests = (0..MAX_RESEEDS).map(junk).collect();
            let delta = ReseedsState::new(queue.batch.clone(), requests);
            node.update(contract_key(&address), to_canonical(&delta))
                .await?;
            println!("flooded");
            flooded = Some(queue.batch);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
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
        receipt.status == Status::Rejected,
        "expected a rejection, got {receipt:?}"
    );
    Ok(())
}
