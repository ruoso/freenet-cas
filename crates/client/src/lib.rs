//! The customer and reader side of the CAS protocol: find a provider, pin
//! roots with it, and ask it to restore what the network has dropped.
//!
//! This crate does not depend on freenet-stdlib. Two versions of that cannot be
//! linked into one program, so an application that uses another version
//! implements [`Node`] with its own and shares everything else.

use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use freenet_cas_types::{
    account_id, from_canonical, public_key, to_canonical, Batch, Bytes32, ContentId, ControlState,
    DescriptorV1, InboxParams, InboxState, Operator, OutboxParams, OutboxState, Pin, ProviderRef,
    Receipt, Reseed, ReseedsParams, ReseedsState, Root, SigningKey, Status, Work, Worker,
    MAX_RESEEDS,
};
use tokio::time::Instant;

/// Code hash of the frozen `blob/blake3` v1 contract.
pub const BLOB_BLAKE3_CODE: [u8; 32] = [
    0x41, 0x40, 0xe6, 0x77, 0xd7, 0x71, 0x5f, 0x74, 0x80, 0x5d, 0x95, 0x8a, 0x47, 0xc5, 0x2e, 0xc1,
    0x3b, 0x17, 0x4d, 0xcd, 0xa7, 0x7c, 0xcf, 0xb6, 0xfa, 0x30, 0x20, 0x4f, 0x25, 0x7a, 0x0a, 0x87,
];

const POLL: Duration = Duration::from_secs(1);
/// How long to wait before repeating a re-seed request.
const RESEED_AGAIN: Duration = Duration::from_secs(30);
/// How long to look for an account's inbox, which appears soon after a running
/// provider registers the account.
const INBOX_WAIT: Duration = Duration::from_secs(15);
/// log2 of the hashes to compute for a first re-seed request: milliseconds.
const BASE_WORK: u32 = 12;
/// Each further request doubles the work, up to `2^(BASE_WORK + MAX_EFFORT)`
/// hashes: about a second.
const MAX_EFFORT: u32 = 9;

/// Where a contract lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    /// `BLAKE3(code_hash ‖ params)`
    pub id: [u8; 32],
    pub code_hash: Bytes32,
}

impl Address {
    pub fn new(code_hash: Bytes32, params: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&code_hash[..]);
        hasher.update(params);
        Self {
            id: *hasher.finalize().as_bytes(),
            code_hash,
        }
    }
}

/// Access to control contracts through a Freenet node.
#[allow(async_fn_in_trait)]
pub trait Node {
    /// GET a contract's state and subscribe to it, so that repeated calls see
    /// changes. `None` if the node cannot find it. The request must also bring
    /// in the contract code, which the node needs to apply a later update.
    async fn get(&mut self, contract: &Address) -> Result<Option<Vec<u8>>>;

    /// UPDATE a contract with a delta.
    async fn update(&mut self, contract: &Address, delta: Vec<u8>) -> Result<()>;
}

/// GET a control contract's state and check it.
pub async fn get_state<S: ControlState>(
    node: &mut impl Node,
    contract: &Address,
    params: &[u8],
) -> Result<Option<S>> {
    let Some(bytes) = node.get(contract).await? else {
        return Ok(None);
    };
    let state: S = from_canonical(&bytes)?;
    state.verify(&S::parse_params(params)?)?;
    Ok(Some(state))
}

/// Seconds since the Unix epoch.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A provider's verified descriptor, and the contracts it leads to.
#[derive(Clone, Debug)]
pub struct Provider {
    provider_pk: Bytes32,
    descriptor: DescriptorV1,
}

impl Provider {
    /// Look up a provider, and check that it serves `blob/blake3`.
    pub async fn resolve(node: &mut impl Node, provider: &ProviderRef) -> Result<Self> {
        let provider_pk = provider.provider_pk;
        let address = Address::new(provider.descriptor_code, &provider_pk[..]);
        let state = node
            .get(&address)
            .await?
            .context("the provider's descriptor was not found")?;
        let (_, descriptor) = DescriptorV1::open(&provider_pk, &state)?;
        ensure!(
            descriptor.blob_codes.contains(&BLOB_BLAKE3_CODE.into()),
            "the provider does not publish blobs of a kind this client can read"
        );
        Ok(Self {
            provider_pk,
            descriptor,
        })
    }

    fn check_operator(&self, operator: &Operator) -> Result<()> {
        ensure!(
            !operator.is_retired_by(&self.descriptor.operator),
            "the provider is still switching to a new operator key; try again later"
        );
        Ok(())
    }

    /// One page of an account's receipts. `None` if there is none, or if it was
    /// signed by a retired key and so promises nothing.
    async fn page(
        &self,
        node: &mut impl Node,
        account_id: &Bytes32,
        page: u16,
    ) -> Result<Option<OutboxState>> {
        let params = OutboxParams {
            provider_pk: self.provider_pk,
            account_id: *account_id,
            page,
        }
        .to_bytes();
        let address = Address::new(self.descriptor.outbox_code, &params);
        let page: Option<OutboxState> = get_state(node, &address, &params).await?;
        Ok(page.filter(|p| !p.operator.is_retired_by(&self.descriptor.operator)))
    }

    /// The provider's current receipts for an account.
    pub async fn receipts(
        &self,
        node: &mut impl Node,
        account_id: &Bytes32,
    ) -> Result<Vec<Receipt>> {
        let mut receipts = Vec::new();
        for page in 0..1 << self.descriptor.outbox_bits {
            let page = self.page(node, account_id, page).await?;
            receipts.extend(page.into_iter().flat_map(|p| p.receipts));
        }
        Ok(receipts)
    }

    /// The provider's current receipt for `root`, if any.
    pub async fn receipt(
        &self,
        node: &mut impl Node,
        account_id: &Bytes32,
        root: &ContentId,
    ) -> Result<Option<Receipt>> {
        let page = root.shard(self.descriptor.outbox_bits);
        let page = self.page(node, account_id, page).await?;
        Ok(page.and_then(|p| p.receipt(root).cloned()))
    }

    /// Ask the provider to hold `root`, or renew it, and wait for its answer.
    /// That may be a rejection, or an unchanged receipt whose `note` says why it
    /// was not renewed.
    pub async fn pin(
        &self,
        node: &mut impl Node,
        account: &SigningKey,
        root: &Root,
        wait: Duration,
    ) -> Result<Receipt> {
        let started = Instant::now();
        let deadline = started + wait;
        let account_pk = public_key(account);
        let id = account_id(&account_pk);
        let params = InboxParams {
            provider_pk: self.provider_pk,
            account_pk,
        }
        .to_bytes();
        let address = Address::new(self.descriptor.inbox_code, &params);
        let page = root.id.shard(self.descriptor.outbox_bits);
        // Any answer from now on is on a later page than this one.
        let before = self.page(node, &id, page).await?.map_or(0, |p| p.seq);
        let mut asked_in = None;
        loop {
            // A batch can end before the provider has seen a late request, so
            // ask again in each new batch until an answer appears.
            let Some(inbox) = get_state::<InboxState>(node, &address, &params).await? else {
                ensure!(
                    started.elapsed() < INBOX_WAIT.min(wait),
                    "the provider has no inbox for this account; \
                     it may not have registered the account"
                );
                tokio::time::sleep(POLL).await;
                continue;
            };
            self.check_operator(&inbox.batch.operator)?;
            // Read after the inbox: the provider answers before it moves on.
            let answer = self.page(node, &id, page).await?;
            let answer = answer.as_ref().and_then(|p| p.receipt(&root.id));
            if let Some(r) = answer.filter(|r| r.seq > before) {
                return Ok(r.clone());
            }
            if asked_in.as_ref() != Some(&inbox.batch) {
                let pin = Pin::new(account, &inbox.batch, root, BLOB_BLAKE3_CODE.into());
                let delta = InboxState::new(inbox.batch.clone(), vec![pin]);
                node.update(&address, to_canonical(&delta)).await?;
                asked_in = Some(inbox.batch);
            }
            if Instant::now() >= deadline {
                bail!("no answer from the provider within {wait:?}; it may be offline or busy");
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Ask the provider to PUT `root` back into the network. `effort` counts
    /// earlier requests that had no effect.
    async fn request_reseed(
        &self,
        node: &mut impl Node,
        root: &ContentId,
        effort: u32,
    ) -> Result<()> {
        let params = ReseedsParams {
            provider_pk: self.provider_pk,
            shard: root.shard(self.descriptor.reseeds_bits),
        }
        .to_bytes();
        let address = Address::new(self.descriptor.reseeds_code, &params);
        let blob_code = BLOB_BLAKE3_CODE.into();
        let mut asked: Option<Batch> = None;
        for effort in effort.. {
            let queue: ReseedsState = get_state(node, &address, &params)
                .await?
                .context("the provider's re-seed queue was not found")?;
            self.check_operator(&queue.batch.operator)?;
            let queued = |r: &Reseed| r.root == *root && r.blob_code == blob_code;
            // A new batch means the provider has dealt with the one we were in.
            let done = asked.is_some_and(|batch| batch != queue.batch);
            if done || queue.requests.iter().any(queued) || effort > MAX_EFFORT {
                break;
            }
            // Crowded out, or not asked yet. The queue keeps the requests that
            // took the most work.
            let to_beat = queue
                .requests
                .get(MAX_RESEEDS - 1)
                .map(|r| r.work(&queue.batch));
            let nonce = find_nonce(&queue.batch, root, &blob_code, to_beat, effort).await;
            let request = Reseed {
                root: root.clone(),
                blob_code,
                nonce,
            };
            let delta = ReseedsState::new(queue.batch.clone(), vec![request]);
            node.update(&address, to_canonical(&delta)).await?;
            asked = Some(queue.batch);
        }
        Ok(())
    }

    /// Start restoring `root`. Try to read it, and call [`Restore::wait`] after
    /// every miss.
    pub fn restore(&self, root: ContentId, wait: Duration) -> Restore {
        Restore {
            provider: self.clone(),
            root,
            wait,
            deadline: None,
            asked: None,
            requests: 0,
        }
    }
}

/// The best nonce found by trying `2^(BASE_WORK + effort)` of them, and more if
/// that is not enough to beat `to_beat`.
async fn find_nonce(
    batch: &Batch,
    root: &ContentId,
    blob_code: &Bytes32,
    to_beat: Option<Work>,
    effort: u32,
) -> u64 {
    let worker = Worker::new(batch, root, blob_code);
    let enough = 1 << (BASE_WORK + effort.min(MAX_EFFORT));
    let mut best = (worker.work(0), 0);
    for nonce in 1..1 << (BASE_WORK + MAX_EFFORT) {
        if nonce >= enough && to_beat.is_none_or(|bound| best.0 < bound) {
            break;
        }
        best = best.min((worker.work(nonce), nonce));
        if nonce % 4096 == 0 {
            // Keeps the node connection alive on a single-threaded runtime.
            tokio::task::yield_now().await;
        }
    }
    best.1
}

/// A root being restored. One request covers all its chunks.
#[derive(Debug)]
pub struct Restore {
    provider: Provider,
    root: ContentId,
    wait: Duration,
    /// Set on the first miss.
    deadline: Option<Instant>,
    asked: Option<Instant>,
    requests: u32,
}

impl Restore {
    /// Report a miss: ask for a re-seed if one is due, and wait a moment for it
    /// to have an effect. Fails once the time allowed is used up.
    pub async fn wait(&mut self, node: &mut impl Node) -> Result<()> {
        let deadline = *self
            .deadline
            .get_or_insert_with(|| Instant::now() + self.wait);
        ensure!(
            Instant::now() < deadline,
            "the provider did not restore the content within {:?}",
            self.wait
        );
        if self.asked.is_none_or(|at| at.elapsed() >= RESEED_AGAIN) {
            tracing::info!("asking the provider to re-seed");
            // Each repeat works harder, in case others crowded the last one out.
            let effort = self.requests.saturating_mul(3);
            self.provider
                .request_reseed(node, &self.root, effort.min(MAX_EFFORT))
                .await?;
            self.requests += 1;
            self.asked = Some(Instant::now());
        }
        tokio::time::sleep(POLL).await;
        Ok(())
    }
}

/// One line describing a receipt, for people.
pub fn describe(receipt: &Receipt) -> String {
    let mut text = match receipt.status {
        Status::Held if receipt.is_live(unix_now()) => {
            format!("held until {} (Unix time)", receipt.not_after)
        }
        Status::Held => format!("expired at {} (Unix time)", receipt.not_after),
        Status::Rejected => "rejected".to_owned(),
        Status::Released => "released".to_owned(),
    };
    if !receipt.note.is_empty() {
        text.push_str(": ");
        text.push_str(&receipt.note);
    }
    text
}
