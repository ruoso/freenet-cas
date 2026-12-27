//! The customer and reader side of the CAS protocol: find a provider, pin
//! roots with it, and ask it to restore what the network has dropped.
//!
//! This crate does not depend on freenet-stdlib. Two versions of that cannot be
//! linked into one program, so an application that uses another version
//! implements [`Node`] with its own and shares everything else.

use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use freenet_cas_types::{
    account_id, from_canonical, public_key, to_canonical, Bytes32, ContentId, ControlState,
    DescriptorV1, InboxEntry, InboxParams, InboxState, OutboxParams, OutboxState, Pin, ProviderRef,
    Receipt, Reseed, Root, SigningKey, Status,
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
    descriptor: DescriptorV1,
}

impl Provider {
    /// Look up a provider, and check that it serves `blob/blake3`.
    pub async fn resolve(node: &mut impl Node, provider: &ProviderRef) -> Result<Self> {
        let params = &provider.provider_pk[..];
        let address = Address::new(provider.descriptor_code, params);
        let descriptor: DescriptorV1 = get_state(node, &address, params)
            .await?
            .context("the provider's descriptor was not found")?;
        ensure!(
            descriptor.blob_codes.contains(&BLOB_BLAKE3_CODE.into()),
            "the provider does not publish blobs of a kind this client can read"
        );
        Ok(Self { descriptor })
    }

    fn inbox_address(&self, root: &ContentId) -> (Address, Vec<u8>) {
        let params = InboxParams {
            provider_pk: self.descriptor.provider_pk,
            shard: root.shard(self.descriptor.shard_bits),
        }
        .to_bytes();
        (Address::new(self.descriptor.inbox_code, &params), params)
    }

    async fn inbox(&self, node: &mut impl Node, root: &ContentId) -> Result<InboxState> {
        let (address, params) = self.inbox_address(root);
        let inbox: InboxState = get_state(node, &address, &params)
            .await?
            .context("the provider's inbox was not found")?;
        ensure!(
            !inbox.operator.is_retired_by(&self.descriptor.operator),
            "the provider's inbox is still under a retired operator key; try again later"
        );
        Ok(inbox)
    }

    async fn submit(
        &self,
        node: &mut impl Node,
        inbox: &InboxState,
        entry: InboxEntry,
    ) -> Result<()> {
        let root = match &entry {
            InboxEntry::Pin(p) => &p.root,
            InboxEntry::Reseed(r) => &r.root,
        };
        let (address, _) = self.inbox_address(root);
        let delta = InboxState::new(inbox.operator.clone(), inbox.epoch.clone(), vec![entry]);
        node.update(&address, to_canonical(&delta)).await
    }

    /// The provider's current receipts for an account.
    pub async fn receipts(
        &self,
        node: &mut impl Node,
        account_id: &Bytes32,
    ) -> Result<Vec<Receipt>> {
        let params = OutboxParams {
            provider_pk: self.descriptor.provider_pk,
            account_id: *account_id,
        }
        .to_bytes();
        let address = Address::new(self.descriptor.outbox_code, &params);
        let outbox: Option<OutboxState> = get_state(node, &address, &params).await?;
        Ok(outbox
            // Receipts signed by a retired key promise nothing.
            .filter(|o| !o.operator.is_retired_by(&self.descriptor.operator))
            .map_or_else(Vec::new, |o| o.receipts))
    }

    /// The provider's current receipt for `root`, if any.
    pub async fn receipt(
        &self,
        node: &mut impl Node,
        account_id: &Bytes32,
        root: &ContentId,
    ) -> Result<Option<Receipt>> {
        let receipts = self.receipts(node, account_id).await?;
        Ok(receipts.into_iter().find(|r| r.root == *root))
    }

    /// Ask the provider to hold `root`, or renew it, and wait for its new
    /// receipt, which may be a rejection.
    pub async fn pin(
        &self,
        node: &mut impl Node,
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
                    BLOB_BLAKE3_CODE.into(),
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

    /// Ask the provider to PUT `root` back into the network.
    async fn request_reseed(&self, node: &mut impl Node, root: &ContentId) -> Result<()> {
        let inbox = self.inbox(node, root).await?;
        let request = Reseed {
            epoch: inbox.epoch.epoch,
            root: root.clone(),
            blob_code: BLOB_BLAKE3_CODE.into(),
        };
        self.submit(node, &inbox, InboxEntry::Reseed(request)).await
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
        }
    }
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
            self.provider.request_reseed(node, &self.root).await?;
            self.asked = Some(Instant::now());
        }
        tokio::time::sleep(POLL).await;
        Ok(())
    }
}

/// One line describing a receipt, for people.
pub fn describe(receipt: &Receipt) -> String {
    match &receipt.status {
        Status::Held if receipt.is_live(unix_now()) => {
            format!("held until {} (Unix time)", receipt.not_after)
        }
        Status::Held => format!("expired at {} (Unix time)", receipt.not_after),
        Status::Rejected { reason } => format!("rejected: {reason}"),
        Status::Released => "released".to_owned(),
    }
}
