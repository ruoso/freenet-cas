//! The provider: keeps pinned roots on disk and re-seeds them on request.
//!
//! Everything lives in one directory:
//!
//! ```text
//! provider.key                identity; needed only by `init` and `sign`
//! operator.key                signs epochs and receipts
//! descriptor.cbor             signed descriptor, naming the operator key
//! accounts.json               customers and their terms; edited while running
//! epochs/<operator>/<shard>   last epoch of each inbox shard
//! outboxes/<account_id>.cbor  receipts, as published
//! blobs/                      the canonical copies
//! ```

use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{bail, ensure, Context, Result};
use freenet_cas_client::{get_state, unix_now, Address};
use freenet_cas_types::{
    account_id, algo, from_canonical, public_key, to_canonical, Bytes32, Bytes64, ContentId,
    ControlState, DescriptorV1, InboxEntry, InboxParams, InboxState, ManifestV1, Operator,
    OutboxParams, OutboxState, Pin, ProviderRef, Receipt, Reseed, Root, Shape, SignedEpoch,
    SigningKey, Status, MAX_TEXT_BYTES, VERSION,
};
use serde::{Deserialize, Serialize};

use crate::{
    contracts::{self, contract_key},
    files,
    node::Node,
    store::Store,
};

const DAY: u64 = 24 * 60 * 60;
/// Each shard is a contract the provider's node must host.
const MAX_SHARD_BITS: u8 = 8;

/// What the provider agreed with one customer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Terms {
    pub lease_days: u64,
    /// Total size of the roots held under live receipts.
    pub max_bytes: u64,
    /// Copied into receipts; informational.
    #[serde(default)]
    pub label: String,
}

/// Accounts by base58 public key.
type Accounts = BTreeMap<String, Terms>;

pub struct Provider {
    dir: PathBuf,
    operator_key: SigningKey,
    descriptor: DescriptorV1,
    store: Store,
    /// Held while this value lives, so two processes cannot share a directory.
    _lock: fs::File,
}

/// Create a provider directory with fresh keys.
pub fn init(dir: &Path, shard_bits: u8) -> Result<()> {
    ensure!(
        shard_bits <= MAX_SHARD_BITS,
        "shard_bits must be at most {MAX_SHARD_BITS}"
    );
    let key = files::create_key(&dir.join("provider.key"))?;
    let operator_key = files::create_key(&dir.join("operator.key"))?;
    let operator = Operator::new(&key, 1, public_key(&operator_key));
    save_descriptor(dir, &describe(&key, operator, 1, shard_bits))
}

/// Sign what a running provider cannot: a descriptor for this release's
/// contracts and, with `rotate`, a new operator key. Also completes a rotation
/// that was interrupted.
pub fn sign(dir: &Path, provider_key: &Path, rotate: bool) -> Result<()> {
    let _lock = lock(dir)?;
    let saved = load_descriptor(dir)?;
    let key = files::read_key(provider_key)?;
    ensure!(
        public_key(&key) == saved.provider_pk,
        "{} is not this provider's key",
        provider_key.display()
    );
    let path = dir.join("operator.key");
    let operator_key = if rotate {
        files::replace_key(&path)?
    } else {
        files::read_key(&path)?
    };
    let operator_pk = public_key(&operator_key);
    let operator = if operator_pk == saved.operator.operator_pk {
        saved.operator.clone()
    } else {
        Operator::new(&key, saved.operator.seq + 1, operator_pk)
    };
    if describe(&key, operator.clone(), saved.seq, saved.shard_bits) == saved {
        return Ok(());
    }
    let next = describe(&key, operator, saved.seq + 1, saved.shard_bits);
    save_descriptor(dir, &next)
}

fn describe(key: &SigningKey, operator: Operator, seq: u64, shard_bits: u8) -> DescriptorV1 {
    DescriptorV1 {
        version: VERSION,
        seq,
        provider_pk: public_key(key),
        operator,
        inbox_code: contracts::INBOX.hash(),
        shard_bits,
        outbox_code: contracts::OUTBOX.hash(),
        algos: vec![algo::BLAKE3],
        blob_codes: vec![contracts::BLOB_BLAKE3.hash()],
        claims: Vec::new(),
        http: None,
        terms: None,
        extensions: BTreeMap::new(),
        sig: Bytes64::new([0; 64]),
    }
    .sign(key)
}

fn save_descriptor(dir: &Path, descriptor: &DescriptorV1) -> Result<()> {
    files::write_atomic(&dir.join("descriptor.cbor"), &to_canonical(descriptor))
}

fn load_descriptor(dir: &Path) -> Result<DescriptorV1> {
    let bytes = files::read_optional(&dir.join("descriptor.cbor"))?.with_context(|| {
        format!(
            "{} is not a provider directory; run `provider init` first",
            dir.display()
        )
    })?;
    Ok(from_canonical(&bytes)?)
}

/// Keep other processes out of `dir` while the returned file is open.
fn lock(dir: &Path) -> Result<fs::File> {
    let lock = fs::File::create(dir.join("lock"))?;
    lock.try_lock()
        .with_context(|| format!("{} is in use by another process", dir.display()))?;
    Ok(lock)
}

/// Add an account, or change its terms. A running provider picks it up.
pub fn set_account(dir: &Path, account_pk: &str, terms: Terms) -> Result<()> {
    load_descriptor(dir)?;
    let decoded = bs58::decode(account_pk).into_vec().unwrap_or_default();
    ensure!(decoded.len() == 32, "{account_pk} is not an account key");
    ensure!(
        terms.label.len() <= MAX_TEXT_BYTES,
        "the label must be at most {MAX_TEXT_BYTES} bytes"
    );
    let mut accounts = load_accounts(dir)?;
    accounts.insert(account_pk.to_owned(), terms);
    let mut json = serde_json::to_vec_pretty(&accounts)?;
    json.push(b'\n');
    files::write_atomic(&dir.join("accounts.json"), &json)
}

fn load_accounts(dir: &Path) -> Result<Accounts> {
    match files::read_optional(&dir.join("accounts.json"))? {
        Some(json) => serde_json::from_slice(&json).context("parsing accounts.json"),
        None => Ok(Accounts::new()),
    }
}

/// The text a provider gives its customers.
pub fn reference(dir: &Path) -> Result<ProviderRef> {
    Ok(ProviderRef {
        provider_pk: load_descriptor(dir)?.provider_pk,
        descriptor_code: contracts::DESCRIPTOR.hash(),
    })
}

/// Why a pin was not accepted.
enum Refusal {
    /// The provider's decision, reported to the customer.
    Rejected(String),
    /// Our own fault, such as a full disk. The request stays queued.
    Failed(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for Refusal {
    fn from(e: E) -> Self {
        Self::Failed(e.into())
    }
}

fn reject<T>(reason: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::Rejected(reason.into()))
}

impl Provider {
    pub fn open(dir: &Path) -> Result<Self> {
        let lock = lock(dir)?;
        let descriptor = load_descriptor(dir)?;
        let operator_key = files::read_key(&dir.join("operator.key"))?;
        ensure!(
            public_key(&operator_key) == descriptor.operator.operator_pk
                && descriptor.inbox_code == contracts::INBOX.hash()
                && descriptor.outbox_code == contracts::OUTBOX.hash(),
            "the descriptor does not match the operator key or this release's contracts; \
             run `provider sign`"
        );
        fs::create_dir_all(dir.join("outboxes"))?;
        let provider = Self {
            store: Store::new(dir.join("blobs")),
            dir: dir.to_owned(),
            operator_key,
            descriptor,
            _lock: lock,
        };
        provider.adopt_outboxes()?;
        Ok(provider)
    }

    fn operator(&self) -> Operator {
        self.descriptor.operator.clone()
    }

    /// Sign receipts made under an earlier operator key again. Our own copies
    /// are the authority; whatever the old key signed elsewhere is void.
    fn adopt_outboxes(&self) -> Result<()> {
        for (path, outbox) in self.outboxes()? {
            if outbox.operator != self.descriptor.operator {
                let receipts = outbox.receipts.into_iter();
                let receipts = receipts.map(|r| r.sign(&self.operator_key)).collect();
                let adopted = OutboxState::new(self.operator(), receipts);
                files::write_atomic(&path, &to_canonical(&adopted))?;
            }
        }
        Ok(())
    }

    fn outboxes(&self) -> Result<Vec<(PathBuf, OutboxState)>> {
        let mut outboxes = Vec::new();
        for entry in fs::read_dir(self.dir.join("outboxes"))? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "cbor") {
                let outbox = from_canonical(&fs::read(&path)?)
                    .with_context(|| format!("reading {}", path.display()))?;
                outboxes.push((path, outbox));
            }
        }
        Ok(outboxes)
    }

    /// Serve until the process is stopped, reconnecting after failures.
    pub async fn run(&self, url: &str, timeout: Duration, interval: Duration) -> Result<()> {
        loop {
            let Err(e) = self.serve(url, timeout, interval).await;
            tracing::error!("{e:#}; retrying in {interval:?}");
            tokio::time::sleep(interval).await;
        }
    }

    async fn serve(
        &self,
        url: &str,
        timeout: Duration,
        interval: Duration,
    ) -> Result<std::convert::Infallible> {
        // Subscriptions live on `control`, so slow blob GETs, which may time
        // out and drop their connection, go through `data`.
        let mut control = Node::new(url, timeout);
        let mut data = Node::new(url, timeout);
        self.publish(&mut control).await?;
        tracing::info!("serving");
        loop {
            for shard in self.shards() {
                self.serve_shard(shard, &mut control, &mut data).await?;
            }
            control.wait_for_change(interval).await?;
        }
    }

    fn shards(&self) -> std::ops::Range<u16> {
        0..1 << self.descriptor.shard_bits
    }

    fn provider_pk(&self) -> Bytes32 {
        self.descriptor.provider_pk
    }

    /// PUT every control contract and subscribe to it. This also restores
    /// contracts the network dropped while the provider was away.
    async fn publish(&self, control: &mut Node) -> Result<()> {
        control
            .put(
                contracts::DESCRIPTOR.with_params(self.provider_pk().to_vec()),
                to_canonical(&self.descriptor),
                true,
            )
            .await?;
        for shard in self.shards() {
            self.publish_inbox(shard, control).await?;
        }
        for (_, outbox) in self.outboxes()? {
            if let Some(receipt) = outbox.receipts.first() {
                let account = receipt.account_id;
                self.publish_outbox(&account, &outbox, control).await?;
            }
        }
        Ok(())
    }

    fn inbox_params(&self, shard: u16) -> InboxParams {
        InboxParams {
            provider_pk: self.provider_pk(),
            shard,
        }
    }

    async fn publish_inbox(&self, shard: u16, control: &mut Node) -> Result<()> {
        let saved = files::read_optional(&self.epoch_path(shard))?;
        let epoch = match saved {
            Some(text) => String::from_utf8(text)?.trim().parse()?,
            None => 0,
        };
        let state = self.empty_inbox(shard, epoch);
        let params = self.inbox_params(shard).to_bytes();
        control
            .put(
                contracts::INBOX.with_params(params),
                to_canonical(&state),
                true,
            )
            .await
    }

    fn empty_inbox(&self, shard: u16, epoch: u64) -> InboxState {
        let epoch = SignedEpoch::new(&self.operator_key, self.inbox_params(shard), epoch);
        InboxState::new(self.operator(), epoch, Vec::new())
    }

    /// Each operator key counts its own epochs.
    fn epoch_path(&self, shard: u16) -> PathBuf {
        self.dir
            .join("epochs")
            .join(self.descriptor.operator.seq.to_string())
            .join(shard.to_string())
    }

    async fn publish_outbox(
        &self,
        account_id: &Bytes32,
        outbox: &OutboxState,
        control: &mut Node,
    ) -> Result<()> {
        let params = self.outbox_params(account_id);
        control
            .put(
                contracts::OUTBOX.with_params(params.to_bytes()),
                to_canonical(outbox),
                true,
            )
            .await
    }

    /// Process one shard's current batch, then advance its epoch.
    async fn serve_shard(&self, shard: u16, control: &mut Node, data: &mut Node) -> Result<()> {
        let params = self.inbox_params(shard).to_bytes();
        let address = Address::new(contracts::INBOX.hash(), &params);
        let Some(inbox) = get_state::<InboxState>(control, &address, &params).await? else {
            tracing::warn!("inbox shard {shard} is gone; publishing it again");
            return self.publish_inbox(shard, control).await;
        };
        if inbox.entries.is_empty() {
            return Ok(());
        }

        let accounts = load_accounts(&self.dir)?;
        // Requests differing only in unused fields still mean one PUT.
        let mut reseeded = HashSet::new();
        for entry in &inbox.entries {
            match entry {
                InboxEntry::Pin(pin) => self.serve_pin(pin, &accounts, control, data).await?,
                InboxEntry::Reseed(request) => {
                    if reseeded.insert(request.root.clone()) {
                        self.serve_reseed(request, data).await?;
                    }
                }
            }
        }

        // Saved first: a published epoch must never exceed the saved one, or a
        // restart could republish an epoch that readers have already seen end.
        let next = inbox.epoch.epoch.checked_add(1).context(
            "the inbox is at the last possible epoch, so the operator key was misused; \
             run `provider sign --rotate`",
        )?;
        files::write_atomic(&self.epoch_path(shard), next.to_string().as_bytes())?;
        let advance = self.empty_inbox(shard, next);
        control
            .update(contract_key(&address), to_canonical(&advance))
            .await
    }

    async fn serve_pin(
        &self,
        pin: &Pin,
        accounts: &Accounts,
        control: &mut Node,
        data: &mut Node,
    ) -> Result<()> {
        let account = bs58::encode(&pin.account_pk[..]).into_string();
        let Some(terms) = accounts.get(&account) else {
            tracing::debug!("ignoring a pin from unknown account {account}");
            return Ok(());
        };
        let id = account_id(&pin.account_pk);
        let root = pin.root();
        let outbox = self.load_outbox(&id)?;
        let current = outbox.as_ref().and_then(|o| o.receipt(&root.id));

        let (status, not_after) = match self.accept(pin, terms, outbox.as_ref(), data).await {
            Ok(()) => {
                let lease = terms.lease_days.saturating_mul(DAY);
                (Status::Held, unix_now().saturating_add(lease))
            }
            Err(Refusal::Failed(e)) => return Err(e.context(format!("storing {root}"))),
            // A bad renewal must not take back a promise already made.
            Err(Refusal::Rejected(reason)) if current.is_some_and(|r| r.is_live(unix_now())) => {
                tracing::warn!("{account}: {root}: {reason}; keeping the current receipt");
                return Ok(());
            }
            Err(Refusal::Rejected(reason)) => (Status::Rejected { reason }, 0),
        };
        tracing::info!("{account}: {root}: {status:?}");
        let receipt = Receipt {
            version: VERSION,
            seq: current.map_or(0, |r| r.seq) + 1,
            provider_pk: self.provider_pk(),
            account_id: id,
            root: root.id,
            shape: root.shape,
            label: terms.label.clone(),
            not_after,
            status,
            sig: Bytes64::new([0; 64]),
        }
        .sign(&self.operator_key);

        let addition = OutboxState::new(self.operator(), vec![receipt]);
        let known = outbox.is_some();
        let merged = match outbox {
            Some(outbox) => outbox.merge(addition.clone()),
            None => addition.clone(),
        };
        files::write_atomic(&self.outbox_path(&id), &to_canonical(&merged))?;
        if known {
            // `publish` PUT it when this connection started, or we did below.
            let params = self.outbox_params(&id).to_bytes();
            let key = contract_key(&Address::new(contracts::OUTBOX.hash(), &params));
            control.update(key, to_canonical(&addition)).await
        } else {
            self.publish_outbox(&id, &merged, control).await
        }
    }

    fn outbox_params(&self, account_id: &Bytes32) -> OutboxParams {
        OutboxParams {
            provider_pk: self.provider_pk(),
            account_id: *account_id,
        }
    }

    fn outbox_path(&self, account_id: &Bytes32) -> PathBuf {
        let name = format!("{}.cbor", hex::encode(&account_id[..]));
        self.dir.join("outboxes").join(name)
    }

    fn load_outbox(&self, account_id: &Bytes32) -> Result<Option<OutboxState>> {
        files::read_optional(&self.outbox_path(account_id))?
            .map(|bytes| Ok(from_canonical(&bytes)?))
            .transpose()
    }

    /// Check a pin against the account's terms and store everything it covers.
    async fn accept(
        &self,
        pin: &Pin,
        terms: &Terms,
        outbox: Option<&OutboxState>,
        data: &mut Node,
    ) -> Result<(), Refusal> {
        if !self.descriptor.blob_codes.contains(&pin.blob_code) {
            return reject("unsupported blob kind");
        }
        let Some(digest) = pin.root.as_blake3() else {
            return reject("unsupported content ID algorithm");
        };
        let mut available = terms.max_bytes;
        let now = unix_now();
        for r in outbox.iter().flat_map(|o| &o.receipts) {
            if r.is_live(now) && r.root != pin.root {
                available = available.saturating_sub(self.held_size(&r.root, r.shape)?);
            }
        }

        // Stored only once it is known to fit the quota.
        let (bytes, stored) = self.obtain(&digest, data).await?;
        let manifest = match pin.shape {
            Shape::Blob => None,
            Shape::Manifest => match ManifestV1::decode(&bytes) {
                Ok(manifest) => Some(manifest),
                Err(e) => return reject(e.to_string()),
            },
        };
        let content = manifest.as_ref().map_or(0, |m| m.total_size);
        if (bytes.len() as u64).saturating_add(content) > available {
            return reject("over the account's storage limit");
        }
        if !stored {
            self.store.put(&digest, &bytes)?;
        }
        for (i, hash) in manifest
            .iter()
            .flat_map(|m| m.chunk_hashes.iter().enumerate())
        {
            let (chunk, stored) = self.obtain(hash, data).await?;
            if manifest.as_ref().map(|m| m.chunk_len(i)) != Some(chunk.len() as u64) {
                return reject(format!("chunk {i} is not the length the manifest gives"));
            }
            if !stored {
                self.store.put(hash, &chunk)?;
            }
        }
        Ok(())
    }

    /// Get a blob from disk or else from the network, and say whether it came
    /// from disk.
    async fn obtain(&self, digest: &[u8; 32], data: &mut Node) -> Result<(Vec<u8>, bool), Refusal> {
        if let Some(bytes) = self.store.get(digest)? {
            return Ok((bytes, true));
        }
        let fetched = data.get(&contracts::blob_key(digest), false).await;
        match fetched {
            Ok(Some(bytes)) if blake3::hash(&bytes) == *digest => Ok((bytes, false)),
            Ok(_) => reject(format!("blob {} not found", hex::encode(digest))),
            // One unresponsive blob must not hold up the whole inbox.
            Err(e) => {
                tracing::warn!("GET {}: {e:#}", hex::encode(digest));
                reject(format!("blob {} not reachable", hex::encode(digest)))
            }
        }
    }

    /// Bytes a held root counts for.
    fn held_size(&self, root: &ContentId, shape: Shape) -> Result<u64> {
        let Some(digest) = root.as_blake3() else {
            return Ok(0);
        };
        let Some(bytes) = self.store.get(&digest)? else {
            return Ok(0);
        };
        let content = match shape {
            Shape::Blob => 0,
            Shape::Manifest => ManifestV1::decode(&bytes)?.total_size,
        };
        Ok(bytes.len() as u64 + content)
    }

    /// PUT a root held under a live receipt back into the network.
    async fn serve_reseed(&self, request: &Reseed, data: &mut Node) -> Result<()> {
        if !self.descriptor.blob_codes.contains(&request.blob_code) {
            return Ok(());
        }
        let Some(shape) = self.live_shape(&request.root)? else {
            tracing::debug!("ignoring a re-seed request for a root not held");
            return Ok(());
        };
        let root = Root {
            id: request.root.clone(),
            shape,
        };
        tracing::info!("re-seeding {root}");
        if let Err(e) = self.reseed(&root, data).await {
            // Reported, not fatal: other requests in the batch still count.
            tracing::error!("re-seeding {root}: {e:#}");
        }
        Ok(())
    }

    async fn reseed(&self, root: &Root, data: &mut Node) -> Result<()> {
        let digest = root.id.as_blake3().context("not a blake3 root")?;
        let bytes = self.put_blob(&digest, data).await?;
        if root.shape == Shape::Manifest {
            for hash in ManifestV1::decode(&bytes)?.chunk_hashes {
                self.put_blob(&hash, data).await?;
            }
        }
        Ok(())
    }

    async fn put_blob(&self, digest: &[u8; 32], data: &mut Node) -> Result<Vec<u8>> {
        let Some(bytes) = self.store.get(digest)? else {
            bail!("blob {} is missing from the store", hex::encode(digest));
        };
        let contract = contracts::BLOB_BLAKE3.with_params(digest.to_vec());
        data.put(contract, bytes.clone(), false).await?;
        Ok(bytes)
    }

    /// The shape under which any account holds this root now.
    fn live_shape(&self, root: &ContentId) -> Result<Option<Shape>> {
        let now = unix_now();
        for (_, outbox) in self.outboxes()? {
            if let Some(r) = outbox.receipt(root).filter(|r| r.is_live(now)) {
                return Ok(Some(r.shape));
            }
        }
        Ok(None)
    }
}
