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
    cell::RefCell,
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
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
    node::{was_answered, Node},
    store::Store,
};

const DAY: u64 = 24 * 60 * 60;
/// Each shard is a contract the provider's node must host.
const MAX_SHARD_BITS: u8 = 8;
/// Receipts one account can have. The outbox contract checks every signature on
/// every change, and a node stops a contract that runs for 5 seconds. That is
/// reached at several thousand receipts, after which the outbox is stuck.
const MAX_RECEIPTS: usize = 1000;
/// Beyond this many receipts new roots are no longer rejected in writing, so
/// that rejections cannot use up the room for promises.
const MAX_RECEIPTS_TO_REJECT: usize = MAX_RECEIPTS / 2;
/// How long after re-seeding a root to ignore requests for it. Requests are
/// free and anonymous, and each one makes us upload the whole root.
const RESEED_COOLDOWN: Duration = Duration::from_secs(120);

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
    memory: RefCell<Memory>,
    /// Held while this value lives, so two processes cannot share a directory.
    _lock: fs::File,
}

/// What a running provider remembers. Losing it costs only repeated work.
#[derive(Default)]
struct Memory {
    /// Accounts whose published outbox has been merged into ours.
    synced: HashSet<Bytes32>,
    reseeded: HashMap<ContentId, Instant>,
    /// Bytes each root and shape counts for.
    sizes: HashMap<(ContentId, bool), u64>,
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
    /// Not the customer's fault: a full disk, or a node that did not answer.
    /// Gets no receipt. The customer asks again in the next epoch.
    Failed(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for Refusal {
    fn from(e: E) -> Self {
        Self::Failed(e.into())
    }
}

/// Whether an outbox has room for an answer about `root`.
fn has_room(outbox: Option<&OutboxState>, root: &ContentId, status: &Status) -> bool {
    let limit = match status {
        Status::Held => MAX_RECEIPTS,
        _ => MAX_RECEIPTS_TO_REJECT,
    };
    outbox.is_none_or(|o| o.receipts.len() < limit || o.receipt(root).is_some())
}

/// The shape to re-seed a root under. A manifest can also be pinned as a plain
/// blob, by anyone with an account, and that must not hide its chunks.
fn widest(shapes: impl Iterator<Item = Shape>) -> Option<Shape> {
    shapes.reduce(|a, b| if a == Shape::Manifest { a } else { b })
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
            memory: RefCell::default(),
            _lock: lock,
        };
        provider.adopt_outboxes()?;
        Ok(provider)
    }

    fn operator(&self) -> Operator {
        self.descriptor.operator.clone()
    }

    /// Sign receipts made under an earlier operator key again. Our own copies
    /// are the authority; whatever the old key signed elsewhere is void. Only
    /// live promises are carried over: a new operator replaces the published
    /// outbox, which is the one chance to shorten it.
    fn adopt_outboxes(&self) -> Result<()> {
        for (path, outbox) in self.outboxes()? {
            if outbox.operator != self.descriptor.operator {
                let now = unix_now();
                let receipts = outbox.receipts.into_iter().filter(|r| r.is_live(now));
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
        for (path, outbox) in self.outboxes()? {
            if let Some(receipt) = outbox.receipts.first() {
                let account = receipt.account_id;
                // One account's outbox must not keep the others from service.
                if let Err(e) = self.publish_outbox(&account, &outbox, control).await {
                    tracing::error!("publishing {}: {e:#}", path.display());
                }
            }
        }
        // Last, because a timeout above ends the subscriptions made so far.
        for shard in self.shards() {
            self.publish_inbox(shard, control).await?;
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
        for entry in &inbox.entries {
            let root = match entry {
                InboxEntry::Pin(pin) => &pin.root,
                InboxEntry::Reseed(request) => &request.root,
            };
            // A pin's signature does not name the shard, so a copy could be
            // replayed on another one.
            if root.shard(self.descriptor.shard_bits) != shard {
                continue;
            }
            match entry {
                InboxEntry::Pin(pin) => self.serve_pin(pin, &accounts, control, data).await?,
                InboxEntry::Reseed(request) => self.serve_reseed(request, data).await?,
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
        self.sync_outbox(&id, data).await?;
        let outbox = self.load_outbox(&id)?;
        let current = outbox.as_ref().and_then(|o| o.receipt(&root.id));

        let (status, not_after) = match self.accept(pin, terms, outbox.as_ref(), data).await {
            Ok(()) => {
                let lease = terms.lease_days.saturating_mul(DAY);
                let not_after = unix_now().saturating_add(lease);
                // Shorter terms apply to new promises, not to one already made.
                let promised = current.filter(|r| r.is_live(unix_now()));
                (
                    Status::Held,
                    promised.map_or(not_after, |r| r.not_after.max(not_after)),
                )
            }
            // Only this pin fails. Others, and readers, still get served.
            Err(Refusal::Failed(e)) => {
                tracing::error!("{account}: storing {root}: {e:#}");
                return Ok(());
            }
            // A bad renewal must not take back a promise already made.
            Err(Refusal::Rejected(reason)) if current.is_some_and(|r| r.is_live(unix_now())) => {
                tracing::warn!("{account}: {root}: {reason}; keeping the current receipt");
                return Ok(());
            }
            Err(Refusal::Rejected(reason)) => (Status::Rejected { reason }, 0),
        };
        tracing::info!("{account}: {root}: {status:?}");
        if !has_room(outbox.as_ref(), &root.id, &status) {
            tracing::warn!(
                "{account}: too many receipts to answer; rotating the operator key drops old ones"
            );
            return Ok(());
        }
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
        let published = if known {
            // `publish` PUT it when this connection started, or we did below.
            let params = self.outbox_params(&id).to_bytes();
            let key = contract_key(&Address::new(contracts::OUTBOX.hash(), &params));
            control.update(key, to_canonical(&addition)).await
        } else {
            self.publish_outbox(&id, &merged, control).await
        };
        match published {
            Err(e) if was_answered(&e) => {
                tracing::error!("{account}: publishing a receipt: {e:#}");
                Ok(())
            }
            // Without an answer, reconnect and publish everything again.
            result => result,
        }
    }

    /// Before answering an account for the first time, merge its published
    /// outbox into ours. The two differ if this directory was restored from a
    /// backup, and an answer must outrank what was published since.
    async fn sync_outbox(&self, account_id: &Bytes32, data: &mut Node) -> Result<()> {
        if self.memory.borrow().synced.contains(account_id) {
            return Ok(());
        }
        let params = self.outbox_params(account_id).to_bytes();
        let address = Address::new(contracts::OUTBOX.hash(), &params);
        match get_state::<OutboxState>(data, &address, &params).await {
            Ok(Some(published)) if published.operator == self.descriptor.operator => {
                let ours = self.load_outbox(account_id)?;
                let merged = match ours.clone() {
                    Some(ours) => ours.merge(published),
                    None => published,
                };
                if ours.as_ref() != Some(&merged) {
                    tracing::warn!("recovered receipts published for an account but missing here");
                    files::write_atomic(&self.outbox_path(account_id), &to_canonical(&merged))?;
                }
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!("reading a published outbox: {e:#}");
                return Ok(());
            }
        }
        self.memory.borrow_mut().synced.insert(*account_id);
        Ok(())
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

        // Kept only if all of it arrives, is valid and fits the quota.
        let mut staged = self.store.stage()?;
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
            staged.put(&digest, &bytes)?;
        }
        for (i, hash) in manifest
            .iter()
            .flat_map(|m| m.chunk_hashes.iter().enumerate())
        {
            // A manifest may list the same chunk more than once.
            let (chunk, size) = match staged.size(hash) {
                Some(size) => (None, size),
                None => {
                    let (chunk, stored) = self.obtain(hash, data).await?;
                    let size = chunk.len() as u64;
                    ((!stored).then_some(chunk), size)
                }
            };
            if manifest.as_ref().map(|m| m.chunk_len(i)) != Some(size) {
                return reject(format!("chunk {i} is not the length the manifest gives"));
            }
            if let Some(chunk) = chunk {
                staged.put(hash, &chunk)?;
            }
        }
        staged.commit()?;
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
            Err(e) => Err(Refusal::Failed(
                e.context(format!("GET {}", hex::encode(digest))),
            )),
        }
    }

    /// Bytes a held root counts for.
    fn held_size(&self, root: &ContentId, shape: Shape) -> Result<u64> {
        let key = (root.clone(), shape == Shape::Manifest);
        if let Some(size) = self.memory.borrow().sizes.get(&key) {
            return Ok(*size);
        }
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
        let size = bytes.len() as u64 + content;
        self.memory.borrow_mut().sizes.insert(key, size);
        Ok(size)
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
        let recent = |at: &Instant| at.elapsed() < RESEED_COOLDOWN;
        self.memory.borrow_mut().reseeded.retain(|_, at| recent(at));
        if self.memory.borrow().reseeded.contains_key(&root.id) {
            tracing::debug!("ignoring a repeated request for {root}");
            return Ok(());
        }
        tracing::info!("re-seeding {root}");
        match self.reseed(&root, data).await {
            Ok(()) => {
                let done = (root.id, Instant::now());
                self.memory.borrow_mut().reseeded.extend([done]);
            }
            // Reported, not fatal: other requests in the batch still count.
            Err(e) => tracing::error!("re-seeding {root}: {e:#}"),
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
        let outboxes = self.outboxes()?;
        let receipts = outboxes.iter().filter_map(|(_, o)| o.receipt(root));
        Ok(widest(receipts.filter(|r| r.is_live(now)).map(|r| r.shape)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blob_pin_does_not_hide_a_manifest() {
        use Shape::{Blob, Manifest};
        for shapes in [[Blob, Manifest], [Manifest, Blob], [Manifest, Manifest]] {
            assert_eq!(widest(shapes.into_iter()), Some(Manifest));
        }
        assert_eq!(widest([Blob, Blob].into_iter()), Some(Blob));
        assert_eq!(widest([].into_iter()), None);
    }

    #[test]
    fn rejections_leave_room_for_promises() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let pk = public_key(&key);
        let root = |i: usize| ContentId::blake3_of(&i.to_be_bytes());
        let outbox = |n: usize| {
            let receipt = |i| Receipt {
                version: VERSION,
                seq: 1,
                provider_pk: pk,
                account_id: account_id(&pk),
                root: root(i),
                shape: Shape::Blob,
                label: String::new(),
                not_after: 0,
                status: Status::Held,
                sig: Bytes64::new([0; 64]),
            };
            OutboxState::new(Operator::new(&key, 1, pk), (0..n).map(receipt).collect())
        };
        let rejected = Status::Rejected {
            reason: String::new(),
        };
        let new = root(usize::MAX);
        assert!(has_room(None, &new, &rejected));

        let half = outbox(MAX_RECEIPTS_TO_REJECT);
        assert!(!has_room(Some(&half), &new, &rejected));
        assert!(has_room(Some(&half), &root(0), &rejected));
        assert!(has_room(Some(&half), &new, &Status::Held));

        let full = outbox(MAX_RECEIPTS);
        assert!(!has_room(Some(&full), &new, &Status::Held));
        assert!(has_room(Some(&full), &root(0), &Status::Held));
    }
}
