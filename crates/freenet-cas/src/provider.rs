//! The provider: keeps pinned roots on disk and re-seeds them on request.
//!
//! Everything lives in one directory:
//!
//! ```text
//! provider.key                identity; needed only by `init` and `sign`
//! operator.key                signs epochs and receipts
//! descriptor                  signed descriptor; names the operator key
//! accounts.json               customers and their terms; edited while running
//! epochs/<operator>/<queue>          last epoch of each inbox and re-seed queue
//! outboxes/<account_id>.<page>.cbor  receipts, as published
//! blobs/                      the canonical copies
//! ```

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{bail, ensure, Context, Result};
use freenet_cas_client::{get_state, unix_now, Address};
use freenet_cas_types::{
    account_id, algo, from_canonical, public_key, to_canonical, Batch, Bytes32, ContentId,
    ControlState, DescriptorV1, InboxParams, InboxState, ManifestV1, Operator, OutboxParams,
    OutboxState, Pin, ProviderRef, Receipt, Reseed, ReseedsParams, ReseedsState, Root, Shape,
    SigningKey, Status, MAX_RECEIPTS, MAX_TEXT_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::{
    contracts::{self, contract_key, Code},
    files,
    node::{was_answered, Node},
    store::Store,
};

const DAY: u64 = 24 * 60 * 60;
/// Each shard is a contract the provider's node must host.
const MAX_SHARD_BITS: u8 = 8;
const MAX_PAGE_BITS: u8 = 8;
/// Roots held per outbox page. The rest is for other answers, so that a customer
/// at the limit can still be told so.
const MAX_HELD: usize = MAX_RECEIPTS / 4 * 3;
/// How long to keep receipts that promise nothing, for the customer to see.
const KEEP_ANSWERS: u64 = 7 * DAY;
/// Longest time to spend on one queue before turning to the others. Requests not
/// reached by then are dropped, and their senders repeat them.
const TURN: Duration = Duration::from_secs(60);
/// How long a finished answer may wait for others to be published with it.
const ANSWER_WITHIN: Duration = Duration::from_secs(5);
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

/// An outbox page: account ID and page number.
type PageKey = (Bytes32, u16);

pub struct Provider {
    dir: PathBuf,
    provider_pk: Bytes32,
    operator_key: SigningKey,
    descriptor: DescriptorV1,
    store: Store,
    /// Our own outbox pages. Also on disk, and written there first.
    pages: RefCell<BTreeMap<PageKey, OutboxState>>,
    memory: RefCell<Memory>,
    /// Held while this value lives, so two processes cannot share a directory.
    _lock: fs::File,
}

/// What a running provider remembers. Losing it costs only repeated work.
#[derive(Default)]
struct Memory {
    reseeded: HashMap<ContentId, Instant>,
    /// Bytes each root counts for, as a manifest or as a blob.
    sizes: HashMap<(ContentId, bool), u64>,
}

/// Create a provider directory with fresh keys.
pub fn init(dir: &Path, shard_bits: u8, page_bits: u8) -> Result<()> {
    ensure!(
        shard_bits <= MAX_SHARD_BITS,
        "shard_bits must be at most {MAX_SHARD_BITS}"
    );
    ensure!(
        page_bits <= MAX_PAGE_BITS,
        "page_bits must be at most {MAX_PAGE_BITS}"
    );
    let key = files::create_key(&dir.join("provider.key"))?;
    let operator_key = files::create_key(&dir.join("operator.key"))?;
    let operator = Operator::new(&key, 1, public_key(&operator_key));
    let descriptor = describe(operator, shard_bits, page_bits);
    save_descriptor(dir, &key, 1, &descriptor)
}

/// Sign what a running provider cannot: a descriptor for this release's
/// contracts and, with `rotate`, a new operator key. Also completes a rotation
/// that was interrupted.
pub fn sign(dir: &Path, provider_key: &Path, rotate: bool) -> Result<()> {
    let _lock = lock(dir)?;
    let (provider_pk, seq, saved) = load_descriptor(dir)?;
    let key = files::read_key(provider_key)?;
    ensure!(
        public_key(&key) == provider_pk,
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
    let next = describe(operator, saved.reseeds_bits, saved.outbox_bits);
    if next == saved {
        return Ok(());
    }
    save_descriptor(dir, &key, seq + 1, &next)
}

fn describe(operator: Operator, reseeds_bits: u8, outbox_bits: u8) -> DescriptorV1 {
    DescriptorV1 {
        inbox_code: contracts::INBOX.hash(),
        reseeds_code: contracts::RESEEDS.hash(),
        reseeds_bits,
        outbox_code: contracts::OUTBOX.hash(),
        outbox_bits,
        algos: vec![algo::BLAKE3],
        blob_codes: vec![contracts::BLOB_BLAKE3.hash()],
        ..DescriptorV1::new(operator)
    }
}

/// The file holds the public key followed by the contract state.
fn save_descriptor(
    dir: &Path,
    key: &SigningKey,
    seq: u64,
    descriptor: &DescriptorV1,
) -> Result<()> {
    let state = descriptor.sign(key, seq);
    files::write_atomic(
        &dir.join("descriptor"),
        &[&public_key(key)[..], &state].concat(),
    )
}

fn read_descriptor(dir: &Path) -> Result<(Bytes32, Vec<u8>)> {
    let bytes = files::read_optional(&dir.join("descriptor"))?.with_context(|| {
        format!(
            "{} is not a provider directory; run `provider init` first",
            dir.display()
        )
    })?;
    let (pk, state) = bytes
        .split_first_chunk::<32>()
        .context("the descriptor file is damaged")?;
    Ok((Bytes32::new(*pk), state.to_vec()))
}

fn load_descriptor(dir: &Path) -> Result<(Bytes32, u64, DescriptorV1)> {
    let (provider_pk, state) = read_descriptor(dir)?;
    let (seq, descriptor) = DescriptorV1::open(&provider_pk, &state)?;
    Ok((provider_pk, seq, descriptor))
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
    parse_account(account_pk)?;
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

fn parse_account(text: &str) -> Result<Bytes32> {
    let decoded = bs58::decode(text).into_vec().unwrap_or_default();
    let pk: [u8; 32] = decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("{text} is not an account key"))?;
    Ok(Bytes32::new(pk))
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
        provider_pk: read_descriptor(dir)?.0,
        descriptor_code: contracts::SIGNED_RECORD.hash(),
    })
}

/// Why a pin was not accepted.
enum Refusal {
    /// The provider's decision, reported to the customer.
    Rejected(String),
    /// Not the customer's fault: a full disk, or a node that did not answer.
    /// Gets no receipt. The customer asks again in the next batch.
    Failed(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for Refusal {
    fn from(e: E) -> Self {
        Self::Failed(e.into())
    }
}

/// Put an answer on a page, making room for it by dropping old answers that
/// promise nothing.
fn record(receipts: &mut Vec<Receipt>, receipt: Receipt, now: u64) {
    receipts.retain(|r| {
        r.root != receipt.root && (r.is_live(now) || r.not_after.saturating_add(KEEP_ANSWERS) > now)
    });
    while receipts.len() >= MAX_RECEIPTS {
        let dead = receipts.iter().enumerate().filter(|(_, r)| !r.is_live(now));
        let Some((oldest, _)) = dead.min_by_key(|(_, r)| r.not_after) else {
            break;
        };
        receipts.swap_remove(oldest);
    }
    receipts.push(receipt);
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
        let (provider_pk, _, descriptor) = load_descriptor(dir)?;
        let operator_key = files::read_key(&dir.join("operator.key"))?;
        let expected = describe(
            descriptor.operator.clone(),
            descriptor.reseeds_bits,
            descriptor.outbox_bits,
        );
        ensure!(
            public_key(&operator_key) == descriptor.operator.operator_pk && descriptor == expected,
            "the descriptor does not match the operator key or this release's contracts; \
             run `provider sign`"
        );
        let provider = Self {
            store: Store::new(dir.join("blobs")),
            dir: dir.to_owned(),
            provider_pk,
            operator_key,
            descriptor,
            pages: RefCell::default(),
            memory: RefCell::default(),
            _lock: lock,
        };
        provider.load_pages()?;
        Ok(provider)
    }

    /// Read our outbox pages. Pages made under an earlier operator key are signed
    /// again. Our own copies are the authority; whatever the old key signed
    /// elsewhere is void.
    fn load_pages(&self) -> Result<()> {
        fs::create_dir_all(self.dir.join("outboxes"))?;
        for entry in fs::read_dir(self.dir.join("outboxes"))? {
            let path = entry?.path();
            let Some(key) = parse_page_name(&path) else {
                continue;
            };
            let page: OutboxState = from_canonical(&fs::read(&path)?)
                .with_context(|| format!("reading {}", path.display()))?;
            if page.operator == self.descriptor.operator {
                self.pages.borrow_mut().insert(key, page);
            } else {
                self.save_page(&key, page.seq + 1, page.receipts)?;
            }
        }
        Ok(())
    }

    /// Sign a page, and store it on disk and in memory.
    fn save_page(&self, key: &PageKey, seq: u64, receipts: Vec<Receipt>) -> Result<OutboxState> {
        let page = OutboxState::new(
            &self.operator_key,
            &self.page_params(key),
            self.descriptor.operator.clone(),
            seq,
            receipts,
        );
        self.keep_page(key, page.clone())?;
        Ok(page)
    }

    fn keep_page(&self, key: &PageKey, page: OutboxState) -> Result<()> {
        let name = format!("{}.{}.cbor", hex::encode(&key.0[..]), key.1);
        let path = self.dir.join("outboxes").join(name);
        files::write_atomic(&path, &to_canonical(&page))?;
        self.pages.borrow_mut().insert(*key, page);
        Ok(())
    }

    fn page_params(&self, (account_id, page): &PageKey) -> OutboxParams {
        OutboxParams {
            provider_pk: self.provider_pk,
            account_id: *account_id,
            page: *page,
        }
    }

    fn page_keys(&self, account_id: Bytes32) -> impl Iterator<Item = PageKey> {
        (0..1 << self.descriptor.outbox_bits).map(move |page| (account_id, page))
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
        // PUT every control contract and subscribe to it. This also restores
        // what the network dropped while the provider was away.
        let (_, descriptor) = read_descriptor(&self.dir)?;
        let contract = contracts::SIGNED_RECORD.with_params(self.provider_pk.to_vec());
        control.put(contract, descriptor, true).await?;
        for shard in self.shards() {
            self.publish_queue(&self.reseeds(shard), &mut control)
                .await?;
        }
        let keys: Vec<_> = self.pages.borrow().keys().copied().collect();
        for key in keys {
            self.publish_page(&key, &mut control).await?;
        }
        let mut published = HashSet::new();
        self.publish_accounts(&mut published, &mut control).await?;
        tracing::info!("serving");
        loop {
            self.publish_accounts(&mut published, &mut control).await?;
            self.serve_reseeds(&mut control, &mut data).await?;
            for (name, terms) in load_accounts(&self.dir)? {
                if let Ok(account_pk) = parse_account(&name) {
                    self.serve_inbox(&account_pk, &terms, &mut control, &mut data)
                        .await?;
                    // Readers do not wait for every customer's turn.
                    self.serve_reseeds(&mut control, &mut data).await?;
                }
            }
            control.wait_for_change(interval).await?;
        }
    }

    fn shards(&self) -> std::ops::Range<u16> {
        0..1 << self.descriptor.reseeds_bits
    }

    /// Set up contracts for accounts added since the last call.
    async fn publish_accounts(
        &self,
        published: &mut HashSet<String>,
        control: &mut Node,
    ) -> Result<()> {
        for name in load_accounts(&self.dir)?.into_keys() {
            if !published.insert(name.clone()) {
                continue;
            }
            let account_pk = match parse_account(&name) {
                Ok(pk) => pk,
                Err(e) => {
                    tracing::error!("accounts.json: {e}");
                    continue;
                }
            };
            for key in self.page_keys(account_id(&account_pk)) {
                if !self.pages.borrow().contains_key(&key) {
                    self.save_page(&key, 1, Vec::new())?;
                    self.publish_page(&key, control).await?;
                }
            }
            // Last, so that a customer who finds the inbox finds the rest.
            self.publish_queue(&self.inbox(&account_pk), control)
                .await?;
        }
        Ok(())
    }

    /// PUT a page. A page the node refuses must not keep others from service.
    async fn publish_page(&self, key: &PageKey, control: &mut Node) -> Result<()> {
        let page = self.pages.borrow().get(key).map(to_canonical);
        let Some(page) = page else { return Ok(()) };
        let contract = contracts::OUTBOX.with_params(self.page_params(key).to_bytes());
        tolerate(control.put(contract, page, true).await)
    }

    /// Take over an account's published pages where they are newer than ours,
    /// which happens if this directory was restored from a backup.
    async fn refresh_pages(&self, account_id: Bytes32, control: &mut Node) -> Result<()> {
        for key in self.page_keys(account_id) {
            let params = self.page_params(&key).to_bytes();
            let address = Address::new(contracts::OUTBOX.hash(), &params);
            let Some(theirs) = get_state::<OutboxState>(control, &address, &params).await? else {
                self.publish_page(&key, control).await?;
                continue;
            };
            let ours = self.pages.borrow().get(&key).map(|p| p.seq);
            if theirs.operator == self.descriptor.operator && ours < Some(theirs.seq) {
                tracing::warn!("recovering a published outbox page newer than our own");
                self.keep_page(&key, theirs)?;
            }
        }
        Ok(())
    }

    fn inbox(&self, account_pk: &Bytes32) -> Queue {
        let params = InboxParams {
            provider_pk: self.provider_pk,
            account_pk: *account_pk,
        };
        let (key, operator) = (self.operator_key.clone(), self.descriptor.operator.clone());
        Queue {
            name: hex::encode(&account_id(account_pk)[..]),
            code: &contracts::INBOX,
            params: params.to_bytes(),
            empty: Box::new(move |epoch| {
                let batch = params.batch(&key, operator.clone(), epoch);
                to_canonical(&InboxState::new(batch, Vec::new()))
            }),
        }
    }

    fn reseeds(&self, shard: u16) -> Queue {
        let params = ReseedsParams {
            provider_pk: self.provider_pk,
            shard,
        };
        let (key, operator) = (self.operator_key.clone(), self.descriptor.operator.clone());
        Queue {
            name: format!("reseeds-{shard}"),
            code: &contracts::RESEEDS,
            params: params.to_bytes(),
            empty: Box::new(move |epoch| {
                let batch = params.batch(&key, operator.clone(), epoch);
                to_canonical(&ReseedsState::new(batch, Vec::new()))
            }),
        }
    }

    /// Each operator key counts its own epochs.
    fn epoch_path(&self, queue: &Queue) -> PathBuf {
        self.dir
            .join("epochs")
            .join(self.descriptor.operator.seq.to_string())
            .join(&queue.name)
    }

    async fn publish_queue(&self, queue: &Queue, control: &mut Node) -> Result<()> {
        let epoch = match files::read_optional(&self.epoch_path(queue))? {
            Some(text) => String::from_utf8(text)?.trim().parse()?,
            None => 0,
        };
        let contract = queue.code.with_params(queue.params.clone());
        tolerate(control.put(contract, (queue.empty)(epoch), true).await)
    }

    /// Read a queue, publishing it again if the network lost it.
    async fn read_queue<S: ControlState>(
        &self,
        queue: &Queue,
        control: &mut Node,
    ) -> Result<Option<S>> {
        let state = get_state(control, &queue.address(), &queue.params).await?;
        if state.is_none() {
            tracing::warn!("queue {} is gone; publishing it again", queue.name);
            self.publish_queue(queue, control).await?;
        }
        Ok(state)
    }

    /// Start a new batch, which discards the requests in the current one.
    async fn next_batch(&self, queue: &Queue, current: &Batch, control: &mut Node) -> Result<()> {
        // Saved first: a published epoch must never exceed the saved one, or a
        // restart could republish an epoch that readers have already seen end.
        let next = current.epoch.checked_add(1).context(
            "a queue is at the last possible epoch, so the operator key was misused; \
             run `provider sign --rotate`",
        )?;
        files::write_atomic(&self.epoch_path(queue), next.to_string().as_bytes())?;
        let update = control.update(contract_key(&queue.address()), (queue.empty)(next));
        tolerate(update.await)
    }

    /// Answer one customer's pins.
    async fn serve_inbox(
        &self,
        account_pk: &Bytes32,
        terms: &Terms,
        control: &mut Node,
        data: &mut Node,
    ) -> Result<()> {
        let queue = self.inbox(account_pk);
        let Some(inbox) = self.read_queue::<InboxState>(&queue, control).await? else {
            return Ok(());
        };
        if inbox.pins.is_empty() {
            return Ok(());
        }
        let id = account_id(account_pk);
        self.refresh_pages(id, control).await?;
        let mut answers = Answers::new(&self.pages.borrow(), id);
        let started = Instant::now();
        for pin in &inbox.pins {
            if started.elapsed() >= TURN {
                break;
            }
            let root = pin.root();
            let page = root.id.shard(self.descriptor.outbox_bits);
            if let Some(receipt) = self.answer(pin, terms, &answers, page, data).await {
                let short = &queue.name[..8];
                tracing::info!("{short}: {root}: {:?} {}", receipt.status, receipt.note);
                answers.add(page, receipt);
            }
            if answers.waiting() >= ANSWER_WITHIN {
                self.publish_answers(id, &mut answers, control).await?;
            }
        }
        // Before the new batch, so a customer who sees that finds the answers.
        self.publish_answers(id, &mut answers, control).await?;
        self.next_batch(&queue, &inbox.batch, control).await
    }

    async fn publish_answers(
        &self,
        account_id: Bytes32,
        answers: &mut Answers,
        control: &mut Node,
    ) -> Result<()> {
        for (page, seq, receipts) in answers.take_changed() {
            let key = (account_id, page);
            let state = self.save_page(&key, seq, receipts)?;
            let params = self.page_params(&key).to_bytes();
            let contract = contract_key(&Address::new(contracts::OUTBOX.hash(), &params));
            tolerate(control.update(contract, to_canonical(&state)).await)?;
        }
        Ok(())
    }

    /// Decide on a pin, and store what it covers if the answer is yes. `None` if
    /// there is no answer to give yet.
    async fn answer(
        &self,
        pin: &Pin,
        terms: &Terms,
        answers: &Answers,
        page: u16,
        data: &mut Node,
    ) -> Option<Receipt> {
        let now = unix_now();
        let current = answers.receipt(page, &pin.root).filter(|r| r.is_live(now));
        let decision = if current.is_none() && answers.held(page, now) >= MAX_HELD {
            reject("the account holds too many roots")
        } else {
            self.accept(pin, terms, answers, data).await
        };
        let mut receipt = Receipt {
            root: pin.root.clone(),
            shape: pin.shape,
            status: Status::Held,
            not_after: unix_now().saturating_add(terms.lease_days.saturating_mul(DAY)),
            seq: 0,
            label: terms.label.clone(),
            note: String::new(),
        };
        match (decision, current) {
            (Ok(()), None) => {}
            // Shorter terms apply to new promises, not to one already made.
            (Ok(()), Some(current)) => {
                receipt.not_after = receipt.not_after.max(current.not_after);
                receipt.shape = widest([current.shape, pin.shape].into_iter())?;
            }
            // Nor does a bad renewal take one back.
            (Err(Refusal::Rejected(reason)), Some(current)) => {
                receipt = Receipt {
                    note: format!("not renewed: {reason}"),
                    ..current.clone()
                };
            }
            (Err(Refusal::Rejected(reason)), None) => {
                receipt.status = Status::Rejected;
                receipt.not_after = now;
                receipt.note = reason;
            }
            (Err(Refusal::Failed(e)), _) => {
                tracing::error!("storing {}: {e:#}", pin.root());
                return None;
            }
        }
        Some(receipt)
    }

    /// Check a pin against the account's terms and store everything it covers.
    async fn accept(
        &self,
        pin: &Pin,
        terms: &Terms,
        answers: &Answers,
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
        for r in answers.receipts() {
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

    /// Put requested roots back into the network, those with the most work first.
    async fn serve_reseeds(&self, control: &mut Node, data: &mut Node) -> Result<()> {
        for shard in self.shards() {
            let queue = self.reseeds(shard);
            let Some(state) = self.read_queue::<ReseedsState>(&queue, control).await? else {
                continue;
            };
            if state.requests.is_empty() {
                continue;
            }
            let started = Instant::now();
            for request in &state.requests {
                if started.elapsed() >= TURN {
                    break;
                }
                self.serve_reseed(request, data).await;
            }
            self.next_batch(&queue, &state.batch, control).await?;
        }
        Ok(())
    }

    /// PUT a root held under a live receipt back into the network.
    async fn serve_reseed(&self, request: &Reseed, data: &mut Node) {
        if !self.descriptor.blob_codes.contains(&request.blob_code) {
            return;
        }
        let Some(shape) = self.live_shape(&request.root) else {
            tracing::debug!("ignoring a re-seed request for a root not held");
            return;
        };
        let root = Root {
            id: request.root.clone(),
            shape,
        };
        let recent = |at: &Instant| at.elapsed() < RESEED_COOLDOWN;
        self.memory.borrow_mut().reseeded.retain(|_, at| recent(at));
        if self.memory.borrow().reseeded.contains_key(&root.id) {
            tracing::debug!("ignoring a repeated request for {root}");
            return;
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
    fn live_shape(&self, root: &ContentId) -> Option<Shape> {
        let now = unix_now();
        let page = root.shard(self.descriptor.outbox_bits);
        let pages = self.pages.borrow();
        let receipts = pages
            .iter()
            .filter(|((_, p), _)| *p == page)
            .filter_map(|(_, state)| state.receipt(root));
        widest(receipts.filter(|r| r.is_live(now)).map(|r| r.shape))
    }
}

/// Report an error the node answered with, and carry on: it concerns one
/// contract. Without an answer, the caller must reconnect.
fn tolerate(result: Result<()>) -> Result<()> {
    match result {
        Err(e) if was_answered(&e) => {
            tracing::error!("{e:#}");
            Ok(())
        }
        result => result,
    }
}

fn parse_page_name(path: &Path) -> Option<PageKey> {
    let name = path.file_name()?.to_str()?.strip_suffix(".cbor")?;
    let (account, page) = name.split_once('.')?;
    let mut id = [0; 32];
    hex::decode_to_slice(account, &mut id).ok()?;
    Some((Bytes32::new(id), page.parse().ok()?))
}

/// A contract through which requests arrive in batches.
struct Queue {
    /// File name for its epoch.
    name: String,
    code: &'static Code,
    params: Vec<u8>,
    /// The state that starts a batch.
    empty: Box<dyn Fn(u64) -> Vec<u8>>,
}

impl Queue {
    fn address(&self) -> Address {
        Address::new(self.code.hash(), &self.params)
    }
}

/// One account's receipts while its pins are being answered.
struct Answers {
    /// `seq` and receipts of each page as last saved, plus new answers.
    pages: BTreeMap<u16, (u64, Vec<Receipt>)>,
    changed: BTreeSet<u16>,
    /// When the oldest unpublished answer was added.
    since: Option<Instant>,
}

impl Answers {
    fn new(pages: &BTreeMap<PageKey, OutboxState>, account_id: Bytes32) -> Self {
        let pages = pages
            .range((account_id, 0)..=(account_id, u16::MAX))
            .map(|((_, page), state)| (*page, (state.seq, state.receipts.clone())));
        Self {
            pages: pages.collect(),
            changed: BTreeSet::new(),
            since: None,
        }
    }

    fn receipts(&self) -> impl Iterator<Item = &Receipt> {
        self.pages.values().flat_map(|(_, receipts)| receipts)
    }

    fn receipt(&self, page: u16, root: &ContentId) -> Option<&Receipt> {
        self.pages.get(&page)?.1.iter().find(|r| r.root == *root)
    }

    fn held(&self, page: u16, now: u64) -> usize {
        let receipts = self.pages.get(&page).map_or(&[][..], |(_, r)| r);
        receipts.iter().filter(|r| r.is_live(now)).count()
    }

    fn add(&mut self, page: u16, mut receipt: Receipt) {
        let (seq, receipts) = self.pages.entry(page).or_default();
        receipt.seq = *seq + 1;
        record(receipts, receipt, unix_now());
        self.changed.insert(page);
        self.since.get_or_insert_with(Instant::now);
    }

    fn waiting(&self) -> Duration {
        self.since.map_or(Duration::ZERO, |since| since.elapsed())
    }

    /// The pages to publish now: number, new `seq` and receipts.
    fn take_changed(&mut self) -> Vec<(u16, u64, Vec<Receipt>)> {
        self.since = None;
        let mut taken = Vec::new();
        for page in std::mem::take(&mut self.changed) {
            if let Some((seq, receipts)) = self.pages.get_mut(&page) {
                *seq += 1;
                taken.push((page, *seq, receipts.clone()));
            }
        }
        taken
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

    fn receipt(i: usize, status: Status, not_after: u64) -> Receipt {
        Receipt {
            root: ContentId::blake3_of(&i.to_be_bytes()),
            shape: Shape::Blob,
            status,
            not_after,
            seq: 1,
            label: String::new(),
            note: String::new(),
        }
    }

    #[test]
    fn answers_make_room_without_dropping_promises() {
        let now = 100 * DAY;
        let held = |i| receipt(i, Status::Held, now + DAY);
        let rejected = |i| receipt(i, Status::Rejected, now - i as u64);
        let mut page: Vec<_> = (0..MAX_HELD).map(held).collect();
        page.extend((MAX_HELD..MAX_RECEIPTS).map(rejected));

        for i in 0..MAX_RECEIPTS {
            record(&mut page, rejected(MAX_RECEIPTS + i), now);
        }
        assert_eq!(page.len(), MAX_RECEIPTS);
        assert_eq!(page.iter().filter(|r| r.is_live(now)).count(), MAX_HELD);

        // A renewal replaces the old receipt; stale answers go.
        record(&mut page, held(0), now);
        assert_eq!(page.len(), MAX_RECEIPTS);
        record(&mut page, held(0), now + KEEP_ANSWERS + 2 * DAY);
        assert_eq!(page.len(), 1);
    }

    #[test]
    fn answers_are_numbered_by_the_page_that_carries_them() {
        let mut answers = Answers::new(&BTreeMap::new(), Bytes32::new([0; 32]));
        answers.add(3, receipt(1, Status::Held, u64::MAX));
        answers.add(3, receipt(2, Status::Held, u64::MAX));
        for seq in [1, 2] {
            let [(page, page_seq, receipts)] = &answers.take_changed()[..] else {
                panic!("expected one page");
            };
            assert_eq!((*page, *page_seq), (3, seq));
            assert!(receipts.iter().any(|r| r.seq == seq));
            assert!(answers.take_changed().is_empty());
            answers.add(3, receipt(1, Status::Held, u64::MAX));
        }
    }

    #[test]
    fn a_new_operator_takes_over_the_pages() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("provider");
        init(&dir, 0, 1).unwrap();
        let key = (Bytes32::new([5; 32]), 1);
        let provider = Provider::open(&dir).unwrap();
        let receipts = vec![receipt(1, Status::Held, u64::MAX)];
        let before = provider.save_page(&key, 7, receipts).unwrap();
        drop(provider);

        let reference_before = reference(&dir).unwrap();
        sign(&dir, &dir.join("provider.key"), true).unwrap();
        assert_eq!(reference(&dir).unwrap(), reference_before);
        let provider = Provider::open(&dir).unwrap();
        let after = provider.pages.borrow()[&key].clone();
        after.verify(&provider.page_params(&key)).unwrap();
        assert!(before.operator.is_retired_by(&after.operator));
        assert_eq!((after.seq, after.receipts), (8, before.receipts));
    }
}
