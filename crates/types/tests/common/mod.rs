//! Sample states for the merge-law tests and `examples/sample-states.rs`.

use freenet_cas_types::*;

pub fn provider() -> SigningKey {
    SigningKey::from_bytes(&[1; 32])
}

pub fn account() -> SigningKey {
    SigningKey::from_bytes(&[2; 32])
}

/// A different key per seq, as after a rotation.
pub fn operator_key(seq: u64) -> SigningKey {
    SigningKey::from_bytes(&[10 + seq as u8; 32])
}

pub fn operator(seq: u64) -> Operator {
    Operator::new(&provider(), seq, public_key(&operator_key(seq)))
}

pub fn root(name: &str) -> Root {
    Root {
        id: ContentId::blake3_of(name.as_bytes()),
        shape: Shape::Blob,
    }
}

pub fn descriptor(seq: u64, shard_bits: u8) -> DescriptorV1 {
    DescriptorV1 {
        version: VERSION,
        seq,
        provider_pk: public_key(&provider()),
        operator: operator(1),
        inbox_code: Bytes32::new([4; 32]),
        shard_bits,
        outbox_code: Bytes32::new([5; 32]),
        algos: vec![algo::BLAKE3],
        blob_codes: vec![Bytes32::new([6; 32])],
        claims: vec![Claim {
            id: "disk".into(),
            summary: "one disk".into(),
        }],
        http: None,
        terms: Some("https://example.net/terms".into()),
        extensions: Default::default(),
        sig: Bytes64::new([0; 64]),
    }
    .sign(&provider())
}

pub fn inbox_params() -> InboxParams {
    InboxParams {
        provider_pk: public_key(&provider()),
        shard: 0,
    }
}

pub fn pin(epoch: u64, name: &str) -> InboxEntry {
    InboxEntry::Pin(Pin::new(
        &account(),
        &public_key(&provider()),
        &public_key(&operator_key(1)),
        epoch,
        &root(name),
        Bytes32::new([6; 32]),
    ))
}

pub fn reseed(epoch: u64, name: &str) -> InboxEntry {
    InboxEntry::Reseed(Reseed {
        epoch,
        root: root(name).id,
        blob_code: Bytes32::new([6; 32]),
    })
}

pub fn inbox(epoch: u64, entries: Vec<InboxEntry>) -> InboxState {
    inbox_by(1, epoch, entries)
}

pub fn inbox_by(operator_seq: u64, epoch: u64, entries: Vec<InboxEntry>) -> InboxState {
    let signed = SignedEpoch::new(&operator_key(operator_seq), inbox_params(), epoch);
    InboxState::new(operator(operator_seq), signed, entries)
}

pub fn outbox_params() -> OutboxParams {
    OutboxParams {
        provider_pk: public_key(&provider()),
        account_id: account_id(&public_key(&account())),
    }
}

pub fn outbox(operator_seq: u64, receipts: &[(&str, u64, Status)]) -> OutboxState {
    let key = operator_key(operator_seq);
    let receipts = receipts.iter().map(|(name, seq, status)| {
        Receipt {
            version: VERSION,
            seq: *seq,
            provider_pk: outbox_params().provider_pk,
            account_id: outbox_params().account_id,
            root: root(name).id,
            shape: Shape::Blob,
            label: "standard".into(),
            not_after: 2_000_000_000,
            status: status.clone(),
            sig: Bytes64::new([0; 64]),
        }
        .sign(&key)
    });
    OutboxState::new(operator(operator_seq), receipts.collect())
}

pub fn descriptors() -> Vec<DescriptorV1> {
    vec![
        descriptor(1, 0),
        descriptor(2, 0),
        descriptor(2, 1),
        descriptor(3, 0),
    ]
}

pub fn inboxes() -> Vec<InboxState> {
    let many = |range: std::ops::Range<usize>| range.map(|i| reseed(2, &i.to_string())).collect();
    vec![
        inbox(1, vec![]),
        inbox(1, vec![pin(1, "a"), reseed(1, "b")]),
        inbox(1, vec![reseed(1, "b"), reseed(1, "c")]),
        inbox(2, vec![pin(2, "a")]),
        // Together these overflow the shard.
        inbox(2, many(0..200)),
        inbox(2, many(100..356)),
        inbox(3, vec![]),
        // A new operator restarts the epochs, reusing their numbers.
        inbox_by(2, 1, vec![]),
        inbox_by(2, 1, vec![reseed(1, "d")]),
    ]
}

pub fn outboxes() -> Vec<OutboxState> {
    let rejected = || Status::Rejected {
        reason: "too large".into(),
    };
    vec![
        outbox(1, &[]),
        outbox(1, &[("a", 1, Status::Held)]),
        outbox(1, &[("a", 1, rejected()), ("b", 1, Status::Held)]),
        outbox(1, &[("a", 2, Status::Released), ("c", 1, Status::Held)]),
        outbox(2, &[("b", 1, Status::Held)]),
        outbox(2, &[("a", 3, Status::Held)]),
    ]
}
