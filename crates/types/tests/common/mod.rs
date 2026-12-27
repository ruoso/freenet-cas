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

pub fn descriptor() -> DescriptorV1 {
    DescriptorV1 {
        inbox_code: Bytes32::new([4; 32]),
        reseeds_code: Bytes32::new([5; 32]),
        reseeds_bits: 1,
        outbox_code: Bytes32::new([6; 32]),
        outbox_bits: 2,
        algos: vec![algo::BLAKE3],
        blob_codes: vec![BLOB_CODE],
        claims: vec![Claim {
            id: "disk".into(),
            summary: "one disk".into(),
        }],
        terms: Some("https://example.net/terms".into()),
        ..DescriptorV1::new(operator(1))
    }
}

pub const BLOB_CODE: Bytes32 = Bytes32::new([7; 32]);

pub fn inbox_params() -> InboxParams {
    InboxParams {
        provider_pk: public_key(&provider()),
        account_pk: public_key(&account()),
    }
}

/// An inbox under operator `op`, holding pins for the named roots.
pub fn inbox(op: u64, epoch: u64, names: &[&str]) -> InboxState {
    let batch = inbox_params().batch(&operator_key(op), operator(op), epoch);
    let pin = |name: &&str| Pin::new(&account(), &batch, &root(name), BLOB_CODE);
    let pins = names.iter().map(pin).collect();
    InboxState::new(batch, pins)
}

pub fn reseeds_params() -> ReseedsParams {
    ReseedsParams {
        provider_pk: public_key(&provider()),
        shard: 0,
    }
}

pub fn reseed(name: &str, nonce: u64) -> Reseed {
    Reseed {
        root: root(name).id,
        blob_code: BLOB_CODE,
        nonce,
    }
}

pub fn reseeds(op: u64, epoch: u64, requests: Vec<Reseed>) -> ReseedsState {
    let batch = reseeds_params().batch(&operator_key(op), operator(op), epoch);
    ReseedsState::new(batch, requests)
}

pub fn outbox_params() -> OutboxParams {
    OutboxParams {
        provider_pk: public_key(&provider()),
        account_id: account_id(&public_key(&account())),
        page: 0,
    }
}

pub fn outbox(op: u64, seq: u64, receipts: &[(&str, Status)]) -> OutboxState {
    let receipt = |(name, status): &(&str, Status)| Receipt {
        root: root(name).id,
        shape: Shape::Blob,
        status: *status,
        not_after: 2_000_000_000,
        seq,
        label: "standard".into(),
        note: String::new(),
    };
    let receipts = receipts.iter().map(receipt).collect();
    OutboxState::new(
        &operator_key(op),
        &outbox_params(),
        operator(op),
        seq,
        receipts,
    )
}

pub fn inboxes() -> Vec<InboxState> {
    let names: Vec<_> = (0..356).map(|i| i.to_string()).collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    vec![
        inbox(1, 1, &[]),
        inbox(1, 1, &["a", "b"]),
        inbox(1, 1, &["b", "c"]),
        inbox(1, 2, &["a"]),
        // Together these overflow the inbox.
        inbox(1, 2, &names[..200]),
        inbox(1, 2, &names[100..]),
        inbox(1, 3, &[]),
        // A new operator restarts the epochs, reusing their numbers.
        inbox(2, 1, &[]),
        inbox(2, 1, &["d"]),
    ]
}

pub fn reseed_queues() -> Vec<ReseedsState> {
    let many = |range: std::ops::Range<u64>, nonce| {
        let request = |i: u64| reseed(&i.to_string(), nonce);
        range.map(request).collect::<Vec<_>>()
    };
    vec![
        reseeds(1, 1, vec![]),
        reseeds(1, 1, vec![reseed("a", 0), reseed("b", 0)]),
        // The same target with more or less work.
        reseeds(1, 1, vec![reseed("a", 1), reseed("c", 0)]),
        reseeds(1, 1, vec![reseed("a", 2)]),
        // Together these overflow the shard, and improve on each other.
        reseeds(1, 2, many(0..200, 0)),
        reseeds(1, 2, many(100..356, 1)),
        reseeds(1, 2, many(0..256, 2)),
        reseeds(1, 3, vec![]),
        reseeds(2, 1, vec![reseed("d", 0)]),
    ]
}

pub fn outboxes() -> Vec<OutboxState> {
    use Status::*;
    vec![
        outbox(1, 1, &[]),
        outbox(1, 2, &[("a", Held)]),
        outbox(1, 2, &[("a", Rejected), ("b", Held)]),
        outbox(1, 3, &[("c", Held)]),
        outbox(2, 1, &[("b", Released)]),
        outbox(2, 2, &[]),
    ]
}

/// States of the signed-record contract.
pub fn records() -> Vec<Vec<u8>> {
    let other = DescriptorV1::new(operator(2));
    vec![
        descriptor().sign(&provider(), 1),
        descriptor().sign(&provider(), 2),
        other.sign(&provider(), 2),
        other.sign(&provider(), 3),
    ]
}
