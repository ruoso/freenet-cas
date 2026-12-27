use std::fmt::Debug;

use freenet_cas_types::*;

mod common;
use common::*;

/// The laws every contract state must satisfy, over all pairs and triples.
fn check_laws<S: ControlState + PartialEq + Debug>(params: &S::Params, states: &[S]) {
    for a in states {
        a.verify(params).unwrap();
        assert_eq!(from_canonical::<S>(&to_canonical(a)).unwrap(), *a);
        assert_eq!(a.clone().merge(a.clone()), *a);
        assert_eq!(a.delta(&a.summarize()), None);
        for b in states {
            let ab = a.clone().merge(b.clone());
            ab.verify(params).unwrap();
            assert_eq!(ab, b.clone().merge(a.clone()));
            // A delta does the same as the whole state, and is absent exactly
            // when it would do nothing.
            match a.delta(&b.summarize()) {
                Some(delta) => {
                    delta.verify(params).unwrap();
                    assert_ne!(ab, *b);
                    assert_eq!(b.clone().merge(delta), ab);
                }
                None => assert_eq!(ab, *b),
            }
            for c in states {
                assert_eq!(
                    ab.clone().merge(c.clone()),
                    a.clone().merge(b.clone().merge(c.clone()))
                );
            }
        }
    }
}

#[test]
fn signed_record_states_are_descriptors() {
    let pk = public_key(&provider());
    for state in records() {
        DescriptorV1::open(&pk, &state).unwrap();
    }
}

#[test]
fn inbox_laws() {
    check_laws(&inbox_params(), &inboxes());
}

#[test]
fn reseeds_laws() {
    check_laws(&reseeds_params(), &reseed_queues());
}

#[test]
fn outbox_laws() {
    check_laws(&outbox_params(), &outboxes());
}

#[test]
fn a_new_batch_or_operator_discards_requests() {
    let new = inbox(1, 2, &[]);
    assert_eq!(inbox(1, 1, &["a"]).merge(new.clone()), new);
    // Even one with a higher epoch, or the same number.
    for epoch in [1, u64::MAX] {
        let new = inbox(2, 1, &[]);
        assert_eq!(inbox(1, epoch, &["a"]).merge(new.clone()), new);
    }
}

#[test]
fn a_full_queue_keeps_the_most_work_and_one_request_per_target() {
    let flood = |n: u64| reseeds(1, 1, (0..n).map(|i| reseed(&i.to_string(), 0)).collect());
    let full = flood(1000);
    assert_eq!(full.requests.len(), MAX_RESEEDS);
    let work = |r: &Reseed| r.work(&full.batch);
    let to_beat = full.requests.last().map(work).unwrap();

    let worker = Worker::new(&full.batch, &root("reader").id, &BLOB_CODE);
    let nonce = (0..).find(|n| worker.work(*n) < to_beat).unwrap();
    let request = reseed("reader", nonce);
    assert_eq!(work(&request), worker.work(nonce));
    let merged = full.clone().merge(reseeds(1, 1, vec![request.clone()]));
    assert!(merged.requests.contains(&request));

    // Repeating one target does not take up more room.
    let same = reseeds(1, 1, (0..1000).map(|n| reseed("a", n)).collect());
    assert_eq!(same.requests.len(), 1);

    // Work done on one batch is worth nothing in the next.
    let next = reseeds(1, 2, vec![]);
    assert_ne!(request.work(&next.batch), work(&request));
}

#[test]
fn signatures_are_bound_to_where_they_belong() {
    let bad = |what| Err(Error::BadSignature(what));
    let stranger = SigningKey::from_bytes(&[9; 32]);

    // Someone else's pin in a customer's inbox.
    let mut forged = inbox(1, 1, &[]);
    let pin = Pin::new(&stranger, &forged.batch, &root("a"), BLOB_CODE);
    forged.pins.push(pin);
    assert_eq!(forged.verify(&inbox_params()), bad("pin"));

    // A pin replayed in a later batch, or after the operator changed.
    for (op, epoch) in [(1, 2), (2, 1)] {
        let mut replayed = inbox(op, epoch, &[]);
        replayed.pins = inbox(1, 1, &["a"]).pins;
        assert_eq!(replayed.verify(&inbox_params()), bad("pin"));
    }

    // A batch copied to another customer's inbox or another shard.
    let elsewhere = InboxParams {
        account_pk: public_key(&stranger),
        ..inbox_params()
    };
    assert_eq!(inbox(1, 5, &[]).verify(&elsewhere), bad("inbox-batch"));
    let elsewhere = ReseedsParams {
        shard: 1,
        ..reseeds_params()
    };
    let queue = reseeds(1, 5, vec![]);
    assert_eq!(queue.verify(&elsewhere), bad("reseeds-batch"));

    // An operator the provider never named.
    let mut forged = inbox(1, 1, &[]);
    forged.batch.operator = Operator::new(&stranger, 9, public_key(&operator_key(1)));
    assert_eq!(forged.verify(&inbox_params()), bad("operator"));

    // A page copied to another account or page number, or edited.
    let page = outbox(1, 1, &[("a", Status::Held)]);
    let elsewhere = OutboxParams {
        page: 1,
        ..outbox_params()
    };
    assert_eq!(page.verify(&elsewhere), bad("outbox"));
    let mut edited = page.clone();
    edited.receipts[0].not_after += 1;
    assert_eq!(edited.verify(&outbox_params()), bad("outbox"));

    // A descriptor signed by another key.
    let state = descriptor().sign(&stranger, 1);
    let opened = DescriptorV1::open(&public_key(&provider()), &state);
    assert_eq!(opened, Err(Error::BadSignature("descriptor")));
}

#[test]
fn malformed_states_are_rejected() {
    let mut pins = inbox(1, 1, &["a", "b"]);
    pins.pins.reverse();
    assert!(pins.verify(&inbox_params()).is_err());

    let mut requests = reseeds(1, 1, vec![reseed("a", 0), reseed("b", 0)]);
    requests.requests.reverse();
    assert!(requests.verify(&reseeds_params()).is_err());
    requests.requests = vec![reseed("a", 0), reseed("a", 1)];
    requests.requests.sort_by_key(|r| r.work(&requests.batch));
    assert!(requests.verify(&reseeds_params()).is_err());

    let names: Vec<_> = (0..=MAX_RECEIPTS).map(|i| i.to_string()).collect();
    let page = |n: usize| {
        let receipts: Vec<_> = names[..n].iter().map(|n| (&n[..], Status::Held)).collect();
        outbox(1, 1, &receipts).verify(&outbox_params())
    };
    assert!(page(MAX_RECEIPTS).is_ok());
    assert!(page(MAX_RECEIPTS + 1).is_err());
}

#[test]
fn descriptors_open_and_report_unknown_versions() {
    let pk = public_key(&provider());
    let state = descriptor().sign(&provider(), 3);
    assert_eq!(DescriptorV1::open(&pk, &state), Ok((3, descriptor())));

    let future = DescriptorV1 {
        version: 2,
        ..descriptor()
    };
    let error = DescriptorV1::open(&pk, &future.sign(&provider(), 4)).unwrap_err();
    assert!(error.to_string().contains("version"), "{error}");
}

#[test]
fn only_canonical_encodings_are_accepted() {
    let page = outbox(1, 1, &[("a", Status::Held)]);
    let bytes = to_canonical(&page);
    let mut trailing = bytes.clone();
    trailing.push(0);
    let decoded = from_canonical::<OutboxState>(&trailing);
    assert_eq!(decoded, Err(Error::NotCanonical));
    // ciborium alone writes fields in declaration order.
    let mut unsorted = Vec::new();
    ciborium::into_writer(&page, &mut unsorted).unwrap();
    assert_ne!(unsorted, bytes);
    let decoded = from_canonical::<OutboxState>(&unsorted);
    assert_eq!(decoded, Err(Error::NotCanonical));
}

/// Test vectors for other implementations. A failure means the wire format
/// changed; if that is intended, run with `UPDATE_VECTORS=1`.
#[test]
fn test_vectors() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors.txt");
    let inbox = inbox(1, 1, &["a"]);
    let queue = reseeds(1, 1, vec![reseed("a", 5)]);
    let page = outbox(1, 1, &[("a", Status::Held)]);
    let work = queue.requests[0].work(&queue.batch);
    let vectors: [(&str, Vec<u8>); 15] = [
        ("provider private key", provider().to_bytes().to_vec()),
        ("operator private key", operator_key(1).to_bytes().to_vec()),
        ("account private key", account().to_bytes().to_vec()),
        ("content ID of the blob \"a\"", to_canonical(&root("a").id)),
        ("Operator", to_canonical(&operator(1))),
        ("DescriptorV1", to_canonical(&descriptor())),
        ("descriptor state, seq 1", descriptor().sign(&provider(), 1)),
        ("inbox params", inbox_params().to_bytes()),
        ("Pin", to_canonical(&inbox.pins[0])),
        ("InboxState", to_canonical(&inbox)),
        ("re-seed queue params", reseeds_params().to_bytes()),
        ("ReseedsState", to_canonical(&queue)),
        ("work of its request", work.to_vec()),
        ("outbox params", outbox_params().to_bytes()),
        ("OutboxState", to_canonical(&page)),
    ];
    let mut text = String::new();
    for (name, bytes) in vectors {
        text += &format!("{name}\n{}\n\n", hex::encode(bytes));
    }
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::write(path, &text).unwrap();
    }
    assert_eq!(text, std::fs::read_to_string(path).unwrap());
}

#[test]
fn manifest_layout_and_checks() {
    let m = ManifestV1::new(4, 6, vec![[1; 32], [2; 32]]).unwrap();
    // freenet-git's ChunkedPackManifestV1: bincode 1, little endian, with a
    // length before each hash. freenet-git tests the match from its side.
    let expected = format!(
        "01{}{}{}{}{len}{}{len}{}",
        "04000000",
        "0600000000000000",
        "02000000",
        "0200000000000000",
        "01".repeat(32),
        "02".repeat(32),
        len = "2000000000000000"
    );
    let bytes = m.encode();
    assert_eq!(hex::encode(&bytes), expected);
    assert_eq!(ManifestV1::decode(&bytes).unwrap(), m);
    assert_eq!((m.chunk_len(0), m.chunk_len(1)), (4, 2));

    assert!(ManifestV1::decode(&[&bytes[..], &[0]].concat()).is_err());
    assert!(ManifestV1::new(4, 9, vec![[1; 32], [2; 32]]).is_err());
    assert!(ManifestV1::new(0, 0, vec![]).is_err());
}

#[test]
fn shards_use_the_leading_digest_bits() {
    let mut digest = [0; 32];
    digest[..2].copy_from_slice(&[0b1010_0000, 0b0000_0001]);
    let id = ContentId::blake3(digest);
    assert_eq!(id.shard(0), 0);
    assert_eq!(id.shard(3), 0b101);
    assert_eq!(id.shard(16), 0b1010_0000_0000_0001);
}

#[test]
fn text_forms_round_trip() {
    let root = root("a");
    assert_eq!(root.to_string().parse::<Root>().unwrap(), root);
    assert!("blob:sha256:00".parse::<Root>().is_err());

    let provider = ProviderRef {
        provider_pk: public_key(&provider()),
        descriptor_code: Bytes32::new([7; 32]),
    };
    let text = provider.to_string();
    assert_eq!(text.parse::<ProviderRef>().unwrap(), provider);
    assert!(text[1..].parse::<ProviderRef>().is_err());
}
