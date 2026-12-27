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
fn descriptor_laws() {
    check_laws(&public_key(&provider()), &descriptors());
}

#[test]
fn inbox_laws() {
    check_laws(&inbox_params(), &inboxes());
}

#[test]
fn outbox_laws() {
    check_laws(&outbox_params(), &outboxes());
}

#[test]
fn new_epoch_discards_the_old_batch() {
    let old = inbox(1, vec![pin(1, "a")]);
    assert!(old.merge(inbox(2, vec![])).entries.is_empty());
}

#[test]
fn new_operator_discards_the_old_batch() {
    // Even one with a higher epoch, or the same number.
    for epoch in [1, u64::MAX] {
        let old = inbox(epoch, vec![reseed(epoch, "a")]);
        let new = inbox_by(2, 1, vec![]);
        assert_eq!(old.merge(new.clone()), new);
    }
}

#[test]
fn signatures_do_not_transfer() {
    // A pin copied to another provider.
    let other = SigningKey::from_bytes(&[9; 32]);
    let params = InboxParams {
        provider_pk: public_key(&other),
        shard: 0,
    };
    let other_operator = Operator::new(&other, 1, public_key(&operator_key(1)));
    let epoch = SignedEpoch::new(&operator_key(1), params, 1);
    let stolen = InboxState::new(other_operator, epoch, vec![pin(1, "a")]);
    assert_eq!(stolen.verify(&params), Err(Error::BadSignature("pin")));

    // A pin replayed after the operator changed.
    let replayed = inbox_by(2, 1, vec![pin(1, "a")]);
    assert_eq!(
        replayed.verify(&inbox_params()),
        Err(Error::BadSignature("pin"))
    );

    // An operator the provider never named.
    let mut forged = inbox(1, vec![]);
    forged.operator = Operator::new(&other, 9, public_key(&operator_key(1)));
    assert_eq!(
        forged.verify(&inbox_params()),
        Err(Error::BadSignature("operator"))
    );

    // An epoch copied to another shard of the same provider.
    let params = InboxParams {
        shard: 1,
        ..inbox_params()
    };
    assert_eq!(
        inbox(5, vec![]).verify(&params),
        Err(Error::BadSignature("epoch"))
    );

    // A receipt from a retired operator key.
    let mut mixed = outbox(2, &[]);
    mixed.receipts = outbox(1, &[("a", 1, Status::Held)]).receipts;
    assert_eq!(
        mixed.verify(&outbox_params()),
        Err(Error::BadSignature("receipt"))
    );
}

#[test]
fn tampering_is_rejected() {
    let pk = public_key(&provider());
    let mut d = descriptor(1, 0);
    d.seq = 9;
    assert_eq!(d.verify(&pk), Err(Error::BadSignature("descriptor")));

    let mut out_of_order = inbox(1, vec![pin(1, "a"), pin(1, "b")]);
    out_of_order.entries.reverse();
    assert!(out_of_order.verify(&inbox_params()).is_err());

    let mut future = inbox(1, vec![]);
    future.entries.push(reseed(2, "a"));
    assert!(future.verify(&inbox_params()).is_err());
}

#[test]
fn only_canonical_encodings_are_accepted() {
    let bytes = to_canonical(&descriptor(1, 0));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        from_canonical::<DescriptorV1>(&trailing),
        Err(Error::NotCanonical)
    );
    // ciborium alone writes fields in declaration order.
    let mut unsorted = Vec::new();
    ciborium::into_writer(&descriptor(1, 0), &mut unsorted).unwrap();
    assert_ne!(unsorted, bytes);
    assert_eq!(
        from_canonical::<DescriptorV1>(&unsorted),
        Err(Error::NotCanonical)
    );
}

/// Byte-for-byte fixtures. A failure means the wire format changed.
#[test]
fn encodings_are_stable() {
    let hash = |bytes: &[u8]| blake3::hash(bytes).to_hex().to_string();
    assert_eq!(
        hex::encode(to_canonical(&ContentId::blake3([0xab; 32]))),
        format!("a264616c676f181e666469676573745820{}", "ab".repeat(32))
    );
    let actual = [
        hash(&to_canonical(&descriptor(1, 0))),
        hash(&to_canonical(&inbox(1, vec![pin(1, "a"), reseed(1, "b")]))),
        hash(&to_canonical(&outbox(1, &[("a", 1, Status::Held)]))),
    ];
    assert_eq!(
        actual,
        [
            "34acb696f0cf2d88b80390277b1f239a067d8e9ceabaf932d252cd419e1da3bf",
            "c3e1af2d7109fa7d21dec0d3ed9863a33e85a1f2e998d5d148922d8d54481848",
            "9f1fcf26e5ccf725a4f8ede4b144aeca4da333b1e79666dcbce348d1e54b47fc"
        ]
    );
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
