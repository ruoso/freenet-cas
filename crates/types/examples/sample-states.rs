//! Write sample contract params, states and transitions for
//! `scripts/verify-merge.sh`.

use std::{fs, path::Path};

use freenet_cas_types::{public_key, to_canonical, ControlState};

#[path = "../tests/common/mod.rs"]
#[allow(dead_code)]
mod common;

fn write(dir: &Path, params: &[u8], states: &[Vec<u8>]) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("params"), params).unwrap();
    for (i, bytes) in states.iter().enumerate() {
        fs::write(dir.join(format!("{i}.state")), bytes).unwrap();
    }
}

fn write_control<S: ControlState>(dir: &Path, params: &[u8], states: &[S]) {
    let encoded: Vec<_> = states.iter().map(to_canonical).collect();
    write(dir, params, &encoded);
    // Steps a peer could take: from each state, by merging in the next one.
    for (i, pair) in states.windows(2).enumerate() {
        let result = pair[0].clone().merge(pair[1].clone());
        fs::write(dir.join(format!("{i}.base")), to_canonical(&pair[0])).unwrap();
        fs::write(dir.join(format!("{i}.result")), to_canonical(&result)).unwrap();
    }
}

fn main() {
    let dir = std::env::args().nth(1).expect("usage: sample-states <dir>");
    let dir = Path::new(&dir);
    let params = common::inbox_params().to_bytes();
    write_control(&dir.join("inbox"), &params, &common::inboxes());
    let params = common::reseeds_params().to_bytes();
    write_control(&dir.join("reseeds"), &params, &common::reseed_queues());
    let params = common::outbox_params().to_bytes();
    write_control(&dir.join("outbox"), &params, &common::outboxes());
    let params = public_key(&common::provider());
    let dir = dir.join("signed-record-v1");
    write(&dir, &params[..], &common::records());
}
