//! Write sample contract params and states, for `scripts/verify-merge.sh`.

use std::{fs, path::Path};

use freenet_cas_types::{public_key, to_canonical, ControlState};

#[path = "../tests/common/mod.rs"]
#[allow(dead_code)]
mod common;

fn write<S: ControlState>(dir: &Path, name: &str, params: &[u8], states: &[S]) {
    let dir = dir.join(name);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("params"), params).unwrap();
    for (i, state) in states.iter().enumerate() {
        fs::write(dir.join(format!("{i}.state")), to_canonical(state)).unwrap();
    }
}

fn main() {
    let dir = std::env::args().nth(1).expect("usage: sample-states <dir>");
    let dir = Path::new(&dir);
    let pk = public_key(&common::provider());
    write(dir, "descriptor", &pk[..], &common::descriptors());
    write(
        dir,
        "inbox",
        &common::inbox_params().to_bytes(),
        &common::inboxes(),
    );
    write(
        dir,
        "outbox",
        &common::outbox_params().to_bytes(),
        &common::outboxes(),
    );
}
