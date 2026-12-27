# freenet-cas

Content-addressed storage providers for Freenet: the contracts, and a client that acts as a provider keeping blobs on disk, or as a customer of one. It implements a first pass of revision 3 of the CAS storage RFC. That revision is not posted yet; [freenet-core#6957](https://github.com/freenet/freenet-core/issues/6957) has revision 2.

Freenet drops data nobody is asking for. A provider keeps its own copy of the blobs its customers pin, and puts them back into the network when a reader asks.

**Status:** experimental. The control contracts will change, and each change gives them new addresses. References to a provider stay valid, but provider directories from before revision 3 cannot be upgraded.

## Layout

| Path | What |
| --- | --- |
| `crates/types` | Records, canonical encodings, signatures and merge rules, shared by contracts and client |
| `contracts/{inbox,outbox,reseeds}` | Control contracts: thin wrappers over `crates/types` |
| `crates/signed-record`, `contracts/signed-record` | The generic contract that holds a provider's descriptor; its WASM is frozen |
| `crates/client` | Customer side of the protocol, usable by other applications whatever freenet-stdlib version they are on |
| `crates/freenet-cas` | The command-line tool: provider and customer |
| `crates/freenet-cas/contracts` | The contract WASM the client embeds |
| `scripts` | Contract builds and checks |

## Try it

You need a running Freenet node. `--node <url>` or `FREENET_CAS_NODE` selects one other than the default on port 7509. Anything you `put` is public.

Customer, once:

```sh
freenet-cas new-account account.key          # prints the account's public key
```

Provider:

```sh
freenet-cas provider init ./provider         # prints freenet-cas:<...>, the provider reference
freenet-cas provider set-account ./provider <account public key> --max-bytes 10000000000
freenet-cas provider run ./provider
```

Then, as the customer:

```sh
freenet-cas put big.tar --provider <reference> --account account.key   # prints the root
freenet-cas status <root> --provider <reference> --account account.key
freenet-cas pin <root> --provider <reference> --account account.key    # renew
```

And as anyone:

```sh
freenet-cas get <root> --provider <reference> -o big.tar
```

Back up the provider directory: it holds the keys, the receipts and the only durable copy of the blobs.

A root is re-seeded at most once every two minutes, however many readers ask.

`provider.key` is the provider's identity and cannot be replaced. A running provider does not need it, so move it off the server after `init`. It is needed again, with the provider stopped, for:

```sh
freenet-cas provider sign ./provider --key provider.key            # after an upgrade that changes the contracts
freenet-cas provider sign ./provider --key provider.key --rotate   # to replace the operator key, e.g. if it leaked
```

## Contract builds

A contract's address is derived from the hash of its WASM, so the WASM is checked in and the client embeds exactly those bytes.

- `scripts/build-contracts.sh` builds the other control contracts reproducibly into `target/contracts/`. With `--update` it also replaces the checked-in artifacts.
- `scripts/check-contracts.sh` fails if the artifacts are not what the sources build to. Contract code, `crates/types`, `Cargo.lock` and `rust-toolchain.toml` are all inputs. Even reformatting can trip it, because panic messages embed line numbers.
- `blob-blake3-v1.wasm` is **frozen** and never rebuilt. It is freenet-git's `pack-contract.wasm`, whose hash the RFC names, so existing freenet-git packs are already valid blobs here. A unit test guards its hash.
- `signed-record-v1.wasm` is **frozen** too, because its hash is part of every provider reference. The build script builds its source for comparison but never installs it.

## Tests

```sh
cargo test --workspace
scripts/check-contracts.sh
FDEV=path/to/fdev scripts/verify-merge.sh    # Freenet's merge-law verifier, on the real WASM
FREENET=path/to/freenet scripts/e2e.sh       # store, renew, rotate keys and recover under attack, on throwaway local nodes
```

CI runs the first two. The end-to-end test uses nodes in local mode, so it does not cover routing or propagation between peers.

## Not done yet

- Releasing a pin: the RFC does not define the request yet.
- Deleting blobs whose receipts have expired. Disk use only grows. The provider stops accepting blobs when less than 256 MiB would be left.
- Changing the number of re-seed queue shards or outbox pages of an existing provider. An account can hold 768 roots per page, with 4 pages unless `init --page-bits` says otherwise.
- A limit on the total rate of re-seeding.
- Direct HTTPS fetch, blob kinds other than `blob/blake3`, and provider claims and terms in the descriptor.
- Working on requests in parallel. One slow blob delays the other requests by up to `--timeout`.

## License

LGPL-3.0-only
