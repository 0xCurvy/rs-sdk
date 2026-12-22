# rs-sdk

Native Rust SDK for Curvy, driven through Blokli.

It covers four operations end to end:

1. **deposit** through a deterministic shield portal;
2. **commit** up to 256 pending notes per proof into the global depth-30 tree;
3. **aggregate** up to two input notes into nine regular outputs plus one fee output;
4. **withdraw** up to ten notes held by unrelated BabyJubJub scalars in a single proof.

[`CurvyClient`](curvy-sdk/src/client.rs) is the direct API. The HOPR
`DepositPool` implementation lives in
[`hopr-impls`](https://github.com/hoprnet/hopr-impls), and
[`hopr-strategy`](https://github.com/hoprnet/hopr-strategy) injects it into its
generic strategy. This SDK stays independent of HOPR's protocol lifecycle and
allocation identifiers.

## Prerequisites

| what | where | why |
|---|---|---|
| Rust 1.97 | `rust-toolchain.toml` | pinned; rustup installs it on first build |
| A C compiler | `cc` on PATH | native cryptography dependencies need it |
| Proving keys | `zk-keys/v2` in this repo | 239 MB, gitignored; fetched and digest-checked automatically by any recipe that needs them |
| A Curvy-enabled Blokli + Anvil stack | `BLOKLI_URL` | the only backend this SDK talks to |

The cryptography comes from the `curvy-core`, `curvy-prover` and `curvy-witness`
crates, pinned to `=0.1.4`.

## Calldata-bound proofs

Every circuit is bound to calldata. The circuit takes the values the aggregator is
sent, its words, as private inputs and commits to them, and its only public signals
are `[commitment, y, x]` (`curvy_core::calldata`). The aggregator is sent the words and
the commitment with the proof, and derives `x` and `y` from them itself.

- `commitPendingNotes(batchSize, circuit, noteIds, newNotesRoot, commitment, proof)`:
  one batch-256 circuit serves every commit. Only the real note ids are posted; the
  circuit pads its batch with zeros, which the contract hashes itself.
  `CurvyClient::commit` takes up to `MAX_COMMIT_NOTES` (256).
- `submitAggregationRequest(maxInputs, maxOutputs, circuit, words, commitment, proof)`
  and `submitWithdrawalRequest(maxInputs, circuit, words, commitment, proof)`.

`PixAggregationRequest` and `PixWithdrawalRequest` carry the words in `public_signals`,
the relayer payload's field for them, and the commitment in `commitment`.

## Circuit versions

Circuits are grouped into families, `Core` and `Pix`, and a family's circuits are released
together under a version number. Every submission names the family version its proof was
made for, `circuit` above, and the aggregator checks the proof with that version's
verifier. It refuses a version it has not released (`CircuitVersionNotReleased`) or whose
expiry has passed (`CircuitVersionExpired`).

- The PIX aggregation and withdrawal name `Pix` version 1, and so does the relayer
  payload, as `circuitFamily: "pix"` and `circuitVersion: 1`. `PixAggregationRequest`
  and `PixWithdrawalRequest` carry it as `circuit`, and the request key covers it.
- The single aggregation and withdrawal name `Core` version 1, which Gnosis does not
  release.
- `CurvyClient::commit` takes the family the aggregator released the pending-notes
  circuit under: `Pix` on Gnosis, `Core` on the other chains.

`latestCircuitVersion(family)` returns the newest version an aggregator has released, and
reverts on an aggregator without circuit versions. The call is in
`curvy_abi::bindings::aggregator`.

## Getting a run out of it

```bash
export BLOKLI_URL=http://127.0.0.1:8080
export CURVY_ADDRESSES=/absolute/path/to/curvy_deployed_addresses.json

just e2e
```

Proving keys are fetched on demand into `zk-keys/v2` inside the repo, and `just` points
`CURVY_ZK_KEYS_DIR` there, so there is no path to configure. Driving cargo directly still
works, and then `CURVY_ZK_KEYS_DIR` is yours to set.

The stack must deploy the versioned aggregator and release `Pix` version 1 with verifier
profiles `(2,9)`, `(10)` and pending batch `256`, generated from the keys this release
pins; an aggregator without that release refuses every submission. Nine phases exercise
deposit, two aggregation fan-outs, a ten-owner withdrawal, commitment, and indexed
nullifier verification. Each prints as it completes, and the summary lists every
transaction with its label, backend and hash.

See [TESTING.md](TESTING.md) for stack requirements and validation commands.

`curvy-e2e --preflight` checks the artifacts, the proving keys, the address manifest
and Blokli, submits nothing, and exits. Run it first on a machine you have not proved
on before.

Set `CURVY_E2E_SALT=<u64>` to reproduce a specific run against a fresh chain.
Without it each run generates a unique note salt.

## Workspace

| crate | responsibility |
|---|---|
| `curvy-sdk` | deposit, pending-note commit, aggregation, withdrawal, note sync |
| `curvy-witnesscalc` | circuit input assembly, artifact selection, witness calculation, Groth16 proving |
| `curvy-chain-blokli` | Blokli GraphQL index and `sendTransactionSync` submission |
| `curvy-chain-rpc` | direct on-chain reads and plain-transfer fallback; not on the acceptance path |
| `curvy-chain-api`, `curvy-types` | backend-neutral seams and data types |
| `curvy-abi` | v2 ABI bindings, raw-transaction signing, Groth16 calldata conversion |
| `curvy-e2e` | the runnable acceptance flow |

Cryptographic primitives and proving are provided by the `curvy-*` crates. This
workspace assembles circuit inputs and coordinates chain operations.

## Scanning an already-indexed note

Code that already has a pending note does not need to construct a `CurvyClient`
or provide chain and transaction adapters. Normalize the indexer result to a
`PendingNote`, then use the pure scanner:

```rust
use curvy_sdk::{Account, PendingNote, scan_pending_note};

if let Some(discovered) = scan_pending_note(&account, &pending_note)? {
    persist_until_commit(discovered.into_owned_note())?;
}
```

Contract `PendingNotes` events contain parallel arrays and may hold multiple
notes. `PendingNotesEvent::notes()` validates and normalizes those arrays;
`scan_pending_event` scans the complete event and returns every owned note. A
successful discovery contains the complete `OwnedNote` required for durable
pending-to-committed correlation and later spending. The existing
`CurvyClient::scan` remains available when the SDK itself should query all indexed
events.

## Output shape

`VerifyPixAggregation(2, 9, 30, 6)` emits `maxOutputs + 1` notes: nine regular
outputs plus the protocol fee note in its own constrained slot:

| slot | note | constrained by the circuit? |
|---|---|---|
| 1-7 | allocations to note owners | no |
| 8 | change back to the spender | no |
| 9 | relayer gas reimbursement | no |
| 10 | protocol fee note | yes; owner is `feeNotePublicKey`, amount is `gasFee + protocolFeeQ` |

Only the fee note is constrained. A relayer must verify that an output is addressed
to it and covers its live gas quote before submitting the transaction.

The protocol fee applies to every output the spender does not own, including the
relayer note.

## Blokli is the only backend

There is no `RPC_URL`. Every seam is served by `BlokliChain`, and the integration
test asserts no transaction reports another backend.

| seam | blokli query |
|---|---|
| `TxSubmitter` | `sendTransactionSync` |
| `NoteIndexSource` | `curvySyncCheckpoint` + `curvyShardRoots` + `curvySyncNotes`, `curvyPendingNotes`, `curvyCommittedNullifiers` |
| `RootAnchor` | `curvyAggregatorState`, `curvyValidNotesRoot`, `curvyNoteStatus` |
| `FeeConfigSource` | `curvyVaultFees`, `curvyAggregatorFees`, `curvyVaultTokenCount` + `curvyVaultToken` |
| `BalanceReader` | `nativeBalance`, `transactionCount`, `chainInfo` |
| `PortalDirectory` | `curvyEntryPortalAddress`, `curvyPortalRegistered` |

Blokli's `curvy*` resolvers perform direct contract reads. `sync()` reconciles the
locally rebuilt tree against the on-chain root before spending notes.

| constructor | HTTP client |
|---|---|
| `BlokliChain::new(url)` | built in, 30 s request timeout |
| `BlokliChain::with_client(url, client)` | the given `reqwest::Client`, used as is (DNS overrides, proxies, timeouts, TLS) |

Build the client with `curvy_chain_blokli::reqwest` so its type matches the crate's.

`curvy-chain-blokli` targets the `curvy-events-finalized` schema: union-wrapped
`curvy*` queries, `Hex32` note ids converted to decimal at the adapter, and
exclusive `after`-cursor pagination followed to exhaustion. Blokli caps `first` at
1000, so a single unpaged read silently truncates a busy chain and yields a wrong
root.

### The notes tree

`CurvyClient` keeps one copy of the committed notes tree, brought up to date by
`sync()` and before every proof. Completed shards (16,384 notes each) are kept as
their roots, the current shard as its notes, and every tracked note as its own
inclusion path. Every read is pinned to one `curvySyncCheckpoint`, and the adapter
asserts every leaf lands where it claims.

| read | when |
|---|---|
| `curvySyncCheckpoint` | every sync |
| `curvySyncNotes` from the last synced leaf | notes committed since the previous sync |
| `curvyShardRoots`, then `curvySyncNotes` for the current shard | the first sync, and whenever the local tree does not match the checkpoint root |
| `curvySyncNotes` for one completed shard | a tracked note in that shard that has no path yet; the shard must hash to its root |

A sync succeeds only when the tree matches both the checkpoint root and the
aggregator's on-chain root and note count.

| call | effect |
|---|---|
| `track_notes(&[TrackedNote])` | keep paths for these notes from the next sync on; a `leaf_index` limits recovery to that note's shard |
| `untrack_notes(&[Fr])` | stop keeping paths for these notes, stored ones included |
| `committed_leaf_indices(&[Fr])` | sync, then that sync's `SyncStatus` and each note's leaf index in its tree, `None` if not committed; the notes stay tracked |
| `checkpoint_leaf_indices(&[Fr])` | the same at the backend's latest checkpoint, also while the chain is ahead of it; not for proofs |
| `with_tree_store(Arc<dyn NotesTreeStore>)` | load the tree on the first sync and save it after every sync that changed it; a failed load fails the sync and is tried again by the next one |

The client tracks the notes it prepares (`prepare_deposit`, `prepare_direct_shield`)
or finds with `landed_shield_notes`, the unspent ones it finds with `scan()`, and the
change notes of its aggregations. It untracks the inputs of a confirmed `withdraw`,
`withdraw_with_scalar`, `aggregate`, `aggregate_to_known_owner`,
`aggregate_pix_allocations` or `withdraw_pix_multi_owner`. Inputs of
`build_pix_aggregation` and `build_pix_withdrawal` stay tracked until `untrack_notes`.

A spend of a note with no path tracks it first, and looks up only the notes it spends:
another tracked note that cannot be found fails `sync()`, not the spend. If no leaf
index is known and the aggregator reports the note as included, completed shards are read
newest first until the note is found. A note that is not included reads no shard, and its
status is read again each time it is asked for.

A store holds one client's tree, keyed by chain id and aggregator address; another
deployment's bytes are ignored, as are bytes whose paths do not verify. A stored tree takes
about 32 bytes per completed shard, 32 per note of the current shard (at most 512 KiB) and
500 per tracked note.

Backends whose `sync_checkpoint` returns `Unsupported` serve the whole tree through
`notes_tree_snapshot`, or through the `CommittedNotes` event log when that returns
`None`. The client then keeps every leaf, folds only new ones, and never saves to the
store.

`commit` appends its batch to the synced tree's frontier; the client's own tree moves
only when a sync reads the committed batch. It fails before proving if the synced tree is
known to hold a note or the aggregator reports one as committed.

## Running proofs

`CurvyClient` runs each Groth16 proof on a Rayon pool of its own, which it builds on its
first proof, so a proof never shares the process's global Rayon pool with the host. It also
keeps each circuit's witness graph and proving key loaded after that circuit's first proof.
Each client has its own pool and its own loaded circuits; clients in one process share a pool
only when each is given it with `thread_pool`. `with_proving` changes either:

```rust
use curvy_sdk::{CurvyClient, ProvingConfig};

let client = CurvyClient::new(/* adapters, addresses, chain id */)
    .with_proving(ProvingConfig::new().threads(2));
```

| `ProvingConfig` | default | behaviour |
|---|---|---|
| `threads(n)` | half the available CPUs, at least 1 | proofs run on a pool of `n` threads named `curvy-prover-<i>` |
| `thread_pool(pool)` | | proofs run on `pool`, an `Arc<rayon::ThreadPool>` the host built, for example with a `start_handler` that lowers the threads' priority; `curvy_sdk::rayon` is the Rayon the SDK uses |
| `global_pool()` | | proofs share the process's global Rayon pool |
| `keep_loaded(keep)` | `true` | `false` reads, authenticates and parses the graph and proving key for every proof |

A kept circuit holds about 1.4 times the size of its zkey file in memory:

| circuit | kept |
|---|--:|
| PIX withdrawal `(10,30)` | 131 MiB |
| pending `(256,30)` | 86 MiB |
| PIX aggregation `(2,9,30,6)` | 52 MiB |
| single aggregation `(2,3,30,6)` | 27 MiB |
| single withdrawal `(2,30)` | 21 MiB |

Callers that prove through `curvy-witnesscalc` directly get the same cache from
`ArtifactCache`: `Circuit::prove_bound_cached` and `pending::prove_cached` take one, while
`Circuit::prove_bound` and `pending::prove` load both artifacts for every proof. A proof
runs on whichever Rayon pool is current where it is called.

## Artifacts

Every circuit needs a witness graph and a proving key at runtime. Both are resolved the
same way: a circuit-specific variable (`CURVY_<CIRCUIT>_GRAPH`, `CURVY_<CIRCUIT>_ZKEY`)
wins, otherwise the file is looked up flat under `CURVY_ZK_KEYS_DIR`. Both are
authenticated against SHA-256 digests pinned in `curvy-witnesscalc` before decompression,
decoding, or the unchecked point parser sees them. Wrong or stale files fail closed.

A proving key can also be a compact zkey (`<name>-final.czkey`, from rs-core's
`compact-zkey` feature): the same key with each curve point stored as its x coordinate,
about a quarter of the size. It is used when the directory has no `.zkey` of that name, or
when `CURVY_<CIRCUIT>_ZKEY` points at one; the loader tells the two formats apart by their
first bytes. A compact zkey is checked against its own pin in `curvy-witnesscalc` before it
is decoded, and must name the pinned zkey as the one it decodes to.

| key | zkey bytes | compact bytes |
|---|--:|--:|
| PIX withdrawal `(10,30)` | 97,342,891 | 27,089,687 |
| pending `(256,30)` | 65,402,755 | 15,752,401 |
| PIX aggregation `(2,9,30,6)` | 39,980,468 | 9,621,660 |
| single aggregation `(2,3,30,6)` | 20,467,024 | 5,460,364 |
| single withdrawal `(2,30)` | 15,402,640 | 4,398,298 |

Loading a compact zkey costs a square root per curve point: 990 ms single-threaded and
144 ms on 14 threads for the PIX aggregation key, against 30 ms for its zkey. A host that
loads keys often can expand each compact zkey once and keep the zkey, which matches the zkey
pin:

```bash
cargo run --release -p curvy-witnesscalc --example inflate_zkey -- \
  <name>-final.czkey <compact-sha256> <name>-final.zkey
```

It refuses a file that does not match `<compact-sha256>` or does not decode to the zkey its
header names. Proofs are the same from either key.

The artifacts are **not** part of the published crates. They ship with this repository's
GitHub releases; a consumer downloads the release's graphs and keys into one directory
and points `CURVY_ZK_KEYS_DIR` at it. `scripts/fetch-keys.sh` does exactly that for this
checkout, and copies the graphs from `artifacts/signet` alongside.

Nix consumers get the same directory from this repository's flake, pinned to a tag:

```bash
nix build github:0xCurvy/rs-sdk/v0.2.4#curvy-zk-artifacts
CURVY_ZK_KEYS_DIR=$PWD/result
```

The package fetches the compact zkeys from the release matching the checkout's own version,
by `compact_sha256`, and expands each with the `inflate_zkey` example into its zkey; the
build fails unless the result matches `zkey_sha256`. It takes the graphs from
`artifacts/signet`. As a flake input (`curvy-zk-artifacts.url =
"github:0xCurvy/rs-sdk/<tag>"`) a new release is a tag change plus `nix flake update
curvy-zk-artifacts`.

A build that knows where the artifacts will live can compile the location in instead:
`curvy-witnesscalc` reads `CURVY_ZK_KEYS_DIR_DEFAULT` at build time and falls back to it
whenever `CURVY_ZK_KEYS_DIR` is unset at run time. Set it to the package's store path in
a Nix build and the binary needs no variable at all; the store path in the binary also
makes the artifacts part of its closure.

The graphs for pending `(256,30)`, PIX aggregation `(2,9,30,6)`, PIX withdrawal `(10,30)`,
single aggregation `(2,3,30,6)` and single withdrawal `(2,30)` are checked in under
`artifacts/signet`: `SIGNET01` version-1
bodies inside zstd frames, 8.1 MB in total, readable by a stock `curvy-witness` with no
feature flags. The `bundled-graphs` feature of `curvy-witnesscalc` falls back to that
directory and exists for this repository's own tests and acceptance flow only.

The SDK builds `curvy-witness` with `signet-v2`, so it also reads version-2 bodies, which
rs-core's `signet transcode` writes. A version-2 graph has its own SHA-256 and needs its
own pin in `curvy-witnesscalc`.

See [artifacts/README.md](artifacts/README.md) for digests and provenance.

## Local checks

```bash
cargo fmt --check
cargo clippy --workspace --all-targets
cargo test --workspace
```

The default suite evaluates every bundled graph, checks that its `[commitment, y, x]`
binds the words the SDK derives from the same input, and checks every graph pin. To
prove and self-verify every profile against the ceremony keys:

```bash
just test-proving
```

Builds need a C compiler for `secp256k1-sys`.

For the acceptance flow on a separate Linux box, see [TESTING.md](TESTING.md).
Check a machine before proving anything on it:

```bash
./scripts/preflight.sh
```
