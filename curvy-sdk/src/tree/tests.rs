use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use curvy_chain_api::{
    BalanceReader, FeeConfigSource, PortalDirectory, Result as ChainResult, TxSubmitter,
};
use curvy_types::{
    Addr, AggregatorState, CommittedNotesEvent, CommittedNullifiersEvent, Dec, FeeConfig,
    NotesTreeSnapshot, PendingNotesEvent, RawTx, SyncLeaf, TxOutcome,
};

use curvy_core::imt::IndexedMerkleTree;
use curvy_core::witness::build_bound_pending_commitment;
use curvy_witnesscalc::pending::BATCH_SIZE;
use sha3::Digest;

use super::*;
use crate::{CurvyClient, OwnedNote};

const HEIGHT: usize = 4;
const SHARD: u64 = 1 << HEIGHT;

fn id(index: u64) -> Fr {
    Fr::from(1_000 + index)
}

fn ids(range: std::ops::Range<u64>) -> Vec<Fr> {
    range.map(id).collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Serves {
    Checkpoints,
    Snapshots,
    Events,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Read {
    Checkpoint,
    Notes(u64),
    Roots(u64),
    Status,
    Snapshot,
    Events,
}

/// An indexer and aggregator over one in-memory leaf list, logging every read.
struct Feed {
    serves: Serves,
    page: u32,
    leaves: Mutex<Vec<Fr>>,
    pending: Mutex<HashSet<Fr>>,
    generation: Mutex<u64>,
    /// A shard root served in place of the real one.
    root_override: Mutex<Option<(u64, Fr)>>,
    /// A leaf served by the leaf feed in place of the real one.
    leaf_override: Mutex<Option<(u64, Fr)>>,
    log: Mutex<Vec<Read>>,
    /// The next leaf read from this index fails.
    fail_notes: Mutex<Option<u64>>,
    /// The next leaf read from this index never answers.
    hang_notes: Mutex<Option<u64>>,
    /// The leaf count of the checkpoint served, if behind the chain.
    checkpoint_at: Mutex<Option<u64>>,
    /// How many status reads still answer "pending" for a committed note.
    stale_statuses: AtomicUsize,
    events: Mutex<Vec<PendingNotesEvent>>,
    nullifiers: Mutex<Vec<Dec>>,
    fees: Mutex<FeeConfig>,
    /// The transactions submitted; `None` when a test submits nothing.
    sent: Mutex<Option<Vec<RawTx>>>,
}

impl Feed {
    fn new(serves: Serves, leaf_count: u64) -> Arc<Self> {
        Self::paged(serves, leaf_count, 1_000)
    }

    fn paged(serves: Serves, leaf_count: u64, page: u32) -> Arc<Self> {
        Arc::new(Self {
            serves,
            page,
            leaves: Mutex::new(ids(0..leaf_count)),
            pending: Mutex::new(HashSet::new()),
            generation: Mutex::new(0),
            root_override: Mutex::new(None),
            leaf_override: Mutex::new(None),
            log: Mutex::new(Vec::new()),
            fail_notes: Mutex::new(None),
            hang_notes: Mutex::new(None),
            checkpoint_at: Mutex::new(None),
            stale_statuses: AtomicUsize::new(0),
            events: Mutex::new(Vec::new()),
            nullifiers: Mutex::new(Vec::new()),
            fees: Mutex::new(FeeConfig::default()),
            sent: Mutex::new(None),
        })
    }

    /// Whether a one-shot fault is set for a read from `index`; clears it if so.
    fn take_fault(fault: &Mutex<Option<u64>>, index: u64) -> bool {
        let mut fault = fault.lock().unwrap();
        let hit = *fault == Some(index);
        if hit {
            *fault = None;
        }
        hit
    }

    fn commit(&self, note_ids: &[Fr]) {
        let mut pending = self.pending.lock().unwrap();
        for note_id in note_ids {
            pending.remove(note_id);
        }
        self.leaves.lock().unwrap().extend_from_slice(note_ids);
    }

    fn announce(&self, note_id: Fr) {
        self.pending.lock().unwrap().insert(note_id);
    }

    /// Replace one committed leaf, as a reorganization would.
    fn rewrite(&self, index: u64, note_id: Fr) {
        self.leaves.lock().unwrap()[index as usize] = note_id;
        *self.generation.lock().unwrap() += 1;
    }

    fn take_log(&self) -> Vec<Read> {
        std::mem::take(&mut self.log.lock().unwrap())
    }

    fn record(&self, read: Read) {
        self.log.lock().unwrap().push(read);
    }

    fn root(&self) -> Fr {
        Imt::from_leaves(TREE_DEPTH, &self.leaves.lock().unwrap()).root()
    }

    fn served_leaves(&self) -> Vec<Fr> {
        let mut leaves = self.leaves.lock().unwrap().clone();
        if let Some((index, note_id)) = *self.leaf_override.lock().unwrap() {
            leaves[index as usize] = note_id;
        }
        leaves
    }

    fn checkpoint_count(checkpoint: &str) -> u64 {
        checkpoint.split('n').nth(1).unwrap().parse().unwrap()
    }
}

#[async_trait]
impl NoteIndexSource for Feed {
    async fn pending_notes(&self, _: u64, _: u64) -> ChainResult<Vec<PendingNotesEvent>> {
        Ok(self.events.lock().unwrap().clone())
    }

    async fn committed_notes(&self, _: u64, _: u64) -> ChainResult<Vec<CommittedNotesEvent>> {
        self.record(Read::Events);
        Ok(vec![CommittedNotesEvent {
            batch_index: 0,
            note_ids: self.served_leaves().iter().map(fr_to_dec).collect(),
            block_number: 1,
        }])
    }

    async fn committed_nullifiers(
        &self,
        _: u64,
        _: u64,
    ) -> ChainResult<Vec<CommittedNullifiersEvent>> {
        Ok(vec![CommittedNullifiersEvent {
            batch_index: 0,
            nullifiers: self.nullifiers.lock().unwrap().clone(),
            block_number: 1,
        }])
    }

    async fn head_block(&self) -> ChainResult<u64> {
        Ok(1)
    }

    async fn notes_tree_snapshot(&self) -> ChainResult<Option<NotesTreeSnapshot>> {
        if self.serves == Serves::Events {
            return Ok(None);
        }
        self.record(Read::Snapshot);
        let leaves = self.served_leaves();
        Ok(Some(NotesTreeSnapshot {
            checkpoint: "full".into(),
            notes_root: fr_to_dec(&self.root()),
            leaves: leaves.iter().map(fr_to_dec).collect(),
        }))
    }

    async fn sync_checkpoint(&self) -> ChainResult<Option<SyncCheckpoint>> {
        if self.serves != Serves::Checkpoints {
            return Err(ChainError::Unsupported("no checkpoints".into()));
        }
        self.record(Read::Checkpoint);
        let leaves = self.leaves.lock().unwrap().clone();
        let note_count = self
            .checkpoint_at
            .lock()
            .unwrap()
            .unwrap_or(leaves.len() as u64);
        let root = Imt::from_leaves(TREE_DEPTH, &leaves[..note_count as usize]).root();
        Ok(Some(SyncCheckpoint {
            checkpoint: format!("g{}n{note_count}", self.generation.lock().unwrap()),
            notes_root: fr_to_dec(&root),
            note_count,
            tree_depth: TREE_DEPTH as u32,
            shard_height: HEIGHT as u32,
            shard_count: note_count / SHARD,
        }))
    }

    async fn sync_notes(
        &self,
        checkpoint: &str,
        from_index: u64,
        first: u32,
    ) -> ChainResult<Vec<SyncLeaf>> {
        self.record(Read::Notes(from_index));
        if Self::take_fault(&self.fail_notes, from_index) {
            return Err(ChainError::Decode("leaf read failed".into()));
        }
        if Self::take_fault(&self.hang_notes, from_index) {
            std::future::pending::<()>().await;
        }
        let count = Self::checkpoint_count(checkpoint);
        let end = count.min(from_index + u64::from(first.min(self.page)));
        let leaves = self.served_leaves();
        Ok((from_index..end)
            .map(|index| SyncLeaf {
                leaf_index: index,
                note_id: fr_to_dec(&leaves[index as usize]),
            })
            .collect())
    }

    async fn shard_roots(
        &self,
        checkpoint: &str,
        from_index: u64,
        first: u32,
    ) -> ChainResult<Vec<Dec>> {
        self.record(Read::Roots(from_index));
        let shards = Self::checkpoint_count(checkpoint) / SHARD;
        let leaves = self.leaves.lock().unwrap().clone();
        let end = shards.min(from_index + u64::from(first.min(self.page)));
        Ok((from_index..end)
            .map(|shard| {
                let start = (shard * SHARD) as usize;
                let root = match *self.root_override.lock().unwrap() {
                    Some((index, root)) if index == shard => root,
                    _ => Imt::from_leaves(HEIGHT, &leaves[start..start + SHARD as usize]).root(),
                };
                fr_to_dec(&root)
            })
            .collect())
    }
}

#[async_trait]
impl RootAnchor for Feed {
    async fn state(&self) -> ChainResult<AggregatorState> {
        Ok(AggregatorState {
            current_notes_root: fr_to_dec(&self.root()),
            current_note_index: self.leaves.lock().unwrap().len() as u64,
            ..Default::default()
        })
    }

    async fn is_valid_notes_root(&self, _: &Dec) -> ChainResult<bool> {
        Ok(true)
    }

    async fn note_status(&self, note_id: &Dec) -> ChainResult<u8> {
        self.record(Read::Status);
        let note_id = parse_fr_decimal(note_id, "note id").unwrap();
        let stale = self
            .stale_statuses
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            });
        if stale.is_ok() {
            return Ok(1);
        }
        Ok(if self.leaves.lock().unwrap().contains(&note_id) {
            2
        } else if self.pending.lock().unwrap().contains(&note_id) {
            1
        } else {
            0
        })
    }
}

#[async_trait]
impl TxSubmitter for Feed {
    async fn submit(&self, raw: &RawTx) -> ChainResult<TxOutcome> {
        let mut sent = self.sent.lock().unwrap();
        sent.as_mut()
            .expect("this test submits nothing")
            .push(raw.clone());
        Ok(TxOutcome {
            tx_hash: format!("0x{}", hex::encode(sha3::Keccak256::digest(&raw.0))),
            block_number: Some(1),
            status: true,
        })
    }

    fn backend(&self) -> &'static str {
        "feed"
    }
}

#[async_trait]
impl FeeConfigSource for Feed {
    async fn fees(&self) -> ChainResult<FeeConfig> {
        Ok(self.fees.lock().unwrap().clone())
    }
}

#[async_trait]
impl BalanceReader for Feed {
    async fn eth_balance(&self, _: &Addr) -> ChainResult<Dec> {
        Ok("0".into())
    }
    async fn vault_balance(&self, _: &Addr, _: &Dec) -> ChainResult<Dec> {
        Ok("0".into())
    }
    async fn tx_count(&self, _: &Addr) -> ChainResult<u64> {
        Ok(0)
    }
    async fn gas_price(&self) -> ChainResult<u128> {
        Ok(0)
    }
    async fn chain_id(&self) -> ChainResult<u64> {
        Ok(1)
    }
}

#[async_trait]
impl PortalDirectory for Feed {
    async fn entry_portal_address(&self, _: &Dec, _: &Addr) -> ChainResult<Addr> {
        Ok("0x0000000000000000000000000000000000000000".into())
    }
    async fn portal_is_registered(&self, _: &Addr) -> ChainResult<bool> {
        Ok(false)
    }
}

/// Refresh and resolve as a client sync does, asserting the tree matches the feed.
async fn sync(state: &mut NotesTreeState, feed: &Feed) {
    assert!(state.refresh(feed).await.unwrap(), "tree matches the index");
    assert_eq!(state.tree.root(), feed.root(), "tree matches the chain");
    state.resolve(feed, feed, None).await.unwrap();
}

/// The leaf index and siblings a full rebuild of every leaf gives.
fn flat_proof(feed: &Feed, index: u64) -> (u64, Vec<Fr>) {
    let tree = Imt::from_leaves(TREE_DEPTH, &feed.leaves.lock().unwrap());
    (index, tree.create_proof(index as usize).siblings)
}

fn proof_of(state: &NotesTreeState, note_id: Fr) -> Option<(u64, Vec<Fr>)> {
    let mut proofs = state.proofs(&[note_id]);
    proofs
        .pop()
        .flatten()
        .map(|proof| (proof.leaf_index, proof.siblings))
}

fn reads_below(log: &[Read], leaf: u64) -> Vec<Read> {
    log.iter()
        .filter(|read| matches!(read, Read::Notes(from) if *from < leaf))
        .cloned()
        .collect()
}

#[tokio::test]
async fn a_cold_start_reads_only_shard_roots_and_the_live_shard() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;

    assert_eq!(
        feed.take_log(),
        vec![Read::Checkpoint, Read::Roots(0), Read::Notes(5 * SHARD)]
    );
    assert_eq!(state.status().leaf_count, 5 * SHARD + 3);
}

#[tokio::test]
async fn a_warm_sync_reads_only_new_leaves() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;
    feed.take_log();

    feed.commit(&ids(200..220));
    sync(&mut state, &feed).await;
    assert_eq!(
        feed.take_log(),
        vec![Read::Checkpoint, Read::Notes(5 * SHARD + 3)]
    );
}

#[tokio::test]
async fn paths_match_a_full_rebuild_in_completed_and_live_shards() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    state.track(&[TrackedNote::new(id(20)), TrackedNote::new(id(81))]);
    sync(&mut state, &feed).await;

    assert_eq!(proof_of(&state, id(20)), Some(flat_proof(&feed, 20)));
    assert_eq!(proof_of(&state, id(81)), Some(flat_proof(&feed, 81)));
}

#[tokio::test]
async fn an_unhinted_note_is_found_by_reading_completed_shards_newest_first() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;
    feed.take_log();

    state.track(&[TrackedNote::new(id(20))]);
    sync(&mut state, &feed).await;
    assert_eq!(
        feed.take_log(),
        vec![
            Read::Checkpoint,
            Read::Status,
            Read::Notes(4 * SHARD),
            Read::Notes(3 * SHARD),
            Read::Notes(2 * SHARD),
            Read::Notes(SHARD),
        ]
    );
    assert_eq!(proof_of(&state, id(20)), Some(flat_proof(&feed, 20)));
}

#[tokio::test]
async fn a_hinted_note_reads_only_its_own_shard() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;
    feed.take_log();

    state.track(&[TrackedNote {
        note_id: id(20),
        leaf_index: Some(20),
    }]);
    sync(&mut state, &feed).await;
    assert_eq!(feed.take_log(), vec![Read::Checkpoint, Read::Notes(SHARD)]);
    assert_eq!(proof_of(&state, id(20)), Some(flat_proof(&feed, 20)));
}

#[tokio::test]
async fn a_wrong_hint_falls_back_to_the_scan() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;
    feed.take_log();

    state.track(&[TrackedNote {
        note_id: id(20),
        leaf_index: Some(40),
    }]);
    sync(&mut state, &feed).await;
    let log = feed.take_log();
    assert_eq!(
        log[1],
        Read::Notes(2 * SHARD),
        "the hinted shard is read first"
    );
    assert!(
        log.contains(&Read::Notes(SHARD)),
        "the scan reaches the note"
    );
    assert_eq!(proof_of(&state, id(20)), Some(flat_proof(&feed, 20)));
}

#[tokio::test]
async fn a_pending_note_has_no_path_and_reads_no_shard() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;
    feed.take_log();

    feed.announce(id(500));
    state.track(&[TrackedNote::new(id(500))]);
    sync(&mut state, &feed).await;
    assert_eq!(feed.take_log(), vec![Read::Checkpoint, Read::Status]);
    assert_eq!(proof_of(&state, id(500)), None);

    feed.commit(&[id(500)]);
    sync(&mut state, &feed).await;
    assert_eq!(
        proof_of(&state, id(500)),
        Some(flat_proof(&feed, 5 * SHARD + 3))
    );
}

#[tokio::test]
async fn a_tracked_note_keeps_its_path_when_its_shard_completes() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;

    feed.announce(id(500));
    state.track(&[TrackedNote::new(id(500))]);
    sync(&mut state, &feed).await;
    feed.take_log();

    // The note lands at 83 and its shard (80..96) completes in the same delta.
    let mut delta = vec![id(500)];
    delta.extend(ids(600..630));
    feed.commit(&delta);
    sync(&mut state, &feed).await;

    assert!(reads_below(&feed.take_log(), 5 * SHARD + 3).is_empty());
    assert_eq!(state.tree.completed_shard_count(), 7);
    assert_eq!(
        proof_of(&state, id(500)),
        Some(flat_proof(&feed, 5 * SHARD + 3))
    );
}

#[tokio::test]
async fn a_tampered_shard_root_does_not_match_the_checkpoint() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    *feed.root_override.lock().unwrap() = Some((1, Fr::from(7u64)));
    let mut state = NotesTreeState::new();
    assert!(!state.refresh(feed.as_ref()).await.unwrap());
}

#[tokio::test]
async fn a_tampered_leaf_in_a_recovered_shard_is_rejected() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;

    *feed.leaf_override.lock().unwrap() = Some((21, Fr::from(7u64)));
    state.track(&[TrackedNote {
        note_id: id(20),
        leaf_index: Some(20),
    }]);
    assert!(state.refresh(feed.as_ref()).await.unwrap());
    let error = state
        .resolve(feed.as_ref(), feed.as_ref(), None)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("does not match its shard root"),
        "{error}"
    );
}

#[tokio::test]
async fn a_rewritten_live_shard_rebuilds_the_tree() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    state.track(&[TrackedNote::new(id(82)), TrackedNote::new(id(20))]);
    sync(&mut state, &feed).await;

    feed.rewrite(81, id(900));
    feed.take_log();
    sync(&mut state, &feed).await;

    assert_eq!(state.tree.root(), feed.root());
    assert_eq!(proof_of(&state, id(82)), Some(flat_proof(&feed, 82)));
    assert_eq!(proof_of(&state, id(20)), Some(flat_proof(&feed, 20)));
    // The completed-shard path re-verified against the new roots without a shard read.
    assert!(reads_below(&feed.take_log(), 5 * SHARD).is_empty());
}

#[tokio::test]
async fn full_snapshots_and_the_event_log_give_the_same_paths() {
    for serves in [Serves::Snapshots, Serves::Events] {
        let feed = Feed::new(serves, 5 * SHARD + 3);
        let mut state = NotesTreeState::with_full_shard_height(HEIGHT);
        state.track(&[TrackedNote::new(id(20))]);
        sync(&mut state, &feed).await;
        assert_eq!(proof_of(&state, id(20)), Some(flat_proof(&feed, 20)));

        state.track(&[TrackedNote::new(id(70))]);
        feed.commit(&ids(200..230));
        sync(&mut state, &feed).await;
        assert_eq!(proof_of(&state, id(70)), Some(flat_proof(&feed, 70)));
        assert_eq!(proof_of(&state, id(20)), Some(flat_proof(&feed, 20)));
        assert_commitment_matches_a_full_rebuild(&state, &feed);
    }
}

/// A pending batch appended to the synced tree binds the same words as one appended to
/// a full rebuild of every committed leaf, and leaves the synced tree as it was.
fn assert_commitment_matches_a_full_rebuild(state: &NotesTreeState, feed: &Feed) {
    // Long enough to complete the live shard and start the next one.
    let batch = ids(700..720);
    let mut sharded = state.commitment_frontier().unwrap();
    let from_shards = build_bound_pending_commitment(&mut sharded, BATCH_SIZE, &batch).unwrap();
    let leaves = feed.leaves.lock().unwrap().clone();
    let mut full = IndexedMerkleTree::from_leaves(TREE_DEPTH, &leaves).unwrap();
    let from_leaves = build_bound_pending_commitment(&mut full, BATCH_SIZE, &batch).unwrap();

    assert_eq!(from_shards.words(), from_leaves.words());
    assert_eq!(sharded.root(), full.root());
    assert_eq!(state.status().leaf_count, leaves.len() as u64);
    assert_eq!(state.status().notes_root, feed.root());
}

#[tokio::test]
async fn a_pending_batch_at_a_checkpoint_binds_the_same_words_as_a_full_rebuild() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;
    assert_commitment_matches_a_full_rebuild(&state, &feed);

    feed.commit(&ids(200..(200 + 3 * SHARD - 3)));
    sync(&mut state, &feed).await;
    assert_eq!(
        state.tree.live_leaves().len(),
        0,
        "the batch starts a new shard"
    );
    assert_commitment_matches_a_full_rebuild(&state, &feed);
}

#[tokio::test]
async fn store_bytes_restore_the_tree_for_the_same_deployment_only() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    feed.announce(id(500));
    state.track(&[TrackedNote::new(id(20)), TrackedNote::new(id(500))]);
    sync(&mut state, &feed).await;

    let bytes = state.encode(1, "0xAbC").unwrap().unwrap();
    assert!(
        NotesTreeState::decode(&bytes, 2, "0xabc")
            .unwrap()
            .is_none()
    );
    assert!(
        NotesTreeState::decode(&bytes, 1, "0xdef")
            .unwrap()
            .is_none()
    );
    let restored = NotesTreeState::decode(&bytes, 1, "0xabc").unwrap().unwrap();

    assert_eq!(restored.status(), state.status());
    assert_eq!(proof_of(&restored, id(20)), Some(flat_proof(&feed, 20)));
    assert!(restored.watched.contains(&id(500)));
}

#[derive(Default)]
struct MemoryStore {
    bytes: Mutex<Option<Vec<u8>>>,
    saves: AtomicUsize,
    /// How many upcoming loads fail.
    failing_loads: AtomicUsize,
}

#[async_trait]
impl NotesTreeStore for MemoryStore {
    async fn load(&self) -> Result<Option<Vec<u8>>> {
        let fails = self
            .failing_loads
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            });
        ensure!(fails.is_err(), "the store is unavailable");
        Ok(self.bytes.lock().unwrap().clone())
    }

    async fn save(&self, bytes: &[u8]) -> Result<()> {
        *self.bytes.lock().unwrap() = Some(bytes.to_vec());
        self.saves.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn client(feed: &Arc<Feed>) -> CurvyClient {
    CurvyClient::new(
        feed.clone(),
        feed.clone(),
        feed.clone(),
        feed.clone(),
        feed.clone(),
        feed.clone(),
        feed.clone(),
        "0x00000000000000000000000000000000000000a9".into(),
        "0x00000000000000000000000000000000000000fa".into(),
        1,
    )
}

#[tokio::test]
async fn a_restarted_client_restores_its_tree_from_the_store() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let store = Arc::new(MemoryStore::default());
    let first = client(&feed).with_tree_store(store.clone());
    first
        .track_notes(&[TrackedNote {
            note_id: id(20),
            leaf_index: Some(20),
        }])
        .await;
    first.sync().await.unwrap();
    assert_eq!(store.saves.load(Ordering::SeqCst), 1);
    drop(first);
    feed.take_log();

    let second = client(&feed).with_tree_store(store.clone());
    assert_eq!(
        second.committed_leaf_indices(&[id(20)]).await.unwrap().1,
        vec![Some(20)]
    );
    assert_eq!(feed.take_log(), vec![Read::Checkpoint]);
}

#[tokio::test]
async fn concurrent_syncs_fold_each_leaf_once() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let client = client(&feed);
    client.sync().await.unwrap();
    feed.commit(&ids(200..210));
    feed.take_log();

    let (a, b) = tokio::join!(client.sync(), client.sync());
    assert_eq!(a.unwrap(), b.unwrap());
    let folds = feed
        .take_log()
        .into_iter()
        .filter(|read| *read == Read::Notes(5 * SHARD + 3))
        .count();
    assert_eq!(folds, 1);
}

#[tokio::test]
async fn committed_leaf_indices_report_positions_and_absence() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    feed.announce(id(500));
    let client = client(&feed);
    assert_eq!(
        client
            .committed_leaf_indices(&[id(3), id(81), id(500)])
            .await
            .unwrap()
            .1,
        vec![Some(3), Some(81), None]
    );

    feed.commit(&[id(500)]);
    assert_eq!(
        client.committed_leaf_indices(&[id(500)]).await.unwrap().1,
        vec![Some(5 * SHARD + 3)]
    );
}

#[tokio::test]
async fn an_untracked_note_loses_its_path() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    state.track(&[TrackedNote::new(id(81))]);
    sync(&mut state, &feed).await;
    assert!(proof_of(&state, id(81)).is_some());

    state.untrack(&[id(81)]);
    assert!(proof_of(&state, id(81)).is_none());
}

fn hinted(index: u64, leaf_index: u64) -> TrackedNote {
    TrackedNote {
        note_id: id(index),
        leaf_index: Some(leaf_index),
    }
}

#[tokio::test]
async fn a_failed_shard_read_keeps_every_note_tracked() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;

    state.track(&[hinted(20, 20), hinted(40, 40), hinted(60, 60)]);
    *feed.fail_notes.lock().unwrap() = Some(2 * SHARD);
    assert!(state.refresh(feed.as_ref()).await.unwrap());
    assert!(
        state
            .resolve(feed.as_ref(), feed.as_ref(), None)
            .await
            .is_err()
    );

    sync(&mut state, &feed).await;
    for index in [20, 40, 60] {
        assert_eq!(proof_of(&state, id(index)), Some(flat_proof(&feed, index)));
    }
}

#[tokio::test]
async fn a_dropped_sync_keeps_every_note_tracked_and_the_tree_warm() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let client = client(&feed);
    client.sync().await.unwrap();

    client.track_notes(&[hinted(20, 20), hinted(40, 40)]).await;
    *feed.hang_notes.lock().unwrap() = Some(SHARD);
    let dropped = tokio::time::timeout(std::time::Duration::from_millis(50), client.sync()).await;
    assert!(dropped.is_err(), "the shard read hangs");
    feed.take_log();

    client.sync().await.unwrap();
    assert_eq!(
        feed.take_log(),
        vec![Read::Checkpoint, Read::Notes(SHARD), Read::Notes(2 * SHARD)]
    );
    let state = client.notes_tree.lock().await;
    for index in [20, 40] {
        assert_eq!(proof_of(&state, id(index)), Some(flat_proof(&feed, index)));
    }
}

#[tokio::test]
async fn swapped_hints_still_find_both_notes() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;

    state.track(&[hinted(3, 20), hinted(20, 3)]);
    sync(&mut state, &feed).await;
    assert_eq!(proof_of(&state, id(3)), Some(flat_proof(&feed, 3)));
    assert_eq!(proof_of(&state, id(20)), Some(flat_proof(&feed, 20)));
}

#[tokio::test]
async fn a_stale_status_hides_a_committed_note_for_one_request_only() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let store = Arc::new(MemoryStore::default());
    let first = client(&feed).with_tree_store(store.clone());
    feed.stale_statuses.store(2, Ordering::SeqCst);
    assert_eq!(
        first
            .committed_leaf_indices(&[id(20), id(40)])
            .await
            .unwrap()
            .1,
        vec![None, None]
    );
    assert_eq!(
        first.committed_leaf_indices(&[id(20)]).await.unwrap().1,
        vec![Some(20)]
    );

    // The other absence was saved; a restarted client looks it up again too.
    let second = client(&feed).with_tree_store(store);
    assert_eq!(
        second.committed_leaf_indices(&[id(40)]).await.unwrap().1,
        vec![Some(40)]
    );
}

#[tokio::test]
async fn an_interrupted_delta_is_replaced_by_a_rewritten_checkpoint() {
    let feed = Feed::paged(Serves::Checkpoints, 5 * SHARD + 3, 5);
    let mut state = NotesTreeState::new();
    state.track(&[TrackedNote::new(id(82))]);
    sync(&mut state, &feed).await;

    feed.commit(&ids(200..220));
    *feed.fail_notes.lock().unwrap() = Some(5 * SHARD + 8);
    assert!(state.refresh(feed.as_ref()).await.is_err());
    assert_eq!(state.status().leaf_count, 5 * SHARD + 8);

    feed.rewrite(5 * SHARD + 4, id(900));
    sync(&mut state, &feed).await;
    assert_eq!(proof_of(&state, id(82)), Some(flat_proof(&feed, 82)));
}

#[tokio::test]
async fn a_tree_that_refuses_a_delta_is_rebuilt() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    state.track(&[TrackedNote::new(id(20))]);
    sync(&mut state, &feed).await;

    // The next leaf is expected to be a note that another one takes the place of.
    state
        .tree
        .mark_owned(id(999), 5 * SHARD as usize + 3)
        .unwrap();
    feed.commit(&[id(500)]);
    sync(&mut state, &feed).await;
    assert_eq!(proof_of(&state, id(20)), Some(flat_proof(&feed, 20)));
    assert_eq!(proof_of(&state, id(999)), None);
}

#[tokio::test]
async fn stored_bytes_with_a_path_that_does_not_verify_are_refused() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;
    state
        .tree
        .mark_owned(id(500), 5 * SHARD as usize + 3)
        .unwrap();

    let bytes = state.encode(1, "0xabc").unwrap().unwrap();
    let error = NotesTreeState::decode(&bytes, 1, "0xabc").err().unwrap();
    assert!(error.to_string().contains("no valid path"), "{error}");
}

#[tokio::test]
async fn a_failed_load_is_retried_and_does_not_replace_the_stored_tree() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let store = Arc::new(MemoryStore::default());
    let first = client(&feed).with_tree_store(store.clone());
    first.track_notes(&[hinted(20, 20)]).await;
    first.sync().await.unwrap();
    let saved = store.bytes.lock().unwrap().clone();

    let second = client(&feed).with_tree_store(store.clone());
    store.failing_loads.store(1, Ordering::SeqCst);
    assert!(second.sync().await.is_err());
    assert_eq!(*store.bytes.lock().unwrap(), saved);
    feed.take_log();

    second.sync().await.unwrap();
    assert_eq!(feed.take_log(), vec![Read::Checkpoint]);
    let state = second.notes_tree.lock().await;
    assert_eq!(proof_of(&state, id(20)), Some(flat_proof(&feed, 20)));
}

#[tokio::test]
async fn a_note_untracked_before_the_first_sync_is_not_restored() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let store = Arc::new(MemoryStore::default());
    let first = client(&feed).with_tree_store(store.clone());
    first
        .track_notes(&[hinted(20, 20), hinted(40, 40), hinted(60, 60)])
        .await;
    first.sync().await.unwrap();

    let second = client(&feed).with_tree_store(store.clone());
    second.untrack_notes(&[id(20), id(40)]).await;
    second.track_notes(&[hinted(40, 40)]).await;
    second.sync().await.unwrap();

    let third = client(&feed).with_tree_store(store);
    third.sync().await.unwrap();
    for client in [second, third] {
        let state = client.notes_tree.lock().await;
        assert!(!state.tracks(id(20)));
        assert!(state.tracks(id(40)));
        assert!(state.tracks(id(60)));
    }
}

#[tokio::test]
async fn a_page_longer_than_asked_for_is_refused() {
    let feed = Feed::new(Serves::Checkpoints, 5);
    // The feed answers from a checkpoint with more leaves than the range asked for.
    let error = read_page(feed.as_ref(), "g0n5", 0, 3).await;
    assert_eq!(error.unwrap().len(), 3);

    struct Long(Arc<Feed>);
    #[async_trait]
    impl NoteIndexSource for Long {
        async fn pending_notes(&self, a: u64, b: u64) -> ChainResult<Vec<PendingNotesEvent>> {
            self.0.pending_notes(a, b).await
        }
        async fn committed_notes(&self, a: u64, b: u64) -> ChainResult<Vec<CommittedNotesEvent>> {
            self.0.committed_notes(a, b).await
        }
        async fn committed_nullifiers(
            &self,
            a: u64,
            b: u64,
        ) -> ChainResult<Vec<CommittedNullifiersEvent>> {
            self.0.committed_nullifiers(a, b).await
        }
        async fn head_block(&self) -> ChainResult<u64> {
            self.0.head_block().await
        }
        async fn sync_notes(
            &self,
            checkpoint: &str,
            from: u64,
            _: u32,
        ) -> ChainResult<Vec<SyncLeaf>> {
            self.0.sync_notes(checkpoint, from, 1_000).await
        }
    }
    let error = read_page(&Long(feed), "g0n5", 0, 3).await.unwrap_err();
    assert!(error.to_string().contains("at most 3"), "{error}");
}

#[tokio::test]
async fn a_frontier_at_every_shard_position_binds_the_same_words_as_a_full_rebuild() {
    for leaf_count in [0, 1, SHARD - 1, SHARD, SHARD + 1, 2 * SHARD, 7 * SHARD + 5] {
        let feed = Feed::new(Serves::Checkpoints, leaf_count);
        let mut state = NotesTreeState::new();
        sync(&mut state, &feed).await;
        assert_commitment_matches_a_full_rebuild(&state, &feed);
    }
}

/// The feed's `submit` panics, so neither call reaches a transaction.
#[tokio::test]
async fn commit_refuses_an_already_committed_note_before_proving() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    feed.announce(id(500));
    let client = client(&feed);
    for committed in [20, 5 * SHARD + 1] {
        let error = client
            .commit(
                &[id(500), id(committed)],
                curvy_types::CircuitFamily::Pix,
                "0x01",
                crate::Route::Blokli,
            )
            .await
            .unwrap_err();
        let expected = format!("note {} is already committed", fr_to_dec(&id(committed)));
        assert!(error.to_string().contains(&expected), "{error}");
    }
}

#[tokio::test]
async fn a_scan_tracks_only_unspent_notes() {
    let feed = Feed::new(Serves::Checkpoints, 3);
    let account = crate::Account::from_poc_raw_private_key(&"07".repeat(32)).unwrap();
    let notes = [5u64, 6].map(|amount| {
        crate::send::seal_note(&account.identity(), Fr::from(amount), Fr::from(1u64)).unwrap()
    });
    for note in &notes {
        feed.events.lock().unwrap().push(PendingNotesEvent {
            note_ids: vec![fr_to_dec(&note.note_id())],
            ephemeral_keys: [
                vec![fr_to_dec(&note.ephemeral_key.0)],
                vec![fr_to_dec(&note.ephemeral_key.1)],
            ],
            view_tags: vec![u64::from(note.view_tag)],
            tokens: vec![fr_to_dec(&note.token)],
            amounts: vec![fr_to_dec(&note.amount)],
            is_plaintext: vec![true],
            block_number: 1,
            tx_hash: String::new(),
        });
    }
    feed.nullifiers
        .lock()
        .unwrap()
        .push(fr_to_dec(&notes[0].nullifier()));

    let client = client(&feed);
    client
        .track_notes(&[TrackedNote::new(notes[0].note_id())])
        .await;
    let found = client.scan(&account).await.unwrap();
    assert_eq!(found.len(), 2, "a spent note is still returned");
    let state = client.notes_tree.lock().await;
    assert!(!state.tracks(notes[0].note_id()));
    assert!(state.tracks(notes[1].note_id()));
}

/// Aggregation, commitment and multi-owner withdrawal, each proved with the released keys
/// against paths and a frontier from the sharded tree.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires the proving keys via CURVY_ZK_KEYS_DIR"]
async fn proofs_from_the_sharded_tree_verify() {
    use curvy_core::eddsa::ScalarSigningKey;

    let token = Fr::from(1u64);
    let account = |byte: &str| crate::Account::from_poc_raw_private_key(&byte.repeat(32)).unwrap();
    let (entry, collector, relayer) = (account("07"), account("08"), account("09"));
    let keys: Vec<ScalarSigningKey> = (7..17)
        .map(|key: u64| ScalarSigningKey::from_decimal(&key.to_string()).unwrap())
        .collect();

    let feed = Feed::new(Serves::Checkpoints, 2 * SHARD + 1);
    *feed.sent.lock().unwrap() = Some(Vec::new());
    let mut fees = FeeConfig {
        protocol_fee_per_thousand: "1".into(),
        fee_note_public_key: [
            fr_to_dec(&collector.bjj_pub.0),
            fr_to_dec(&collector.bjj_pub.1),
        ],
        ..Default::default()
    };
    fees.commitment_fee_root = crate::client::real_gas_fee_proof(&fees, "1").unwrap().1;
    *feed.fees.lock().unwrap() = fees;
    let client = client(&feed);

    let mut allocated = Vec::new();
    // One proof for three of the owners, one for the other seven.
    for (round, owners) in [&keys[..3], &keys[3..]].into_iter().enumerate() {
        let amount = Fr::from(1_000_000u64);
        let funding = crate::send::seal_note(&entry.identity(), amount, token).unwrap();
        feed.commit(&[funding.note_id()]);
        let filler = 200 + 100 * round as u64;
        feed.commit(&ids(filler..filler + 30));
        let allocations: Vec<_> = owners
            .iter()
            .map(|key| {
                let (_, _, big_k, big_v) = curvy_core::stealth::new_meta().unwrap();
                let viewer = crate::ViewerIdentity::new(big_k, big_v).unwrap();
                let owner = key.verifying_key().as_tuple();
                (crate::ScanRecipient::new(viewer, owner), 10_000u128)
            })
            .collect();
        let request = client
            .build_pix_aggregation(
                &entry,
                &[funding],
                &allocations,
                Some((&relayer.identity(), 500)),
                Some(&collector.identity()),
            )
            .await
            .unwrap();

        // The words carry the output ids as emitted: nine ordered by id, then the fee note.
        let emitted: Vec<Fr> = request
            .emitted_notes
            .iter()
            .map(OwnedNote::note_id)
            .collect();
        assert_eq!(emitted.len(), 10);
        assert!(emitted[..9].is_sorted());
        let id_words: Vec<String> = emitted.iter().map(fr_to_dec).collect();
        assert!(
            request
                .public_signals
                .windows(id_words.len())
                .any(|words| words == id_words)
        );
        assert!(
            request
                .emitted_notes
                .iter()
                .all(crate::send::publishes_stealth_record)
        );

        for note_id in &emitted {
            feed.announce(*note_id);
        }
        client
            .commit(
                &emitted,
                curvy_types::CircuitFamily::Pix,
                &format!("0x{}", "11".repeat(32)),
                crate::Route::Blokli,
            )
            .await
            .unwrap();
        feed.commit(&emitted);
        let sent = feed.sent.lock().unwrap().as_mut().unwrap().pop().unwrap();
        assert!(
            sent.to_hex()
                .contains(&hex::encode(fr_to_be_32(&feed.root()))),
            "the commitment posts the root the feed reaches"
        );
        allocated.extend(request.allocations);
    }

    let spends: Vec<_> = keys.iter().zip(&allocated).collect();
    assert_eq!(spends.len(), 10);
    let withdrawal = client
        .build_pix_withdrawal(&spends, "0x000000000000000000000000000000000000bEEF")
        .await
        .unwrap();
    assert_eq!(withdrawal.max_inputs, 10);
}

#[tokio::test]
async fn a_note_tracked_before_a_restore_is_saved_without_new_leaves() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    feed.announce(id(500));
    let store = Arc::new(MemoryStore::default());
    let first = client(&feed).with_tree_store(store.clone());
    first.sync().await.unwrap();

    let second = client(&feed).with_tree_store(store.clone());
    second.track_notes(&[TrackedNote::new(id(500))]).await;
    second.sync().await.unwrap();

    let third = client(&feed).with_tree_store(store);
    third.sync().await.unwrap();
    assert!(third.notes_tree.lock().await.tracks(id(500)));
}

#[tokio::test]
async fn a_store_attached_after_a_sync_is_read_before_it_is_written() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let store = Arc::new(MemoryStore::default());
    let first = client(&feed).with_tree_store(store.clone());
    first.track_notes(&[hinted(20, 20)]).await;
    first.sync().await.unwrap();

    let second = client(&feed);
    second.track_notes(&[hinted(40, 40)]).await;
    second.sync().await.unwrap();
    let second = second.with_tree_store(store.clone());
    second.sync().await.unwrap();

    let third = client(&feed).with_tree_store(store);
    third.sync().await.unwrap();
    for client in [second, third] {
        let state = client.notes_tree.lock().await;
        for index in [20, 40] {
            assert_eq!(proof_of(&state, id(index)), Some(flat_proof(&feed, index)));
        }
    }
}

#[tokio::test]
async fn a_full_snapshot_reports_its_checkpoint_and_the_event_log_none() {
    for (serves, checkpoint) in [
        (Serves::Snapshots, Some("full".to_string())),
        (Serves::Events, None),
    ] {
        let feed = Feed::new(serves, 5 * SHARD + 3);
        let client = client(&feed);
        let (status, indices) = client.committed_leaf_indices(&[id(20)]).await.unwrap();
        assert_eq!(status.checkpoint, checkpoint);
        assert_eq!(indices, vec![Some(20)]);
    }
}

#[tokio::test]
async fn commit_finds_a_committed_note_in_a_full_snapshot_whatever_its_status_reads() {
    let feed = Feed::new(Serves::Snapshots, 5 * SHARD + 3);
    feed.stale_statuses.store(usize::MAX, Ordering::SeqCst);
    let error = client(&feed)
        .commit(
            &[id(20)],
            curvy_types::CircuitFamily::Pix,
            "0x01",
            crate::Route::Blokli,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("already committed"), "{error}");
}

#[tokio::test]
async fn an_interrupted_search_goes_on_where_it_stopped() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let mut state = NotesTreeState::new();
    sync(&mut state, &feed).await;

    state.track(&[TrackedNote::new(id(3))]);
    *feed.fail_notes.lock().unwrap() = Some(2 * SHARD);
    let failed = state.resolve(feed.as_ref(), feed.as_ref(), None).await;
    assert!(failed.is_err());
    feed.take_log();

    sync(&mut state, &feed).await;
    assert_eq!(
        feed.take_log(),
        vec![
            Read::Checkpoint,
            Read::Status,
            Read::Notes(2 * SHARD),
            Read::Notes(SHARD),
            Read::Notes(0),
        ]
    );
    assert_eq!(proof_of(&state, id(3)), Some(flat_proof(&feed, 3)));
}

#[tokio::test]
async fn a_note_that_cannot_be_recovered_does_not_block_another() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    let client = client(&feed);
    client.sync().await.unwrap();

    // Shard 1 no longer hashes to its root, so the note in it has no path.
    *feed.leaf_override.lock().unwrap() = Some((21, Fr::from(7u64)));
    client.track_notes(&[hinted(20, 20)]).await;
    assert!(client.committed_leaf_indices(&[id(20)]).await.is_err());

    for index in [81, 40] {
        let (_, indices) = client.committed_leaf_indices(&[id(index)]).await.unwrap();
        assert_eq!(indices, vec![Some(index)]);
    }
    assert!(client.sync().await.is_err());
    *feed.leaf_override.lock().unwrap() = None;
    client.sync().await.unwrap();
    let state = client.notes_tree.lock().await;
    assert_eq!(proof_of(&state, id(20)), Some(flat_proof(&feed, 20)));
}

#[tokio::test]
async fn checkpoint_indices_answer_while_the_chain_is_ahead() {
    let feed = Feed::new(Serves::Checkpoints, 5 * SHARD + 3);
    *feed.checkpoint_at.lock().unwrap() = Some(5 * SHARD + 3);
    feed.commit(&[id(500)]);
    let client = client(&feed);

    let ids = [id(20), id(82), id(500)];
    let (status, indices) = client.checkpoint_leaf_indices(&ids).await.unwrap();
    assert_eq!(status.leaf_count, 5 * SHARD + 3);
    assert!(status.checkpoint.is_some());
    assert_eq!(indices, vec![Some(20), Some(82), None]);
    feed.take_log();

    // The shards read for the note the checkpoint lacks are not read again.
    client.checkpoint_leaf_indices(&ids).await.unwrap();
    assert_eq!(feed.take_log(), vec![Read::Checkpoint, Read::Status]);

    *feed.checkpoint_at.lock().unwrap() = None;
    let (_, indices) = client.checkpoint_leaf_indices(&ids).await.unwrap();
    assert_eq!(indices, vec![Some(20), Some(82), Some(5 * SHARD + 3)]);
}
