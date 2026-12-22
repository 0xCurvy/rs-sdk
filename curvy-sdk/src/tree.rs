//! The client's copy of the committed notes tree.
//!
//! Completed shards are held as roots only, the live shard as its leaves, and every
//! tracked note as its own inclusion path. A sync reads only the leaves committed since
//! the previous sync; a cold start reads the completed shard roots and the live shard.
//!
//! Backends without checkpoint-pinned reads serve every leaf on each sync. The tree then
//! keeps every leaf too, and folds only the ones it has not seen.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use curvy_chain_api::{ChainError, NoteIndexSource, RootAnchor};
use curvy_core::field::{Fr, fr_from_be_32_checked, fr_to_be_32, fr_to_dec};
use curvy_core::imt::{
    Imt, NOTES_SHARD_HEIGHT, NotesFrontier, ShardedNotesTree, verify_proof_at_depth,
};
use curvy_core::witness::Proof;
use curvy_types::SyncCheckpoint;

use crate::account::parse_fr_decimal;

/// Depth of the notes tree every proof is built against.
pub(crate) const TREE_DEPTH: usize = 30;

/// Leaves or shard roots requested per page.
const PAGE_SIZE: u32 = 1000;

/// `aggregator.noteStatus` ordinal of a note in the committed tree.
pub(crate) const NOTE_INCLUDED: u8 = 2;

const STORE_MAGIC: [u8; 4] = *b"CYNT";
const STORE_VERSION: u8 = 1;

/// A note whose inclusion path the client keeps across syncs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackedNote {
    pub note_id: Fr,
    /// The note's leaf index, if the caller knows it. With an index, a note in a completed
    /// shard costs one shard read; without one, completed shards are read newest first
    /// until the note is found. An index that does not hold the note is ignored.
    pub leaf_index: Option<u64>,
}

impl TrackedNote {
    /// A note tracked without a known leaf index.
    pub fn new(note_id: Fr) -> Self {
        Self {
            note_id,
            leaf_index: None,
        }
    }
}

/// The notes tree after a successful [`CurvyClient::sync`](crate::CurvyClient::sync).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncStatus {
    pub leaf_count: u64,
    pub notes_root: Fr,
    /// The backend checkpoint the tree was read at; `None` when the tree came from the event
    /// log.
    pub checkpoint: Option<String>,
}

/// Durable storage for one client's notes tree, so a restart does not start cold.
///
/// A stored tree is used only by a client with the same chain id and aggregator, and
/// only once the backend's checkpoint confirms its root.
#[async_trait]
pub trait NotesTreeStore: Send + Sync {
    /// The bytes last passed to [`Self::save`], or `None` if nothing is stored.
    async fn load(&self) -> Result<Option<Vec<u8>>>;
    /// Replace the stored bytes.
    async fn save(&self, bytes: &[u8]) -> Result<()>;
}

/// Where the tree's leaves were read from.
enum Origin {
    /// Nothing read yet.
    Empty,
    /// Checkpoint-pinned reads at this checkpoint.
    Checkpoint(String),
    /// A full snapshot at its checkpoint, or the event log without one. The leaves are kept
    /// whole to detect a rewritten history.
    Full {
        leaves: Vec<Fr>,
        checkpoint: Option<String>,
    },
}

/// The committed notes tree and the tracked notes it keeps paths for.
///
/// Every tracked id is in exactly one place: marked in `tree` (it has a path), in
/// `watched` (it is not among the folded leaves), or in `unresolved` (its place is
/// not known yet).
pub(crate) struct NotesTreeState {
    tree: ShardedNotesTree,
    origin: Origin,
    watched: HashSet<Fr>,
    /// Unresolved ids with the leaf index the caller gave, if any.
    unresolved: HashMap<Fr, Option<u64>>,
    /// The completed shards already read without finding each id. Holds until the tree is
    /// rebuilt.
    searched: HashMap<Fr, BTreeSet<usize>>,
    /// Shard height for trees built from full snapshots or the event log.
    full_shard_height: usize,
    /// The state differs from what the store last saved.
    changed: bool,
    /// The store has been read, or there is none.
    loaded: bool,
    /// Ids untracked before the store was read, to drop from what it restores.
    dropped: HashSet<Fr>,
}

impl NotesTreeState {
    pub(crate) fn new() -> Self {
        Self::with_full_shard_height(NOTES_SHARD_HEIGHT)
    }

    pub(crate) fn with_full_shard_height(shard_height: usize) -> Self {
        Self {
            tree: ShardedNotesTree::new(TREE_DEPTH, shard_height)
                .expect("shard height is below the tree depth"),
            origin: Origin::Empty,
            watched: HashSet::new(),
            unresolved: HashMap::new(),
            searched: HashMap::new(),
            full_shard_height: shard_height,
            changed: false,
            loaded: false,
            dropped: HashSet::new(),
        }
    }

    pub(crate) fn status(&self) -> SyncStatus {
        SyncStatus {
            leaf_count: self.tree.leaf_count() as u64,
            notes_root: self.tree.root(),
            checkpoint: match &self.origin {
                Origin::Checkpoint(checkpoint) => Some(checkpoint.clone()),
                Origin::Full { checkpoint, .. } => checkpoint.clone(),
                Origin::Empty => None,
            },
        }
    }

    /// Keep paths for `notes` from the next sync on. An id with a path keeps it; one watched
    /// for is looked up again, since the status read that found it absent may have been stale.
    pub(crate) fn track(&mut self, notes: &[TrackedNote]) {
        for note in notes {
            self.dropped.remove(&note.note_id);
            if self.has_path(note.note_id) {
                continue;
            }
            if self.watched.remove(&note.note_id) {
                self.unresolved.insert(note.note_id, note.leaf_index);
                continue;
            }
            let hint = self.unresolved.entry(note.note_id).or_insert(None);
            if note.leaf_index.is_some() {
                *hint = note.leaf_index;
            }
            self.changed = true;
        }
    }

    /// Stop keeping paths for `note_ids`.
    pub(crate) fn untrack(&mut self, note_ids: &[Fr]) {
        for note_id in note_ids {
            let watched = self.watched.remove(note_id);
            let unresolved = self.unresolved.remove(note_id).is_some();
            self.searched.remove(note_id);
            let marked = self.tree.unmark_owned(*note_id);
            self.changed |= watched || unresolved || marked;
            if !self.loaded {
                self.dropped.insert(*note_id);
            }
        }
    }

    fn has_path(&self, note_id: Fr) -> bool {
        self.tree.witness(note_id).is_ok()
    }

    #[cfg(test)]
    pub(crate) fn tracks(&self, note_id: Fr) -> bool {
        self.has_path(note_id)
            || self.watched.contains(&note_id)
            || self.unresolved.contains_key(&note_id)
    }

    /// The inclusion path of each id; `None` for an id without one.
    pub(crate) fn proofs(&self, note_ids: &[Fr]) -> Vec<Option<Proof>> {
        note_ids
            .iter()
            .map(|note_id| {
                self.tree.witness(*note_id).ok().map(|witness| Proof {
                    leaf_index: witness.index as u64,
                    siblings: witness.siblings,
                })
            })
            .collect()
    }

    /// Bring the tree up to the backend's latest view. Returns whether the tree's root
    /// equals the root the backend reports for it.
    pub(crate) async fn refresh(&mut self, notes: &dyn NoteIndexSource) -> Result<bool> {
        match notes.sync_checkpoint().await {
            Ok(Some(checkpoint)) => self.refresh_checkpoint(notes, checkpoint).await,
            Ok(None) | Err(ChainError::Unsupported(_)) => self.refresh_full(notes).await,
            Err(error) => Err(error.into()),
        }
    }

    async fn refresh_checkpoint(
        &mut self,
        notes: &dyn NoteIndexSource,
        checkpoint: SyncCheckpoint,
    ) -> Result<bool> {
        check_geometry(&checkpoint)?;
        let root = parse_fr_decimal(&checkpoint.notes_root, "checkpoint notes root")?;

        let warm = matches!(self.origin, Origin::Checkpoint(_))
            && self.tree.shard_height() == checkpoint.shard_height as usize
            && self.tree.leaf_count() as u64 <= checkpoint.note_count;
        if warm {
            let mut next = self.tree.leaf_count() as u64;
            while next < checkpoint.note_count {
                let page =
                    read_page(notes, &checkpoint.checkpoint, next, checkpoint.note_count).await?;
                // A tree that does not take the leaves is rebuilt below.
                if self.fold(&page).is_err() {
                    break;
                }
                next += page.len() as u64;
            }
            if next == checkpoint.note_count && self.tree.root() == root {
                self.origin = Origin::Checkpoint(checkpoint.checkpoint);
                return Ok(true);
            }
        }

        self.rebuild_from_shards(notes, &checkpoint).await?;
        Ok(self.tree.root() == root)
    }

    /// Replace the tree with one built from `checkpoint`'s shard roots and live shard.
    /// Tracked notes whose paths no longer verify become unresolved.
    async fn rebuild_from_shards(
        &mut self,
        notes: &dyn NoteIndexSource,
        checkpoint: &SyncCheckpoint,
    ) -> Result<()> {
        let shard_height = checkpoint.shard_height as usize;
        let mut roots = Vec::new();
        while (roots.len() as u64) < checkpoint.shard_count {
            let page = notes
                .shard_roots(&checkpoint.checkpoint, roots.len() as u64, PAGE_SIZE)
                .await?;
            ensure!(
                !page.is_empty(),
                "sync: shard-root feed stalled at shard {} of {}",
                roots.len(),
                checkpoint.shard_count
            );
            ensure!(
                page.len() <= PAGE_SIZE as usize,
                "sync: shard-root feed returned {} roots where at most {PAGE_SIZE} were asked for",
                page.len()
            );
            for root in page {
                ensure!(
                    (roots.len() as u64) < checkpoint.shard_count,
                    "sync: shard-root feed returned more than {} roots",
                    checkpoint.shard_count
                );
                roots.push(parse_fr_decimal(&root, "shard root")?);
            }
        }
        let live = read_leaves(
            notes,
            &checkpoint.checkpoint,
            checkpoint.shard_count << shard_height,
            checkpoint.note_count,
        )
        .await?;

        let rebuilt = ShardedNotesTree::from_parts(TREE_DEPTH, shard_height, roots, live)
            .context("sync: restore the notes tree from shard roots")?;
        let previous = std::mem::replace(&mut self.tree, rebuilt);
        self.searched.clear();
        for owned in previous.owned_notes() {
            let adopted = owned.within_shard_siblings.is_some_and(|siblings| {
                self.tree
                    .adopt_frozen_witness(owned.note_id, owned.leaf_index, siblings)
                    .is_ok()
            });
            if !adopted {
                self.unresolved
                    .insert(owned.note_id, Some(owned.leaf_index as u64));
            }
        }
        for note_id in self.watched.drain() {
            self.unresolved.entry(note_id).or_insert(None);
        }
        self.origin = Origin::Checkpoint(checkpoint.checkpoint.clone());
        self.changed = true;
        Ok(())
    }

    async fn refresh_full(&mut self, notes: &dyn NoteIndexSource) -> Result<bool> {
        let (leaves, index) = match notes.notes_tree_snapshot().await? {
            Some(snapshot) => (
                snapshot
                    .leaves
                    .iter()
                    .map(|id| parse_fr_decimal(id, "snapshot note id"))
                    .collect::<Result<Vec<_>>>()?,
                Some((
                    parse_fr_decimal(&snapshot.notes_root, "snapshot notes root")?,
                    snapshot.checkpoint,
                )),
            ),
            None => (leaves_from_events(notes).await?, None),
        };

        let extends = match &self.origin {
            Origin::Full {
                leaves: previous, ..
            } => {
                self.tree.shard_height() == self.full_shard_height
                    && previous.len() == self.tree.leaf_count()
                    && leaves.len() >= previous.len()
                    && leaves[..previous.len()] == previous[..]
            }
            Origin::Empty | Origin::Checkpoint(_) => false,
        };
        if extends {
            let from = self.tree.leaf_count();
            if leaves.len() > from {
                self.fold(&leaves[from..])?;
            }
        } else {
            let previous = std::mem::replace(
                &mut self.tree,
                ShardedNotesTree::new(TREE_DEPTH, self.full_shard_height)?,
            );
            self.searched.clear();
            // Nothing is folded yet, so every tracked id is watched until the fold meets it.
            for owned in previous.owned_notes() {
                self.watched.insert(owned.note_id);
            }
            for (note_id, _) in self.unresolved.drain() {
                self.watched.insert(note_id);
            }
            self.fold(&leaves)?;
            self.changed = true;
        }
        let (root, checkpoint) = index.unzip();
        self.origin = Origin::Full { leaves, checkpoint };
        Ok(root.is_none_or(|root| root == self.tree.root()))
    }

    /// Append `leaves` after the folded ones. Tracked ids among them are marked first,
    /// so their paths are kept when their shard completes.
    fn fold(&mut self, leaves: &[Fr]) -> Result<()> {
        let first = self.tree.leaf_count();
        for (offset, note_id) in leaves.iter().enumerate() {
            if self.watched.contains(note_id) || self.unresolved.contains_key(note_id) {
                self.tree
                    .mark_owned(*note_id, first + offset)
                    .context("sync: mark a tracked note")?;
                self.watched.remove(note_id);
                self.unresolved.remove(note_id);
                self.searched.remove(note_id);
            }
        }
        self.tree
            .append_many(leaves)
            .context("sync: append committed notes")?;
        self.changed |= !leaves.is_empty();
        Ok(())
    }

    /// Place unresolved ids: mark each, adopt its path from a completed shard, or watch for
    /// it. Call only once the tree matches its checkpoint and the chain has reached it, so a
    /// note the chain reports as not included cannot already be among the folded leaves.
    ///
    /// `wanted` limits the ids that are looked up on the backend; `None` looks up all of them.
    /// The others are placed only if that takes no read, and cannot fail the call.
    ///
    /// An id leaves `unresolved` only once it is placed, and a shard read for it is not read
    /// again, so after an error or a dropped call the next one goes on from there.
    pub(crate) async fn resolve(
        &mut self,
        notes: &dyn NoteIndexSource,
        anchor: &dyn RootAnchor,
        wanted: Option<&[Fr]>,
    ) -> Result<()> {
        if self.unresolved.is_empty() {
            return Ok(());
        }
        if let Origin::Checkpoint(checkpoint) = &self.origin {
            let checkpoint = checkpoint.clone();
            return self
                .resolve_from_feed(notes, anchor, &checkpoint, wanted)
                .await;
        }
        match std::mem::replace(&mut self.origin, Origin::Empty) {
            Origin::Full { leaves, checkpoint } => {
                let placed = self.resolve_from_leaves(&leaves);
                self.origin = Origin::Full { leaves, checkpoint };
                placed
            }
            Origin::Empty | Origin::Checkpoint(_) => {
                self.watched
                    .extend(self.unresolved.drain().map(|(note_id, _)| note_id));
                Ok(())
            }
        }
    }

    fn resolve_from_leaves(&mut self, leaves: &[Fr]) -> Result<()> {
        let shard_height = self.tree.shard_height();
        let completed_leaves = self.tree.completed_shard_count() << shard_height;
        let mut shards: BTreeMap<usize, Vec<Fr>> = BTreeMap::new();
        for note_id in self.unresolved_ids() {
            if self.has_path(note_id) {
                self.unresolved.remove(&note_id);
                continue;
            }
            match leaves.iter().position(|leaf| *leaf == note_id) {
                Some(index) if index >= completed_leaves => self.mark(note_id, index)?,
                Some(index) => shards
                    .entry(index >> shard_height)
                    .or_default()
                    .push(note_id),
                None => self.watch(note_id),
            }
        }
        for shard in shards.into_keys() {
            let start = shard << shard_height;
            let leaves = &leaves[start..start + (1 << shard_height)];
            self.adopt_from_shard(shard, leaves, &Imt::from_leaves(shard_height, leaves))?;
        }
        Ok(())
    }

    async fn resolve_from_feed(
        &mut self,
        notes: &dyn NoteIndexSource,
        anchor: &dyn RootAnchor,
        checkpoint: &str,
        wanted: Option<&[Fr]>,
    ) -> Result<()> {
        let shard_height = self.tree.shard_height();
        let completed = self.tree.completed_shard_count();
        let completed_leaves = completed << shard_height;

        for note_id in self.unresolved_ids() {
            if self.has_path(note_id) {
                self.unresolved.remove(&note_id);
                continue;
            }
            let live = self
                .tree
                .live_leaves()
                .iter()
                .position(|leaf| *leaf == note_id);
            if let Some(offset) = live {
                self.mark(note_id, completed_leaves + offset)?;
            }
        }

        let mut left: Vec<Fr> = match wanted {
            Some(wanted) => wanted.to_vec(),
            None => self.unresolved_ids(),
        };
        left.retain(|note_id| self.unresolved.contains_key(note_id));

        let hinted: BTreeSet<usize> = left
            .iter()
            .filter_map(|note_id| self.unresolved.get(note_id).copied().flatten())
            .filter_map(|index| usize::try_from(index).ok())
            .filter(|index| *index < completed_leaves)
            .map(|index| index >> shard_height)
            .collect();
        for shard in hinted {
            self.search_shard(notes, checkpoint, shard, &mut left)
                .await?;
        }

        // A note the chain does not report as included is not in any completed shard.
        for note_id in left.clone() {
            if !self.is_included(anchor, note_id).await? {
                self.watch(note_id);
            }
        }
        left.retain(|note_id| self.unresolved.contains_key(note_id));
        for shard in (0..completed).rev() {
            self.search_shard(notes, checkpoint, shard, &mut left)
                .await?;
        }

        // Included but in no folded leaf: committed after this checkpoint.
        for note_id in left {
            self.watch(note_id);
        }
        Ok(())
    }

    /// Look for `left` in completed `shard`, unless it was already read for each of them, and
    /// keep those not found. Every other unresolved id is looked for in what is read.
    async fn search_shard(
        &mut self,
        notes: &dyn NoteIndexSource,
        checkpoint: &str,
        shard: usize,
        left: &mut Vec<Fr>,
    ) -> Result<()> {
        let unread = |note_id: &Fr| {
            self.searched
                .get(note_id)
                .is_none_or(|shards| !shards.contains(&shard))
        };
        if !left.iter().any(unread) {
            return Ok(());
        }
        let (leaves, tree) = self.read_shard(notes, checkpoint, shard).await?;
        self.adopt_from_shard(shard, &leaves, &tree)?;
        left.retain(|note_id| self.unresolved.contains_key(note_id));
        Ok(())
    }

    fn unresolved_ids(&self) -> Vec<Fr> {
        self.unresolved.keys().copied().collect()
    }

    /// Mark an unresolved id at its place in the live shard.
    fn mark(&mut self, note_id: Fr, index: usize) -> Result<()> {
        self.tree.mark_owned(note_id, index)?;
        self.unresolved.remove(&note_id);
        self.searched.remove(&note_id);
        self.changed = true;
        Ok(())
    }

    /// Wait for an unresolved id to be committed.
    fn watch(&mut self, note_id: Fr) {
        self.unresolved.remove(&note_id);
        self.watched.insert(note_id);
    }

    /// Adopt the paths of every unresolved id found in completed `shard`.
    fn adopt_from_shard(&mut self, shard: usize, leaves: &[Fr], tree: &Imt) -> Result<()> {
        let start = shard << self.tree.shard_height();
        for (offset, note_id) in leaves.iter().enumerate() {
            if !self.unresolved.contains_key(note_id) {
                continue;
            }
            let siblings = tree.create_proof(offset).siblings;
            self.tree
                .adopt_frozen_witness(*note_id, start + offset, siblings)?;
            self.unresolved.remove(note_id);
            self.searched.remove(note_id);
            self.changed = true;
        }
        for note_id in self.unresolved.keys() {
            self.searched.entry(*note_id).or_default().insert(shard);
        }
        Ok(())
    }

    async fn is_included(&self, anchor: &dyn RootAnchor, note_id: Fr) -> Result<bool> {
        Ok(anchor.note_status(&fr_to_dec(&note_id)).await? == NOTE_INCLUDED)
    }

    /// The leaves of completed `shard`, checked against its root.
    async fn read_shard(
        &self,
        notes: &dyn NoteIndexSource,
        checkpoint: &str,
        shard: usize,
    ) -> Result<(Vec<Fr>, Imt)> {
        let shard_height = self.tree.shard_height();
        let start = (shard as u64) << shard_height;
        let leaves = read_leaves(notes, checkpoint, start, start + (1u64 << shard_height)).await?;
        let tree = Imt::from_leaves(shard_height, &leaves);
        ensure!(
            tree.root() == self.tree.completed_shard_root(shard)?,
            "sync: the leaf feed's shard {shard} does not match its shard root"
        );
        Ok((leaves, tree))
    }

    /// The synced tree's append frontier, for appending a pending batch without moving this
    /// state. It has the tree's root and leaf count.
    pub(crate) fn commitment_frontier(&self) -> Result<NotesFrontier> {
        frontier_of(&self.tree)
    }

    /// Whether `note_id` is known to be in the tree: it has a path, or it is among the leaves
    /// this state keeps. A leaf of a completed shard is kept only without checkpoint reads.
    pub(crate) fn holds(&self, note_id: Fr) -> bool {
        self.has_path(note_id)
            || match &self.origin {
                Origin::Full { leaves, .. } => leaves.contains(&note_id),
                Origin::Empty | Origin::Checkpoint(_) => self.tree.live_leaves().contains(&note_id),
            }
    }

    /// Whether [`Self::encode`] would produce bytes that differ from the last saved ones.
    pub(crate) fn needs_save(&self) -> bool {
        self.changed && matches!(self.origin, Origin::Checkpoint(_))
    }

    pub(crate) fn mark_saved(&mut self) {
        self.changed = false;
    }

    /// Whether the store still has to be read.
    pub(crate) fn needs_load(&self) -> bool {
        !self.loaded
    }

    /// Read the store on the next sync, also if one was read before.
    pub(crate) fn reload(&mut self) {
        self.loaded = false;
    }

    /// Record that there is nothing to restore.
    pub(crate) fn mark_loaded(&mut self) {
        self.loaded = true;
        self.dropped.clear();
    }

    /// Adopt a restored state, keeping every id tracked on this one and dropping every id
    /// untracked on it.
    pub(crate) fn restore(&mut self, mut restored: NotesTreeState) {
        let dropped: Vec<Fr> = self.dropped.drain().collect();
        restored.untrack(&dropped);
        for owned in self.tree.owned_notes() {
            if !restored.has_path(owned.note_id) {
                self.unresolved
                    .insert(owned.note_id, Some(owned.leaf_index as u64));
            }
        }
        for note_id in self.watched.drain() {
            if !restored.has_path(note_id) && !restored.watched.contains(&note_id) {
                restored.unresolved.entry(note_id).or_insert(None);
            }
        }
        for (note_id, hint) in self.unresolved.drain() {
            if !restored.has_path(note_id) {
                restored.watched.remove(&note_id);
                let entry = restored.unresolved.entry(note_id).or_insert(None);
                if hint.is_some() {
                    *entry = hint;
                }
            }
        }
        restored.loaded = true;
        restored.changed |= self.changed;
        *self = restored;
    }

    /// The state as store bytes, bound to `chain_id` and `aggregator`. Only a tree read
    /// at a checkpoint is stored.
    pub(crate) fn encode(&self, chain_id: u64, aggregator: &str) -> Result<Option<Vec<u8>>> {
        let Origin::Checkpoint(checkpoint) = &self.origin else {
            return Ok(None);
        };
        let mut out = Vec::new();
        out.extend_from_slice(&STORE_MAGIC);
        out.push(STORE_VERSION);
        out.extend_from_slice(&chain_id.to_be_bytes());
        put_str(&mut out, &aggregator.to_ascii_lowercase())?;
        put_str(&mut out, checkpoint)?;
        out.extend_from_slice(&u32::try_from(self.watched.len())?.to_be_bytes());
        for note_id in &self.watched {
            out.extend_from_slice(&fr_to_be_32(note_id));
        }
        out.extend_from_slice(&u32::try_from(self.unresolved.len())?.to_be_bytes());
        for (note_id, hint) in &self.unresolved {
            out.extend_from_slice(&fr_to_be_32(note_id));
            out.extend_from_slice(&hint.unwrap_or(u64::MAX).to_be_bytes());
        }
        out.extend_from_slice(&self.tree.encode_snapshot()?);
        Ok(Some(out))
    }

    /// Decode store bytes. `Ok(None)` when they belong to another chain or aggregator.
    pub(crate) fn decode(bytes: &[u8], chain_id: u64, aggregator: &str) -> Result<Option<Self>> {
        let mut input = Reader(bytes);
        ensure!(
            input.take(4)? == STORE_MAGIC,
            "notes-tree store: unknown format"
        );
        ensure!(
            input.take(1)?[0] == STORE_VERSION,
            "notes-tree store: unsupported version"
        );
        let stored_chain = u64::from_be_bytes(input.take(8)?.try_into()?);
        let stored_aggregator = input.string()?;
        if stored_chain != chain_id || stored_aggregator != aggregator.to_ascii_lowercase() {
            return Ok(None);
        }
        let checkpoint = input.string()?;
        let mut watched = HashSet::new();
        for _ in 0..input.u32()? {
            watched.insert(input.field()?);
        }
        let mut unresolved = HashMap::new();
        for _ in 0..input.u32()? {
            let note_id = input.field()?;
            let hint = u64::from_be_bytes(input.take(8)?.try_into()?);
            unresolved.insert(note_id, (hint != u64::MAX).then_some(hint));
        }
        let tree = ShardedNotesTree::from_snapshot_bytes(input.0)
            .context("notes-tree store: tree snapshot")?;
        ensure!(
            tree.depth() == TREE_DEPTH,
            "notes-tree store: tree depth {} is not {TREE_DEPTH}",
            tree.depth()
        );
        for owned in tree.owned_notes() {
            let valid = tree.witness(owned.note_id).is_ok_and(|proof| {
                proof.leaf == owned.note_id && verify_proof_at_depth(&proof, TREE_DEPTH)
            });
            ensure!(
                valid,
                "notes-tree store: no valid path at leaf {}",
                owned.leaf_index
            );
        }
        watched.retain(|note_id| tree.witness(*note_id).is_err());
        unresolved
            .retain(|note_id, _| tree.witness(*note_id).is_err() && !watched.contains(note_id));
        Ok(Some(Self {
            full_shard_height: NOTES_SHARD_HEIGHT,
            tree,
            origin: Origin::Checkpoint(checkpoint),
            watched,
            unresolved,
            searched: HashMap::new(),
            changed: false,
            loaded: true,
            dropped: HashSet::new(),
        }))
    }
}

#[cfg(test)]
mod tests;

/// Reject a checkpoint whose geometry the proofs cannot use or whose counts disagree.
fn check_geometry(checkpoint: &SyncCheckpoint) -> Result<()> {
    let shard_height = checkpoint.shard_height;
    ensure!(
        checkpoint.tree_depth as usize == TREE_DEPTH
            && shard_height > 0
            && (shard_height as usize) < TREE_DEPTH,
        "sync: checkpoint geometry depth {} / shard height {shard_height} is not usable",
        checkpoint.tree_depth
    );
    let completed = checkpoint.shard_count.checked_mul(1u64 << shard_height);
    ensure!(
        checkpoint.note_count <= 1u64 << TREE_DEPTH
            && completed.is_some_and(|completed| {
                completed <= checkpoint.note_count
                    && checkpoint.note_count - completed < 1u64 << shard_height
            }),
        "sync: checkpoint has {} shards for {} notes at shard height {shard_height}",
        checkpoint.shard_count,
        checkpoint.note_count
    );
    Ok(())
}

/// One page of leaves from `from`, dense and below `to`.
async fn read_page(
    notes: &dyn NoteIndexSource,
    checkpoint: &str,
    from: u64,
    to: u64,
) -> Result<Vec<Fr>> {
    let first =
        u32::try_from(to.saturating_sub(from)).map_or(PAGE_SIZE, |left| left.min(PAGE_SIZE));
    let page = notes.sync_notes(checkpoint, from, first).await?;
    ensure!(
        !page.is_empty(),
        "sync: leaf feed stalled at leaf {from} of {to}"
    );
    ensure!(
        page.len() <= first as usize,
        "sync: leaf feed returned {} leaves where at most {first} were asked for",
        page.len()
    );
    let mut leaves = Vec::with_capacity(page.len());
    for leaf in page {
        let expected = from + leaves.len() as u64;
        ensure!(
            leaf.leaf_index == expected && leaf.leaf_index < to,
            "sync: leaf feed returned leaf {} where {expected} (below {to}) was expected",
            leaf.leaf_index
        );
        leaves.push(parse_fr_decimal(&leaf.note_id, "committed note id")?);
    }
    Ok(leaves)
}

/// The leaves `from..to` at `checkpoint`.
async fn read_leaves(
    notes: &dyn NoteIndexSource,
    checkpoint: &str,
    from: u64,
    to: u64,
) -> Result<Vec<Fr>> {
    let mut leaves = Vec::with_capacity(to.saturating_sub(from).min(1 << 16) as usize);
    while from + (leaves.len() as u64) < to {
        leaves.extend(read_page(notes, checkpoint, from + leaves.len() as u64, to).await?);
    }
    Ok(leaves)
}

/// The leaf log rebuilt from ordered `CommittedNotes` events.
async fn leaves_from_events(notes: &dyn NoteIndexSource) -> Result<Vec<Fr>> {
    let head = notes.head_block().await?;
    let mut committed = notes.committed_notes(0, head).await?;
    committed.sort_by_key(|event| event.batch_index);
    let mut leaves = Vec::new();
    for event in &committed {
        for note_id in &event.note_ids {
            let field = parse_fr_decimal(note_id, "committed note id")?;
            if field != Fr::from(0u64) {
                leaves.push(field);
            }
        }
    }
    Ok(leaves)
}

/// The append frontier of `tree`.
///
/// The left-hand siblings on the newest leaf's path are the frontier from before that leaf was
/// appended. With an empty live shard they are the left-hand nodes over the completed shard
/// roots. They are read into a [`NotesFrontier`] snapshot, the newest leaf is appended again,
/// and the result is checked against the tree's root.
fn frontier_of(tree: &ShardedNotesTree) -> Result<NotesFrontier> {
    let shard_height = tree.shard_height();
    let newest = tree.live_leaves().last().copied();
    let (leaf_count, nodes) = match newest {
        Some(leaf) => {
            let index = tree.leaf_count() - 1;
            let mut marked = tree.clone();
            marked.mark_owned(leaf, index)?;
            (index, marked.witness(leaf)?.siblings)
        }
        None => {
            let mut nodes = vec![Fr::from(0u64); shard_height];
            nodes.extend(
                Imt::from_leaves(tree.depth() - shard_height, tree.completed_roots())
                    .next_leaf_frontier()?,
            );
            (tree.leaf_count(), nodes)
        }
    };

    let mut bytes = Vec::with_capacity(24 + (nodes.len() + 1) * 33);
    bytes.extend_from_slice(b"CVYFRONT");
    bytes.extend_from_slice(&[
        1,
        u8::try_from(tree.depth())?,
        u8::try_from(shard_height)?,
        0,
    ]);
    bytes.extend_from_slice(&(leaf_count as u64).to_be_bytes());
    bytes.extend_from_slice(&u32::try_from(nodes.len() + 1)?.to_be_bytes());
    for (level, node) in nodes.iter().enumerate() {
        let present = (leaf_count >> level) & 1 == 1;
        bytes.push(u8::from(present));
        if present {
            bytes.extend_from_slice(&fr_to_be_32(node));
        }
    }
    // The slot for a completely full tree, which has no next leaf.
    bytes.push(0);

    let mut frontier = NotesFrontier::from_snapshot_bytes(&bytes).context("notes-tree frontier")?;
    if let Some(leaf) = newest {
        frontier.append(leaf)?;
    }
    ensure!(
        frontier.root() == tree.root(),
        "notes-tree frontier does not have the tree's root"
    );
    Ok(frontier)
}

fn put_str(out: &mut Vec<u8>, value: &str) -> Result<()> {
    out.extend_from_slice(&u16::try_from(value.len())?.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.0.len() < len {
            bail!("notes-tree store: truncated");
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into()?))
    }

    fn string(&mut self) -> Result<String> {
        let len = u16::from_be_bytes(self.take(2)?.try_into()?) as usize;
        Ok(String::from_utf8(self.take(len)?.to_vec())?)
    }

    fn field(&mut self) -> Result<Fr> {
        fr_from_be_32_checked(self.take(32)?).context("notes-tree store: non-canonical field")
    }
}
