//! Curvy transaction orchestration and local note-tree synchronization.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use curvy_core::eddsa::ScalarSigningKey;
use curvy_core::field::{Fr, fr_from_biguint, fr_to_biguint, fr_to_dec};
use curvy_core::imt::{Imt, NotesFrontier};
use curvy_core::witness::{
    KnownOwner, NoteSigner, Proof, SeedNoteSigner, build_aggregation,
    build_bound_pending_commitment, build_withdrawal_with_signer,
};
use curvy_types::{
    CircuitFamily, CircuitRef, Dec, FeeConfig, Groth16Proof, OnchainNote, TxOutcome,
};
use curvy_witnesscalc::pix::{build_pix_aggregation_with_signer, build_pix_multi_owner_withdrawal};
use num_bigint::BigUint;
use sha3::{Digest, Keccak256};

use curvy_chain_api::{
    BalanceReader, ChainError, FeeConfigSource, NoteIndexSource, PortalDirectory, RootAnchor,
    TxSubmitter,
};

use crate::account::{Account, Identity, OwnedNote, parse_fr_decimal};
use crate::proving::{Proving, ProvingConfig};
pub use crate::scan::Discovered;
use crate::scan::scan_pending_events;
use crate::send::{
    ShieldKind, fee_note, pad_outputs, seal_known_owner, seal_note, seal_note_for_owner,
    shield_net_amount, zero_pad_note,
};
use crate::tree::{
    NOTE_INCLUDED, NotesTreeState, NotesTreeStore, SyncStatus, TREE_DEPTH, TrackedNote,
};

/// The pending-notes circuit's batch. A commit posts only its real note ids, up to this many.
const BATCH_SIZE: usize = curvy_witnesscalc::pending::BATCH_SIZE;
/// The most note ids one [`CurvyClient::commit`] takes.
pub const MAX_COMMIT_NOTES: usize = BATCH_SIZE;
/// `commitPendingNotes` gas limit: a base plus an amount per posted note id.
const COMMIT_GAS_BASE: u64 = 450_000;
const COMMIT_GAS_PER_NOTE: u64 = 8_000;
/// Note statuses read at once before a commit.
const STATUS_READS: usize = 16;
const SINGLE_MAX_INPUTS: u64 = 2;
const SINGLE_MAX_OUTPUTS: u64 = 3;
const PIX_AGGREGATION_MAX_INPUTS: u64 = 2;
const PIX_AGGREGATION_MAX_OUTPUTS: u64 = 9;
const PIX_WITHDRAWAL_MAX_INPUTS: u64 = 10;
/// The family version the pinned single aggregation and withdrawal keys were released as.
const CORE_CIRCUIT: CircuitRef = CircuitRef {
    family: CircuitFamily::Core,
    version: curvy_witnesscalc::CORE_CIRCUIT_VERSION,
};
/// The family version the pinned PIX keys were released as.
const PIX_CIRCUIT: CircuitRef = CircuitRef {
    family: CircuitFamily::Pix,
    version: curvy_witnesscalc::PIX_CIRCUIT_VERSION,
};
/// ERC-20 transfers are not uniformly the ~65k operation of a minimal token.
///
/// In particular, wxHOPR performs additional accounting and exhausts the former
/// 100k limit before the portal can be funded. A deliberately generous limit is
/// safe here because unused gas is refunded; this is only the transaction cap.
const ERC20_TRANSFER_GAS_LIMIT: u64 = 500_000;

// Fee accessors.

/// The per-token `pendingNoteCommitment` gas fee. Tokens absent from the table are
/// `0` (see [`FeeConfig::gas_fee_for`]); a malformed entry is an error.
fn parse_gas_fee(fees: &FeeConfig, token_dec: &str) -> Result<u128> {
    fees.gas_fee_for(token_dec)
        .parse()
        .with_context(|| format!("parse pendingNoteCommitment gas fee for token {token_dec}"))
}

/// The per-token `portalDeployment` gas fee. Tokens absent from the table are `0`.
fn parse_portal_deployment_fee(fees: &FeeConfig, token_dec: &str) -> Result<u128> {
    Ok(fees
        .per_token_gas_fees
        .iter()
        .find(|fees| fees.token_id == token_dec)
        .map(|fees| {
            fees.portal_deployment
                .parse::<u128>()
                .with_context(|| format!("parse portalDeployment gas fee for token {token_dec}"))
        })
        .transpose()?
        .unwrap_or(0))
}

/// The per-token `withdrawal` gas fee that reimburses the relayer.
fn parse_withdrawal_gas(fees: &FeeConfig, token_dec: &str) -> Result<u128> {
    Ok(fees
        .per_token_gas_fees
        .iter()
        .find(|g| g.token_id == token_dec)
        .map(|g| {
            g.withdrawal
                .parse::<u128>()
                .with_context(|| format!("parse withdrawal gas fee for token {token_dec}"))
        })
        .transpose()?
        .unwrap_or(0))
}

/// `aggregator.protocolFeePerThousand()` as an integer.
fn parse_protocol_fee(fees: &FeeConfig) -> Result<u128> {
    fees.protocol_fee_per_thousand
        .parse()
        .context("parse protocolFeePerThousand")
}

// value ⇄ Fr helpers
fn u128_fr(x: u128) -> Fr {
    fr_from_biguint(&BigUint::from(x))
}
fn fr_u128(x: &Fr) -> Result<u128> {
    fr_to_biguint(x)
        .try_into()
        .context("field element does not fit in u128")
}

/// Which submitter to route a tx through.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Blokli `sendTransactionSync` (the primary protocol path).
    Blokli,
    /// direct `eth_sendRawTransaction` (the fallback / operator path).
    Direct,
}

/// A proof of a bound circuit in the shape the encoders and the relayer take.
struct BoundCall {
    proof: Groth16Proof,
    /// The calldata words, as decimal strings.
    words: Vec<String>,
    commitment: String,
}

impl BoundCall {
    fn from_bound(bound: &curvy_witnesscalc::BoundProof) -> Result<Self> {
        Ok(Self {
            proof: curvy_abi::proof_from_snarkjs(&bound.proof_json)?,
            words: bound.words_dec(),
            commitment: bound.commitment_dec(),
        })
    }
}

/// A per-tx ledger entry.
#[derive(Clone, Debug)]
pub struct TxLedger {
    pub label: String,
    pub backend: String,
    pub tx_hash: String,
}

/// A prepared shield deposit. Persist it before funding the portal.
#[derive(Clone, Debug)]
pub struct PreparedDeposit {
    /// The note with the **net** amount the vault's fees gave when it was prepared. The vault
    /// charges the fees in force when the shield executes, so a fee update in between commits this
    /// note with another amount and id. [`CurvyClient::landed_shield_notes`] finds what landed.
    pub note: OwnedNote,
    pub onchain_note: OnchainNote,
    pub portal_address: String,
    pub gross: u128,
    pub recovery: String,
}

impl PreparedDeposit {
    /// Rebuild a prepared deposit from its durable recovery record.
    pub fn from_recovery_parts(
        note: OwnedNote,
        gross: u128,
        recovery: String,
        portal_address: String,
    ) -> Self {
        let onchain_note = OnchainNote {
            owner_hash: fr_to_dec(&note.owner_hash()),
            token: fr_to_dec(&note.token),
            amount: gross.to_string(),
            ephemeral_key: [
                fr_to_dec(&note.ephemeral_key.0),
                fr_to_dec(&note.ephemeral_key.1),
            ],
            view_tag: note.view_tag as u64,
        };
        Self {
            note,
            onchain_note,
            portal_address,
            gross,
            recovery,
        }
    }
}

/// A proved PIX aggregation that has not been submitted.
///
/// The output of [`CurvyClient::build_pix_aggregation`], and everything a caller needs either to
/// submit it themselves ([`CurvyClient::submit_pix_aggregation`]) or to hand it to Curvy's
/// off-chain relayer, which takes the proof and its words rather than a signed transaction.
///
/// The two relayer keys are computed here rather than by the caller because they are derived from
/// this exact proof: the relayer recomputes both and rejects a mismatch.
#[derive(Clone, Debug)]
pub struct PixAggregationRequest {
    pub proof: Groth16Proof,
    /// The calldata words the proof is bound to, in `submitAggregationRequest`'s order. The relayer
    /// takes them as its `publicSignals` field.
    pub public_signals: Vec<String>,
    /// The proof's commitment to [`Self::public_signals`]; the contract takes it with them. The
    /// proof's own public signals are `[commitment, y, x]`.
    pub commitment: String,
    /// The circuit family version the proof was made for, `Pix` and the pinned keys' version. The
    /// relayer payload carries it as `circuitFamily` and `circuitVersion`.
    pub circuit: CircuitRef,
    /// The verifier profile's input count — `2` for PIX aggregation, and the `maxInputs` the
    /// relayer payload carries.
    pub max_inputs: usize,
    pub allocations: Vec<OwnedNote>,
    pub change: OwnedNote,
    pub relayer: Option<OwnedNote>,
    /// Every emitted note in on-chain order, fee note included.
    pub emitted_notes: Vec<OwnedNote>,
    /// The relayer's idempotency key for this submission.
    pub request_key: String,
    /// The relayer's key for the note set this spends.
    pub spend_key: String,
}

impl PixAggregationRequest {
    /// The aggregator calldata for submitting this proof directly.
    pub fn calldata(&self) -> Result<Vec<u8>> {
        curvy_abi::encode_submit_aggregation(
            PIX_AGGREGATION_MAX_INPUTS,
            PIX_AGGREGATION_MAX_OUTPUTS,
            self.circuit,
            &self.public_signals,
            &self.commitment,
            &self.proof,
        )
    }

    /// The result of a submission that someone else put on chain.
    ///
    /// A relayed submission has no ledger of ours to report: the relayer signed and paid for the
    /// transaction, so the entry describing it belongs to the relayer, not to this node.
    pub fn into_result_for_caller(self) -> PixAggregationResult {
        self.into_result(Vec::new())
    }

    /// The result this submission produces, once it is on chain.
    fn into_result(self, ledger: Vec<TxLedger>) -> PixAggregationResult {
        PixAggregationResult {
            allocations: self.allocations,
            change: self.change,
            relayer: self.relayer,
            emitted_notes: self.emitted_notes,
            ledger,
        }
    }
}

/// A proved PIX withdrawal that has not been submitted.
///
/// The withdrawal counterpart to [`PixAggregationRequest`]. Unlike an aggregation, a relayed
/// withdrawal needs no fee note: the vault reimburses the submitter's gas on chain, which is why
/// the relayer does not gate withdrawals on a paymaster quote.
#[derive(Clone, Debug)]
pub struct PixWithdrawalRequest {
    pub proof: Groth16Proof,
    /// The calldata words, as in [`PixAggregationRequest::public_signals`], in
    /// `submitWithdrawalRequest`'s order.
    pub public_signals: Vec<String>,
    /// The proof's commitment to [`Self::public_signals`].
    pub commitment: String,
    /// The circuit family version the proof was made for, as in
    /// [`PixAggregationRequest::circuit`].
    pub circuit: CircuitRef,
    /// The verifier profile's input count — `10` for PIX withdrawal.
    pub max_inputs: usize,
    /// What the destination receives, after the deployment's withdrawal fee and gas.
    pub delivered: u128,
    /// The nullifiers this withdrawal spends, for resolving an ambiguous submission.
    nullifiers: Vec<Fr>,
    pub request_key: String,
    pub spend_key: String,
}

impl PixWithdrawalRequest {
    /// The aggregator calldata for submitting this proof directly.
    pub fn calldata(&self) -> Result<Vec<u8>> {
        curvy_abi::encode_submit_withdrawal(
            PIX_WITHDRAWAL_MAX_INPUTS,
            self.circuit,
            &self.public_signals,
            &self.commitment,
            &self.proof,
        )
    }
}

/// A prepared direct shield. Persist it before submitting.
///
/// The portal-free counterpart to [`PreparedDeposit`]: no portal address and no recovery
/// address, because nothing is deployed and there is no intermediate contract to recover funds
/// from. The caller supplies the funds itself, so the only durable risk is submitting twice —
/// which [`CurvyClient::landed_shield_notes`] detects.
#[derive(Clone, Debug)]
pub struct PreparedDirectShield {
    /// The note with the **net** amount the vault's fees gave when it was prepared. The vault
    /// charges the fees in force when the shield executes, so a fee update in between commits this
    /// note with another amount and id. [`CurvyClient::landed_shield_notes`] finds what landed.
    pub note: OwnedNote,
    /// The note as the contract takes it, carrying the **gross** amount. The vault subtracts its
    /// fees and commits `note`'s amount.
    pub onchain_note: OnchainNote,
    /// What leaves the caller's balance, before the vault's fees.
    pub gross: u128,
}

impl PreparedDirectShield {
    /// Rebuild from a durable record, mirroring [`PreparedDeposit::from_recovery_parts`].
    pub fn from_recovery_parts(note: OwnedNote, gross: u128) -> Self {
        let onchain_note = OnchainNote {
            owner_hash: fr_to_dec(&note.owner_hash()),
            token: fr_to_dec(&note.token),
            amount: gross.to_string(),
            ephemeral_key: [
                fr_to_dec(&note.ephemeral_key.0),
                fr_to_dec(&note.ephemeral_key.1),
            ],
            view_tag: note.view_tag as u64,
        };
        Self {
            note,
            onchain_note,
            gross,
        }
    }

    /// `CurvyAggregatorAlphaV2.directShield(note)` calldata.
    ///
    /// Exposed because a caller whose funds live behind a smart account — a Gnosis Safe, say —
    /// submits this itself rather than through [`CurvyClient::submit_direct_shield`], which signs
    /// with a plain EOA key.
    pub fn calldata(&self) -> Result<Vec<u8>> {
        curvy_abi::encode_direct_shield(&self.onchain_note)
    }
}

/// A shield note as the aggregator holds it. See [`CurvyClient::landed_shield_notes`].
#[derive(Clone, Debug)]
pub struct LandedShield {
    /// The prepared note with the amount the vault committed: the note to record and spend.
    pub note: OwnedNote,
    /// The aggregator's `noteStatus` for it: `1` pending, `2` committed.
    pub status: u8,
}

/// A submission whose final outcome is unknown.
#[derive(Debug)]
pub struct AmbiguousSubmission {
    pub ledger: TxLedger,
    source: ChainError,
}

impl fmt::Display for AmbiguousSubmission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} submission outcome is unknown (tx {}): {}",
            self.ledger.label, self.ledger.tx_hash, self.source
        )
    }
}

impl std::error::Error for AmbiguousSubmission {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Recover the locally-known transaction identity from an ambiguous submission.
pub fn ambiguous_submission(error: &anyhow::Error) -> Option<&AmbiguousSubmission> {
    error.downcast_ref::<AmbiguousSubmission>()
}

/// An ambiguous aggregation with the outputs required for reconciliation.
#[derive(Debug)]
pub struct AmbiguousPixAggregation {
    pub result: PixAggregationResult,
    source: anyhow::Error,
}

impl fmt::Display for AmbiguousPixAggregation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "PIX aggregation outcome is unknown: {}",
            self.source
        )
    }
}

impl std::error::Error for AmbiguousPixAggregation {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

pub fn ambiguous_pix_aggregation(error: &anyhow::Error) -> Option<&AmbiguousPixAggregation> {
    error.downcast_ref::<AmbiguousPixAggregation>()
}

/// Aggregation result with every emitted note in on-chain order.
#[derive(Clone, Debug)]
pub struct PixAggregationResult {
    pub allocations: Vec<OwnedNote>,
    pub change: OwnedNote,
    /// The relayer's gas-reimbursement note, when one was requested.
    pub relayer: Option<OwnedNote>,
    pub emitted_notes: Vec<OwnedNote>,
    pub ledger: Vec<TxLedger>,
}

/// What this client has already spent for one signer.
///
/// Necessary because no backend reports a nonce we can trust immediately after sending: the RPC
/// backend can be asked for the pending count, but an indexer-backed one answers from its own
/// view, which still lags a block it has just seen mined. A deposit sends its aggregation and its
/// commitment about half a second apart, so the second call would read the count from before the
/// first and reuse its nonce.
#[derive(Debug, Default)]
struct SignerNonce {
    /// The next nonce to use, once this client has actually spent one.
    ///
    /// `None` means "ask the chain" — the state before the first send, and what a failed
    /// submission resets to so a wrong guess cannot persist.
    next: Option<u64>,
}

impl SignerNonce {
    /// The nonce to sign with, given what the backend currently reports.
    ///
    /// The larger of the two wins. The chain is authoritative when it is ahead — another signer
    /// shares this key, or our own view is stale — and ours is when the backend has not yet
    /// caught up with what we sent.
    fn resolve(&self, reported: u64) -> u64 {
        self.next.map_or(reported, |next| next.max(reported))
    }

    /// Record that `nonce` reached the chain, whether or not the call itself succeeded.
    ///
    /// A reverted transaction still consumes its nonce, so this is deliberately not conditional
    /// on success.
    fn spent(&mut self, nonce: u64) {
        self.next = Some(nonce.saturating_add(1));
    }

    /// Forget what we believe, so the next send re-derives it from the chain.
    ///
    /// Used when a submission definitively failed. Holding on to a value the chain never saw
    /// would leave every later transaction sitting at a future nonce, mining nothing and saying
    /// nothing — far worse than the reuse this cache exists to prevent.
    fn forget(&mut self) {
        self.next = None;
    }
}

/// Chain adapters used by the client.
pub struct CurvyClient {
    pub blokli: Arc<dyn TxSubmitter>,
    pub direct: Arc<dyn TxSubmitter>,
    pub notes: Arc<dyn NoteIndexSource>,
    pub anchor: Arc<dyn RootAnchor>,
    pub fees: Arc<dyn FeeConfigSource>,
    pub balances: Arc<dyn BalanceReader>,
    pub portals: Arc<dyn PortalDirectory>,
    pub aggregator: String,
    pub portal_factory: String,
    pub chain_id: u64,
    /// The committed notes tree, shared by every operation of this client.
    pub(crate) notes_tree: tokio::sync::Mutex<NotesTreeState>,
    tree_store: Option<Arc<dyn NotesTreeStore>>,
    /// Per-signer transaction locks.
    nonce_locks: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<SignerNonce>>>>,
    proving: Arc<Proving>,
}

impl CurvyClient {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        blokli: Arc<dyn TxSubmitter>,
        direct: Arc<dyn TxSubmitter>,
        notes: Arc<dyn NoteIndexSource>,
        anchor: Arc<dyn RootAnchor>,
        fees: Arc<dyn FeeConfigSource>,
        balances: Arc<dyn BalanceReader>,
        portals: Arc<dyn PortalDirectory>,
        aggregator: String,
        portal_factory: String,
        chain_id: u64,
    ) -> Self {
        Self {
            blokli,
            direct,
            notes,
            anchor,
            fees,
            balances,
            portals,
            aggregator,
            portal_factory,
            chain_id,
            notes_tree: tokio::sync::Mutex::new(NotesTreeState::new()),
            tree_store: None,
            nonce_locks: tokio::sync::Mutex::new(HashMap::new()),
            proving: Arc::new(Proving::new(ProvingConfig::default())),
        }
    }

    /// Run this client's proofs as `config` says: on which threads, and whether circuit
    /// artifacts stay loaded between proofs. Without it the client uses
    /// [`ProvingConfig::default`].
    pub fn with_proving(mut self, config: ProvingConfig) -> Self {
        self.proving = Arc::new(Proving::new(config));
        self
    }

    /// Prove `input` with a bound circuit on the proving pool: the words are derived from the
    /// input, and the proof is refused unless it is bound to them.
    async fn prove_bound(
        &self,
        circuit: fn() -> curvy_witnesscalc::Circuit,
        input: serde_json::Value,
        what: &'static str,
    ) -> Result<BoundCall> {
        let bound = self
            .proving
            .run(what, move |cache| {
                circuit().prove_bound_cached(cache, &input)
            })
            .await?;
        BoundCall::from_bound(&bound)
    }

    /// The aggregator's live tree state (trust anchor), as an anyhow result.
    pub async fn anchor_state(&self) -> Result<curvy_types::AggregatorState> {
        self.anchor.state().await.map_err(|e| anyhow::anyhow!(e))
    }

    /// Direct `noteStatus` read for durable orchestration/recovery layers.
    pub async fn note_status(&self, note_id: &Fr) -> Result<u8> {
        self.anchor
            .note_status(&fr_to_dec(note_id))
            .await
            .map_err(anyhow::Error::new)
    }

    /// The notes a shield of `note` committed, whatever net amount the vault settled on.
    ///
    /// `note` is a prepared shield note, [`PreparedDirectShield::note`] or
    /// [`PreparedDeposit::note`], and `gross` and `kind` the shield it was prepared for. Its amount
    /// is the net the vault's fees gave when it was prepared, but the vault charges the fees in
    /// force when the shield executes. A gas-fee update in between commits the same note (same
    /// owner, token, ephemeral key and view tag) with another amount, and so under another id.
    ///
    /// Looked for, in order:
    ///
    /// 1. the prepared note;
    /// 2. the note at the net amount the fees in force now give. Both are live reads: they see a
    ///    shield as soon as it lands;
    /// 3. the aggregator's `PendingNotes` events from `from_block` up to the index head, matched by
    ///    the note's ephemeral key, view tag and token, and taken only when the event's note id is
    ///    this note's at the event's amount. This finds a shield that landed under fees that have
    ///    since changed again, once the index has reached its block.
    ///
    /// `from_block` must be at or before the first block the shield could have landed in. The
    /// index head read before submitting is; `0` searches the whole history.
    ///
    /// Empty when nothing has landed as far as these reads can see. More than one entry means the
    /// note was shielded more than once, under different fees: each is a note the owner holds.
    /// An error means the reads failed, not that nothing landed.
    ///
    /// Tracks every note it returns, and stops tracking `note` if only other versions landed.
    pub async fn landed_shield_notes(
        &self,
        note: &OwnedNote,
        gross: u128,
        kind: ShieldKind,
        from_block: u64,
    ) -> Result<Vec<LandedShield>> {
        let mut landed: Vec<LandedShield> = Vec::new();
        let mut checked: Vec<Fr> = Vec::new();

        let mut candidates = vec![note.clone()];
        let token_dec = fr_to_dec(&note.token);
        let fees = self.fees.fees().await?;
        // Fees that no longer leave a positive net cannot be the ones a landed shield paid.
        let net_now = shield_net_amount(
            gross,
            fees.deposit_fee_bps,
            parse_portal_deployment_fee(&fees, &token_dec)?,
            parse_gas_fee(&fees, &token_dec)?,
            kind,
        )
        .ok()
        .filter(|net| *net > 0);
        if let Some(net) = net_now {
            candidates.push(OwnedNote {
                amount: u128_fr(net),
                ..note.clone()
            });
        }
        for candidate in candidates {
            let id = candidate.note_id();
            if checked.contains(&id) {
                continue;
            }
            checked.push(id);
            let status = self.note_status(&id).await?;
            if matches!(status, 1 | 2) {
                landed.push(LandedShield {
                    note: candidate,
                    status,
                });
            }
        }

        let head = self.notes.head_block().await?;
        if from_block <= head {
            for event in self.notes.pending_notes(from_block, head).await? {
                for item in event.notes()? {
                    // Compared as parsed field elements, whatever decimal form the index uses.
                    let ephemeral_key = (
                        parse_fr_decimal(&item.ephemeral_key[0], "pending note ephemeral key x")?,
                        parse_fr_decimal(&item.ephemeral_key[1], "pending note ephemeral key y")?,
                    );
                    if ephemeral_key != note.ephemeral_key
                        || item.view_tag != u64::from(note.view_tag)
                        || parse_fr_decimal(&item.token, "pending note token")? != note.token
                    {
                        continue;
                    }
                    let candidate = OwnedNote {
                        amount: parse_fr_decimal(&item.amount, "pending note amount")?,
                        ..note.clone()
                    };
                    let id = candidate.note_id();
                    // The ephemeral key is public: only the note id ties the event to this owner.
                    if parse_fr_decimal(&item.note_id, "pending note id")? != id
                        || checked.contains(&id)
                    {
                        continue;
                    }
                    checked.push(id);
                    // The event says it landed; the live status says it still stands.
                    let status = self.note_status(&id).await?;
                    if matches!(status, 1 | 2) {
                        landed.push(LandedShield {
                            note: candidate,
                            status,
                        });
                    }
                }
            }
        }
        if !landed.is_empty() {
            let notes: Vec<&OwnedNote> = landed.iter().map(|found| &found.note).collect();
            self.track_owned(&notes).await;
            let id = note.note_id();
            if notes.iter().all(|found| found.note_id() != id) {
                self.untrack_notes(&[id]).await;
            }
        }
        Ok(landed)
    }

    /// Resolve an ambiguous shield submission: whether any version of `note` landed.
    async fn wait_for_landed_shield(
        &self,
        note: &OwnedNote,
        gross: u128,
        kind: ShieldKind,
        from_block: u64,
    ) -> bool {
        for _ in 0..20 {
            if self
                .landed_shield_notes(note, gross, kind, from_block)
                .await
                .is_ok_and(|landed| !landed.is_empty())
            {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        false
    }

    /// An EOA's native balance in wei (for end-of-flow asserts).
    pub async fn eth_balance(&self, addr: &str) -> Result<u128> {
        let dec = self
            .balances
            .eth_balance(&addr.to_string())
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        dec.parse().context("parse eth balance")
    }

    /// An address's ERC-20 balance in the token's smallest unit.
    pub async fn erc20_balance(&self, token: &str, owner: &str) -> Result<u128> {
        let dec = self
            .balances
            .erc20_balance(&token.to_string(), &owner.to_string())
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        dec.parse().context("parse ERC-20 balance")
    }

    fn submitter(&self, route: Route) -> &Arc<dyn TxSubmitter> {
        match route {
            Route::Blokli => &self.blokli,
            Route::Direct => &self.direct,
        }
    }

    /// Resolve submission ambiguity from note statuses.
    async fn wait_for_note_statuses(&self, note_ids: &[Fr], accepted: &[u8]) -> bool {
        for _ in 0..20 {
            let mut all_match = true;
            for note_id in note_ids {
                match self.anchor.note_status(&fr_to_dec(note_id)).await {
                    Ok(status) if accepted.contains(&status) => {}
                    _ => {
                        all_match = false;
                        break;
                    }
                }
            }
            if all_match {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        false
    }

    /// Resolve an ambiguous withdrawal response from committed nullifier events.
    async fn wait_for_nullifiers(&self, nullifiers: &[Fr]) -> bool {
        for _ in 0..20 {
            if self.nullifiers_committed(nullifiers).await.unwrap_or(false) {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        false
    }

    /// Whether every supplied nullifier is present in the committed event history.
    pub async fn nullifiers_committed(&self, nullifiers: &[Fr]) -> Result<bool> {
        let wanted = nullifiers.iter().map(fr_to_dec).collect::<Vec<_>>();
        let head = self.notes.head_block().await?;
        let events = self.notes.committed_nullifiers(0, head).await?;
        Ok(wanted.iter().all(|nullifier| {
            events
                .iter()
                .any(|event| event.nullifiers.contains(nullifier))
        }))
    }

    /// Build, sign and submit a call.
    #[allow(clippy::too_many_arguments)]
    async fn submit_call(
        &self,
        signer_priv: &str,
        to: &str,
        calldata: Vec<u8>,
        value: &str,
        gas_limit: u64,
        route: Route,
        label: &str,
    ) -> Result<(TxOutcome, TxLedger)> {
        let signer_addr = curvy_abi::address_of(signer_priv)?;
        let nonce_lock = {
            let mut locks = self.nonce_locks.lock().await;
            Arc::clone(
                locks
                    .entry(signer_addr.clone())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(SignerNonce::default()))),
            )
        };
        // Held across the whole send: the guard both serialises signers and carries what this
        // client has already spent, which is the part a backend's own count cannot be trusted for.
        let mut nonce_state = nonce_lock.lock().await;
        let reported = self.balances.tx_count(&signer_addr).await?;
        let nonce = nonce_state.resolve(reported);
        let gas_price = self
            .balances
            .gas_price()
            .await?
            .checked_mul(2)
            .context("doubled gas price overflows u128")?;
        let raw = curvy_abi::sign_call_tx(curvy_abi::CallTx {
            signer_private_key: signer_priv,
            to,
            calldata,
            value,
            nonce,
            gas_limit,
            gas_price,
            chain_id: self.chain_id,
        })?;
        let sub = self.submitter(route);
        let ledger = TxLedger {
            label: label.to_string(),
            backend: sub.backend().to_string(),
            tx_hash: format!("0x{}", hex::encode(Keccak256::digest(&raw.0))),
        };
        let outcome = match sub.submit(&raw).await {
            Ok(outcome) => outcome,
            Err(
                source @ (ChainError::Transport(_)
                | ChainError::Ambiguous(_)
                | ChainError::Decode(_)),
            ) => {
                // Deliberately leaves the cached nonce alone. The transaction may or may not have
                // landed, and of the two ways to be wrong, reusing a spent nonce is the one that
                // fails loudly and recoverably; skipping one strands every transaction after it.
                return Err(AmbiguousSubmission { ledger, source }.into());
            }
            Err(error) => {
                // A definite refusal: nothing was mined under this nonce, and our guess may be
                // what the backend rejected. Re-derive it from the chain next time.
                nonce_state.forget();
                return Err(anyhow::Error::new(error).context(format!("{label} submit")));
            }
        };
        // Mined. The nonce is spent even if the call itself reverted below.
        nonce_state.spent(nonce);
        if !outcome.tx_hash.eq_ignore_ascii_case(&ledger.tx_hash) {
            return Err(AmbiguousSubmission {
                source: ChainError::Decode(format!(
                    "backend returned tx hash {} for locally signed {}",
                    outcome.tx_hash, ledger.tx_hash
                )),
                ledger,
            }
            .into());
        }
        if !outcome.status {
            bail!("{label}: tx {} reverted", outcome.tx_hash);
        }
        Ok((outcome, ledger))
    }

    // Deposit.

    /// Fix the shield note and portal address without sending a transaction.
    pub async fn prepare_deposit(
        &self,
        recipient: &Account,
        gross: u128,
        token: u64,
        recovery: &str,
    ) -> Result<PreparedDeposit> {
        let fees = self.fees.fees().await?;
        let token_fr = Fr::from(token);
        let token_dec = token.to_string();
        let sealed = seal_note(&recipient.identity(), u128_fr(gross), token_fr)?;
        let owner_hash_dec = fr_to_dec(&sealed.owner_hash());
        let portal_deployment = parse_portal_deployment_fee(&fees, &token_dec)?;
        let pending_commit = parse_gas_fee(&fees, &token_dec)?;
        let net = shield_net_amount(
            gross,
            fees.deposit_fee_bps,
            portal_deployment,
            pending_commit,
            ShieldKind::Portal,
        )?;
        let onchain_note = OnchainNote {
            owner_hash: owner_hash_dec.clone(),
            token: token_dec,
            amount: gross.to_string(),
            ephemeral_key: [
                fr_to_dec(&sealed.ephemeral_key.0),
                fr_to_dec(&sealed.ephemeral_key.1),
            ],
            view_tag: sealed.view_tag as u64,
        };
        let portal_address = self
            .portals
            .entry_portal_address(&owner_hash_dec, &recovery.to_string())
            .await?;
        let note = OwnedNote {
            amount: u128_fr(net),
            ..sealed
        };
        self.track_owned(&[&note]).await;
        Ok(PreparedDeposit {
            note,
            onchain_note,
            portal_address,
            gross,
            recovery: recovery.to_string(),
        })
    }

    /// Fund a persisted shield portal.
    pub async fn fund_prepared_deposit(
        &self,
        prepared: &PreparedDeposit,
        funder_priv: &str,
        route: Route,
    ) -> Result<TxLedger> {
        let funding = self
            .submit_call(
                funder_priv,
                &prepared.portal_address,
                vec![],
                &prepared.gross.to_string(),
                60_000,
                route,
                "shield:fund-portal",
            )
            .await;
        match funding {
            Ok((_outcome, ledger)) => Ok(ledger),
            Err(error) => {
                let Some(ambiguous) = ambiguous_submission(&error) else {
                    return Err(error);
                };
                let recovered = ambiguous.ledger.clone();
                for _ in 0..20 {
                    if self
                        .eth_balance(&prepared.portal_address)
                        .await
                        .is_ok_and(|balance| balance >= prepared.gross)
                    {
                        return Ok(recovered);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                Err(error)
            }
        }
    }

    /// Fund a persisted shield portal with an ERC-20 transfer.
    pub async fn fund_prepared_deposit_erc20(
        &self,
        prepared: &PreparedDeposit,
        token_address: &str,
        funder_priv: &str,
        route: Route,
    ) -> Result<TxLedger> {
        let calldata = curvy_abi::encode_erc20_transfer(&prepared.portal_address, prepared.gross)?;
        let funding = self
            .submit_call(
                funder_priv,
                token_address,
                calldata,
                "0",
                ERC20_TRANSFER_GAS_LIMIT,
                route,
                "shield:fund-portal-erc20",
            )
            .await;
        match funding {
            Ok((_outcome, ledger)) => Ok(ledger),
            Err(error) => {
                let Some(ambiguous) = ambiguous_submission(&error) else {
                    return Err(error);
                };
                let recovered = ambiguous.ledger.clone();
                for _ in 0..20 {
                    if self
                        .erc20_balance(token_address, &prepared.portal_address)
                        .await
                        .is_ok_and(|balance| balance >= prepared.gross)
                    {
                        return Ok(recovered);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                Err(error)
            }
        }
    }

    /// Deploy and shield a funded portal.
    pub async fn shield_prepared_deposit(
        &self,
        prepared: &PreparedDeposit,
        operator_priv: &str,
        route: Route,
    ) -> Result<TxLedger> {
        let calldata =
            curvy_abi::encode_deploy_shield_portal(&prepared.onchain_note, &prepared.recovery)?;
        // Where an ambiguous submission's note would first show up. An unreadable head only
        // widens the search.
        let from_block = self.notes.head_block().await.unwrap_or(0);
        let deployed = self
            .submit_call(
                operator_priv,
                &self.portal_factory,
                calldata,
                "0",
                2_000_000,
                route,
                "shield:deploy+shield",
            )
            .await;
        match deployed {
            Ok((_outcome, ledger)) => Ok(ledger),
            Err(error) => {
                let Some(ambiguous) = ambiguous_submission(&error) else {
                    return Err(error);
                };
                let recovered = ambiguous.ledger.clone();
                if self
                    .wait_for_landed_shield(
                        &prepared.note,
                        prepared.gross,
                        ShieldKind::Portal,
                        from_block,
                    )
                    .await
                {
                    Ok(recovered)
                } else {
                    Err(error)
                }
            }
        }
    }

    // Direct shield (no entry portal).

    /// Fix the shield note without sending a transaction, for a deposit that will be paid
    /// straight to the aggregator.
    ///
    /// Unlike [`prepare_deposit`](Self::prepare_deposit) this deploys nothing, so the vault does
    /// not charge the `portalDeployment` gas-fee leg and the net note is correspondingly larger.
    /// Requires `directShieldEnabled` on the aggregator; a chain with the gate closed reverts
    /// with `DirectShieldDisabled()`.
    pub async fn prepare_direct_shield(
        &self,
        recipient: &Account,
        gross: u128,
        token: u64,
    ) -> Result<PreparedDirectShield> {
        let fees = self.fees.fees().await?;
        let token_fr = Fr::from(token);
        let token_dec = token.to_string();
        let sealed = seal_note(&recipient.identity(), u128_fr(gross), token_fr)?;
        let pending_commit = parse_gas_fee(&fees, &token_dec)?;
        // `portal_deployment` is passed as zero rather than looked up: `ShieldKind::Direct`
        // discards it anyway, and reading a fee this call never pays would only invite the two
        // to drift apart.
        let net = shield_net_amount(
            gross,
            fees.deposit_fee_bps,
            0,
            pending_commit,
            ShieldKind::Direct,
        )?;
        if net == 0 {
            anyhow::bail!(
                "a direct shield of {gross} nets zero after {pending_commit} commitment fee and \
                 the {} bps deposit fee; the vault rejects a non-positive net amount",
                fees.deposit_fee_bps
            );
        }
        let onchain_note = OnchainNote {
            owner_hash: fr_to_dec(&sealed.owner_hash()),
            token: token_dec,
            amount: gross.to_string(),
            ephemeral_key: [
                fr_to_dec(&sealed.ephemeral_key.0),
                fr_to_dec(&sealed.ephemeral_key.1),
            ],
            view_tag: sealed.view_tag as u64,
        };
        let note = OwnedNote {
            amount: u128_fr(net),
            ..sealed
        };
        self.track_owned(&[&note]).await;
        Ok(PreparedDirectShield {
            note,
            onchain_note,
            gross,
        })
    }

    /// Approve the **vault** to pull `prepared.gross` for a direct shield, if it may not already.
    ///
    /// The vault, not the aggregator, is the spender: the aggregator forwards its caller as
    /// `from` and the vault is what calls `safeTransferFrom`. Approving the aggregator instead
    /// leaves the shield reverting inside the vault.
    ///
    /// Returns `Ok(None)` when the existing allowance already covers the amount. A non-zero but
    /// insufficient allowance is reset to zero first, for tokens that refuse a direct
    /// re-approval.
    pub async fn approve_for_direct_shield(
        &self,
        prepared: &PreparedDirectShield,
        token_address: &str,
        vault_address: &str,
        funder_priv: &str,
        route: Route,
    ) -> Result<Option<TxLedger>> {
        let owner = curvy_abi::address_of(funder_priv)?;
        // A backend that cannot read allowances (an indexer-backed one) reports `Unsupported`.
        // Approving unconditionally is correct there, just wasteful — failing would not be.
        let allowance = match self
            .balances
            .erc20_allowance(
                &token_address.to_string(),
                &owner,
                &vault_address.to_string(),
            )
            .await
        {
            Ok(dec) => dec.parse::<u128>().context("parse ERC-20 allowance")?,
            Err(curvy_chain_api::ChainError::Unsupported(_)) => 0,
            Err(error) => return Err(anyhow::anyhow!(error)),
        };
        if allowance >= prepared.gross {
            return Ok(None);
        }
        if allowance > 0 {
            let reset = curvy_abi::encode_erc20_approve(vault_address, 0)?;
            self.submit_call(
                funder_priv,
                token_address,
                reset,
                "0",
                100_000,
                route,
                "shield:approve-reset",
            )
            .await?;
        }
        let calldata = curvy_abi::encode_erc20_approve(vault_address, prepared.gross)?;
        let (_outcome, ledger) = self
            .submit_call(
                funder_priv,
                token_address,
                calldata,
                "0",
                100_000,
                route,
                "shield:approve",
            )
            .await?;
        Ok(Some(ledger))
    }

    /// Submit a prepared direct shield from a plain EOA.
    ///
    /// A caller whose funds live behind a smart account submits
    /// [`PreparedDirectShield::calldata`] itself instead.
    pub async fn submit_direct_shield(
        &self,
        prepared: &PreparedDirectShield,
        funder_priv: &str,
        route: Route,
    ) -> Result<TxLedger> {
        let calldata = prepared.calldata()?;
        // Where an ambiguous submission's note would first show up. An unreadable head only
        // widens the search.
        let from_block = self.notes.head_block().await.unwrap_or(0);
        let submitted = self
            .submit_call(
                funder_priv,
                &self.aggregator,
                calldata,
                "0",
                1_000_000,
                route,
                "shield:direct",
            )
            .await;
        match submitted {
            Ok((_outcome, ledger)) => Ok(ledger),
            Err(error) => {
                // Same reasoning as `shield_prepared_deposit`: an ambiguous submission is only a
                // failure if the note never appeared.
                let Some(ambiguous) = ambiguous_submission(&error) else {
                    return Err(error);
                };
                let recovered = ambiguous.ledger.clone();
                if self
                    .wait_for_landed_shield(
                        &prepared.note,
                        prepared.gross,
                        ShieldKind::Direct,
                        from_block,
                    )
                    .await
                {
                    Ok(recovered)
                } else {
                    Err(error)
                }
            }
        }
    }

    /// Fund, deploy and shield a deterministic entry portal.
    ///
    /// This convenience method has no durable journal. Production callers must persist
    /// [`PreparedDeposit`] and use the two staged methods so a crash after funding does
    /// not lose the only handle to that portal.
    #[deprecated(note = "persist prepare_deposit, then call the two staged methods")]
    #[allow(clippy::too_many_arguments)]
    pub async fn deposit(
        &self,
        recipient: &Account,
        gross: u128,
        token: u64,
        operator_priv: &str,
        recovery: &str,
        funding_route: Route,
        protocol_route: Route,
    ) -> Result<(OwnedNote, Vec<TxLedger>)> {
        let prepared = self
            .prepare_deposit(recipient, gross, token, recovery)
            .await?;
        let funding = self
            .fund_prepared_deposit(&prepared, operator_priv, funding_route)
            .await?;
        let shield = self
            .shield_prepared_deposit(&prepared, operator_priv, protocol_route)
            .await?;
        Ok((prepared.note, vec![funding, shield]))
    }

    /// Compatibility wrapper that uses one backend for both deposit transactions.
    #[deprecated(note = "persist prepare_deposit, then call the two staged methods")]
    pub async fn shield(
        &self,
        recipient: &Account,
        gross: u128,
        token: u64,
        operator_priv: &str,
        recovery: &str,
        route: Route,
    ) -> Result<(OwnedNote, Vec<TxLedger>)> {
        let prepared = self
            .prepare_deposit(recipient, gross, token, recovery)
            .await?;
        let funding = self
            .fund_prepared_deposit(&prepared, operator_priv, route)
            .await?;
        let shield = self
            .shield_prepared_deposit(&prepared, operator_priv, route)
            .await?;
        Ok((prepared.note, vec![funding, shield]))
    }

    // Note-tree synchronization.

    /// Keep the notes tree in `store` between runs.
    ///
    /// The stored tree is read on the first sync and written after every sync that
    /// changed it. Store errors fail the sync that hit them.
    pub fn with_tree_store(mut self, store: Arc<dyn NotesTreeStore>) -> Self {
        self.notes_tree.get_mut().reload();
        self.tree_store = Some(store);
        self
    }

    /// Bring the local notes tree up to the indexer and reconcile it against the chain.
    ///
    /// Reads only the notes committed since the previous sync. Tracked notes are placed in
    /// the tree, so later proofs for them need no further reads.
    pub async fn sync(&self) -> Result<SyncStatus> {
        let mut state = self.notes_tree.lock().await;
        self.sync_locked(&mut state, None).await
    }

    /// Keep inclusion paths for `notes`, so spending them needs no shard reads.
    ///
    /// Takes effect at the next sync. Notes this client prepares or scans, and the change
    /// notes of its aggregations, are tracked without this call.
    pub async fn track_notes(&self, notes: &[TrackedNote]) {
        self.notes_tree.lock().await.track(notes);
    }

    /// Stop keeping inclusion paths for `note_ids`. Inputs of a confirmed spend are
    /// untracked without this call.
    pub async fn untrack_notes(&self, note_ids: &[Fr]) {
        self.notes_tree.lock().await.untrack(note_ids);
    }

    /// Sync, then the leaf index of each of `note_ids` in that same tree, `None` for a note not
    /// in it.
    ///
    /// The ids stay tracked until [`Self::untrack_notes`], so asking again is cheap.
    pub async fn committed_leaf_indices(
        &self,
        note_ids: &[Fr],
    ) -> Result<(SyncStatus, Vec<Option<u64>>)> {
        let (status, proofs) = self.note_proofs(note_ids).await?;
        let indices = proofs
            .into_iter()
            .map(|proof| proof.map(|proof| proof.leaf_index))
            .collect();
        Ok((status, indices))
    }

    /// The leaf index of each of `note_ids` in the notes tree at the backend's latest
    /// checkpoint, `None` for a note not in it, with that checkpoint's status.
    ///
    /// Does not wait for the chain to match the checkpoint, so it also answers while the chain is
    /// ahead of it. A note the aggregator does not report as committed yet may count as absent
    /// until it does. A proof needs the matching tree of [`Self::committed_leaf_indices`]. The
    /// ids stay tracked until [`Self::untrack_notes`].
    pub async fn checkpoint_leaf_indices(
        &self,
        note_ids: &[Fr],
    ) -> Result<(SyncStatus, Vec<Option<u64>>)> {
        let mut state = self.notes_tree.lock().await;
        state.track(
            &note_ids
                .iter()
                .copied()
                .map(TrackedNote::new)
                .collect::<Vec<_>>(),
        );
        self.load_tree(&mut state).await?;
        if !state.refresh(self.notes.as_ref()).await? {
            bail!("sync: index did not reconcile with its own checkpoint root");
        }
        state
            .resolve(self.notes.as_ref(), self.anchor.as_ref(), Some(note_ids))
            .await?;
        let indices = state
            .proofs(note_ids)
            .into_iter()
            .map(|proof| proof.map(|proof| proof.leaf_index))
            .collect();
        Ok((state.status(), indices))
    }

    /// Bring the tree to the chain's state and save it. `wanted` limits the tracked notes that
    /// are looked up in completed shards, see [`NotesTreeState::resolve`].
    async fn sync_locked(
        &self,
        state: &mut NotesTreeState,
        wanted: Option<&[Fr]>,
    ) -> Result<SyncStatus> {
        self.load_tree(state).await?;
        let mut consistent = false;
        let mut chain_state = curvy_types::AggregatorState::default();
        for _ in 0..20 {
            consistent = state.refresh(self.notes.as_ref()).await?;
            chain_state = self.anchor.state().await?;
            let status = state.status();
            if consistent
                && chain_state.current_note_index == status.leaf_count
                && chain_state.current_notes_root == fr_to_dec(&status.notes_root)
            {
                state
                    .resolve(self.notes.as_ref(), self.anchor.as_ref(), wanted)
                    .await?;
                self.save_tree(state).await?;
                return Ok(status);
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        let status = state.status();
        bail!(
            "sync: index did not reconcile after retries: {} indexed leaves build root {} ({}); \
             chain noteIndex {} has root {}. A fresh Anvil paired with persisted Blokli SQLite \
             files is stale; start the stack with a new /data directory",
            status.leaf_count,
            fr_to_dec(&status.notes_root),
            if consistent {
                "matches the index"
            } else {
                "differs from the index"
            },
            chain_state.current_note_index,
            chain_state.current_notes_root,
        )
    }

    async fn load_tree(&self, state: &mut NotesTreeState) -> Result<()> {
        if !state.needs_load() {
            return Ok(());
        }
        let Some(store) = &self.tree_store else {
            state.mark_loaded();
            return Ok(());
        };
        // A failed load is tried again by the next sync, so it never replaces the stored tree.
        let bytes = store.load().await.context("load the notes tree")?;
        // Bytes from another chain or an unreadable format leave the client cold.
        let restored = bytes.and_then(|bytes| {
            NotesTreeState::decode(&bytes, self.chain_id, &self.aggregator)
                .ok()
                .flatten()
        });
        match restored {
            Some(restored) => state.restore(restored),
            None => state.mark_loaded(),
        }
        Ok(())
    }

    async fn save_tree(&self, state: &mut NotesTreeState) -> Result<()> {
        let Some(store) = &self.tree_store else {
            return Ok(());
        };
        if !state.needs_save() {
            return Ok(());
        }
        if let Some(bytes) = state.encode(self.chain_id, &self.aggregator)? {
            store.save(&bytes).await.context("save the notes tree")?;
        }
        state.mark_saved();
        Ok(())
    }

    /// Sync, then the inclusion paths of `note_ids` against that tree's root; `None` for a note
    /// not in it. The ids become tracked.
    async fn note_proofs(&self, note_ids: &[Fr]) -> Result<(SyncStatus, Vec<Option<Proof>>)> {
        let mut state = self.notes_tree.lock().await;
        let tracked: Vec<TrackedNote> = note_ids.iter().copied().map(TrackedNote::new).collect();
        state.track(&tracked);
        let status = self.sync_locked(&mut state, Some(note_ids)).await?;
        Ok((status, state.proofs(note_ids)))
    }

    /// Sync, then the tree's frontier for appending `pending_ids`. Fails if the synced tree
    /// is known to hold one of them.
    async fn commitment_frontier(&self, pending_ids: &[Fr]) -> Result<NotesFrontier> {
        let mut state = self.notes_tree.lock().await;
        self.sync_locked(&mut state, Some(&[])).await?;
        if let Some(note_id) = pending_ids.iter().find(|id| state.holds(**id)) {
            bail!("commit: note {} is already committed", fr_to_dec(note_id));
        }
        state.commitment_frontier()
    }

    /// Fails if the aggregator reports any of `note_ids` as committed.
    async fn ensure_not_committed(&self, note_ids: &[Fr]) -> Result<()> {
        for chunk in note_ids.chunks(STATUS_READS) {
            let mut reads = tokio::task::JoinSet::new();
            for note_id in chunk {
                let anchor = Arc::clone(&self.anchor);
                let note_id = fr_to_dec(note_id);
                reads.spawn(async move {
                    let status = anchor.note_status(&note_id).await;
                    (note_id, status)
                });
            }
            while let Some(read) = reads.join_next().await {
                let (note_id, status) = read.context("commit: read a note status")?;
                if status? == NOTE_INCLUDED {
                    bail!("commit: note {note_id} is already committed");
                }
            }
        }
        Ok(())
    }

    /// Tracks the notes that carry value; one that does not is never spent.
    async fn track_owned(&self, notes: &[&OwnedNote]) {
        let tracked: Vec<TrackedNote> = notes
            .iter()
            .filter(|note| note.amount != Fr::from(0u64))
            .map(|note| TrackedNote::new(note.note_id()))
            .collect();
        self.track_notes(&tracked).await;
    }

    // Pending-note commitments.

    /// Commit pending note ids into the notes tree.
    ///
    /// Takes up to [`MAX_COMMIT_NOTES`] (256) ids, and posts only those ids. Fails before
    /// proving if the synced tree is known to hold one of them, or the aggregator reports one as
    /// committed.
    ///
    /// `family` is the family the aggregator released the pending-notes circuit under: `Pix` on
    /// Gnosis, `Core` on the other chains. An aggregator that has not released it reverts the
    /// transaction (`CircuitVersionNotReleased`); `latestCircuitVersion(family)` in
    /// `curvy_abi::bindings::aggregator` reads the version it has released.
    pub async fn commit(
        &self,
        pending_ids: &[Fr],
        family: CircuitFamily,
        operator_priv: &str,
        route: Route,
    ) -> Result<Vec<TxLedger>> {
        if pending_ids.len() > BATCH_SIZE {
            bail!(
                "commit takes at most {BATCH_SIZE} note ids per proof, got {}",
                pending_ids.len()
            );
        }
        if pending_ids.is_empty() {
            return Ok(Vec::new());
        }
        if pending_ids.iter().any(|id| *id == Fr::from(0u64)) {
            bail!("commit note ids must be non-zero");
        }
        if pending_ids
            .iter()
            .enumerate()
            .any(|(index, id)| pending_ids[..index].contains(id))
        {
            bail!("commit cannot include the same note id twice");
        }

        let mut tree = self.commitment_frontier(pending_ids).await?;
        self.ensure_not_committed(pending_ids).await?;
        // Appends the ids to the frontier and binds the words the contract will hash:
        // [paddedIds..., currentRoot, newRoot, currentIndex, newIndex].
        let pending = build_bound_pending_commitment(&mut tree, BATCH_SIZE, pending_ids)
            .context("pending-notes commitment")?;
        let note_ids = pending.note_ids().iter().map(fr_to_dec).collect::<Vec<_>>();
        let new_root = fr_to_dec(&pending.new_notes_root);

        let bound = self
            .proving
            .run("pending-notes commitment", move |cache| {
                curvy_witnesscalc::pending::prove_cached(cache, &pending)
            })
            .await?;
        let proof = curvy_abi::proof_from_snarkjs(&bound.proof_json)?;

        let circuit = match family {
            CircuitFamily::Core => CORE_CIRCUIT,
            CircuitFamily::Pix => PIX_CIRCUIT,
        };
        let calldata = curvy_abi::encode_commit_pending_notes(
            BATCH_SIZE as u64,
            circuit,
            &note_ids,
            &new_root,
            &bound.commitment_dec(),
            &proof,
        )?;
        let gas_limit = COMMIT_GAS_BASE + COMMIT_GAS_PER_NOTE * pending_ids.len() as u64;
        let submitted = self
            .submit_call(
                operator_priv,
                &self.aggregator,
                calldata,
                "0",
                gas_limit,
                route,
                "commit",
            )
            .await;
        let ledger = match submitted {
            Ok((_outcome, ledger)) => ledger,
            Err(error) => {
                let Some(ambiguous) = ambiguous_submission(&error) else {
                    return Err(error);
                };
                let recovered = ambiguous.ledger.clone();
                if !self.wait_for_note_statuses(pending_ids, &[2]).await {
                    return Err(error);
                }
                recovered
            }
        };

        // The receipt confirms the signed call.
        Ok(vec![ledger])
    }

    /// Minimum aggregation input under the current fee configuration.
    pub async fn pix_minimum_input(
        &self,
        token: &Fr,
        allocation_total: u128,
        relayer_amount: u128,
    ) -> Result<u128> {
        let fees = self.fees.fees().await?;
        let token_decimal = fr_to_dec(token);
        minimum_pix_input_value(
            allocation_total,
            relayer_amount,
            parse_gas_fee(&fees, &token_decimal)?,
            parse_protocol_fee(&fees)?,
        )
    }

    // Aggregation.

    /// Aggregate a committed note into a recipient note, change and a fee note.
    ///
    /// Proves the single aggregation `(2,3)` under `Core` version 1. An aggregator that does not
    /// release the `Core` family, as on Gnosis, reverts the transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn aggregate(
        &self,
        spender: &Account,
        note_a: &OwnedNote,
        recipient: &Identity,
        amount_to_b: u128,
        fee_recipient: Option<&Identity>,
        submitter_priv: &str,
        route: Route,
    ) -> Result<(OwnedNote, Vec<TxLedger>)> {
        let b_note = seal_note(recipient, u128_fr(amount_to_b), note_a.token)?;
        self.aggregate_with_output(
            spender,
            note_a,
            b_note,
            amount_to_b,
            fee_recipient,
            submitter_priv,
            route,
        )
        .await
    }

    /// Allocate value to a known BabyJubJub owner.
    ///
    /// Proves the single aggregation under `Core` version 1, as [`Self::aggregate`] does.
    #[allow(clippy::too_many_arguments)]
    pub async fn aggregate_to_known_owner(
        &self,
        spender: &Account,
        note_a: &OwnedNote,
        recipient: KnownOwner,
        amount_to_recipient: u128,
        fee_recipient: Option<&Identity>,
        submitter_priv: &str,
        route: Route,
    ) -> Result<(OwnedNote, Vec<TxLedger>)> {
        let output = seal_known_owner(recipient, u128_fr(amount_to_recipient), note_a.token);
        self.aggregate_with_output(
            spender,
            note_a,
            output,
            amount_to_recipient,
            fee_recipient,
            submitter_priv,
            route,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn aggregate_with_output(
        &self,
        spender: &Account,
        note_a: &OwnedNote,
        b_note: OwnedNote,
        amount_to_b: u128,
        fee_recipient: Option<&Identity>,
        submitter_priv: &str,
        route: Route,
    ) -> Result<(OwnedNote, Vec<TxLedger>)> {
        if note_a.amount == Fr::from(0u64) {
            bail!("aggregation input must have a non-zero amount");
        }
        if note_a.owner_pub != spender.bjj_pub {
            bail!("aggregation input is not owned by the spender");
        }
        if amount_to_b == 0 || b_note.amount != u128_fr(amount_to_b) {
            bail!("aggregation recipient amount must be non-zero and match its note");
        }
        if b_note.token != note_a.token {
            bail!("aggregation input and output must use one token");
        }
        let fees = self.fees.fees().await?;
        let token = note_a.token;
        let token_dec = fr_to_dec(&token);

        // Build the input inclusion proof.
        let (SyncStatus { notes_root, .. }, mut proofs) =
            self.note_proofs(&[note_a.note_id()]).await?;
        let a_proof = proofs
            .pop()
            .flatten()
            .context("aggregate: note A not found in committed tree (commit first?)")?;

        // Calculate circuit values.
        let net = fr_u128(&note_a.amount)?;
        let gas_fee = parse_gas_fee(&fees, &token_dec)?;
        let protocol_fee_per_thousand = parse_protocol_fee(&fees)?;
        let spent_to_others = amount_to_b; // B != spender
        let protocol_fee = spent_to_others
            .checked_mul(protocol_fee_per_thousand)
            .context("aggregate: protocol fee overflow")?
            / 1000;
        let fee_amount = gas_fee
            .checked_add(protocol_fee)
            .context("aggregate: total fee overflow")?;
        let outgoing = amount_to_b
            .checked_add(fee_amount)
            .context("aggregate: amount plus fee overflow")?;
        let change = net
            .checked_sub(outgoing)
            .context("aggregate: note value too small for amount+fee")?;

        // Seed for the input padding note.
        let seed = curvy_core::field::fr_to_be_32(&note_a.shared_secret);

        // Outputs: recipient, change and pad, ordered by note id. Inputs: note and pad.
        let change_note = seal_note(&spender.identity(), u128_fr(change), token)?;
        let mut outputs = vec![b_note.clone(), change_note.clone()];
        pad_outputs(
            &mut outputs,
            SINGLE_MAX_OUTPUTS as usize,
            spender.bjj_pub,
            token,
        )?;
        let output_notes = outputs.iter().map(OwnedNote::to_core).collect::<Vec<_>>();

        let pad_in = zero_pad_note(spender.bjj_pub, token, &seed, 2);
        let input_notes = vec![note_a.to_core(), pad_in.to_core()];
        let input_proofs = vec![
            a_proof,
            Proof {
                leaf_index: 0,
                siblings: vec![Fr::from(0u64); TREE_DEPTH],
            },
        ];

        // Fee note owned by the on-chain feeNotePublicKey.
        let fee_pub = (
            parse_fr_decimal(&fees.fee_note_public_key[0], "fee public key x")?,
            parse_fr_decimal(&fees.fee_note_public_key[1], "fee public key y")?,
        );
        let fee_n = fee_note(fee_recipient, fee_pub, u128_fr(fee_amount), token)?;

        let w = build_aggregation(
            &input_notes,
            &input_proofs,
            &output_notes,
            &fee_n.to_core(),
            &spender.k,
            spender.bjj_pub,
            notes_root,
            u128_fr(protocol_fee_per_thousand),
            u128_fr(gas_fee),
            fee_pub,
        )
        .context("aggregation witness")?;
        // The circuit proves the gas fee against the on-chain root: the path and root come from
        // the live fee table.
        let mut input = serde_json::to_value(&w)?;
        let (gas_fee_siblings, gas_fee_root) = real_gas_fee_proof(&fees, &token_dec)?;
        if gas_fee_root != fees.commitment_fee_root {
            bail!(
                "aggregate: rebuilt gas-fee root {gas_fee_root} != on-chain commitmentFeeRoot {}",
                fees.commitment_fee_root
            );
        }
        input["gasFeeSiblings"] = gas_fee_siblings.into();
        input["commitPendingNotesGasFeeRoot"] = gas_fee_root.into();
        let bound = self
            .prove_bound(
                curvy_witnesscalc::Circuit::aggregation,
                input,
                "aggregation",
            )
            .await?;

        let calldata = curvy_abi::encode_submit_aggregation(
            SINGLE_MAX_INPUTS,
            SINGLE_MAX_OUTPUTS,
            CORE_CIRCUIT,
            &bound.words,
            &bound.commitment,
            &bound.proof,
        )?;
        let submitted = self
            .submit_call(
                submitter_priv,
                &self.aggregator,
                calldata,
                "0",
                3_000_000,
                route,
                "aggregate",
            )
            .await;
        let ledger = match submitted {
            Ok((_outcome, ledger)) => ledger,
            Err(error) => {
                let Some(ambiguous) = ambiguous_submission(&error) else {
                    return Err(error);
                };
                let recovered = ambiguous.ledger.clone();
                if !self
                    .wait_for_note_statuses(&[b_note.note_id()], &[1, 2])
                    .await
                {
                    return Err(error);
                }
                recovered
            }
        };
        self.track_owned(&[&change_note]).await;
        self.untrack_notes(&[note_a.note_id()]).await;
        Ok((b_note, vec![ledger]))
    }

    /// Prove verifier profile `(2, 9)` — allocations, change, an optional stealth relayer note
    /// and a fee note — without submitting it.
    ///
    /// Split from submission so the proof can be handed to Curvy's off-chain relayer, which takes
    /// the proof and its words rather than a signed transaction. A caller that pays its own gas
    /// wants [`aggregate_pix_allocations`](Self::aggregate_pix_allocations) instead.
    ///
    /// `relayer` is the gas-reimbursement note a relayer requires: a stealth output addressed to
    /// its operator, worth at least the operator's live gas quote. It is unrelated to *how* the
    /// proof is submitted — a self-submitting caller passes `None`.
    #[allow(clippy::too_many_arguments)]
    pub async fn build_pix_aggregation(
        &self,
        spender: &Account,
        input_notes: &[OwnedNote],
        allocations: &[(crate::account::ScanRecipient, u128)],
        relayer: Option<(&Identity, u128)>,
        fee_recipient: Option<&Identity>,
    ) -> Result<PixAggregationRequest> {
        if input_notes.is_empty() || input_notes.len() > PIX_AGGREGATION_MAX_INPUTS as usize {
            bail!("PIX aggregation requires one or two committed input notes");
        }
        // Regular-output budget: allocations + change + (relayer).
        let reserved = if relayer.is_some() { 2 } else { 1 };
        let max_allocations = PIX_AGGREGATION_MAX_OUTPUTS as usize - reserved;
        if allocations.is_empty() || allocations.len() > max_allocations {
            bail!(
                "PIX aggregation requires between one and {max_allocations} allocations \
                 ({} regular outputs, {reserved} reserved for change{})",
                PIX_AGGREGATION_MAX_OUTPUTS,
                if relayer.is_some() {
                    " and the relayer"
                } else {
                    ""
                }
            );
        }
        if relayer.is_some_and(|(_, amount)| amount == 0) {
            bail!("PIX relayer note must carry a non-zero gas reimbursement");
        }

        let token = input_notes[0].token;
        for note in input_notes {
            if note.amount == Fr::from(0u64) {
                bail!("PIX aggregation inputs must have non-zero amounts");
            }
            if note.token != token {
                bail!("PIX aggregation inputs must use one token");
            }
            if note.owner_pub != spender.bjj_pub {
                bail!("PIX aggregation input is not owned by the funding account");
            }
        }
        for (recipient, amount) in allocations {
            if *amount == 0 {
                bail!("PIX allocation amounts must be non-zero");
            }
            if recipient.owner_pub == spender.bjj_pub {
                bail!("PIX allocation owner must differ from the funding account");
            }
        }
        // The relayer note contributes to the non-spender fee base.
        if relayer.is_some_and(|(identity, _)| identity.bjj_pub == spender.bjj_pub) {
            bail!("PIX relayer owner must differ from the funding account");
        }

        let input_ids: Vec<Fr> = input_notes.iter().map(OwnedNote::note_id).collect();
        let (SyncStatus { notes_root, .. }, proofs) = self.note_proofs(&input_ids).await?;
        let mut circuit_inputs = Vec::with_capacity(PIX_AGGREGATION_MAX_INPUTS as usize);
        let mut input_proofs = Vec::with_capacity(PIX_AGGREGATION_MAX_INPUTS as usize);
        for ((note, note_id), proof) in input_notes.iter().zip(&input_ids).zip(proofs) {
            let proof = proof.context("PIX aggregation input not found in committed tree")?;
            if circuit_inputs
                .iter()
                .any(|input: &curvy_core::witness::Note| input.id() == *note_id)
            {
                bail!("PIX aggregation cannot spend the same note twice");
            }
            circuit_inputs.push(note.to_core());
            input_proofs.push(proof);
        }

        let fees = self.fees.fees().await?;
        let token_decimal = fr_to_dec(&token);
        let gas_fee = parse_gas_fee(&fees, &token_decimal)?;
        let protocol_fee_per_thousand = parse_protocol_fee(&fees)?;
        let allocation_total = allocations.iter().try_fold(0u128, |total, (_, amount)| {
            total
                .checked_add(*amount)
                .context("PIX allocation total overflow")
        })?;
        let input_total = input_notes.iter().try_fold(0u128, |total, note| {
            total
                .checked_add(fr_u128(&note.amount)?)
                .context("PIX input total overflow")
        })?;
        let relayer_amount = relayer.map_or(0, |(_, amount)| amount);
        let PixValueSplit {
            fee_amount,
            change_amount,
            ..
        } = pix_value_split(
            input_total,
            allocation_total,
            relayer_amount,
            gas_fee,
            protocol_fee_per_thousand,
        )?;

        let allocation_notes = allocations
            .iter()
            .map(|(recipient, amount)| {
                seal_note_for_owner(
                    &recipient.viewer,
                    recipient.owner_pub,
                    u128_fr(*amount),
                    token,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        let change = seal_note(&spender.identity(), u128_fr(change_amount), token)?;
        // Stealth-sealed, so the operator's paymaster can discover it by scanning.
        let relayer_note = relayer
            .map(|(identity, amount)| seal_note(identity, u128_fr(amount), token))
            .transpose()?;
        let mut regular_outputs = allocation_notes.clone();
        regular_outputs.push(change.clone());
        if let Some(note) = &relayer_note {
            regular_outputs.push(note.clone());
        }

        pad_outputs(
            &mut regular_outputs,
            PIX_AGGREGATION_MAX_OUTPUTS as usize,
            spender.bjj_pub,
            token,
        )?;
        let seed = curvy_core::field::fr_to_be_32(&input_notes[0].shared_secret);
        while circuit_inputs.len() < PIX_AGGREGATION_MAX_INPUTS as usize {
            circuit_inputs
                .push(zero_pad_note(spender.bjj_pub, token, &seed, 0x5049_5810).to_core());
            input_proofs.push(Proof {
                leaf_index: 0,
                siblings: vec![Fr::from(0u64); TREE_DEPTH],
            });
        }

        let fee_public_key = (
            parse_fr_decimal(&fees.fee_note_public_key[0], "fee public key x")?,
            parse_fr_decimal(&fees.fee_note_public_key[1], "fee public key y")?,
        );
        let fee = fee_note(fee_recipient, fee_public_key, u128_fr(fee_amount), token)?;
        let signer = SeedNoteSigner::new(&spender.k).context("spender key")?;
        let core_outputs = regular_outputs
            .iter()
            .map(OwnedNote::to_core)
            .collect::<Vec<_>>();
        let mut witness = build_pix_aggregation_with_signer(
            &circuit_inputs,
            &input_proofs,
            &core_outputs,
            &fee.to_core(),
            &signer,
            notes_root,
            u128_fr(protocol_fee_per_thousand),
            u128_fr(gas_fee),
            fee_public_key,
        )?;
        let (gas_fee_siblings, gas_fee_root) = real_gas_fee_proof(&fees, &token_decimal)?;
        if gas_fee_root != fees.commitment_fee_root {
            bail!(
                "PIX aggregation: rebuilt gas-fee root {gas_fee_root} != on-chain commitmentFeeRoot {}",
                fees.commitment_fee_root
            );
        }
        witness.gas_fee_siblings = gas_fee_siblings;
        witness.commit_pending_notes_gas_fee_root = gas_fee_root;

        let bound = self
            .prove_bound(
                curvy_witnesscalc::Circuit::pix_aggregation,
                serde_json::to_value(&witness)?,
                "PIX aggregation",
            )
            .await?;
        let mut emitted_notes = regular_outputs;
        emitted_notes.push(fee);
        let request_key = curvy_abi::relay_request_key(
            curvy_abi::RelayAction::Aggregation,
            self.chain_id,
            PIX_AGGREGATION_MAX_INPUTS as usize,
            PIX_CIRCUIT,
            &bound.proof,
            &bound.words,
        )?;
        let spend_key = curvy_abi::relay_spend_key(
            curvy_abi::RelayAction::Aggregation,
            self.chain_id,
            PIX_AGGREGATION_MAX_INPUTS as usize,
            &bound.words,
        )?;
        self.track_owned(&[&change]).await;
        Ok(PixAggregationRequest {
            proof: bound.proof,
            public_signals: bound.words,
            commitment: bound.commitment,
            circuit: PIX_CIRCUIT,
            max_inputs: PIX_AGGREGATION_MAX_INPUTS as usize,
            allocations: allocation_notes,
            change,
            relayer: relayer_note,
            emitted_notes,
            request_key,
            spend_key,
        })
    }

    /// Submits a built PIX aggregation from this node, paying its own gas.
    ///
    /// The counterpart to handing [`PixAggregationRequest`] to the relayer. An ambiguous
    /// submission is resolved the same way it always was: by asking the chain whether any output
    /// note appeared, and reporting [`AmbiguousPixAggregation`] when it cannot tell.
    pub async fn submit_pix_aggregation(
        &self,
        request: PixAggregationRequest,
        submitter_priv: &str,
        route: Route,
    ) -> Result<PixAggregationResult> {
        let calldata = request.calldata()?;
        let submitted = self
            .submit_call(
                submitter_priv,
                &self.aggregator,
                calldata,
                "0",
                3_000_000,
                route,
                "pix-aggregate-2x9",
            )
            .await;
        let ledger = match submitted {
            Ok((_outcome, ledger)) => ledger,
            Err(error) => {
                let Some(ambiguous) = ambiguous_submission(&error) else {
                    return Err(error);
                };
                let recovered = ambiguous.ledger.clone();
                let output_ids = request
                    .emitted_notes
                    .iter()
                    .filter(|note| note.amount != Fr::from(0u64))
                    .map(OwnedNote::note_id)
                    .collect::<Vec<_>>();
                if !self.wait_for_note_statuses(&output_ids, &[1, 2]).await {
                    return Err(AmbiguousPixAggregation {
                        result: request.into_result(vec![recovered]),
                        source: error,
                    }
                    .into());
                }
                recovered
            }
        };
        Ok(request.into_result(vec![ledger]))
    }

    /// Execute verifier profile `(2, 9)`: build the proof, then submit it from this node.
    ///
    /// A compose of [`build_pix_aggregation`](Self::build_pix_aggregation) and
    /// [`submit_pix_aggregation`](Self::submit_pix_aggregation), kept so that callers which pay
    /// their own gas need not know the two steps exist.
    #[allow(clippy::too_many_arguments)]
    pub async fn aggregate_pix_allocations(
        &self,
        spender: &Account,
        input_notes: &[OwnedNote],
        allocations: &[(crate::account::ScanRecipient, u128)],
        relayer: Option<(&Identity, u128)>,
        fee_recipient: Option<&Identity>,
        submitter_priv: &str,
        route: Route,
    ) -> Result<PixAggregationResult> {
        let request = self
            .build_pix_aggregation(spender, input_notes, allocations, relayer, fee_recipient)
            .await?;
        let result = self
            .submit_pix_aggregation(request, submitter_priv, route)
            .await?;
        let spent: Vec<Fr> = input_notes.iter().map(OwnedNote::note_id).collect();
        self.untrack_notes(&spent).await;
        Ok(result)
    }

    // Withdrawal.

    /// Withdraw a committed note to an EOA.
    ///
    /// Proves the single withdrawal `(2)` under `Core` version 1. An aggregator that does not
    /// release the `Core` family, as on Gnosis, reverts the transaction; there,
    /// [`Self::build_pix_withdrawal`] withdraws a single note.
    pub async fn withdraw(
        &self,
        spender: &Account,
        note: &OwnedNote,
        destination: &str,
        submitter_priv: &str,
        route: Route,
    ) -> Result<(u128, Vec<TxLedger>)> {
        if note.amount == Fr::from(0u64) {
            bail!("withdrawal input must have a non-zero amount");
        }
        if note.owner_pub != spender.bjj_pub {
            bail!("withdrawal input is not owned by the spender");
        }
        let fees = self.fees.fees().await?;
        let token = note.token;
        let token_dec = fr_to_dec(&token);

        let (SyncStatus { notes_root, .. }, mut proofs) =
            self.note_proofs(&[note.note_id()]).await?;
        let proof = proofs
            .pop()
            .flatten()
            .context("withdraw: note not found in committed tree (commit it first)")?;

        let dest_dec = curvy_abi::address_to_u160_dec(destination)?;
        let destination_fr = parse_fr_decimal(&dest_dec, "withdrawal destination")?;

        let seed = curvy_core::field::fr_to_be_32(&note.shared_secret);
        let pad = zero_pad_note(spender.bjj_pub, token, &seed, 7);
        let inputs = vec![note.to_core(), pad.to_core()];
        let proofs = vec![
            proof,
            Proof {
                leaf_index: 0,
                siblings: vec![Fr::from(0u64); TREE_DEPTH],
            },
        ];

        let w = curvy_core::witness::build_withdrawal(
            &inputs,
            &spender.k,
            spender.bjj_pub,
            &proofs,
            notes_root,
            destination_fr,
            token,
        )
        .context("withdrawal witness")?;
        let bound = self
            .prove_bound(
                curvy_witnesscalc::Circuit::withdrawal,
                serde_json::to_value(&w)?,
                "withdrawal",
            )
            .await?;
        let calldata = curvy_abi::encode_submit_withdrawal(
            SINGLE_MAX_INPUTS,
            CORE_CIRCUIT,
            &bound.words,
            &bound.commitment,
            &bound.proof,
        )?;
        let amount = fr_u128(&note.amount)?;
        let gas = parse_withdrawal_gas(&fees, &token_dec)?;
        let delivered = withdrawal_net(amount, fees.withdrawal_fee_bps, gas)?;
        let submitted = self
            .submit_call(
                submitter_priv,
                &self.aggregator,
                calldata,
                "0",
                2_000_000,
                route,
                "withdraw",
            )
            .await;
        let ledger = match submitted {
            Ok((_outcome, ledger)) => ledger,
            Err(error) => {
                let Some(ambiguous) = ambiguous_submission(&error) else {
                    return Err(error);
                };
                let recovered = ambiguous.ledger.clone();
                if !self.wait_for_nullifiers(&[note.nullifier()]).await {
                    return Err(error);
                }
                recovered
            }
        };
        self.untrack_notes(&[note.note_id()]).await;
        Ok((delivered, vec![ledger]))
    }

    /// Withdraw a committed note using its BabyJubJub scalar.
    ///
    /// Proves the single withdrawal `(2)` under `Core` version 1, as [`Self::withdraw`] does.
    pub async fn withdraw_with_scalar(
        &self,
        signer: &ScalarSigningKey,
        note: &OwnedNote,
        destination: &str,
        submitter_priv: &str,
        route: Route,
    ) -> Result<(u128, Vec<TxLedger>)> {
        if note.amount == Fr::from(0u64) {
            bail!("withdrawal input must have a non-zero amount");
        }
        let fees = self.fees.fees().await?;
        let token = note.token;
        let token_dec = fr_to_dec(&token);
        let owner = signer.verifying_key().as_tuple();
        if note.owner_pub != owner {
            bail!("withdrawal signer does not own the supplied note");
        }

        let (SyncStatus { notes_root, .. }, mut proofs) =
            self.note_proofs(&[note.note_id()]).await?;
        let proof = proofs
            .pop()
            .flatten()
            .context("withdrawal: note not found in committed tree")?;

        let destination_decimal = curvy_abi::address_to_u160_dec(destination)?;
        let destination_field = parse_fr_decimal(&destination_decimal, "withdrawal destination")?;
        let seed = curvy_core::field::fr_to_be_32(&note.shared_secret);
        let padding_note = zero_pad_note(owner, token, &seed, 0x5049_5807);
        let input_notes = vec![note.to_core(), padding_note.to_core()];
        let input_proofs = vec![
            proof,
            Proof {
                leaf_index: 0,
                siblings: vec![Fr::from(0u64); TREE_DEPTH],
            },
        ];

        let witness = build_withdrawal_with_signer(
            &input_notes,
            signer,
            &input_proofs,
            notes_root,
            destination_field,
            token,
        )?;
        let bound = self
            .prove_bound(
                curvy_witnesscalc::Circuit::withdrawal,
                serde_json::to_value(&witness)?,
                "withdrawal",
            )
            .await?;
        let calldata = curvy_abi::encode_submit_withdrawal(
            SINGLE_MAX_INPUTS,
            CORE_CIRCUIT,
            &bound.words,
            &bound.commitment,
            &bound.proof,
        )?;
        let amount = fr_u128(&note.amount)?;
        let withdrawal_gas = parse_withdrawal_gas(&fees, &token_dec)?;
        let delivered = withdrawal_net(amount, fees.withdrawal_fee_bps, withdrawal_gas)?;
        let submitted = self
            .submit_call(
                submitter_priv,
                &self.aggregator,
                calldata,
                "0",
                2_000_000,
                route,
                "withdraw",
            )
            .await;
        let ledger = match submitted {
            Ok((_outcome, ledger)) => ledger,
            Err(error) => {
                let Some(ambiguous) = ambiguous_submission(&error) else {
                    return Err(error);
                };
                let recovered = ambiguous.ledger.clone();
                if !self.wait_for_nullifiers(&[note.nullifier()]).await {
                    return Err(error);
                }
                recovered
            }
        };
        self.untrack_notes(&[note.note_id()]).await;
        Ok((delivered, vec![ledger]))
    }

    /// Withdraw up to ten committed notes whose BabyJubJub signing scalars are
    /// unrelated. Each real slot is authorized by its own scalar and the fixed
    /// circuit is padded to ten slots before profile `(10)` is submitted.
    pub async fn build_pix_withdrawal(
        &self,
        spends: &[(&ScalarSigningKey, &OwnedNote)],
        destination: &str,
    ) -> Result<PixWithdrawalRequest> {
        if spends.is_empty() || spends.len() > PIX_WITHDRAWAL_MAX_INPUTS as usize {
            bail!("PIX multi-owner withdrawal requires between one and ten notes");
        }
        let token = spends[0].1.token;
        for (signer, note) in spends {
            if note.amount == Fr::from(0u64) {
                bail!("PIX withdrawal inputs must have non-zero amounts");
            }
            if note.token != token {
                bail!("PIX withdrawal inputs must use one token");
            }
            if signer.verifying_key().as_tuple() != note.owner_pub {
                bail!("PIX withdrawal signer does not own its paired note");
            }
        }

        let input_ids: Vec<Fr> = spends.iter().map(|(_, note)| note.note_id()).collect();
        let (SyncStatus { notes_root, .. }, proofs) = self.note_proofs(&input_ids).await?;
        let mut input_notes = Vec::with_capacity(PIX_WITHDRAWAL_MAX_INPUTS as usize);
        let mut input_proofs = Vec::with_capacity(PIX_WITHDRAWAL_MAX_INPUTS as usize);
        for (((_signer, note), note_id), proof) in spends.iter().zip(&input_ids).zip(proofs) {
            if input_notes
                .iter()
                .any(|input: &curvy_core::witness::Note| input.id() == *note_id)
            {
                bail!("PIX withdrawal cannot spend the same note twice");
            }
            let proof = proof.context("PIX withdrawal note not found in committed tree")?;
            input_notes.push(note.to_core());
            input_proofs.push(proof);
        }

        let padding_signer = spends[0].0;
        let padding_owner = padding_signer.verifying_key().as_tuple();
        let seed = curvy_core::field::fr_to_be_32(&spends[0].1.shared_secret);
        while input_notes.len() < PIX_WITHDRAWAL_MAX_INPUTS as usize {
            input_notes.push(
                zero_pad_note(
                    padding_owner,
                    token,
                    &seed,
                    0x5049_5820 + input_notes.len() as u64,
                )
                .to_core(),
            );
            input_proofs.push(Proof {
                leaf_index: 0,
                siblings: vec![Fr::from(0u64); TREE_DEPTH],
            });
        }

        let destination_decimal = curvy_abi::address_to_u160_dec(destination)?;
        // Scope trait-object borrows so the future remains `Send`.
        let witness = {
            let mut signers =
                Vec::<&dyn NoteSigner>::with_capacity(PIX_WITHDRAWAL_MAX_INPUTS as usize);
            for (signer, _note) in spends {
                signers.push(*signer as &dyn NoteSigner);
            }
            while signers.len() < PIX_WITHDRAWAL_MAX_INPUTS as usize {
                signers.push(padding_signer as &dyn NoteSigner);
            }
            build_pix_multi_owner_withdrawal(
                &input_notes,
                &signers,
                &input_proofs,
                notes_root,
                parse_fr_decimal(&destination_decimal, "withdrawal destination")?,
                token,
            )?
        };
        let bound = self
            .prove_bound(
                curvy_witnesscalc::Circuit::pix_withdrawal,
                serde_json::to_value(&witness)?,
                "PIX multi-owner withdrawal",
            )
            .await?;
        // Complete fallible calculations before submission.
        let total = spends.iter().try_fold(0u128, |total, (_, note)| {
            total
                .checked_add(fr_u128(&note.amount)?)
                .context("PIX withdrawal total overflow")
        })?;
        let fees = self.fees.fees().await?;
        let token_decimal = fr_to_dec(&token);
        let withdrawal_gas = parse_withdrawal_gas(&fees, &token_decimal)?;
        let delivered = withdrawal_net(total, fees.withdrawal_fee_bps, withdrawal_gas)?;
        let request_key = curvy_abi::relay_request_key(
            curvy_abi::RelayAction::Withdrawal,
            self.chain_id,
            PIX_WITHDRAWAL_MAX_INPUTS as usize,
            PIX_CIRCUIT,
            &bound.proof,
            &bound.words,
        )?;
        let spend_key = curvy_abi::relay_spend_key(
            curvy_abi::RelayAction::Withdrawal,
            self.chain_id,
            PIX_WITHDRAWAL_MAX_INPUTS as usize,
            &bound.words,
        )?;
        Ok(PixWithdrawalRequest {
            proof: bound.proof,
            public_signals: bound.words,
            commitment: bound.commitment,
            circuit: PIX_CIRCUIT,
            max_inputs: PIX_WITHDRAWAL_MAX_INPUTS as usize,
            delivered,
            nullifiers: spends.iter().map(|(_, note)| note.nullifier()).collect(),
            request_key,
            spend_key,
        })
    }

    /// Submits a built PIX withdrawal from this node, paying its own gas.
    pub async fn submit_pix_withdrawal(
        &self,
        request: &PixWithdrawalRequest,
        submitter_priv: &str,
        route: Route,
    ) -> Result<(u128, Vec<TxLedger>)> {
        let calldata = request.calldata()?;
        let submitted = self
            .submit_call(
                submitter_priv,
                &self.aggregator,
                calldata,
                "0",
                3_000_000,
                route,
                "pix-withdraw-10-owner",
            )
            .await;
        let ledger = match submitted {
            Ok((_outcome, ledger)) => ledger,
            Err(error) => {
                let Some(ambiguous) = ambiguous_submission(&error) else {
                    return Err(error);
                };
                let recovered = ambiguous.ledger.clone();
                if !self.wait_for_nullifiers(&request.nullifiers).await {
                    return Err(error);
                }
                recovered
            }
        };
        Ok((request.delivered, vec![ledger]))
    }

    /// Withdraw up to ten committed notes whose BabyJubJub signing scalars are unrelated, and
    /// submit the proof from this node.
    ///
    /// A compose of [`build_pix_withdrawal`](Self::build_pix_withdrawal) and
    /// [`submit_pix_withdrawal`](Self::submit_pix_withdrawal).
    pub async fn withdraw_pix_multi_owner(
        &self,
        spends: &[(&ScalarSigningKey, &OwnedNote)],
        destination: &str,
        submitter_priv: &str,
        route: Route,
    ) -> Result<(u128, Vec<TxLedger>)> {
        let request = self.build_pix_withdrawal(spends, destination).await?;
        let result = self
            .submit_pix_withdrawal(&request, submitter_priv, route)
            .await?;
        let spent: Vec<Fr> = spends.iter().map(|(_, note)| note.note_id()).collect();
        self.untrack_notes(&spent).await;
        Ok(result)
    }

    // Note scanning.

    /// Fetch and scan all indexed pending events for notes owned by `account`.
    ///
    /// Returns every note found. Tracks those whose nullifier is not committed yet and stops
    /// tracking the others.
    ///
    /// Call [`crate::scan_pending_note`] or [`crate::scan_pending_event`] instead
    /// when the pending-note data has already been fetched. Those pure functions
    /// do not require a client or any chain and transaction adapters.
    pub async fn scan(&self, account: &Account) -> Result<Vec<Discovered>> {
        let head = self.notes.head_block().await?;
        let events = self.notes.pending_notes(0, head).await?;
        let discovered = scan_pending_events(account, &events)?;
        if discovered.is_empty() {
            return Ok(discovered);
        }
        let head = self.notes.head_block().await?;
        let spent: HashSet<Dec> = self
            .notes
            .committed_nullifiers(0, head)
            .await?
            .into_iter()
            .flat_map(|event| event.nullifiers)
            .collect();
        let (spent, owned): (Vec<&OwnedNote>, Vec<&OwnedNote>) = discovered
            .iter()
            .map(|found| &found.owned_note)
            .partition(|note| spent.contains(&fr_to_dec(&note.nullifier())));
        let spent: Vec<Fr> = spent.into_iter().map(OwnedNote::note_id).collect();
        self.untrack_notes(&spent).await;
        self.track_owned(&owned).await;
        Ok(discovered)
    }
}

/// Aggregation value split.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PixValueSplit {
    /// Output value the spender does not own.
    pub spent_to_others: u128,
    /// The fee note's amount: `gasFee + floor(spent_to_others * rate / 1000)`.
    pub fee_amount: u128,
    /// What returns to the spender as change.
    pub change_amount: u128,
}

/// Calculate the amount delivered by a withdrawal.
fn withdrawal_net(total: u128, withdrawal_fee_bps: u64, withdrawal_gas: u128) -> Result<u128> {
    let withdrawal_fee = total
        .checked_mul(withdrawal_fee_bps as u128)
        .context("withdrawal fee multiplication overflow")?
        / 10_000;
    total
        .checked_sub(withdrawal_fee)
        .and_then(|amount| amount.checked_sub(withdrawal_gas))
        .context("withdrawal amount does not cover protocol and gas fees")
}

/// Calculate the `(2,9)` aggregation values.
fn pix_value_split(
    input_total: u128,
    allocation_total: u128,
    relayer_amount: u128,
    gas_fee: u128,
    protocol_fee_per_thousand: u128,
) -> Result<PixValueSplit> {
    let spent_to_others = allocation_total
        .checked_add(relayer_amount)
        .context("PIX spent-to-others total overflow")?;
    let protocol_fee = spent_to_others
        .checked_mul(protocol_fee_per_thousand)
        .context("PIX protocol fee overflow")?
        / 1000;
    let fee_amount = gas_fee
        .checked_add(protocol_fee)
        .context("PIX fee overflow")?;
    let change_amount = input_total
        .checked_sub(
            spent_to_others
                .checked_add(fee_amount)
                .context("PIX allocation plus fee overflow")?,
        )
        .context("PIX inputs do not cover allocations, the relayer note and fees")?;
    Ok(PixValueSplit {
        spent_to_others,
        fee_amount,
        change_amount,
    })
}

fn minimum_pix_input_value(
    allocation_total: u128,
    relayer_amount: u128,
    gas_fee: u128,
    protocol_fee_per_thousand: u128,
) -> Result<u128> {
    let split = pix_value_split(
        u128::MAX,
        allocation_total,
        relayer_amount,
        gas_fee,
        protocol_fee_per_thousand,
    )?;
    u128::MAX
        .checked_sub(split.change_amount)
        .context("PIX minimum input underflow")
}

/// Rebuild the real depth-6 per-token gas-fee tree and return `(siblings, root)` for
/// `token`. Leaf[tokenId] = that token's `pendingNoteCommitment`; the root must equal
/// the on-chain `commitmentFeeRoot`.
pub(crate) fn real_gas_fee_proof(
    fees: &FeeConfig,
    token_dec: &str,
) -> Result<(Vec<String>, String)> {
    const GAS_TREE_DEPTH: usize = 6;
    let n = 1usize << GAS_TREE_DEPTH;
    let mut leaves = vec![Fr::from(0u64); n];
    for g in &fees.per_token_gas_fees {
        let tid: usize = g.token_id.parse().context("gas-fee token id")?;
        anyhow::ensure!(
            tid < n,
            "gas-fee token id {tid} exceeds depth-{GAS_TREE_DEPTH} tree"
        );
        leaves[tid] = parse_fr_decimal(
            &g.pending_note_commitment,
            "pending-note commitment gas fee",
        )?;
    }
    let token_index: usize = token_dec.parse().context("token id")?;
    anyhow::ensure!(
        token_index < n,
        "token id {token_index} exceeds depth-{GAS_TREE_DEPTH} gas-fee tree"
    );
    let tree = Imt::from_leaves(GAS_TREE_DEPTH, &leaves);
    let proof = tree.create_proof(token_index);
    Ok((
        proof.siblings.iter().map(fr_to_dec).collect(),
        fr_to_dec(&tree.root()),
    ))
}

#[cfg(test)]
mod tests {
    use super::SignerNonce;

    // The bug these guard: a deposit sends its aggregation and then its pending-notes commitment
    // about 600 ms apart, on one key. Every backend reports a count that can still be behind the
    // first send — an indexer answers from its own lagging view even after the block is mined —
    // so the second send read the pre-aggregation count and reused its nonce.

    #[test]
    fn a_fresh_signer_takes_the_chains_word() {
        // Nothing sent yet, so there is nothing better to go on.
        assert_eq!(SignerNonce::default().resolve(7), 7);
    }

    #[test]
    fn a_lagging_backend_does_not_reclaim_a_spent_nonce() {
        let mut nonce = SignerNonce::default();
        let first = nonce.resolve(7);
        assert_eq!(first, 7);
        nonce.spent(first);
        // The backend has not caught up — this is exactly the 600 ms window that broke deposits.
        assert_eq!(
            nonce.resolve(7),
            8,
            "a stale count must not hand back a spent nonce"
        );
    }

    #[test]
    fn a_chain_that_is_ahead_wins() {
        let mut nonce = SignerNonce::default();
        nonce.spent(nonce.resolve(7));
        // Another sender shares this key, or our own view is stale. Theirs is authoritative:
        // holding our lower value would sit behind their transactions forever.
        assert_eq!(nonce.resolve(20), 20);
    }

    #[test]
    fn a_revert_still_consumes_its_nonce() {
        let mut nonce = SignerNonce::default();
        let used = nonce.resolve(3);
        // `spent` is called for a mined transaction whether or not the call succeeded, because
        // the chain charges the nonce either way.
        nonce.spent(used);
        assert_eq!(nonce.resolve(3), 4);
    }

    #[test]
    fn a_refused_submission_defers_to_the_chain_again() {
        let mut nonce = SignerNonce::default();
        nonce.spent(nonce.resolve(7));
        assert_eq!(nonce.resolve(7), 8);
        nonce.forget();
        // Keeping 8 after a refusal would strand every later transaction at a nonce the chain
        // never reaches — silently, since a future nonce simply never mines.
        assert_eq!(
            nonce.resolve(7),
            7,
            "a refused send must not leave a gap behind"
        );
    }

    #[test]
    fn consecutive_sends_advance_one_at_a_time() {
        let mut nonce = SignerNonce::default();
        let mut used = Vec::new();
        // A backend frozen at 4 for the whole burst — the worst case, and the one that broke.
        for _ in 0..4 {
            let next = nonce.resolve(4);
            used.push(next);
            nonce.spent(next);
        }
        assert_eq!(used, vec![4, 5, 6, 7]);
    }

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;

    use super::*;

    const RATE: u128 = 10; // protocolFeePerThousand
    const GAS: u128 = 500;

    #[derive(Default)]
    struct SubmissionProbe {
        active: AtomicUsize,
        max_active: AtomicUsize,
        sequence: AtomicUsize,
        transport_failure: AtomicBool,
    }

    #[async_trait]
    impl TxSubmitter for SubmissionProbe {
        async fn submit(&self, raw: &curvy_types::RawTx) -> curvy_chain_api::Result<TxOutcome> {
            if self.transport_failure.load(Ordering::SeqCst) {
                return Err(ChainError::Transport("response lost".to_string()));
            }
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(active, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            self.active.fetch_sub(1, Ordering::SeqCst);
            let sequence = self.sequence.fetch_add(1, Ordering::SeqCst);
            Ok(TxOutcome {
                tx_hash: format!("0x{}", hex::encode(Keccak256::digest(&raw.0))),
                block_number: Some(sequence as u64),
                status: true,
            })
        }

        fn backend(&self) -> &'static str {
            "probe"
        }
    }

    #[async_trait]
    impl BalanceReader for SubmissionProbe {
        async fn eth_balance(&self, _addr: &String) -> curvy_chain_api::Result<String> {
            Ok("0".to_string())
        }

        async fn vault_balance(
            &self,
            _owner: &String,
            _token_id: &String,
        ) -> curvy_chain_api::Result<String> {
            Ok("0".to_string())
        }

        async fn tx_count(&self, _addr: &String) -> curvy_chain_api::Result<u64> {
            Ok(0)
        }

        async fn gas_price(&self) -> curvy_chain_api::Result<u128> {
            Ok(1)
        }

        async fn chain_id(&self) -> curvy_chain_api::Result<u64> {
            Ok(31337)
        }
    }

    #[async_trait]
    impl NoteIndexSource for SubmissionProbe {
        async fn pending_notes(
            &self,
            _from_block: u64,
            _to_block: u64,
        ) -> curvy_chain_api::Result<Vec<curvy_types::PendingNotesEvent>> {
            Ok(Vec::new())
        }

        async fn committed_notes(
            &self,
            _from_block: u64,
            _to_block: u64,
        ) -> curvy_chain_api::Result<Vec<curvy_types::CommittedNotesEvent>> {
            Ok(Vec::new())
        }

        async fn committed_nullifiers(
            &self,
            _from_block: u64,
            _to_block: u64,
        ) -> curvy_chain_api::Result<Vec<curvy_types::CommittedNullifiersEvent>> {
            Ok(Vec::new())
        }

        async fn head_block(&self) -> curvy_chain_api::Result<u64> {
            Ok(0)
        }
    }

    #[async_trait]
    impl RootAnchor for SubmissionProbe {
        async fn state(&self) -> curvy_chain_api::Result<curvy_types::AggregatorState> {
            Ok(curvy_types::AggregatorState::default())
        }

        async fn is_valid_notes_root(&self, _root: &String) -> curvy_chain_api::Result<bool> {
            Ok(false)
        }

        async fn note_status(&self, _note_id: &String) -> curvy_chain_api::Result<u8> {
            Ok(0)
        }
    }

    #[async_trait]
    impl FeeConfigSource for SubmissionProbe {
        async fn fees(&self) -> curvy_chain_api::Result<FeeConfig> {
            Ok(FeeConfig::default())
        }
    }

    #[async_trait]
    impl PortalDirectory for SubmissionProbe {
        async fn entry_portal_address(
            &self,
            _owner_hash: &String,
            _recovery: &String,
        ) -> curvy_chain_api::Result<String> {
            Ok("0x0000000000000000000000000000000000000001".to_string())
        }

        async fn portal_is_registered(&self, _portal: &String) -> curvy_chain_api::Result<bool> {
            Ok(false)
        }
    }

    fn probe_client(probe: Arc<SubmissionProbe>) -> CurvyClient {
        CurvyClient::new(
            probe.clone(),
            probe.clone(),
            probe.clone(),
            probe.clone(),
            probe.clone(),
            probe.clone(),
            probe,
            "0x0000000000000000000000000000000000000001".to_string(),
            "0x0000000000000000000000000000000000000002".to_string(),
            31337,
        )
    }

    const TEST_SIGNER: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

    #[tokio::test]
    async fn submissions_from_one_signer_are_nonce_serialized() {
        let probe = Arc::new(SubmissionProbe::default());
        let client = probe_client(probe.clone());
        let first = client.submit_call(
            TEST_SIGNER,
            "0x0000000000000000000000000000000000000001",
            Vec::new(),
            "0",
            21_000,
            Route::Direct,
            "first",
        );
        let second = client.submit_call(
            TEST_SIGNER,
            "0x0000000000000000000000000000000000000001",
            Vec::new(),
            "0",
            21_000,
            Route::Direct,
            "second",
        );
        let (first, second) = tokio::join!(first, second);
        first.unwrap();
        second.unwrap();
        assert_eq!(probe.max_active.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_lost_submit_response_is_explicitly_ambiguous() {
        let probe = Arc::new(SubmissionProbe::default());
        probe.transport_failure.store(true, Ordering::SeqCst);
        let client = probe_client(probe);
        let error = client
            .submit_call(
                TEST_SIGNER,
                "0x0000000000000000000000000000000000000001",
                Vec::new(),
                "0",
                21_000,
                Route::Direct,
                "lost",
            )
            .await
            .unwrap_err();
        let ambiguous = ambiguous_submission(&error).expect("must retain unknown outcome");
        assert_eq!(ambiguous.ledger.label, "lost");
        assert!(ambiguous.ledger.tx_hash.starts_with("0x"));
    }

    #[tokio::test]
    async fn commit_rejects_zero_and_duplicate_ids_before_chain_work() {
        let client = probe_client(Arc::new(SubmissionProbe::default()));
        assert!(
            client
                .commit(
                    &[Fr::from(0u64)],
                    CircuitFamily::Pix,
                    TEST_SIGNER,
                    Route::Direct
                )
                .await
                .unwrap_err()
                .to_string()
                .contains("non-zero")
        );
        assert!(
            client
                .commit(
                    &[Fr::from(7u64), Fr::from(7u64)],
                    CircuitFamily::Pix,
                    TEST_SIGNER,
                    Route::Direct,
                )
                .await
                .unwrap_err()
                .to_string()
                .contains("twice")
        );
    }

    #[test]
    fn relayer_note_is_part_of_the_protocol_fee_base() {
        let without = pix_value_split(1_000_000, 100_000, 0, GAS, RATE).unwrap();
        let with = pix_value_split(1_000_000, 100_000, 10_000, GAS, RATE).unwrap();

        assert_eq!(without.spent_to_others, 100_000);
        assert_eq!(with.spent_to_others, 110_000);
        assert_eq!(without.fee_amount, GAS + 1_000);
        assert_eq!(with.fee_amount, GAS + 1_100);
        assert_eq!(without.change_amount - with.change_amount, 10_000 + 100);
    }

    #[test]
    fn value_conservation_matches_the_circuit_constraint() {
        let split = pix_value_split(2_000_000, 350_000, 1_000, GAS, RATE).unwrap();
        let outputs = 350_000 + 1_000 + split.change_amount;
        assert_eq!(outputs, 2_000_000 - split.fee_amount);
    }

    #[test]
    fn protocol_fee_floors_like_the_circuit_quotient() {
        let split = pix_value_split(1_000_000, 999, 0, 0, RATE).unwrap();
        assert_eq!(split.fee_amount, 9); // floor(999 * 10 / 1000) == 9
    }

    #[test]
    fn inputs_that_cannot_cover_outputs_are_rejected() {
        let error = pix_value_split(1_000, 900, 200, GAS, RATE).unwrap_err();
        assert!(
            error.to_string().contains("do not cover"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn minimum_input_includes_allocations_gas_and_protocol_fee() {
        assert_eq!(
            minimum_pix_input_value(100_000, 10_000, GAS, RATE).unwrap(),
            110_000 + GAS + 1_100
        );
    }

    #[test]
    fn absent_token_yields_a_zero_gas_fee_rather_than_an_error() {
        let fees = FeeConfig::default();
        assert_eq!(parse_gas_fee(&fees, "7").unwrap(), 0);
        assert_eq!(parse_withdrawal_gas(&fees, "7").unwrap(), 0);
    }

    #[test]
    fn malformed_fees_are_reported_instead_of_silently_zero() {
        let fees = FeeConfig {
            protocol_fee_per_thousand: "not-a-number".into(),
            per_token_gas_fees: vec![curvy_types::GasFees {
                token_id: "1".into(),
                portal_deployment: "0".into(),
                pending_note_commitment: "1e18".into(),
                withdrawal: "0".into(),
            }],
            ..FeeConfig::default()
        };
        assert!(parse_protocol_fee(&fees).is_err());
        assert!(parse_gas_fee(&fees, "1").is_err());
    }

    #[test]
    fn withdrawal_math_rejects_multiplication_overflow() {
        let error = withdrawal_net(u128::MAX, u64::MAX, 0).unwrap_err();
        assert!(error.to_string().contains("overflow"));
    }

    #[test]
    fn withdrawal_math_rejects_fees_larger_than_the_note() {
        let error = withdrawal_net(10, 0, 11).unwrap_err();
        assert!(error.to_string().contains("does not cover"));
    }
}

#[cfg(test)]
mod landed_shield_tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use async_trait::async_trait;
    use curvy_chain_api::{
        BalanceReader, ChainError, FeeConfigSource, NoteIndexSource, PortalDirectory, RootAnchor,
        TxSubmitter,
    };
    use curvy_types::{FeeConfig, GasFees, PendingNotesEvent, TxOutcome};

    use super::*;

    // A shield of 1e14 gross of token 2 under a 10 bps deposit fee, prepared under a commitment
    // fee of 5,176,695,732 and executed under 5,574,759,089.
    const GROSS: u128 = 100_000_000_000_000;
    const TOKEN: u64 = 2;
    const PREPARED_FEE: u128 = 5_176_695_732;
    const LANDED_FEE: u128 = 5_574_759_089;
    const PREDICTED_NET: u128 = 99_894_823_304_268;
    const LANDED_NET: u128 = 99_894_425_240_911;

    /// The chain as the lookup reads it: live note statuses and fees, and an index of
    /// `PendingNotes` events up to its head.
    #[derive(Default)]
    struct Chain {
        fees: Mutex<FeeConfig>,
        statuses: Mutex<HashMap<String, u8>>,
        events: Mutex<Vec<PendingNotesEvent>>,
        head: Mutex<u64>,
        index_down: Mutex<bool>,
    }

    impl Chain {
        fn with_commitment_fee(fee: u128) -> Arc<Self> {
            let chain = Arc::new(Self::default());
            chain.set_commitment_fee(fee);
            chain
        }

        fn set_commitment_fee(&self, fee: u128) {
            *self.fees.lock().unwrap() = FeeConfig {
                deposit_fee_bps: 10,
                per_token_gas_fees: vec![GasFees {
                    token_id: TOKEN.to_string(),
                    portal_deployment: "0".to_string(),
                    pending_note_commitment: fee.to_string(),
                    withdrawal: "0".to_string(),
                }],
                ..FeeConfig::default()
            };
        }

        /// The vault commits `note` at `net` in `block`: the aggregator knows it, and the index
        /// holds its event.
        fn land(&self, note: &OwnedNote, net: u128, block: u64, status: u8) {
            let landed = OwnedNote {
                amount: u128_fr(net),
                ..note.clone()
            };
            self.statuses
                .lock()
                .unwrap()
                .insert(fr_to_dec(&landed.note_id()), status);
            self.index(note, &fr_to_dec(&landed.note_id()), net, block);
            let mut head = self.head.lock().unwrap();
            *head = (*head).max(block);
        }

        /// An event carrying `note`'s ephemeral key with an arbitrary id and amount.
        fn index(&self, note: &OwnedNote, note_id: &str, amount: u128, block: u64) {
            self.events.lock().unwrap().push(PendingNotesEvent {
                note_ids: vec![note_id.to_string()],
                ephemeral_keys: [
                    vec![fr_to_dec(&note.ephemeral_key.0)],
                    vec![fr_to_dec(&note.ephemeral_key.1)],
                ],
                view_tags: vec![u64::from(note.view_tag)],
                tokens: vec![fr_to_dec(&note.token)],
                amounts: vec![amount.to_string()],
                is_plaintext: vec![true],
                block_number: block,
                tx_hash: format!("0x{block:064x}"),
            });
        }
    }

    #[async_trait]
    impl RootAnchor for Chain {
        async fn state(&self) -> curvy_chain_api::Result<curvy_types::AggregatorState> {
            Ok(curvy_types::AggregatorState::default())
        }

        async fn is_valid_notes_root(&self, _root: &String) -> curvy_chain_api::Result<bool> {
            Ok(false)
        }

        async fn note_status(&self, note_id: &String) -> curvy_chain_api::Result<u8> {
            Ok(*self.statuses.lock().unwrap().get(note_id).unwrap_or(&0))
        }
    }

    #[async_trait]
    impl FeeConfigSource for Chain {
        async fn fees(&self) -> curvy_chain_api::Result<FeeConfig> {
            Ok(self.fees.lock().unwrap().clone())
        }
    }

    #[async_trait]
    impl NoteIndexSource for Chain {
        async fn pending_notes(
            &self,
            from_block: u64,
            to_block: u64,
        ) -> curvy_chain_api::Result<Vec<PendingNotesEvent>> {
            if *self.index_down.lock().unwrap() {
                return Err(ChainError::Transport("index unreachable".to_string()));
            }
            Ok(self
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|event| (from_block..=to_block).contains(&event.block_number))
                .cloned()
                .collect())
        }

        async fn committed_notes(
            &self,
            _from_block: u64,
            _to_block: u64,
        ) -> curvy_chain_api::Result<Vec<curvy_types::CommittedNotesEvent>> {
            Ok(Vec::new())
        }

        async fn committed_nullifiers(
            &self,
            _from_block: u64,
            _to_block: u64,
        ) -> curvy_chain_api::Result<Vec<curvy_types::CommittedNullifiersEvent>> {
            Ok(Vec::new())
        }

        async fn head_block(&self) -> curvy_chain_api::Result<u64> {
            Ok(*self.head.lock().unwrap())
        }
    }

    #[async_trait]
    impl TxSubmitter for Chain {
        async fn submit(&self, _raw: &curvy_types::RawTx) -> curvy_chain_api::Result<TxOutcome> {
            Err(ChainError::Transport("not used".to_string()))
        }

        fn backend(&self) -> &'static str {
            "landed-shield-test"
        }
    }

    #[async_trait]
    impl BalanceReader for Chain {
        async fn eth_balance(&self, _addr: &String) -> curvy_chain_api::Result<String> {
            Ok("0".to_string())
        }

        async fn vault_balance(
            &self,
            _owner: &String,
            _token_id: &String,
        ) -> curvy_chain_api::Result<String> {
            Ok("0".to_string())
        }

        async fn tx_count(&self, _addr: &String) -> curvy_chain_api::Result<u64> {
            Ok(0)
        }

        async fn gas_price(&self) -> curvy_chain_api::Result<u128> {
            Ok(1)
        }

        async fn chain_id(&self) -> curvy_chain_api::Result<u64> {
            Ok(100)
        }
    }

    #[async_trait]
    impl PortalDirectory for Chain {
        async fn entry_portal_address(
            &self,
            _owner_hash: &String,
            _recovery: &String,
        ) -> curvy_chain_api::Result<String> {
            Ok("0x0000000000000000000000000000000000000003".to_string())
        }

        async fn portal_is_registered(&self, _portal: &String) -> curvy_chain_api::Result<bool> {
            Ok(false)
        }
    }

    fn client(chain: Arc<Chain>) -> CurvyClient {
        CurvyClient::new(
            chain.clone(),
            chain.clone(),
            chain.clone(),
            chain.clone(),
            chain.clone(),
            chain.clone(),
            chain,
            "0x0000000000000000000000000000000000000001".to_string(),
            "0x0000000000000000000000000000000000000002".to_string(),
            100,
        )
    }

    fn account(byte: u8) -> Account {
        Account::from_poc_raw_private_key(&hex::encode([byte; 32])).expect("valid account fixture")
    }

    /// A direct shield prepared under `PREPARED_FEE`.
    async fn prepared(chain: &Arc<Chain>) -> PreparedDirectShield {
        let prepared = client(chain.clone())
            .prepare_direct_shield(&account(7), GROSS, TOKEN)
            .await
            .unwrap();
        assert_eq!(fr_u128(&prepared.note.amount).unwrap(), PREDICTED_NET);
        prepared
    }

    async fn landed(
        chain: &Arc<Chain>,
        prepared: &PreparedDirectShield,
        from: u64,
    ) -> Vec<(u128, u8)> {
        client(chain.clone())
            .landed_shield_notes(&prepared.note, prepared.gross, ShieldKind::Direct, from)
            .await
            .unwrap()
            .into_iter()
            .map(|landed| (fr_u128(&landed.note.amount).unwrap(), landed.status))
            .collect()
    }

    #[tokio::test]
    async fn a_shield_that_paid_the_prepared_fees_is_found_by_its_prepared_id() {
        let chain = Chain::with_commitment_fee(PREPARED_FEE);
        let prepared = prepared(&chain).await;
        chain.land(&prepared.note, PREDICTED_NET, 10, 1);
        assert_eq!(landed(&chain, &prepared, 0).await, vec![(PREDICTED_NET, 1)]);
    }

    #[tokio::test]
    async fn a_fee_update_before_the_shield_is_seen_through_the_fees_in_force_now() {
        let chain = Chain::with_commitment_fee(PREPARED_FEE);
        let prepared = prepared(&chain).await;
        chain.set_commitment_fee(LANDED_FEE);
        chain.land(&prepared.note, LANDED_NET, 49_257_897, 2);
        // The index has not reached the shield yet: the live reads alone find it.
        *chain.head.lock().unwrap() = 49_257_890;
        assert_eq!(
            landed(&chain, &prepared, 49_257_890).await,
            vec![(LANDED_NET, 2)]
        );
    }

    #[tokio::test]
    async fn a_shield_under_fees_since_replaced_is_found_in_the_index() {
        let chain = Chain::with_commitment_fee(PREPARED_FEE);
        let prepared = prepared(&chain).await;
        chain.land(&prepared.note, LANDED_NET, 49_257_897, 2);
        // The fee has changed again, so neither live candidate matches.
        chain.set_commitment_fee(6_000_000_000);
        assert_eq!(
            landed(&chain, &prepared, 49_257_800).await,
            vec![(LANDED_NET, 2)]
        );
    }

    #[tokio::test]
    async fn a_shield_that_landed_at_another_amount_replaces_the_prepared_note_in_tracking() {
        let chain = Chain::with_commitment_fee(PREPARED_FEE);
        let client = client(chain.clone());
        let prepared = client
            .prepare_direct_shield(&account(7), GROSS, TOKEN)
            .await
            .unwrap();
        let prepared_id = prepared.note.note_id();
        assert!(client.notes_tree.lock().await.tracks(prepared_id));

        chain.land(&prepared.note, LANDED_NET, 49_257_897, 2);
        let landed = client
            .landed_shield_notes(&prepared.note, prepared.gross, ShieldKind::Direct, 0)
            .await
            .unwrap();
        let state = client.notes_tree.lock().await;
        assert!(state.tracks(landed[0].note.note_id()));
        assert!(!state.tracks(prepared_id));
    }

    #[tokio::test]
    async fn an_index_search_starts_at_from_block() {
        let chain = Chain::with_commitment_fee(PREPARED_FEE);
        let prepared = prepared(&chain).await;
        chain.land(&prepared.note, LANDED_NET, 49_257_897, 2);
        chain.set_commitment_fee(6_000_000_000);
        assert!(landed(&chain, &prepared, 49_257_898).await.is_empty());
        assert_eq!(landed(&chain, &prepared, 0).await, vec![(LANDED_NET, 2)]);
    }

    #[tokio::test]
    async fn an_event_with_this_ephemeral_key_but_another_owner_is_not_this_note() {
        let chain = Chain::with_commitment_fee(PREPARED_FEE);
        let prepared = prepared(&chain).await;
        // Someone else's note at the same amount, labelled with this note's public ephemeral key.
        let other = OwnedNote {
            owner_pub: (Fr::from(1u64), Fr::from(2u64)),
            amount: u128_fr(LANDED_NET),
            ..prepared.note.clone()
        };
        chain
            .statuses
            .lock()
            .unwrap()
            .insert(fr_to_dec(&other.note_id()), 2);
        chain.index(&prepared.note, &fr_to_dec(&other.note_id()), LANDED_NET, 20);
        *chain.head.lock().unwrap() = 20;
        assert!(landed(&chain, &prepared, 0).await.is_empty());
    }

    #[tokio::test]
    async fn an_indexed_note_the_aggregator_no_longer_knows_is_not_landed() {
        let chain = Chain::with_commitment_fee(PREPARED_FEE);
        let prepared = prepared(&chain).await;
        chain.land(&prepared.note, LANDED_NET, 30, 2);
        chain.set_commitment_fee(6_000_000_000);
        // A reorg dropped the block the index saw.
        chain.statuses.lock().unwrap().clear();
        assert!(landed(&chain, &prepared, 0).await.is_empty());
    }

    #[tokio::test]
    async fn a_note_shielded_twice_under_different_fees_is_found_twice() {
        let chain = Chain::with_commitment_fee(PREPARED_FEE);
        let prepared = prepared(&chain).await;
        chain.land(&prepared.note, PREDICTED_NET, 10, 2);
        chain.land(&prepared.note, LANDED_NET, 20, 1);
        chain.set_commitment_fee(LANDED_FEE);
        assert_eq!(
            landed(&chain, &prepared, 0).await,
            vec![(PREDICTED_NET, 2), (LANDED_NET, 1)]
        );
    }

    #[tokio::test]
    async fn nothing_landed_is_empty() {
        let chain = Chain::with_commitment_fee(PREPARED_FEE);
        let prepared = prepared(&chain).await;
        chain.set_commitment_fee(LANDED_FEE);
        *chain.head.lock().unwrap() = 100;
        assert!(landed(&chain, &prepared, 0).await.is_empty());
    }

    #[tokio::test]
    async fn an_unreadable_index_is_an_error_not_an_absence() {
        let chain = Chain::with_commitment_fee(PREPARED_FEE);
        let prepared = prepared(&chain).await;
        *chain.index_down.lock().unwrap() = true;
        let result = client(chain.clone())
            .landed_shield_notes(&prepared.note, prepared.gross, ShieldKind::Direct, 0)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn fees_that_now_exceed_the_gross_only_skip_that_candidate() {
        let chain = Chain::with_commitment_fee(PREPARED_FEE);
        let prepared = prepared(&chain).await;
        chain.land(&prepared.note, LANDED_NET, 40, 2);
        chain.set_commitment_fee(GROSS * 2);
        assert_eq!(landed(&chain, &prepared, 0).await, vec![(LANDED_NET, 2)]);
    }

    #[tokio::test]
    async fn a_portal_shield_is_priced_with_its_deployment_fee() {
        let chain = Chain::with_commitment_fee(PREPARED_FEE);
        let note = client(chain.clone())
            .prepare_deposit(
                &account(7),
                GROSS,
                TOKEN,
                "0x0000000000000000000000000000000000000004",
            )
            .await
            .unwrap()
            .note;
        let portal_fee = 1_000_000u128;
        chain.fees.lock().unwrap().per_token_gas_fees[0].portal_deployment = portal_fee.to_string();
        chain.fees.lock().unwrap().per_token_gas_fees[0].pending_note_commitment =
            LANDED_FEE.to_string();
        let net = LANDED_NET - portal_fee;
        let landed = OwnedNote {
            amount: u128_fr(net),
            ..note.clone()
        };
        chain
            .statuses
            .lock()
            .unwrap()
            .insert(fr_to_dec(&landed.note_id()), 1);
        let found = client(chain.clone())
            .landed_shield_notes(&note, GROSS, ShieldKind::Portal, 0)
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(fr_u128(&found[0].note.amount).unwrap(), net);
    }
}
