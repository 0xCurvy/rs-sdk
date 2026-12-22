//! Client facade for deposits, aggregation, scanning, and withdrawal.
//!
//! Chain access and proving are supplied through adapter crates.

pub mod account;
pub mod client;
pub mod proving;
pub mod scan;
pub mod send;
pub mod tree;

pub use account::{Account, Identity, OwnedNote, ScanRecipient, Viewer, ViewerIdentity};
pub use client::{
    AmbiguousPixAggregation, AmbiguousSubmission, CurvyClient, LandedShield, MAX_COMMIT_NOTES,
    PixAggregationRequest, PixAggregationResult, PixWithdrawalRequest, PreparedDeposit,
    PreparedDirectShield, Route, TxLedger, ambiguous_pix_aggregation, ambiguous_submission,
};
pub use curvy_types::{CircuitFamily, CircuitRef, PendingNote, PendingNotesEvent};
pub use proving::ProvingConfig;
pub use scan::{Discovered, scan_pending_event, scan_pending_note, scan_pending_note_with_viewer};
pub use send::ShieldKind;
pub use tree::{NotesTreeStore, SyncStatus, TrackedNote};

/// Re-export the shared field and cryptography types.
pub use curvy_core;

/// Re-export proving artifact configuration.
pub use curvy_witnesscalc;

/// Re-export Rayon, whose `ThreadPool` [`ProvingConfig::thread_pool`] takes.
pub use rayon;
