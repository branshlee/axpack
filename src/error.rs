//! Structured fail-closed error types for `axpack` (format v1; default limits shared by v0.1.0 and v0.2.0).

use std::fmt;

/// Structured fail-closed error variants enforcing format, resource-limit, and path invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AxpackError {
    /// Requested resource, file, payload, or operational I/O budget exceeds configured `ResourceLimits`.
    LimitExceeded {
        field: &'static str,
        actual: u64,
        limit: u64,
    },
    /// Store already reached `max_active_packs` (`4` in default `ResourceLimits::v0_1()` profile);
    /// rejected BEFORE staging any additional pack.
    StoreFull {
        active_packs: u32,
        max_active_packs: u32,
    },
    /// More than `limits.max_recovery_candidate_packs` (`4` in default `ResourceLimits::v0_1()`)
    /// distinct candidate packs found on disk; fails closed without silent truncation or deleting unknown files.
    TooManyCandidatePacks { found: u32, limit: u32 },
    /// Single-pass operational `IoBudget` invariant violated by attempting to scan the same pack/index twice.
    DoubleReadViolation {
        resource_kind: &'static str,
        id: u64,
    },
    /// Invalid resource-limit configuration (fails mathematical consistency checks).
    InvalidLimits(&'static str),
    /// Corrupt magic, unsupported version, non-zero reserved/flag bits, truncation, trailing bytes, or SHA-256 mismatch.
    CorruptFormat(&'static str),
    /// Checked integer arithmetic overflow during offset or size validation.
    ArithmeticOverflow(&'static str),
    /// Requested object ID was not found in committed state.
    NotFound,
    /// Non-blocking OS kernel exclusive lock acquisition returned `WouldBlock`, indicating a
    /// conflicting active kernel lock on `store.lock` (does not identify the lock holder).
    LockContention,
    /// Store is in an unrecovered state (opened via [`crate::Store::open_for_recovery`], following
    /// an indeterminate post-rename root directory sync failure, or following a failed
    /// [`crate::Store::recover`] call) and requires a successful `recover()` (or reopening) before
    /// operations.
    RecoveryRequired,
    /// Disallowed symlink, hardlink, or unsafe filesystem entry detected.
    UnsafePath(&'static str),
    /// Underlying OS I/O error message.
    Io(String),
}

impl fmt::Display for AxpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LimitExceeded {
                field,
                actual,
                limit,
            } => write!(
                f,
                "limit exceeded for {field}: actual {actual} > limit {limit}"
            ),
            Self::StoreFull {
                active_packs,
                max_active_packs,
            } => write!(
                f,
                "store full: active_packs ({active_packs}) reached max_active_packs ({max_active_packs})"
            ),
            Self::TooManyCandidatePacks { found, limit } => write!(
                f,
                "too many candidate packs on disk: found {found} > limit {limit} (refusing silent truncation or deletion)"
            ),
            Self::DoubleReadViolation { resource_kind, id } => write!(
                f,
                "single-pass IoBudget double-read violation for {resource_kind} id={id}"
            ),
            Self::InvalidLimits(msg) => write!(f, "invalid resource limits: {msg}"),
            Self::CorruptFormat(msg) => write!(f, "corrupt axpack format: {msg}"),
            Self::ArithmeticOverflow(msg) => write!(f, "checked arithmetic overflow: {msg}"),
            Self::NotFound => write!(f, "object not found"),
            Self::LockContention => write!(f, "single-writer exclusive lock contention"),
            Self::RecoveryRequired => write!(
                f,
                "store is unrecovered (open_for_recovery, post-rename sync failure, or failed recover); call recover() or reopen before operations"
            ),
            Self::UnsafePath(msg) => write!(f, "unsafe filesystem path: {msg}"),
            Self::Io(msg) => write!(f, "i/o error: {msg}"),
        }
    }
}

impl std::error::Error for AxpackError {}
