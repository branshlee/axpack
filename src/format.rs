//! Pure-SHA-256 v1 binary format constants, bounded `ResourceLimits`, and single-pass `IoBudget`.

use crate::error::AxpackError;

/// Neutral independent pack file magic (`"AXPKPACK"`).
pub const PACK_MAGIC: [u8; 8] = *b"AXPKPACK";
/// Neutral independent pack footer magic (`"AXPKEND1"`).
pub const PACK_FOOTER_MAGIC: [u8; 8] = *b"AXPKEND1";
/// Record frame magic (`0x5245_4331`, mnemonic `"REC1"`, serialized little-endian as wire bytes `[0x31, 0x43, 0x45, 0x52]`, ASCII `"1CER"`).
pub const RECORD_MAGIC: u32 = 0x5245_4331;
/// Exact little-endian on-disk wire bytes for [`RECORD_MAGIC`].
pub const RECORD_MAGIC_LE_BYTES: [u8; 4] = [0x31, 0x43, 0x45, 0x52];

/// Maximum number of filesystem entries allowed inside each managed store subdirectory (`packs/`, `staging/`).
pub const MAX_STORE_DIR_ENTRIES: usize = 64;

/// Neutral independent index file magic (`"AXPKINDX"`).
pub const INDEX_MAGIC: [u8; 8] = *b"AXPKINDX";
/// Neutral independent index footer magic (`"AXIDXEND"`).
pub const INDEX_FOOTER_MAGIC: [u8; 8] = *b"AXIDXEND";

/// Neutral independent manifest file magic (`"AXPKMNFT"`).
pub const MANIFEST_MAGIC: [u8; 8] = *b"AXPKMNFT";
/// Neutral independent manifest footer magic (`"AXMFTEND"`).
pub const MANIFEST_FOOTER_MAGIC: [u8; 8] = *b"AXMFTEND";

/// Current binary format version (v1 pure SHA-256; zero CRC32C fields).
pub const FORMAT_VERSION_V1: u16 = 1;

// Exact fixed 8-byte-aligned binary geometry sizes (bytes) proven in `docs/limits-consistency-audit.md`.
pub const PACK_HEADER_BYTES: u64 = 32;
pub const RECORD_OVERHEAD_BYTES: u64 = 48;
pub const PACK_FOOTER_BYTES: u64 = 48;
pub const INDEX_HEADER_BYTES: u64 = 32;
pub const INDEX_ENTRY_BYTES: u64 = 56;
pub const INDEX_FOOTER_BYTES: u64 = 40;
pub const MANIFEST_HEADER_BYTES: u64 = 40;
pub const MANIFEST_PACK_DESC_BYTES: u64 = 96;
pub const MANIFEST_FOOTER_BYTES: u64 = 40;

/// Explicit resource bounds enforcing single-pass bounded format-v1 store geometry
/// (default profile shared by `axpack` v0.1.0 and v0.2.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Maximum payload size of a single immutable object (`1 MiB` default).
    pub max_object_bytes: u64,
    /// Maximum total size of a single `.axpack` file (`64 MiB` default).
    pub max_pack_bytes: u64,
    /// Maximum number of input items / object records in a single batch or `.axpack` file (`16,384` default).
    pub max_pack_entries: u32,
    /// Maximum total size of a single `.axidx` file (`2 MiB` default).
    pub max_index_bytes: u64,
    /// Maximum total size of `manifest.axmf` (`64 KiB` default).
    pub max_manifest_bytes: u64,
    /// Maximum number of committed active packs in a store (`4` default).
    pub max_active_packs: u32,
    /// Maximum number of distinct candidate packs inspected during `recover()` (`4` default).
    pub max_recovery_candidate_packs: u32,
    /// Maximum cumulative pack-data bytes scanned across all packs (`256 MiB = 4 * 64 MiB` default).
    pub max_pack_data_scan_bytes: u64,
    /// Maximum total cumulative all-file `IoBudget` during `recover()` (`265 MiB` default).
    pub max_recovery_scan_bytes: u64,
    /// Maximum total cumulative all-file `IoBudget` during `verify()` (`265 MiB` default).
    pub max_verify_scan_bytes: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self::v0_1()
    }
}

impl ResourceLimits {
    /// Default frozen resource limits for format v1 (shared by `axpack` v0.1.0 and v0.2.0).
    #[must_use]
    pub const fn v0_1() -> Self {
        Self {
            max_object_bytes: 1_048_576,           // 1 MiB
            max_pack_bytes: 67_108_864,            // 64 MiB
            max_pack_entries: 16_384,              // 16,384 entries
            max_index_bytes: 2_097_152,            // 2 MiB
            max_manifest_bytes: 65_536,            // 64 KiB
            max_active_packs: 4,                   // 4 active packs
            max_recovery_candidate_packs: 4,       // 4 candidate packs
            max_pack_data_scan_bytes: 268_435_456, // 256 MiB (4 * 64 MiB)
            max_recovery_scan_bytes: 277_872_640,  // 265 MiB total all-file IoBudget
            max_verify_scan_bytes: 277_872_640,    // 265 MiB total all-file IoBudget
        }
    }

    /// Conservative capacity-sum upper bound for single-pass `verify()` total I/O:
    /// `1 * max_manifest_bytes + A * max_index_bytes + A * max_pack_bytes`.
    pub fn worst_case_verify_bytes(&self) -> Result<u64, AxpackError> {
        let packs = u64::from(self.max_active_packs)
            .checked_mul(self.max_pack_bytes)
            .ok_or(AxpackError::ArithmeticOverflow("verify packs"))?;
        let indexes = u64::from(self.max_active_packs)
            .checked_mul(self.max_index_bytes)
            .ok_or(AxpackError::ArithmeticOverflow("verify indexes"))?;
        packs
            .checked_add(indexes)
            .and_then(|v| v.checked_add(self.max_manifest_bytes))
            .ok_or(AxpackError::ArithmeticOverflow("total_verify_io"))
    }

    /// Conservative capacity-sum upper bound for single-pass `recover()` total I/O:
    /// `2 * max_manifest_bytes + R * max_index_bytes + R * max_pack_bytes`.
    pub fn worst_case_all_file_recovery_bytes(&self) -> Result<u64, AxpackError> {
        let packs = u64::from(self.max_recovery_candidate_packs)
            .checked_mul(self.max_pack_bytes)
            .ok_or(AxpackError::ArithmeticOverflow("recovery packs"))?;
        let indexes = u64::from(self.max_recovery_candidate_packs)
            .checked_mul(self.max_index_bytes)
            .ok_or(AxpackError::ArithmeticOverflow("recovery indexes"))?;
        let manifests = self
            .max_manifest_bytes
            .checked_mul(2)
            .ok_or(AxpackError::ArithmeticOverflow("recovery manifests"))?;
        packs
            .checked_add(indexes)
            .and_then(|v| v.checked_add(manifests))
            .ok_or(AxpackError::ArithmeticOverflow("total_recovery_io"))
    }

    /// Pre-write check rejecting creation of a new pack when `active_packs >= max_active_packs`.
    pub fn check_can_commit_additional_pack(&self, active_packs: u32) -> Result<(), AxpackError> {
        if active_packs >= self.max_active_packs {
            return Err(AxpackError::StoreFull {
                active_packs,
                max_active_packs: self.max_active_packs,
            });
        }
        Ok(())
    }

    /// Validate full mathematical & operational-budget consistency using checked arithmetic.
    pub fn validate(&self) -> Result<(), AxpackError> {
        if self.max_object_bytes == 0
            || self.max_pack_entries == 0
            || self.max_active_packs == 0
            || self.max_recovery_candidate_packs == 0
        {
            return Err(AxpackError::InvalidLimits("zero limit is disallowed"));
        }
        if self.max_object_bytes > u64::from(u32::MAX) {
            return Err(AxpackError::InvalidLimits(
                "max_object_bytes cannot exceed u32::MAX in v1 format",
            ));
        }
        if self.max_index_bytes > u64::from(u32::MAX) {
            return Err(AxpackError::InvalidLimits(
                "max_index_bytes cannot exceed u32::MAX in v1 format",
            ));
        }
        if self.max_active_packs > self.max_recovery_candidate_packs {
            return Err(AxpackError::InvalidLimits(
                "max_active_packs cannot exceed max_recovery_candidate_packs",
            ));
        }
        let max_packs_dir_files = u64::from(self.max_active_packs)
            .checked_mul(2)
            .ok_or(AxpackError::ArithmeticOverflow("max_active_packs * 2"))?;
        if max_packs_dir_files > u64::try_from(MAX_STORE_DIR_ENTRIES).unwrap_or(u64::MAX) {
            return Err(AxpackError::InvalidLimits(
                "max_active_packs * 2 exceeds MAX_STORE_DIR_ENTRIES (64)",
            ));
        }
        // Proof 1: Single max-size object must fit inside a single pack
        let single_obj_pack = PACK_HEADER_BYTES
            .checked_add(RECORD_OVERHEAD_BYTES)
            .and_then(|v| v.checked_add(self.max_object_bytes))
            .and_then(|v| v.checked_add(PACK_FOOTER_BYTES))
            .ok_or(AxpackError::ArithmeticOverflow("single_obj_pack"))?;
        if single_obj_pack > self.max_pack_bytes {
            return Err(AxpackError::InvalidLimits(
                "max_pack_bytes too small to hold a single max_object_bytes record",
            ));
        }
        // Proof 2: Max empty records must fit inside a single pack
        let min_full_pack = PACK_HEADER_BYTES
            .checked_add(
                u64::from(self.max_pack_entries)
                    .checked_mul(RECORD_OVERHEAD_BYTES)
                    .ok_or(AxpackError::ArithmeticOverflow(
                        "max_pack_entries * record_overhead",
                    ))?,
            )
            .and_then(|v| v.checked_add(PACK_FOOTER_BYTES))
            .ok_or(AxpackError::ArithmeticOverflow("min_full_pack"))?;
        if min_full_pack > self.max_pack_bytes {
            return Err(AxpackError::InvalidLimits(
                "max_pack_bytes too small to hold max_pack_entries record headers",
            ));
        }
        // Proof 3: Max index entries must fit inside max_index_bytes
        let max_index_size = INDEX_HEADER_BYTES
            .checked_add(
                u64::from(self.max_pack_entries)
                    .checked_mul(INDEX_ENTRY_BYTES)
                    .ok_or(AxpackError::ArithmeticOverflow(
                        "max_pack_entries * index_entry",
                    ))?,
            )
            .and_then(|v| v.checked_add(INDEX_FOOTER_BYTES))
            .ok_or(AxpackError::ArithmeticOverflow("max_index_size"))?;
        if max_index_size > self.max_index_bytes {
            return Err(AxpackError::InvalidLimits(
                "max_index_bytes too small to index max_pack_entries entries",
            ));
        }
        // Proof 4: Manifest must fit max_active_packs descriptors
        let max_manifest_used = MANIFEST_HEADER_BYTES
            .checked_add(
                u64::from(self.max_active_packs)
                    .checked_mul(MANIFEST_PACK_DESC_BYTES)
                    .ok_or(AxpackError::ArithmeticOverflow("active_packs * desc"))?,
            )
            .and_then(|v| v.checked_add(MANIFEST_FOOTER_BYTES))
            .ok_or(AxpackError::ArithmeticOverflow("max_manifest_used"))?;
        if max_manifest_used > self.max_manifest_bytes {
            return Err(AxpackError::InvalidLimits(
                "max_manifest_bytes too small for max_active_packs descriptors",
            ));
        }
        // Proof 5a: Pack-data scan ceiling must cover all candidate packs
        let full_packs_scan = u64::from(self.max_recovery_candidate_packs)
            .checked_mul(self.max_pack_bytes)
            .ok_or(AxpackError::ArithmeticOverflow(
                "recovery_packs * max_pack_bytes",
            ))?;
        if full_packs_scan > self.max_pack_data_scan_bytes {
            return Err(AxpackError::InvalidLimits(
                "max_pack_data_scan_bytes smaller than max_recovery_candidate_packs * max_pack_bytes",
            ));
        }
        // Proof 5b: Total all-file verify budget must cover worst-case single-pass verify
        let worst_verify = self.worst_case_verify_bytes()?;
        if worst_verify > self.max_verify_scan_bytes {
            return Err(AxpackError::InvalidLimits(
                "max_verify_scan_bytes smaller than worst-case single-pass verify I/O",
            ));
        }
        // Proof 5c: Total all-file recovery budget must cover worst-case single-pass mid-publish recover
        let worst_recover = self.worst_case_all_file_recovery_bytes()?;
        if worst_recover > self.max_recovery_scan_bytes {
            return Err(AxpackError::InvalidLimits(
                "max_recovery_scan_bytes smaller than worst-case single-pass recovery I/O",
            ));
        }
        Ok(())
    }
}

/// Operation mode for cumulative single-pass `IoBudget` enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    Verify,
    Recover,
}

/// Cumulative single-pass operational I/O budget enforcing bounded scans and zero double-reads.
#[derive(Debug, Clone)]
pub struct IoBudget {
    mode: ScanMode,
    max_total_bytes: u64,
    max_pack_data_bytes: u64,
    max_pack_bytes: u64,
    max_index_bytes: u64,
    max_manifest_bytes: u64,
    max_packs: u32,
    max_manifests: u32,
    manifest_reads: u32,
    manifest_bytes: u64,
    index_bytes: u64,
    pack_data_bytes: u64,
    total_bytes: u64,
    seen_pack_ids: Vec<u64>,
    seen_index_ids: Vec<u64>,
}

impl IoBudget {
    /// Construct a single-pass `IoBudget` for `Store::verify()` enforced against
    /// `limits.max_verify_scan_bytes` and `limits.max_pack_data_scan_bytes`
    /// (`<= 265 MiB` total / `<= 256 MiB` packs under default `ResourceLimits::v0_1()`, `1` manifest).
    pub fn for_verify(limits: &ResourceLimits) -> Result<Self, AxpackError> {
        limits.validate()?;
        Ok(Self {
            mode: ScanMode::Verify,
            max_total_bytes: limits.max_verify_scan_bytes,
            max_pack_data_bytes: limits.max_pack_data_scan_bytes,
            max_pack_bytes: limits.max_pack_bytes,
            max_index_bytes: limits.max_index_bytes,
            max_manifest_bytes: limits.max_manifest_bytes,
            max_packs: limits.max_active_packs,
            max_manifests: 1,
            manifest_reads: 0,
            manifest_bytes: 0,
            index_bytes: 0,
            pack_data_bytes: 0,
            total_bytes: 0,
            seen_pack_ids: Vec::with_capacity(limits.max_active_packs as usize),
            seen_index_ids: Vec::with_capacity(limits.max_active_packs as usize),
        })
    }

    /// Construct a single-pass `IoBudget` for `Store::recover()` enforced against
    /// `limits.max_recovery_scan_bytes` and `limits.max_pack_data_scan_bytes`
    /// (`<= 265 MiB` total / `<= 256 MiB` packs under default `ResourceLimits::v0_1()`, `<= 2` manifests).
    pub fn for_recover(limits: &ResourceLimits) -> Result<Self, AxpackError> {
        limits.validate()?;
        Ok(Self {
            mode: ScanMode::Recover,
            max_total_bytes: limits.max_recovery_scan_bytes,
            max_pack_data_bytes: limits.max_pack_data_scan_bytes,
            max_pack_bytes: limits.max_pack_bytes,
            max_index_bytes: limits.max_index_bytes,
            max_manifest_bytes: limits.max_manifest_bytes,
            max_packs: limits.max_recovery_candidate_packs,
            max_manifests: 2,
            manifest_reads: 0,
            manifest_bytes: 0,
            index_bytes: 0,
            pack_data_bytes: 0,
            total_bytes: 0,
            seen_pack_ids: Vec::with_capacity(limits.max_recovery_candidate_packs as usize),
            seen_index_ids: Vec::with_capacity(limits.max_recovery_candidate_packs as usize),
        })
    }

    /// Fail closed immediately if discovered candidate packs exceed `max_packs` (zero silent truncation, zero deletion).
    pub fn check_candidate_pack_count(&self, found: u32) -> Result<(), AxpackError> {
        if found > self.max_packs {
            return Err(AxpackError::TooManyCandidatePacks {
                found,
                limit: self.max_packs,
            });
        }
        Ok(())
    }

    /// Charge a manifest read (at most `1` in `Verify`, `2` in `Recover`).
    pub fn charge_manifest(&mut self, bytes: u64) -> Result<(), AxpackError> {
        let next_reads = self
            .manifest_reads
            .checked_add(1)
            .ok_or(AxpackError::ArithmeticOverflow("manifest_reads"))?;
        if next_reads > self.max_manifests {
            return Err(AxpackError::LimitExceeded {
                field: "max_manifests_read",
                actual: u64::from(next_reads),
                limit: u64::from(self.max_manifests),
            });
        }
        if bytes > self.max_manifest_bytes {
            return Err(AxpackError::LimitExceeded {
                field: "max_manifest_bytes",
                actual: bytes,
                limit: self.max_manifest_bytes,
            });
        }
        let next_total = self
            .total_bytes
            .checked_add(bytes)
            .ok_or(AxpackError::ArithmeticOverflow("total_bytes"))?;
        if next_total > self.max_total_bytes {
            return Err(AxpackError::LimitExceeded {
                field: self.total_budget_field(),
                actual: next_total,
                limit: self.max_total_bytes,
            });
        }
        self.manifest_reads = next_reads;
        self.manifest_bytes = self
            .manifest_bytes
            .checked_add(bytes)
            .ok_or(AxpackError::ArithmeticOverflow("manifest_bytes"))?;
        self.total_bytes = next_total;
        Ok(())
    }

    /// Charge a single-pass `.axidx` read; rejects duplicate `pack_id` reads and overflow.
    pub fn charge_index(&mut self, pack_id: u64, bytes: u64) -> Result<(), AxpackError> {
        if self.seen_index_ids.contains(&pack_id) {
            return Err(AxpackError::DoubleReadViolation {
                resource_kind: "index",
                id: pack_id,
            });
        }
        let next_count = u32::try_from(self.seen_index_ids.len())
            .ok()
            .and_then(|v| v.checked_add(1))
            .ok_or(AxpackError::ArithmeticOverflow("seen_index_ids"))?;
        if next_count > self.max_packs {
            return Err(AxpackError::TooManyCandidatePacks {
                found: next_count,
                limit: self.max_packs,
            });
        }
        if bytes > self.max_index_bytes {
            return Err(AxpackError::LimitExceeded {
                field: "max_index_bytes",
                actual: bytes,
                limit: self.max_index_bytes,
            });
        }
        let next_total = self
            .total_bytes
            .checked_add(bytes)
            .ok_or(AxpackError::ArithmeticOverflow("total_bytes"))?;
        if next_total > self.max_total_bytes {
            return Err(AxpackError::LimitExceeded {
                field: self.total_budget_field(),
                actual: next_total,
                limit: self.max_total_bytes,
            });
        }
        self.seen_index_ids.push(pack_id);
        self.index_bytes = self
            .index_bytes
            .checked_add(bytes)
            .ok_or(AxpackError::ArithmeticOverflow("index_bytes"))?;
        self.total_bytes = next_total;
        Ok(())
    }

    /// Charge a single-pass `.axpack` read; rejects duplicate `pack_id` reads, pack-data cap, or total cap overflow.
    pub fn charge_pack(&mut self, pack_id: u64, bytes: u64) -> Result<(), AxpackError> {
        if self.seen_pack_ids.contains(&pack_id) {
            return Err(AxpackError::DoubleReadViolation {
                resource_kind: "pack",
                id: pack_id,
            });
        }
        let next_count = u32::try_from(self.seen_pack_ids.len())
            .ok()
            .and_then(|v| v.checked_add(1))
            .ok_or(AxpackError::ArithmeticOverflow("seen_pack_ids"))?;
        if next_count > self.max_packs {
            return Err(AxpackError::TooManyCandidatePacks {
                found: next_count,
                limit: self.max_packs,
            });
        }
        if bytes > self.max_pack_bytes {
            return Err(AxpackError::LimitExceeded {
                field: "max_pack_bytes",
                actual: bytes,
                limit: self.max_pack_bytes,
            });
        }
        let next_pack_data = self
            .pack_data_bytes
            .checked_add(bytes)
            .ok_or(AxpackError::ArithmeticOverflow("pack_data_bytes"))?;
        if next_pack_data > self.max_pack_data_bytes {
            return Err(AxpackError::LimitExceeded {
                field: "max_pack_data_scan_bytes",
                actual: next_pack_data,
                limit: self.max_pack_data_bytes,
            });
        }
        let next_total = self
            .total_bytes
            .checked_add(bytes)
            .ok_or(AxpackError::ArithmeticOverflow("total_bytes"))?;
        if next_total > self.max_total_bytes {
            return Err(AxpackError::LimitExceeded {
                field: self.total_budget_field(),
                actual: next_total,
                limit: self.max_total_bytes,
            });
        }
        self.seen_pack_ids.push(pack_id);
        self.pack_data_bytes = next_pack_data;
        self.total_bytes = next_total;
        Ok(())
    }

    #[must_use]
    pub const fn mode(&self) -> ScanMode {
        self.mode
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    #[must_use]
    pub const fn pack_data_bytes(&self) -> u64 {
        self.pack_data_bytes
    }

    #[must_use]
    pub const fn index_bytes(&self) -> u64 {
        self.index_bytes
    }

    #[must_use]
    pub const fn manifest_bytes(&self) -> u64 {
        self.manifest_bytes
    }

    #[must_use]
    pub const fn remaining_total_bytes(&self) -> u64 {
        self.max_total_bytes - self.total_bytes
    }

    const fn total_budget_field(&self) -> &'static str {
        match self.mode {
            ScanMode::Verify => "max_verify_scan_bytes",
            ScanMode::Recover => "max_recovery_scan_bytes",
        }
    }
}
