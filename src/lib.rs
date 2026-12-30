//! `axpack` v0.2 — Bounded single-writer pure-SHA-256 content-addressed immutable pack store.
//!
//! Safety & Scope:
//! - `#![forbid(unsafe_code)]`, zero external crate dependencies (pure Rust `std`).
//! - Enforces configured `ResourceLimits` (default `ResourceLimits::v0_1()`: `<= 1 MiB` object,
//!   `<= 64 MiB` pack, `<= 16,384` entries/pack, `<= 2 MiB` index, `<= 64 KiB` manifest,
//!   `<= 4` active/candidate packs, `<= 265 MiB` single-pass `IoBudget`; plus v0.2 runtime cap
//!   `MAX_STORE_DIR_ENTRIES = 64` per managed subdirectory).
//! - Pure FIPS 180-4 SHA-256 for content addressing and corruption detection only (NOT encryption or MAC).
//! - Verified offline on macOS arm64 and Debian 13 Linux arm64 (`ext4`, OS-level `SIGKILL` crash recovery);
//!   hardware power-loss, storage-controller cache, NFS/SMB, and Windows NTFS durability are NOT claimed.

#![forbid(unsafe_code)]

pub mod digest;
pub mod error;
pub mod format;
pub mod index;
pub mod manifest;
pub mod pack;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use crate::digest::ObjectId;
use crate::error::AxpackError;
use crate::format::{IoBudget, MAX_STORE_DIR_ENTRIES, ResourceLimits};
use crate::index::{IndexEntry, decode_index, encode_index};
use crate::manifest::{CommittedPackDescriptor, Manifest, RecoveryReport, VerificationReport};
use crate::pack::{encode_pack, read_verified_record, verify_pack_stream_single_pass};

const PACKS_DIR: &str = "packs";
const STAGING_DIR: &str = "staging";
const MANIFEST_FILE: &str = "manifest.axmf";
const STAGED_MANIFEST_FILE: &str = "manifest.tmp";
const LOCK_FILE: &str = "store.lock";
const LOCK_PROTOCOL_V2_PREFIX: &[u8] = b"axpack-lock-v2\n";
const LOCK_INIT_RECORD_MAX_BYTES: usize = 128;
static LOCK_INIT_COUNTER: AtomicU64 = AtomicU64::new(0);

type IndexMap = BTreeMap<ObjectId, (u64, IndexEntry)>;

/// Handle to a bounded local `axpack` store holding the single-writer kernel-enforced `store.lock`.
#[derive(Debug)]
pub struct Store {
    root: PathBuf,
    limits: ResourceLimits,
    _lock_file: File,
    manifest: Manifest,
    index_map: IndexMap,
    unrecovered: bool,
    #[cfg(test)]
    fail_next_root_sync: bool,
}

impl Drop for Store {
    fn drop(&mut self) {
        // Release the OS kernel flock cleanly WITHOUT unlinking store.lock (prevents flock unlink races
        // and matches automatic kernel lock release after SIGKILL when no inherited/duplicated fd survives).
        let _ = self._lock_file.unlock();
    }
}

impl Store {
    /// Open or initialize a bounded `axpack` store with single-writer exclusive `store.lock`.
    ///
    /// Anchors `root` to an immutable canonical absolute path before any store I/O so later working
    /// directory changes cannot detach operations from the locked store directory. On Unix, enforces
    /// `0700` on `root`, `packs/`, and `staging/`, validates and tightens `store.lock` (`0o7133 == 0`
    /// -> fd-based `fchmod 0600`), and when `manifest.axmf` exists, enforces `0600` on
    /// `manifest.axmf` and each committed `.axidx` and `.axpack` referenced by `manifest.axmf`.
    /// Unreferenced files in `packs/` are permission-checked when enumerated by `recover()` or
    /// during new-pack pre-checks in `put*()` (after verifying `staging/` is empty); uncommitted
    /// entries in `staging/` cause new-pack `put*()` to fail closed immediately on non-empty
    /// `staging/` and are per-entry permission-checked during `recover()`. Fails closed on invalid
    /// limits, legacy non-v2 or empty `store.lock`, symlink/hardlink violations, lock contention, or
    /// corrupt committed manifest/index files. Use [`Store::open_for_recovery`] to inspect
    /// uncommitted artifacts or recover to a valid published manifest (or empty generation `0` when
    /// absent); `recover()` does NOT repair a corrupt `manifest.axmf`.
    pub fn open(root: impl AsRef<Path>, limits: ResourceLimits) -> Result<Self, AxpackError> {
        let mut store = Self::open_for_recovery(root, limits)?;
        store.load_committed_state()?;
        Ok(store)
    }

    /// Open a store holding `store.lock` WITHOUT loading `manifest.axmf`, allowing [`Store::recover`]
    /// to verify committed state and classify uncommitted/orphan artifacts without promoting staged
    /// manifests or repairing corrupt committed manifests.
    pub fn open_for_recovery(
        root: impl AsRef<Path>,
        limits: ResourceLimits,
    ) -> Result<Self, AxpackError> {
        limits.validate()?;
        let raw_root = root.as_ref();
        let abs_root = if raw_root.is_absolute() {
            raw_root.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| AxpackError::Io(e.to_string()))?
                .join(raw_root)
        };

        ensure_safe_dir(&abs_root)?;
        #[cfg(unix)]
        let pre_root_meta =
            fs::symlink_metadata(&abs_root).map_err(|e| AxpackError::Io(e.to_string()))?;
        let root_buf = fs::canonicalize(&abs_root).map_err(|e| AxpackError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            let canon_meta =
                fs::symlink_metadata(&root_buf).map_err(|e| AxpackError::Io(e.to_string()))?;
            if canon_meta.dev() != pre_root_meta.dev() || canon_meta.ino() != pre_root_meta.ino() {
                return Err(AxpackError::UnsafePath(
                    "store root identity changed during canonicalization",
                ));
            }
        }

        ensure_safe_dir(&root_buf.join(PACKS_DIR))?;
        ensure_safe_dir(&root_buf.join(STAGING_DIR))?;

        let lock_file = acquire_v2_store_lock(&root_buf)?;

        Ok(Self {
            root: root_buf,
            limits,
            _lock_file: lock_file,
            manifest: Manifest {
                generation: 0,
                created_unix_s: 0,
                packs: Vec::new(),
            },
            index_map: BTreeMap::new(),
            unrecovered: true,
            #[cfg(test)]
            fail_next_root_sync: false,
        })
    }

    /// Fixed canonical absolute store root path anchored at open time.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Configured resource limits.
    #[must_use]
    pub const fn limits(&self) -> ResourceLimits {
        self.limits
    }

    /// Last confirmed in-memory committed manifest generation.
    ///
    /// Returns `0` for an empty store or a store freshly opened via [`Store::open_for_recovery`]
    /// prior to its first [`Store::recover`]. After a post-rename root `sync_dir` failure or a
    /// failed [`Store::recover`] call, retains the last confirmed snapshot until a subsequent
    /// [`Store::recover`] (or reopening) reconciles on-disk state.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.manifest.generation
    }

    /// Last confirmed in-memory count of committed active packs (`<= limits.max_active_packs`).
    ///
    /// Returns `0` prior to initial load/recovery, and retains the last confirmed snapshot after a
    /// post-rename root `sync_dir` failure or failed [`Store::recover`] until a subsequent
    /// [`Store::recover`] (or reopening) completes.
    #[must_use]
    pub fn active_pack_count(&self) -> u32 {
        u32::try_from(self.manifest.packs.len()).unwrap_or(u32::MAX)
    }

    /// Last confirmed in-memory count of unique committed objects indexed in the active manifest.
    ///
    /// Returns `0` prior to initial load/recovery, and retains the last confirmed snapshot after a
    /// post-rename root `sync_dir` failure or failed [`Store::recover`] until a subsequent
    /// [`Store::recover`] (or reopening) completes.
    #[must_use]
    pub fn object_count(&self) -> usize {
        self.index_map.len()
    }

    /// Insert a single immutable object and commit atomically.
    ///
    /// - Enforces `bytes.len() <= limits.max_object_bytes`.
    /// - If `id` is already committed, reads and re-verifies the on-disk payload and returns `Ok(id)`
    ///   without creating a new pack (bypassing new-pack capacity and staging checks).
    /// - When adding a new pack, fails closed with [`AxpackError::StoreFull`] or
    ///   [`AxpackError::UnsafePath`] (if `staging/` is non-empty) BEFORE staging any files.
    pub fn put(&mut self, bytes: &[u8]) -> Result<ObjectId, AxpackError> {
        let ids = self.put_batch(&[bytes])?;
        Ok(ids[0])
    }

    /// Insert a batch of immutable objects into at most one new immutable pack atomically.
    ///
    /// Returns the `ObjectId` of each input slice in caller order. Enforces
    /// `payloads.len() <= limits.max_pack_entries` before allocation. Empty or all-deduplicated
    /// batches return without creating a new pack; any batch adding new objects enforces
    /// `active_packs < max_active_packs`, empty `staging/`, and candidate-pack caps pre-write.
    pub fn put_batch(&mut self, payloads: &[&[u8]]) -> Result<Vec<ObjectId>, AxpackError> {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.put_batch_with_timestamp(payloads, now_s)
    }

    /// Deterministic variant of [`Store::put_batch`] accepting an explicit manifest Unix timestamp.
    pub fn put_batch_with_timestamp(
        &mut self,
        payloads: &[&[u8]],
        created_unix_s: u64,
    ) -> Result<Vec<ObjectId>, AxpackError> {
        if self.unrecovered {
            return Err(AxpackError::RecoveryRequired);
        }
        if payloads.is_empty() {
            return Ok(Vec::new());
        }

        let raw_batch_len = u64::try_from(payloads.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("batch len u64 conversion"))?;
        if raw_batch_len > u64::from(self.limits.max_pack_entries) {
            return Err(AxpackError::LimitExceeded {
                field: "max_pack_entries",
                actual: raw_batch_len,
                limit: u64::from(self.limits.max_pack_entries),
            });
        }

        let mut all_ids = Vec::with_capacity(payloads.len());
        let mut new_payloads: Vec<&[u8]> = Vec::new();
        let mut seen_new: BTreeSet<ObjectId> = BTreeSet::new();

        for payload in payloads {
            let len_u64 = u64::try_from(payload.len())
                .map_err(|_| AxpackError::ArithmeticOverflow("payload length u64 conversion"))?;
            if len_u64 > self.limits.max_object_bytes {
                return Err(AxpackError::LimitExceeded {
                    field: "max_object_bytes",
                    actual: len_u64,
                    limit: self.limits.max_object_bytes,
                });
            }
            let id = ObjectId::of_bytes(payload);
            if self.index_map.contains_key(&id) {
                // Re-verify existing committed payload on disk before deduplicating!
                let existing = self.get(&id)?;
                if existing.as_slice() != *payload {
                    return Err(AxpackError::CorruptFormat(
                        "existing committed object bytes differ from SHA-256 matched payload",
                    ));
                }
            } else if seen_new.insert(id) {
                new_payloads.push(*payload);
            }
            all_ids.push(id);
        }

        if new_payloads.is_empty() {
            return Ok(all_ids);
        }

        // Pre-write active-pack cap check BEFORE staging any files
        let active_packs = u32::try_from(self.manifest.packs.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("active pack count"))?;
        self.limits.check_can_commit_additional_pack(active_packs)?;

        let next_pack_id = self.manifest.packs.last().map_or(Ok(1u64), |p| {
            p.pack_id
                .checked_add(1)
                .ok_or(AxpackError::ArithmeticOverflow("next pack_id"))
        })?;
        let next_gen = self
            .manifest
            .generation
            .checked_add(1)
            .ok_or(AxpackError::ArithmeticOverflow("next generation"))?;

        let staging_dir = self.root.join(STAGING_DIR);
        let packs_dir = self.root.join(PACKS_DIR);
        let tmp_pack_path = staging_dir.join(format!("tmp-{next_pack_id:016x}.pack"));
        let tmp_idx_path = staging_dir.join(format!("tmp-{next_pack_id:016x}.idx"));
        let tmp_mf_path = staging_dir.join(STAGED_MANIFEST_FILE);
        let final_pack_path = packs_dir.join(pack_filename(next_pack_id));
        let final_idx_path = packs_dir.join(index_filename(next_pack_id));

        // Fail closed before staging if staging/ is non-empty, destination exists,
        // or adding a new pack would push total on-disk candidate packs past max_recovery_candidate_packs.
        if fs::read_dir(&staging_dir)
            .map_err(|e| AxpackError::Io(e.to_string()))?
            .next()
            .is_some()
        {
            return Err(AxpackError::UnsafePath(
                "uncommitted staging directory is not empty; run recover() and inspect staging/",
            ));
        }
        if path_exists_no_follow(&final_pack_path)? || path_exists_no_follow(&final_idx_path)? {
            return Err(AxpackError::UnsafePath(
                "destination immutable pack/index file already exists",
            ));
        }
        let (existing_disk_candidates, disk_packs_entries, _) = enumerate_store_candidates(
            &packs_dir,
            &staging_dir,
            self.limits.max_recovery_candidate_packs,
        )?;
        let projected_packs_entries =
            disk_packs_entries
                .len()
                .checked_add(2)
                .ok_or(AxpackError::ArithmeticOverflow(
                    "projected packs dir entries",
                ))?;
        if projected_packs_entries > MAX_STORE_DIR_ENTRIES {
            return Err(AxpackError::LimitExceeded {
                field: "max_store_dir_entries",
                actual: u64::try_from(projected_packs_entries).unwrap_or(u64::MAX),
                limit: u64::try_from(MAX_STORE_DIR_ENTRIES).unwrap_or(u64::MAX),
            });
        }
        let projected_candidates = existing_disk_candidates
            .checked_add(1)
            .ok_or(AxpackError::ArithmeticOverflow("projected candidate packs"))?;
        if projected_candidates > self.limits.max_recovery_candidate_packs {
            return Err(AxpackError::TooManyCandidatePacks {
                found: projected_candidates,
                limit: self.limits.max_recovery_candidate_packs,
            });
        }

        // 1. Deterministically encode pack & index in memory (pre-validated against all limits)
        let encoded_pack = encode_pack(next_pack_id, &new_payloads, &self.limits)?;
        let pack_len_u64 = u64::try_from(encoded_pack.bytes.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("encoded pack len"))?;
        let (index_bytes, index_sha256) = encode_index(
            next_pack_id,
            pack_len_u64,
            &encoded_pack.entries,
            &self.limits,
        )?;
        let index_len_u32 = u32::try_from(index_bytes.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("encoded index len"))?;
        let entry_count = u32::try_from(encoded_pack.entries.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("encoded entry_count"))?;

        // 2. Write staged pack & staged index to exclusive 0600 files + sync_all
        write_exclusive_synced(&tmp_pack_path, &encoded_pack.bytes)?;
        if let Err(e) = write_exclusive_synced(&tmp_idx_path, &index_bytes) {
            let _ = fs::remove_file(&tmp_pack_path);
            return Err(e);
        }

        // 3. Rename staged pack & index to immutable names in packs/ + sync packs/ dir
        fs::rename(&tmp_pack_path, &final_pack_path).map_err(|e| AxpackError::Io(e.to_string()))?;
        fs::rename(&tmp_idx_path, &final_idx_path).map_err(|e| AxpackError::Io(e.to_string()))?;
        sync_dir(&packs_dir)?;

        // 4. Write new staged manifest + sync_all + atomic rename to manifest.axmf + sync root dir
        let mut next_packs = self.manifest.packs.clone();
        next_packs.push(CommittedPackDescriptor {
            pack_id: next_pack_id,
            pack_bytes: pack_len_u64,
            index_bytes: index_len_u32,
            entry_count,
            pack_sha256: encoded_pack.pack_sha256,
            index_sha256,
        });
        let next_manifest = Manifest {
            generation: next_gen,
            created_unix_s,
            packs: next_packs,
        };
        let manifest_raw = next_manifest.encode(&self.limits)?;
        write_exclusive_synced(&tmp_mf_path, &manifest_raw)?;
        let final_mf_path = self.root.join(MANIFEST_FILE);
        fs::rename(&tmp_mf_path, &final_mf_path).map_err(|e| AxpackError::Io(e.to_string()))?;

        // Commit rename crossed on disk: mark store unrecovered IMMEDIATELY so that if sync_root_dir()
        // fails, subsequent operations fail closed with RecoveryRequired rather than serving stale
        // pre-commit in-memory state.
        self.unrecovered = true;
        self.sync_root_dir().map_err(|e| {
            AxpackError::Io(format!(
                "post-rename root directory sync failed; commit visibility indeterminate; call recover() or reopen: {e}"
            ))
        })?;

        // 5. Commit in-memory state and restore recovered status ONLY after root sync succeeds
        for entry in encoded_pack.entries {
            self.index_map
                .insert(entry.object_id, (next_pack_id, entry));
        }
        self.manifest = next_manifest;
        self.unrecovered = false;

        Ok(all_ids)
    }

    fn sync_root_dir(&mut self) -> Result<(), AxpackError> {
        #[cfg(test)]
        if self.fail_next_root_sync {
            self.fail_next_root_sync = false;
            return Err(AxpackError::Io(
                "injected root sync_dir failure".to_string(),
            ));
        }
        sync_dir(&self.root)
    }

    /// Retrieve and SHA-256-verify an immutable object from committed state.
    pub fn get(&self, id: &ObjectId) -> Result<Vec<u8>, AxpackError> {
        if self.unrecovered {
            return Err(AxpackError::RecoveryRequired);
        }
        let Some(&(pack_id, entry)) = self.index_map.get(id) else {
            return Err(AxpackError::NotFound);
        };
        let expected_pack_bytes = self
            .manifest
            .packs
            .iter()
            .find(|d| d.pack_id == pack_id)
            .map(|d| d.pack_bytes)
            .ok_or(AxpackError::CorruptFormat(
                "indexed pack_id missing from committed manifest",
            ))?;
        let pack_path = self.root.join(PACKS_DIR).join(pack_filename(pack_id));
        let (mut f, fd_meta) = open_safe_regular_file(&pack_path)?;
        if fd_meta.len() != expected_pack_bytes {
            return Err(AxpackError::CorruptFormat(
                "pack file size mismatch with committed manifest descriptor",
            ));
        }
        read_verified_record(&mut f, fd_meta.len(), &entry, &self.limits)
    }

    /// Check committed index membership ONLY — does NOT prove on-disk payload integrity.
    ///
    /// Use [`Store::get`] or [`Store::verify`] to verify payload bytes against `SHA-256`.
    pub fn contains(&self, id: &ObjectId) -> Result<bool, AxpackError> {
        if self.unrecovered {
            return Err(AxpackError::RecoveryRequired);
        }
        Ok(self.index_map.contains_key(id))
    }

    /// Perform complete single-pass bounded verification of committed state under `IoBudget`
    /// (`<= limits.max_verify_scan_bytes`; `265 MiB` default under `ResourceLimits::v0_1()`).
    ///
    /// Reads `manifest.axmf` once, each committed `.axidx` once, and each committed `.axpack` once
    /// (verifying every record frame, payload SHA-256, footer, and full-file SHA-256). Partial scan
    /// NEVER returns `Ok`.
    pub fn verify(&self) -> Result<VerificationReport, AxpackError> {
        if self.unrecovered {
            return Err(AxpackError::RecoveryRequired);
        }
        let mut budget = IoBudget::for_verify(&self.limits)?;
        let mf_path = self.root.join(MANIFEST_FILE);
        if !path_exists_no_follow(&mf_path)? {
            if !self.manifest.packs.is_empty() {
                return Err(AxpackError::CorruptFormat(
                    "manifest.axmf missing on disk despite non-empty store state",
                ));
            }
            return Ok(VerificationReport {
                generation: 0,
                verified_packs: 0,
                verified_objects: 0,
                scanned_pack_bytes: 0,
                scanned_index_bytes: 0,
                scanned_manifest_bytes: 0,
                scanned_total_bytes: 0,
                complete: true,
            });
        }

        let mf_raw = safe_read_bounded(
            &mf_path,
            self.limits.max_manifest_bytes,
            "max_manifest_bytes",
        )?;
        let mf_len = u64::try_from(mf_raw.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("manifest len"))?;
        budget.charge_manifest(mf_len)?;
        let mf = Manifest::decode(&mf_raw, &self.limits)?;

        let pack_count = u32::try_from(mf.packs.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("manifest pack count"))?;
        budget.check_candidate_pack_count(pack_count)?;

        let mut verified_objects: u64 = 0;
        let mut global_seen_ids: BTreeSet<ObjectId> = BTreeSet::new();

        for desc in &mf.packs {
            let entries = self.verify_single_pack_and_index(desc, &mut budget)?;
            for e in &entries {
                if !global_seen_ids.insert(e.object_id) {
                    return Err(AxpackError::CorruptFormat(
                        "duplicate object_id across committed packs",
                    ));
                }
            }
            verified_objects = verified_objects
                .checked_add(u64::from(desc.entry_count))
                .ok_or(AxpackError::ArithmeticOverflow("verified_objects"))?;
        }

        Ok(VerificationReport {
            generation: mf.generation,
            verified_packs: pack_count,
            verified_objects,
            scanned_pack_bytes: budget.pack_data_bytes(),
            scanned_index_bytes: budget.index_bytes(),
            scanned_manifest_bytes: budget.manifest_bytes(),
            scanned_total_bytes: budget.total_bytes(),
            complete: true,
        })
    }

    /// Bounded single-pass recovery under `IoBudget` (`<= limits.max_recovery_scan_bytes`; `265 MiB` default).
    ///
    /// - Enumerates candidate packs across `packs/` and `staging/` (up to `MAX_STORE_DIR_ENTRIES = 64`
    ///   per subdirectory); fails closed immediately with [`AxpackError::TooManyCandidatePacks`] if
    ///   distinct candidate packs exceed `limits.max_recovery_candidate_packs` (`4` default), without
    ///   silent truncation or deleting unknown files.
    /// - Reads at most `2` manifests (`manifest.axmf` + optional `staging/manifest.tmp` for inspection),
    ///   verifying each distinct referenced pack/index AT MOST ONCE (zero double-reads).
    /// - Selects ONLY a completely verified published `manifest.axmf` (or empty generation `0` if
    ///   no `manifest.axmf` exists), never silently promoting an unrenamed `staging/manifest.tmp`,
    ///   and lists uncommitted/orphan artifacts without deleting unknown files.
    /// - Transitions `Store` to an unrecovered state immediately on entry (`self.unrecovered = true`)
    ///   and restores recovered status ONLY after every check, manifest decode, pack/index
    ///   verification, and index rebuild succeeds, so any failed `recover()` blocks subsequent
    ///   `get`/`contains`/`put*`/`verify` calls with [`AxpackError::RecoveryRequired`].
    pub fn recover(&mut self) -> Result<RecoveryReport, AxpackError> {
        self.unrecovered = true;
        let mut budget = IoBudget::for_recover(&self.limits)?;
        let packs_dir = self.root.join(PACKS_DIR);
        let staging_dir = self.root.join(STAGING_DIR);
        ensure_safe_dir(&packs_dir)?;
        ensure_safe_dir(&staging_dir)?;

        // 1. Enumerate files in packs/ and staging/ with strict directory-entry and immediate candidate caps
        let (total_candidates, disk_packs_entries, disk_staging_entries) =
            enumerate_store_candidates(
                &packs_dir,
                &staging_dir,
                self.limits.max_recovery_candidate_packs,
            )?;
        budget.check_candidate_pack_count(total_candidates)?;

        // 2. Inspect published manifest.axmf (and optional uncommitted staging/manifest.tmp)
        let mf_path = self.root.join(MANIFEST_FILE);
        let staged_mf_path = staging_dir.join(STAGED_MANIFEST_FILE);
        let mut uncommitted: BTreeSet<String> = BTreeSet::new();

        // Record staging/manifest.tmp as uncommitted if present (charging budget if bounded-readable);
        // an unrenamed staging/manifest.tmp is NEVER promoted over published state.
        if path_exists_no_follow(&staged_mf_path)? {
            uncommitted.insert(format!("{STAGING_DIR}/{STAGED_MANIFEST_FILE}"));
            if let Ok(raw) = safe_read_bounded(
                &staged_mf_path,
                self.limits.max_manifest_bytes,
                "max_manifest_bytes",
            ) {
                let len = u64::try_from(raw.len())
                    .map_err(|_| AxpackError::ArithmeticOverflow("staged manifest len"))?;
                budget.charge_manifest(len)?;
            }
        }

        let (final_manifest, final_index) = if path_exists_no_follow(&mf_path)? {
            let raw = safe_read_bounded(
                &mf_path,
                self.limits.max_manifest_bytes,
                "max_manifest_bytes",
            )?;
            let len = u64::try_from(raw.len())
                .map_err(|_| AxpackError::ArithmeticOverflow("committed manifest len"))?;
            budget.charge_manifest(len)?;
            let mf = Manifest::decode(&raw, &self.limits)?;

            let mut built_index: IndexMap = BTreeMap::new();
            for desc in &mf.packs {
                let entries = self.verify_single_pack_and_index(desc, &mut budget)?;
                for e in entries {
                    if built_index.insert(e.object_id, (desc.pack_id, e)).is_some() {
                        return Err(AxpackError::CorruptFormat(
                            "duplicate object_id across packs during recovery",
                        ));
                    }
                }
            }
            (mf, built_index)
        } else {
            (
                Manifest {
                    generation: 0,
                    created_unix_s: 0,
                    packs: Vec::new(),
                },
                BTreeMap::new(),
            )
        };

        // 3. Identify all uncommitted / orphan artifacts without deleting them
        let mut committed_files: BTreeSet<String> = BTreeSet::new();
        for desc in &final_manifest.packs {
            committed_files.insert(format!("{PACKS_DIR}/{}", pack_filename(desc.pack_id)));
            committed_files.insert(format!("{PACKS_DIR}/{}", index_filename(desc.pack_id)));
        }
        for rel in disk_packs_entries.into_iter().chain(disk_staging_entries) {
            if !committed_files.contains(&rel) {
                uncommitted.insert(rel);
            }
        }

        let selected_generation = final_manifest.generation;
        self.manifest = final_manifest;
        self.index_map = final_index;
        self.unrecovered = false;

        Ok(RecoveryReport {
            selected_generation,
            inspected_candidate_packs: total_candidates,
            scanned_pack_bytes: budget.pack_data_bytes(),
            scanned_index_bytes: budget.index_bytes(),
            scanned_manifest_bytes: budget.manifest_bytes(),
            scanned_total_bytes: budget.total_bytes(),
            uncommitted_artifacts_found: uncommitted.into_iter().collect(),
        })
    }

    fn load_committed_state(&mut self) -> Result<(), AxpackError> {
        let mf_path = self.root.join(MANIFEST_FILE);
        if !path_exists_no_follow(&mf_path)? {
            self.unrecovered = false;
            return Ok(());
        }
        let mf_raw = safe_read_bounded(
            &mf_path,
            self.limits.max_manifest_bytes,
            "max_manifest_bytes",
        )?;
        let mf = Manifest::decode(&mf_raw, &self.limits)?;

        let mut index_map: BTreeMap<ObjectId, (u64, IndexEntry)> = BTreeMap::new();
        for desc in &mf.packs {
            let idx_path = self.root.join(PACKS_DIR).join(index_filename(desc.pack_id));
            let idx_raw =
                safe_read_bounded(&idx_path, self.limits.max_index_bytes, "max_index_bytes")?;
            let idx_len = u64::try_from(idx_raw.len())
                .map_err(|_| AxpackError::ArithmeticOverflow("index len"))?;
            if idx_len != u64::from(desc.index_bytes) {
                return Err(AxpackError::CorruptFormat(
                    "index file size mismatch with manifest descriptor",
                ));
            }
            let (idx_hdr, entries, idx_sha) =
                decode_index(&idx_raw, Some(desc.pack_id), &self.limits)?;
            if idx_sha != desc.index_sha256 {
                return Err(AxpackError::CorruptFormat(
                    "index SHA-256 mismatch with manifest descriptor",
                ));
            }
            if idx_hdr.entry_count != desc.entry_count || idx_hdr.pack_file_len != desc.pack_bytes {
                return Err(AxpackError::CorruptFormat(
                    "index header metadata mismatch with manifest descriptor",
                ));
            }

            let pack_path = self.root.join(PACKS_DIR).join(pack_filename(desc.pack_id));
            let pack_meta = check_safe_regular_file(&pack_path)?;
            if pack_meta.len() != desc.pack_bytes {
                return Err(AxpackError::CorruptFormat(
                    "pack file size mismatch with manifest descriptor",
                ));
            }

            for entry in entries {
                if index_map
                    .insert(entry.object_id, (desc.pack_id, entry))
                    .is_some()
                {
                    return Err(AxpackError::CorruptFormat(
                        "duplicate object_id across committed pack indexes",
                    ));
                }
            }
        }

        self.manifest = mf;
        self.index_map = index_map;
        self.unrecovered = false;
        Ok(())
    }

    fn verify_single_pack_and_index(
        &self,
        desc: &CommittedPackDescriptor,
        budget: &mut IoBudget,
    ) -> Result<Vec<IndexEntry>, AxpackError> {
        let idx_path = self.root.join(PACKS_DIR).join(index_filename(desc.pack_id));
        let (idx_raw, idx_len) =
            safe_read_bounded_with_len(&idx_path, self.limits.max_index_bytes, "max_index_bytes")?;
        budget.charge_index(desc.pack_id, idx_len)?;
        if idx_len != u64::from(desc.index_bytes) {
            return Err(AxpackError::CorruptFormat(
                "index file length mismatch with manifest descriptor",
            ));
        }
        let (idx_hdr, entries, idx_sha) = decode_index(&idx_raw, Some(desc.pack_id), &self.limits)?;
        if idx_sha != desc.index_sha256 {
            return Err(AxpackError::CorruptFormat(
                "index SHA-256 mismatch with manifest descriptor",
            ));
        }
        if idx_hdr.entry_count != desc.entry_count || idx_hdr.pack_file_len != desc.pack_bytes {
            return Err(AxpackError::CorruptFormat(
                "index header mismatch with manifest descriptor",
            ));
        }

        let pack_path = self.root.join(PACKS_DIR).join(pack_filename(desc.pack_id));
        let (mut f, pack_meta) = open_safe_regular_file(&pack_path)?;
        let pack_len = pack_meta.len();
        budget.charge_pack(desc.pack_id, pack_len)?;
        if pack_len != desc.pack_bytes {
            return Err(AxpackError::CorruptFormat(
                "pack file length mismatch with manifest descriptor",
            ));
        }
        let summary = verify_pack_stream_single_pass(
            &mut f,
            pack_len,
            Some(desc.pack_id),
            Some(desc.pack_sha256),
            Some(&entries),
            &self.limits,
        )?;
        if summary.entry_count != desc.entry_count {
            return Err(AxpackError::CorruptFormat(
                "pack entry_count mismatch with manifest descriptor",
            ));
        }
        Ok(entries)
    }
}

fn pack_filename(pack_id: u64) -> String {
    format!("pack-{pack_id:016x}.axpack")
}

fn index_filename(pack_id: u64) -> String {
    format!("pack-{pack_id:016x}.axidx")
}

fn is_lower_hex_16(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn parse_pack_id_from_filename(name: &str, is_staging: bool) -> Option<u64> {
    if !is_staging {
        if let Some(hex) = name
            .strip_prefix("pack-")
            .and_then(|s| s.strip_suffix(".axpack"))
            && is_lower_hex_16(hex)
        {
            return u64::from_str_radix(hex, 16).ok();
        }
    } else if let Some(hex) = name
        .strip_prefix("tmp-")
        .and_then(|s| s.strip_suffix(".pack"))
        && is_lower_hex_16(hex)
    {
        return u64::from_str_radix(hex, 16).ok();
    }
    None
}

fn enumerate_store_candidates(
    packs_dir: &Path,
    staging_dir: &Path,
    max_recovery_candidate_packs: u32,
) -> Result<(u32, Vec<String>, Vec<String>), AxpackError> {
    let mut candidate_pack_ids: BTreeSet<u64> = BTreeSet::new();
    let mut extra_unknown_pack_count: u32 = 0;
    let mut disk_packs_entries: Vec<String> = Vec::new();
    let mut disk_staging_entries: Vec<String> = Vec::new();

    for (dir, prefix, is_staging, list) in [
        (packs_dir, PACKS_DIR, false, &mut disk_packs_entries),
        (staging_dir, STAGING_DIR, true, &mut disk_staging_entries),
    ] {
        let mut dir_entries_seen: usize = 0;
        for entry_res in fs::read_dir(dir).map_err(|e| AxpackError::Io(e.to_string()))? {
            dir_entries_seen = dir_entries_seen
                .checked_add(1)
                .ok_or(AxpackError::ArithmeticOverflow("dir entry count"))?;
            if dir_entries_seen > MAX_STORE_DIR_ENTRIES {
                return Err(AxpackError::LimitExceeded {
                    field: "max_store_dir_entries",
                    actual: u64::try_from(dir_entries_seen).unwrap_or(u64::MAX),
                    limit: u64::try_from(MAX_STORE_DIR_ENTRIES).unwrap_or(u64::MAX),
                });
            }
            let entry = entry_res.map_err(|e| AxpackError::Io(e.to_string()))?;
            let path = entry.path();
            let _ = check_safe_regular_file(&path)?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| AxpackError::UnsafePath("non-UTF-8 filename in store"))?;
            if let Some(pid) = parse_pack_id_from_filename(&name, is_staging) {
                candidate_pack_ids.insert(pid);
            } else if name.ends_with(".axpack") || name.ends_with(".pack") {
                extra_unknown_pack_count = extra_unknown_pack_count
                    .checked_add(1)
                    .ok_or(AxpackError::ArithmeticOverflow("unknown pack count"))?;
            }
            let total_so_far = u32::try_from(candidate_pack_ids.len())
                .ok()
                .and_then(|v| v.checked_add(extra_unknown_pack_count))
                .ok_or(AxpackError::ArithmeticOverflow("candidate pack count"))?;
            if total_so_far > max_recovery_candidate_packs {
                return Err(AxpackError::TooManyCandidatePacks {
                    found: total_so_far,
                    limit: max_recovery_candidate_packs,
                });
            }
            list.push(format!("{prefix}/{name}"));
        }
        list.sort();
    }

    let total_candidates = u32::try_from(candidate_pack_ids.len())
        .ok()
        .and_then(|v| v.checked_add(extra_unknown_pack_count))
        .ok_or(AxpackError::ArithmeticOverflow("candidate pack count"))?;
    Ok((total_candidates, disk_packs_entries, disk_staging_entries))
}

fn path_exists_no_follow(path: &Path) -> Result<bool, AxpackError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(AxpackError::UnsafePath("symlink prohibited inside store"));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(AxpackError::Io(e.to_string())),
    }
}

fn ensure_safe_dir(path: &Path) -> Result<(), AxpackError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(AxpackError::UnsafePath("directory path is a symlink"));
            }
            if !meta.is_dir() {
                return Err(AxpackError::UnsafePath("expected directory, found non-dir"));
            }
            #[cfg(unix)]
            if (meta.permissions().mode() & 0o7777) != 0o700 {
                return Err(AxpackError::UnsafePath(
                    "existing store directory permissions must be 0700",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder
                .create(path)
                .map_err(|err| AxpackError::Io(err.to_string()))?;
            set_dir_0700(path)?;
            Ok(())
        }
        Err(e) => Err(AxpackError::Io(e.to_string())),
    }
}

fn check_safe_regular_file(path: &Path) -> Result<fs::Metadata, AxpackError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            AxpackError::CorruptFormat("expected store file missing on disk")
        } else {
            AxpackError::Io(e.to_string())
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(AxpackError::UnsafePath("symlink file prohibited in store"));
    }
    if !meta.is_file() {
        return Err(AxpackError::UnsafePath(
            "non-regular file prohibited in store",
        ));
    }
    #[cfg(unix)]
    {
        if meta.nlink() != 1 {
            return Err(AxpackError::UnsafePath(
                "hardlinked file (nlink != 1) prohibited in store",
            ));
        }
        if (meta.permissions().mode() & 0o7777) != 0o600 {
            return Err(AxpackError::UnsafePath(
                "store file permissions must be 0600",
            ));
        }
    }
    Ok(meta)
}

/// Open a regular file safely, verifying `lstat` before open and re-verifying `fstat`
/// (`is_file`, `nlink == 1`, `0600` on Unix, and identical `(dev, ino)`) on the opened descriptor
/// to close path-swap TOCTOU windows.
fn open_safe_regular_file(path: &Path) -> Result<(File, fs::Metadata), AxpackError> {
    let lmeta = check_safe_regular_file(path)?;
    let f = File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            AxpackError::CorruptFormat("expected store file missing on disk")
        } else {
            AxpackError::Io(e.to_string())
        }
    })?;
    let fmeta = f.metadata().map_err(|e| AxpackError::Io(e.to_string()))?;
    if !fmeta.is_file() {
        return Err(AxpackError::UnsafePath(
            "opened descriptor is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        if fmeta.nlink() != 1 {
            return Err(AxpackError::UnsafePath(
                "opened descriptor is hardlinked (nlink != 1)",
            ));
        }
        if (fmeta.permissions().mode() & 0o7777) != 0o600 {
            return Err(AxpackError::UnsafePath(
                "opened store file permissions must be 0600",
            ));
        }
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(AxpackError::UnsafePath(
                "file replaced between symlink check and open (TOCTOU)",
            ));
        }
    }
    Ok((f, fmeta))
}

fn safe_read_bounded(
    path: &Path,
    max_bytes: u64,
    limit_field: &'static str,
) -> Result<Vec<u8>, AxpackError> {
    let (buf, _) = safe_read_bounded_with_len(path, max_bytes, limit_field)?;
    Ok(buf)
}

fn safe_read_bounded_with_len(
    path: &Path,
    max_bytes: u64,
    limit_field: &'static str,
) -> Result<(Vec<u8>, u64), AxpackError> {
    let (f, meta) = open_safe_regular_file(path)?;
    if meta.len() > max_bytes {
        return Err(AxpackError::LimitExceeded {
            field: limit_field,
            actual: meta.len(),
            limit: max_bytes,
        });
    }
    let cap = usize::try_from(meta.len())
        .map_err(|_| AxpackError::ArithmeticOverflow("read buffer cap"))?;
    let mut buf = Vec::with_capacity(cap);
    let mut limited = f.take(max_bytes.saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| AxpackError::Io(e.to_string()))?;
    let actual =
        u64::try_from(buf.len()).map_err(|_| AxpackError::ArithmeticOverflow("read actual len"))?;
    if actual > max_bytes {
        return Err(AxpackError::LimitExceeded {
            field: limit_field,
            actual,
            limit: max_bytes,
        });
    }
    Ok((buf, actual))
}

fn write_exclusive_synced(path: &Path, data: &[u8]) -> Result<(), AxpackError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(AxpackError::UnsafePath(
            "refusing to write to symlink staging path",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            AxpackError::UnsafePath(
                "uncommitted staging file already exists; inspect or run recover()",
            )
        } else {
            AxpackError::Io(e.to_string())
        }
    })?;
    if let Err(e) = set_fd_0600(&f).and_then(|()| {
        f.write_all(data)
            .and_then(|()| f.sync_all())
            .map_err(|io_err| AxpackError::Io(io_err.to_string()))
    }) {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

fn read_lock_bytes_bounded(file: &mut File, max_bytes: usize) -> Result<Vec<u8>, AxpackError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| AxpackError::Io(e.to_string()))?;
    let mut out = Vec::with_capacity(max_bytes.min(LOCK_INIT_RECORD_MAX_BYTES));
    let mut chunk = [0u8; 64];
    let limit = max_bytes.saturating_add(1);
    while out.len() < limit {
        let want = (limit - out.len()).min(chunk.len());
        let n = file
            .read(&mut chunk[..want])
            .map_err(|e| AxpackError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

#[cfg(unix)]
fn parse_verified_lock_init_filename(lock_bytes: &[u8]) -> Option<&str> {
    if lock_bytes.len() > LOCK_INIT_RECORD_MAX_BYTES {
        return None;
    }
    let text = std::str::from_utf8(lock_bytes).ok()?;
    let rest = text.strip_prefix("axpack-lock-v2\ninit=")?;
    let (init_name, after_init) = rest.split_once('\n')?;
    let pid_line = after_init.strip_prefix("pid=")?;
    let pid_str = pid_line.strip_suffix('\n')?;
    if pid_str.contains('\n') {
        return None;
    }
    let tail = init_name.strip_prefix(".store.lock.init.")?;
    let (name_pid_str, seq_str) = tail.split_once('.')?;
    if name_pid_str.is_empty()
        || seq_str.is_empty()
        || !name_pid_str.bytes().all(|b| b.is_ascii_digit())
        || !seq_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let pid: u32 = name_pid_str.parse().ok()?;
    let seq: u64 = seq_str.parse().ok()?;
    if pid_str != name_pid_str {
        return None;
    }
    if format!(".store.lock.init.{pid}.{seq}") != init_name {
        return None;
    }
    Some(init_name)
}

#[cfg(unix)]
fn recover_interrupted_lock_init_hardlink(
    root_buf: &Path,
    lock_file: &File,
    lock_path: &Path,
    lock_bytes: &[u8],
    dev: u64,
    ino: u64,
) -> Result<(), AxpackError> {
    // O(1) direct verification of the exact canonical init filename recorded and synced inside
    // store.lock prior to hard_link (zero root directory scan; rejects any non-canonical or
    // unrecorded hardlink untouched).
    let Some(init_name) = parse_verified_lock_init_filename(lock_bytes) else {
        return Err(AxpackError::UnsafePath("store.lock is hardlinked"));
    };
    let sibling_path = root_buf.join(init_name);
    let meta = match fs::symlink_metadata(&sibling_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(AxpackError::UnsafePath("store.lock is hardlinked"));
        }
        Err(e) => return Err(AxpackError::Io(e.to_string())),
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || (meta.permissions().mode() & 0o7133) != 0
        || meta.nlink() != 2
        || meta.dev() != dev
        || meta.ino() != ino
    {
        return Err(AxpackError::UnsafePath("store.lock is hardlinked"));
    }
    fs::remove_file(&sibling_path).map_err(|e| AxpackError::Io(e.to_string()))?;
    sync_dir(root_buf)?;
    let post_fmeta = lock_file
        .metadata()
        .map_err(|e| AxpackError::Io(e.to_string()))?;
    let post_lmeta = fs::symlink_metadata(lock_path).map_err(|e| AxpackError::Io(e.to_string()))?;
    if post_lmeta.file_type().is_symlink()
        || !post_lmeta.is_file()
        || post_fmeta.nlink() != 1
        || post_lmeta.nlink() != 1
        || post_lmeta.dev() != dev
        || post_lmeta.ino() != ino
    {
        return Err(AxpackError::UnsafePath(
            "store.lock remains hardlinked after init link cleanup",
        ));
    }
    Ok(())
}

fn write_v2_lock_pid_suffix(lock_file: &mut File, pid_suffix: &str) -> Result<(), AxpackError> {
    let prefix_len = u64::try_from(LOCK_PROTOCOL_V2_PREFIX.len())
        .map_err(|_| AxpackError::ArithmeticOverflow("lock prefix len"))?;
    let new_len = prefix_len
        .checked_add(
            u64::try_from(pid_suffix.len())
                .map_err(|_| AxpackError::ArithmeticOverflow("pid suffix len"))?,
        )
        .ok_or(AxpackError::ArithmeticOverflow("lock file total len"))?;
    lock_file
        .seek(SeekFrom::Start(prefix_len))
        .and_then(|_| lock_file.write_all(pid_suffix.as_bytes()))
        .and_then(|()| lock_file.set_len(new_len))
        .and_then(|()| lock_file.sync_all())
        .map_err(|io_err| AxpackError::Io(io_err.to_string()))
}

fn acquire_v2_store_lock(root_buf: &Path) -> Result<File, AxpackError> {
    let lock_path = root_buf.join(LOCK_FILE);
    for _attempt in 0..2 {
        let pre_meta = match fs::symlink_metadata(&lock_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(AxpackError::UnsafePath("store.lock is a symlink"));
                }
                if !meta.is_file() {
                    return Err(AxpackError::UnsafePath("store.lock is not a regular file"));
                }
                #[cfg(unix)]
                {
                    if meta.nlink() == 0 || meta.nlink() > 2 {
                        return Err(AxpackError::UnsafePath("store.lock is hardlinked"));
                    }
                    if (meta.permissions().mode() & 0o7133) != 0 {
                        return Err(AxpackError::UnsafePath(
                            "store.lock has disallowed special, execute, or group/other write permissions",
                        ));
                    }
                }
                Some(meta)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(AxpackError::Io(e.to_string())),
        };

        if let Some(lmeta) = pre_meta {
            // Existing store.lock path: open WITHOUT create/truncate, acquire kernel flock,
            // re-verify post-lock fstat + lstat, verify v2 header, and update ONLY the PID suffix
            // past LOCK_PROTOCOL_V2_PREFIX (NEVER set_len(0), preserving header across SIGKILL).
            let mut lock_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lock_path)
                .map_err(|e| AxpackError::Io(e.to_string()))?;

            let fmeta = lock_file
                .metadata()
                .map_err(|e| AxpackError::Io(e.to_string()))?;
            if !fmeta.is_file() {
                return Err(AxpackError::UnsafePath(
                    "opened store.lock descriptor is not a regular file",
                ));
            }
            #[cfg(unix)]
            {
                if fmeta.nlink() == 0 || fmeta.nlink() > 2 {
                    return Err(AxpackError::UnsafePath(
                        "opened store.lock descriptor is hardlinked",
                    ));
                }
                if (fmeta.permissions().mode() & 0o7133) != 0 {
                    return Err(AxpackError::UnsafePath(
                        "opened store.lock descriptor has disallowed permissions",
                    ));
                }
                if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
                    return Err(AxpackError::UnsafePath(
                        "store.lock replaced between lstat and open (TOCTOU)",
                    ));
                }
            }

            match lock_file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => return Err(AxpackError::LockContention),
                Err(TryLockError::Error(e)) => return Err(AxpackError::Io(e.to_string())),
            }

            let post_fmeta = lock_file
                .metadata()
                .map_err(|e| AxpackError::Io(e.to_string()))?;
            if !post_fmeta.is_file() {
                return Err(AxpackError::UnsafePath(
                    "locked store.lock descriptor is no longer a regular file",
                ));
            }
            #[cfg(unix)]
            {
                if post_fmeta.nlink() == 0
                    || post_fmeta.nlink() > 2
                    || post_fmeta.dev() != fmeta.dev()
                    || post_fmeta.ino() != fmeta.ino()
                {
                    return Err(AxpackError::UnsafePath(
                        "locked store.lock descriptor altered before or during try_lock",
                    ));
                }
                let post_lmeta =
                    fs::symlink_metadata(&lock_path).map_err(|e| AxpackError::Io(e.to_string()))?;
                if post_lmeta.file_type().is_symlink()
                    || !post_lmeta.is_file()
                    || post_lmeta.nlink() == 0
                    || post_lmeta.nlink() > 2
                {
                    return Err(AxpackError::UnsafePath(
                        "store.lock altered after lock acquisition",
                    ));
                }
                if post_lmeta.dev() != post_fmeta.dev() || post_lmeta.ino() != post_fmeta.ino() {
                    return Err(AxpackError::UnsafePath(
                        "store.lock inode changed between open and try_lock (TOCTOU)",
                    ));
                }
            }

            // Fail closed on legacy non-v2 or empty store.lock without modifying or unlinking anything.
            let lock_bytes = read_lock_bytes_bounded(&mut lock_file, LOCK_INIT_RECORD_MAX_BYTES)?;
            if !lock_bytes.starts_with(LOCK_PROTOCOL_V2_PREFIX) {
                return Err(AxpackError::UnsafePath(
                    "legacy non-v2 store.lock detected; stop all v0.1 writers and migrate before opening with v0.2",
                ));
            }

            // If a prior initializer died between hard_link(.store.lock.init.<pid>.<seq> -> store.lock)
            // and unlink(.store.lock.init.<pid>.<seq>), verify and remove ONLY the exact canonical init
            // filename recorded inside store.lock in O(1) (no directory scan); any other hardlink or
            // missing/mismatched init record fails closed without unlinking anything.
            #[cfg(unix)]
            if post_fmeta.nlink() == 2 {
                recover_interrupted_lock_init_hardlink(
                    root_buf,
                    &lock_file,
                    &lock_path,
                    &lock_bytes,
                    post_fmeta.dev(),
                    post_fmeta.ino(),
                )?;
            }

            // Tighten permissions via fd-based fchmod and update ONLY the PID suffix past offset 15,
            // truncating strictly to >= LOCK_PROTOCOL_V2_PREFIX.len() AFTER write_all so the v2 header
            // is never cleared on disk even under mid-update SIGKILL or I/O failure.
            set_fd_0600(&lock_file)?;
            let pid_suffix = format!("pid={}\n", std::process::id());
            write_v2_lock_pid_suffix(&mut lock_file, &pid_suffix)?;
            return Ok(lock_file);
        }

        // Initial creation: publish store.lock atomically with complete v2 header + canonical init
        // record + active kernel lock so store.lock is NEVER visible at 0 bytes on disk and an
        // interrupted hard_link -> unlink window can be recovered deterministically in O(1).
        let pid = std::process::id();
        #[cfg(unix)]
        {
            let mut created: Option<(String, PathBuf, File)> = None;
            for _ in 0..1024 {
                let init_seq = LOCK_INIT_COUNTER.fetch_add(1, Ordering::Relaxed);
                let tmp_name = format!(".store.lock.init.{pid}.{init_seq}");
                let tmp_path = root_buf.join(&tmp_name);
                let mut opts = OpenOptions::new();
                opts.read(true).write(true).create_new(true).mode(0o600);
                match opts.open(&tmp_path) {
                    Ok(f) => {
                        created = Some((tmp_name, tmp_path, f));
                        break;
                    }
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(AxpackError::Io(e.to_string())),
                }
            }
            let Some((tmp_name, tmp_path, mut tmp_file)) = created else {
                return Err(AxpackError::Io(
                    "exhausted unique lock init filenames".to_string(),
                ));
            };
            let init_body = format!("axpack-lock-v2\ninit={tmp_name}\npid={pid}\n");
            if let Err(e) = set_fd_0600(&tmp_file)
                .and_then(|()| {
                    tmp_file
                        .write_all(init_body.as_bytes())
                        .and_then(|()| tmp_file.sync_all())
                        .map_err(|io_err| AxpackError::Io(io_err.to_string()))
                })
                .and_then(|()| match tmp_file.try_lock() {
                    Ok(()) => Ok(()),
                    Err(TryLockError::WouldBlock) => Err(AxpackError::LockContention),
                    Err(TryLockError::Error(io_err)) => Err(AxpackError::Io(io_err.to_string())),
                })
            {
                drop(tmp_file);
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }

            match fs::hard_link(&tmp_path, &lock_path) {
                Ok(()) => {
                    let unlink_res = fs::remove_file(&tmp_path);
                    if let Err(e) = unlink_res {
                        return Err(AxpackError::Io(e.to_string()));
                    }
                    sync_dir(root_buf)?;
                    let post_fmeta = tmp_file
                        .metadata()
                        .map_err(|e| AxpackError::Io(e.to_string()))?;
                    let post_lmeta = fs::symlink_metadata(&lock_path)
                        .map_err(|e| AxpackError::Io(e.to_string()))?;
                    if post_lmeta.file_type().is_symlink()
                        || !post_lmeta.is_file()
                        || post_fmeta.nlink() != 1
                        || post_lmeta.nlink() != 1
                        || post_lmeta.dev() != post_fmeta.dev()
                        || post_lmeta.ino() != post_fmeta.ino()
                    {
                        return Err(AxpackError::UnsafePath(
                            "newly created store.lock altered immediately after atomic link",
                        ));
                    }
                    // Finalize steady-state body (axpack-lock-v2\npid=<pid>\n) now that nlink == 1.
                    let pid_suffix = format!("pid={pid}\n");
                    write_v2_lock_pid_suffix(&mut tmp_file, &pid_suffix)?;
                    return Ok(tmp_file);
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    drop(tmp_file);
                    let _ = fs::remove_file(&tmp_path);
                    // Another writer raced us and created store.lock; retry via existing-file branch.
                    continue;
                }
                Err(e) => {
                    drop(tmp_file);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(AxpackError::Io(e.to_string()));
                }
            }
        }
        #[cfg(not(unix))]
        {
            let lock_body = format!("axpack-lock-v2\npid={pid}\n");
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            match opts.open(&lock_path) {
                Ok(mut f) => {
                    match f.try_lock() {
                        Ok(()) => {}
                        Err(TryLockError::WouldBlock) => return Err(AxpackError::LockContention),
                        Err(TryLockError::Error(e)) => return Err(AxpackError::Io(e.to_string())),
                    }
                    f.write_all(lock_body.as_bytes())
                        .and_then(|()| f.sync_all())
                        .map_err(|e| AxpackError::Io(e.to_string()))?;
                    return Ok(f);
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(AxpackError::Io(e.to_string())),
            }
        }
    }
    Err(AxpackError::LockContention)
}

fn sync_dir(path: &Path) -> Result<(), AxpackError> {
    let dir = File::open(path).map_err(|e| AxpackError::Io(e.to_string()))?;
    dir.sync_all().map_err(|e| AxpackError::Io(e.to_string()))
}

#[cfg(unix)]
fn set_dir_0700(path: &Path) -> Result<(), AxpackError> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| AxpackError::Io(e.to_string()))
}

#[cfg(not(unix))]
fn set_dir_0700(_path: &Path) -> Result<(), AxpackError> {
    Ok(())
}

#[cfg(unix)]
fn set_fd_0600(file: &File) -> Result<(), AxpackError> {
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| AxpackError::Io(e.to_string()))
}

#[cfg(not(unix))]
fn set_fd_0600(_file: &File) -> Result<(), AxpackError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::{Sha256, sha256};
    use crate::format::{
        INDEX_ENTRY_BYTES, INDEX_FOOTER_BYTES, INDEX_HEADER_BYTES, MANIFEST_FOOTER_BYTES,
        MANIFEST_HEADER_BYTES, MANIFEST_PACK_DESC_BYTES, PACK_FOOTER_BYTES, PACK_HEADER_BYTES,
        PACK_MAGIC, RECORD_MAGIC_LE_BYTES, RECORD_OVERHEAD_BYTES,
    };
    use crate::index::validate_index_entries;
    use crate::pack::PackHeader;
    use std::io::ErrorKind;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let base = std::env::temp_dir();
            let pid = std::process::id();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            for _ in 0..1024 {
                let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
                let path = base.join(format!("axpack_test_{prefix}_{pid}_{nanos}_{n}"));
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                builder.mode(0o700);
                match builder.create(&path) {
                    Ok(()) => {
                        set_dir_0700(&path).expect("chmod 0700");
                        return Self { path };
                    }
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("create temp dir: {e}"),
                }
            }
            panic!("exhausted exclusive temp dir attempts");
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_test_file_0600(path: &Path, data: &[u8]) {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(path).expect("open test file");
        set_fd_0600(&f).expect("fchmod 0600");
        f.write_all(data).expect("write test file");
    }

    #[test]
    fn sha256_fips_180_4_kats_streaming_and_independent_shasum_crosscheck() {
        // FIPS 180-4 / NIST CAVP Known-Answer Tests
        let cases: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        ];

        for &(input, expected_hex) in cases {
            let one_shot = ObjectId::of_bytes(input);
            assert_eq!(one_shot.to_hex(), expected_hex);
            assert_eq!(ObjectId::from_hex(expected_hex).expect("hex"), one_shot);

            // Chunked streaming equivalence across 1, 7, 55, 56, 63, 64, 65 byte strides
            for stride in [1usize, 7, 55, 56, 63, 64, 65] {
                let mut h = Sha256::new();
                for chunk in input.chunks(stride) {
                    h.update(chunk);
                }
                assert_eq!(h.finalize(), one_shot.0);
            }
        }

        // NIST 1,000,000 'a' vector (exact 1 MB multi-block boundary)
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            ObjectId::of_bytes(&million_a).to_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );

        // Exact block padding boundaries: 55, 56, 63, 64, 65, 119, 120, 128 bytes cross-checked against shasum/sha256sum
        let td = TempDir::new("sha256_xcheck");
        for len in [0usize, 1, 55, 56, 63, 64, 65, 119, 120, 128, 4096] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
            let got_hex = ObjectId::of_bytes(&payload).to_hex();
            let fpath = td.path.join(format!("vec_{len}.bin"));
            fs::write(&fpath, &payload).expect("write vec");
            let out = Command::new("shasum")
                .args(["-a", "256"])
                .arg(&fpath)
                .output()
                .or_else(|_| Command::new("sha256sum").arg(&fpath).output());
            if let Ok(output) = out
                && output.status.success()
            {
                let stdout = String::from_utf8(output.stdout).expect("utf8");
                let ref_hex = stdout.split_whitespace().next().expect("hex field");
                assert_eq!(got_hex, ref_hex, "mismatch with system sha256 at len={len}");
            }
        }
    }

    #[test]
    fn v0_1_limits_math_and_headroom_exact() {
        let lim = ResourceLimits::v0_1();
        assert_eq!(lim, ResourceLimits::default());
        assert_eq!(lim.validate(), Ok(()));
        assert_eq!(lim.max_active_packs, 4);
        assert_eq!(lim.max_recovery_candidate_packs, 4);
        assert_eq!(lim.max_pack_data_scan_bytes, 256 * 1024 * 1024);
        assert_eq!(lim.max_recovery_scan_bytes, 265 * 1024 * 1024);
        assert_eq!(lim.max_verify_scan_bytes, 265 * 1024 * 1024);

        let usable = lim.max_pack_bytes - PACK_HEADER_BYTES - PACK_FOOTER_BYTES;
        assert_eq!(usable / (lim.max_object_bytes + RECORD_OVERHEAD_BYTES), 63);

        let max_idx = INDEX_HEADER_BYTES
            + u64::from(lim.max_pack_entries) * INDEX_ENTRY_BYTES
            + INDEX_FOOTER_BYTES;
        assert_eq!(max_idx, 917_576);
        assert!(max_idx <= lim.max_index_bytes);

        let max_mf = MANIFEST_HEADER_BYTES
            + u64::from(lim.max_active_packs) * MANIFEST_PACK_DESC_BYTES
            + MANIFEST_FOOTER_BYTES;
        assert_eq!(max_mf, 464);
        assert!(max_mf <= lim.max_manifest_bytes);

        assert_eq!(lim.worst_case_verify_bytes().expect("ok"), 276_889_600);
        assert_eq!(
            lim.worst_case_all_file_recovery_bytes().expect("ok"),
            276_955_136
        );
    }

    #[test]
    fn io_budget_single_pass_and_double_read_guards() {
        let lim = ResourceLimits::v0_1();

        let mut vb = IoBudget::for_verify(&lim).expect("verify budget");
        vb.check_candidate_pack_count(4).expect("4 packs");
        vb.charge_manifest(lim.max_manifest_bytes).expect("mf");
        for pid in 1u64..=4 {
            vb.charge_index(pid, lim.max_index_bytes).expect("idx");
            vb.charge_pack(pid, lim.max_pack_bytes).expect("pack");
        }
        assert_eq!(vb.total_bytes(), 276_889_600);
        assert_eq!(
            vb.charge_pack(1, 64),
            Err(AxpackError::DoubleReadViolation {
                resource_kind: "pack",
                id: 1,
            })
        );
        assert_eq!(
            vb.charge_index(1, 64),
            Err(AxpackError::DoubleReadViolation {
                resource_kind: "index",
                id: 1,
            })
        );

        let mut rb = IoBudget::for_recover(&lim).expect("recover budget");
        rb.charge_manifest(lim.max_manifest_bytes).expect("mf1");
        rb.charge_manifest(lim.max_manifest_bytes).expect("mf2");
        assert!(matches!(
            rb.charge_manifest(64),
            Err(AxpackError::LimitExceeded {
                field: "max_manifests_read",
                ..
            })
        ));
        assert_eq!(
            rb.check_candidate_pack_count(5),
            Err(AxpackError::TooManyCandidatePacks { found: 5, limit: 4 })
        );
    }

    #[test]
    fn round_trip_dedup_determinism_reopen_and_store_full() {
        let lim = ResourceLimits::v0_1();
        let td1 = TempDir::new("det1");
        let td2 = TempDir::new("det2");

        let p1 = b"alpha payload";
        let p2 = b"beta payload 12345";
        let p3 = b""; // empty object allowed (0 <= max_object_bytes)

        // Determinism: inserting same batch in different input orders with identical timestamp produces byte-identical pack, index, and manifest!
        let ids1 = {
            let mut s1 = Store::open(&td1.path, lim).expect("open s1");
            let ids = s1
                .put_batch_with_timestamp(&[p1, p2, p3, p1], 1_700_000_000)
                .expect("put batch 1");
            assert_eq!(ids.len(), 4);
            assert_eq!(ids[0], ids[3]);
            assert_eq!(s1.active_pack_count(), 1);
            assert_eq!(s1.object_count(), 3);
            assert!(s1.contains(&ids[0]).expect("contains"));
            assert_eq!(s1.get(&ids[0]).expect("get p1"), p1);
            assert_eq!(s1.get(&ids[1]).expect("get p2"), p2);
            assert_eq!(s1.get(&ids[2]).expect("get empty"), p3);
            assert_eq!(
                s1.get(&ObjectId::of_bytes(b"missing")),
                Err(AxpackError::NotFound)
            );

            let vr = s1.verify().expect("verify s1");
            assert!(vr.complete);
            assert_eq!(vr.generation, 1);
            assert_eq!(vr.verified_packs, 1);
            assert_eq!(vr.verified_objects, 3);
            assert!(vr.scanned_total_bytes <= lim.max_verify_scan_bytes);
            ids
        };

        {
            let mut s2 = Store::open(&td2.path, lim).expect("open s2");
            let _ = s2
                .put_batch_with_timestamp(&[p3, p2, p1], 1_700_000_000)
                .expect("put batch 2");
        }

        // Byte-for-byte determinism check across independent stores
        assert_eq!(
            fs::read(td1.path.join("manifest.axmf")).expect("mf1"),
            fs::read(td2.path.join("manifest.axmf")).expect("mf2"),
        );
        assert_eq!(
            fs::read(td1.path.join("packs/pack-0000000000000001.axpack")).expect("pk1"),
            fs::read(td2.path.join("packs/pack-0000000000000001.axpack")).expect("pk2"),
        );
        assert_eq!(
            fs::read(td1.path.join("packs/pack-0000000000000001.axidx")).expect("ix1"),
            fs::read(td2.path.join("packs/pack-0000000000000001.axidx")).expect("ix2"),
        );

        // Reopen, deduplicate existing object (no new pack), fill up to 4 active packs, reject 5th pack BEFORE staging!
        {
            let mut s1 = Store::open(&td1.path, lim).expect("reopen s1");
            assert_eq!(s1.generation(), 1);
            assert_eq!(s1.put(p1).expect("dedup p1"), ids1[0]);
            assert_eq!(s1.active_pack_count(), 1);

            let id_b = s1.put(b"pack-2-obj").expect("pack 2");
            let id_c = s1.put(b"pack-3-obj").expect("pack 3");
            let id_d = s1.put(b"pack-4-obj").expect("pack 4");
            assert_eq!(s1.active_pack_count(), 4);
            assert_eq!(s1.get(&id_b).expect("b"), b"pack-2-obj");
            assert_eq!(s1.get(&id_c).expect("c"), b"pack-3-obj");
            assert_eq!(s1.get(&id_d).expect("d"), b"pack-4-obj");

            // 5th distinct pack MUST fail closed with StoreFull and leave staging/ empty
            assert_eq!(
                s1.put(b"pack-5-overflow"),
                Err(AxpackError::StoreFull {
                    active_packs: 4,
                    max_active_packs: 4,
                })
            );
            let staged_count = fs::read_dir(td1.path.join(STAGING_DIR))
                .expect("read staging")
                .count();
            assert_eq!(staged_count, 0);

            let vr4 = s1.verify().expect("verify 4 packs");
            assert_eq!(vr4.verified_packs, 4);
            assert_eq!(vr4.verified_objects, 6);
        }
    }

    #[test]
    fn corruption_truncation_trailing_bytes_reserved_limits_and_symlink_rejected() {
        let lim = ResourceLimits::v0_1();

        // 1) Header decode rejects bad version & non-zero reserved bytes
        let mut raw_hdr = [0u8; 32];
        raw_hdr[0..8].copy_from_slice(&PACK_MAGIC);
        raw_hdr[8..10].copy_from_slice(&1u16.to_le_bytes());
        raw_hdr[12] = 1;
        raw_hdr[16..24].copy_from_slice(&42u64.to_le_bytes());
        assert_eq!(PackHeader::decode(&raw_hdr).expect("ok").pack_id, 42);
        let mut bad_ver = raw_hdr;
        bad_ver[8..10].copy_from_slice(&2u16.to_le_bytes());
        assert!(matches!(
            PackHeader::decode(&bad_ver),
            Err(AxpackError::CorruptFormat(_))
        ));
        let mut bad_res = raw_hdr;
        bad_res[24] = 0xAA;
        assert!(matches!(
            PackHeader::decode(&bad_res),
            Err(AxpackError::CorruptFormat(_))
        ));

        // 2) Index entry validator rejects unsorted, duplicates, OOB, overlapping spans
        let a = ObjectId::from_bytes([1u8; 32]);
        let b = ObjectId::from_bytes([2u8; 32]);
        let pack_len = PACK_HEADER_BYTES + 2 * (RECORD_OVERHEAD_BYTES + 16) + PACK_FOOTER_BYTES;
        let ok = [
            IndexEntry {
                object_id: a,
                record_offset: PACK_HEADER_BYTES,
                payload_len: 16,
            },
            IndexEntry {
                object_id: b,
                record_offset: PACK_HEADER_BYTES + RECORD_OVERHEAD_BYTES + 16,
                payload_len: 16,
            },
        ];
        assert_eq!(validate_index_entries(&ok, pack_len, &lim), Ok(()));
        assert!(matches!(
            validate_index_entries(&[ok[1], ok[0]], pack_len, &lim),
            Err(AxpackError::CorruptFormat(_))
        ));
        assert!(matches!(
            validate_index_entries(&[ok[0], ok[0]], pack_len, &lim),
            Err(AxpackError::CorruptFormat(_))
        ));
        assert!(matches!(
            validate_index_entries(
                &[
                    IndexEntry {
                        object_id: a,
                        record_offset: PACK_HEADER_BYTES,
                        payload_len: 16
                    },
                    IndexEntry {
                        object_id: b,
                        record_offset: PACK_HEADER_BYTES + 16,
                        payload_len: 16
                    },
                ],
                pack_len,
                &lim
            ),
            Err(AxpackError::CorruptFormat(_))
        ));

        // 3) Oversized object rejected pre-write
        let td = TempDir::new("corrupt");
        let id = {
            let mut s = Store::open(&td.path, lim).expect("open");
            let oversized = vec![0u8; 1_048_577];
            assert!(matches!(
                s.put(&oversized),
                Err(AxpackError::LimitExceeded {
                    field: "max_object_bytes",
                    actual: 1_048_577,
                    limit: 1_048_576
                })
            ));
            s.put(b"integrity-protected-payload").expect("put")
        };

        // 4) Flip 1 payload byte on disk -> get(), put() dedup, and verify() ALL reject!
        let pack_path = td.path.join("packs/pack-0000000000000001.axpack");
        let orig_pack = fs::read(&pack_path).expect("read pack");
        let mut tampered_pack = orig_pack.clone();
        let payload_pos = (PACK_HEADER_BYTES + RECORD_OVERHEAD_BYTES) as usize;
        tampered_pack[payload_pos] ^= 0xFF;
        fs::write(&pack_path, &tampered_pack).expect("write tampered");
        {
            let mut s = Store::open(&td.path, lim).expect("open tampered");
            assert!(matches!(s.get(&id), Err(AxpackError::CorruptFormat(_))));
            assert!(matches!(
                s.put(b"integrity-protected-payload"),
                Err(AxpackError::CorruptFormat(_))
            ));
            assert!(matches!(s.verify(), Err(AxpackError::CorruptFormat(_))));
        }

        // 5) Trailing byte appended to pack -> verify() rejects!
        let mut trailing_pack = orig_pack.clone();
        trailing_pack.push(0x00);
        fs::write(&pack_path, &trailing_pack).expect("write trailing");
        assert!(matches!(
            Store::open(&td.path, lim),
            Err(AxpackError::CorruptFormat(_))
        ));

        // 6) Truncated pack -> open() & verify() reject!
        fs::write(&pack_path, &orig_pack[..orig_pack.len() - 10]).expect("write trunc");
        assert!(matches!(
            Store::open(&td.path, lim),
            Err(AxpackError::CorruptFormat(_))
        ));

        // Restore pack; tamper manifest with trailing byte -> open() rejects!
        fs::write(&pack_path, &orig_pack).expect("restore pack");
        let mf_path = td.path.join("manifest.axmf");
        let orig_mf = fs::read(&mf_path).expect("read mf");
        let mut trailing_mf = orig_mf.clone();
        trailing_mf.push(0x42);
        fs::write(&mf_path, &trailing_mf).expect("write trailing mf");
        assert!(matches!(
            Store::open(&td.path, lim),
            Err(AxpackError::CorruptFormat(_))
        ));
        fs::write(&mf_path, &orig_mf).expect("restore mf");

        // 7) Tamper index SHA-256 -> open() rejects!
        let idx_path = td.path.join("packs/pack-0000000000000001.axidx");
        let orig_idx = fs::read(&idx_path).expect("read idx");
        let mut bad_idx = orig_idx.clone();
        bad_idx[0] ^= 0x01;
        fs::write(&idx_path, &bad_idx).expect("write bad idx");
        assert!(matches!(
            Store::open(&td.path, lim),
            Err(AxpackError::CorruptFormat(_))
        ));
        fs::write(&idx_path, &orig_idx).expect("restore idx");

        // 8) Hardlinked or symlinked pack file rejected (Unix)
        #[cfg(unix)]
        {
            let hl_path = td.path.join("external_hardlink.bin");
            fs::hard_link(&pack_path, &hl_path).expect("hardlink");
            assert!(matches!(
                Store::open(&td.path, lim),
                Err(AxpackError::UnsafePath(_))
            ));
            fs::remove_file(&hl_path).expect("rm hl");

            let outside = td.path.join("outside.axpack");
            fs::write(&outside, &orig_pack).expect("write outside");
            fs::remove_file(&pack_path).expect("rm orig");
            std::os::unix::fs::symlink(&outside, &pack_path).expect("symlink");
            assert!(matches!(
                Store::open(&td.path, lim),
                Err(AxpackError::UnsafePath(_))
            ));
        }

        // 9) Invalid limits rejected
        let mut bad_lim = lim;
        bad_lim.max_recovery_scan_bytes = 256 * 1024 * 1024;
        assert!(matches!(
            bad_lim.validate(),
            Err(AxpackError::InvalidLimits(_))
        ));
    }

    #[test]
    fn lock_contention_cutpoint_recovery_and_too_many_candidate_packs() {
        let lim = ResourceLimits::v0_1();
        let td = TempDir::new("rec");

        // 1) Commit generation 1 + single-writer lock contention check
        let id1 = {
            let mut s1 = Store::open(&td.path, lim).expect("open writer 1");
            // Second concurrent writer MUST fail closed with LockContention
            assert!(matches!(
                Store::open(&td.path, lim),
                Err(AxpackError::LockContention)
            ));
            s1.put(b"committed-gen-1").expect("put gen 1")
        };

        // 2) Simulate mid-publish crash cutpoints:
        //    - Partial temp pack in staging/
        //    - Truncated/corrupt staging/manifest.tmp
        //    - Uncommitted orphan pack-0000000000000002 in packs/
        let tmp_pack = td.path.join("staging/tmp-0000000000000002.pack");
        let tmp_mf = td.path.join("staging/manifest.tmp");
        let orphan_pack = td.path.join("packs/pack-0000000000000003.axpack");
        write_test_file_0600(&tmp_pack, b"PARTIAL_INTERRUPTED_WRITE");
        write_test_file_0600(&tmp_mf, b"CORRUPT_STAGED_MANIFEST");
        write_test_file_0600(&orphan_pack, b"ORPHAN_PACK_UNCOMMITTED");

        {
            let mut s = Store::open_for_recovery(&td.path, lim).expect("open for recovery");
            let rep = s.recover().expect("recover cleanly to gen 1");
            assert_eq!(rep.selected_generation, 1);
            assert_eq!(rep.inspected_candidate_packs, 3);
            assert!(rep.scanned_total_bytes <= lim.max_recovery_scan_bytes);
            assert!(
                rep.uncommitted_artifacts_found
                    .contains(&"staging/manifest.tmp".to_string())
            );
            assert!(
                rep.uncommitted_artifacts_found
                    .contains(&"staging/tmp-0000000000000002.pack".to_string())
            );
            assert!(
                rep.uncommitted_artifacts_found
                    .contains(&"packs/pack-0000000000000003.axpack".to_string())
            );
            // Unknown/uncommitted files MUST NOT be silently deleted!
            assert!(tmp_pack.exists());
            assert!(tmp_mf.exists());
            assert!(orphan_pack.exists());
            // Committed generation 1 remains intact and verifiable
            assert_eq!(s.get(&id1).expect("get id1"), b"committed-gen-1");
            assert!(s.verify().expect("verify after recover").complete);
        }

        // 3) Add 2 more candidate packs -> total 5 distinct candidate packs (> 4) MUST fail closed
        //    with TooManyCandidatePacks WITHOUT deleting any file!
        let p4 = td.path.join("packs/pack-0000000000000004.axpack");
        let p5 = td.path.join("packs/pack-0000000000000005.axpack");
        write_test_file_0600(&p4, b"EXTRA4");
        write_test_file_0600(&p5, b"EXTRA5");
        {
            let mut s = Store::open_for_recovery(&td.path, lim).expect("open for recovery 5");
            assert_eq!(
                s.recover(),
                Err(AxpackError::TooManyCandidatePacks { found: 5, limit: 4 })
            );
            // Zero silent deletion
            assert!(p4.exists());
            assert!(p5.exists());
        }

        // 4) Direct sha256 helper sanity
        assert_eq!(sha256(b"").len(), 32);
    }

    #[test]
    fn post_rename_root_sync_failure_enters_unrecovered_and_recovers_cleanly() {
        let lim = ResourceLimits::v0_1();
        let td = TempDir::new("root_sync_fail");
        let mut s = Store::open(&td.path, lim).expect("open");
        let id1 = s.put(b"gen-1-payload").expect("put gen 1");
        assert_eq!(s.generation(), 1);

        // Inject root sync_dir failure right after atomic manifest rename
        s.fail_next_root_sync = true;
        let err = s.put(b"gen-2-indeterminate").unwrap_err();
        match err {
            AxpackError::Io(msg) => assert!(
                msg.contains("indeterminate"),
                "expected indeterminate commit error, got: {msg}"
            ),
            other => panic!("expected AxpackError::Io, got: {other:?}"),
        }

        // Before recover(), infallible accessors retain last confirmed pre-commit snapshot (1, 1, 1)
        assert_eq!(s.generation(), 1);
        assert_eq!(s.active_pack_count(), 1);
        assert_eq!(s.object_count(), 1);

        // Subsequent operations MUST fail closed with RecoveryRequired rather than serving stale gen 1
        assert_eq!(s.get(&id1), Err(AxpackError::RecoveryRequired));
        assert_eq!(s.contains(&id1), Err(AxpackError::RecoveryRequired));
        assert_eq!(s.put(b"gen-3"), Err(AxpackError::RecoveryRequired));
        assert_eq!(s.verify(), Err(AxpackError::RecoveryRequired));

        // Explicit recover() reconciles in-memory state with the renamed gen 2 manifest on disk (2, 2, 2)
        let rep = s.recover().expect("recover after root sync failure");
        assert_eq!(rep.selected_generation, 2);
        assert_eq!(s.generation(), 2);
        assert_eq!(s.active_pack_count(), 2);
        assert_eq!(s.object_count(), 2);
        let id2 = ObjectId::of_bytes(b"gen-2-indeterminate");
        assert_eq!(s.get(&id1).expect("get id1"), b"gen-1-payload");
        assert_eq!(s.get(&id2).expect("get id2"), b"gen-2-indeterminate");
        assert!(s.verify().expect("verify after recover").complete);
    }

    #[test]
    fn v2_lock_pid_suffix_write_failure_preserves_header_and_committed_objects() {
        let lim = ResourceLimits::v0_1();
        let td = TempDir::new("v2_lock_pid_io_fail");
        let id = {
            let mut s = Store::open(&td.path, lim).expect("open");
            s.put(b"survives-pid-suffix-io-error").expect("put")
        };
        let lock_path = td.path.join(LOCK_FILE);
        let before = fs::read(&lock_path).expect("read lock before");
        assert!(before.starts_with(LOCK_PROTOCOL_V2_PREFIX));

        // Passing a read-only File descriptor to write_v2_lock_pid_suffix triggers a real OS write
        // error at offset 15; bytes 0..15 MUST remain untouched and reopening MUST succeed cleanly.
        let mut ro_file = File::open(&lock_path).expect("open lock read-only");
        assert!(matches!(
            write_v2_lock_pid_suffix(&mut ro_file, "pid=42\n"),
            Err(AxpackError::Io(_))
        ));
        drop(ro_file);

        let after = fs::read(&lock_path).expect("read lock after failed suffix write");
        assert_eq!(after, before);
        let s = Store::open(&td.path, lim).expect("reopen after failed PID suffix update");
        assert_eq!(s.get(&id).expect("get"), b"survives-pid-suffix-io-error");
        assert!(s.verify().expect("verify").complete);
    }

    #[test]
    fn record_magic_on_disk_wire_bytes_match_le_1cer_and_format_v1() {
        let lim = ResourceLimits::v0_1();
        let enc = encode_pack(1, &[b"wire-byte-check"], &lim).expect("encode_pack");
        let off = usize::try_from(PACK_HEADER_BYTES).expect("usize");
        assert_eq!(&enc.bytes[off..off + 4], &RECORD_MAGIC_LE_BYTES);
        assert_eq!(&enc.bytes[off..off + 4], b"1CER");
        assert_eq!(
            u32::from_le_bytes([
                enc.bytes[off],
                enc.bytes[off + 1],
                enc.bytes[off + 2],
                enc.bytes[off + 3],
            ]),
            crate::format::RECORD_MAGIC
        );
    }
}
