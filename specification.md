# `axpack` v0.1.0 — Format, API & Operational-Budget Specification

- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Rust Toolchain:** `1.100.1` (`edition = "2024"`, `#![forbid(unsafe_code)]`, `0` external crate dependencies)
- **Frozen v0.1 Geometry (`ResourceLimits::v0_1()`):** `MAX_OBJECT_BYTES = 1 MiB`, `MAX_PACK_BYTES = 64 MiB`, `MAX_PACK_ENTRIES = 16,384`, `MAX_INDEX_BYTES = 2 MiB`, `MAX_MANIFEST_BYTES = 64 KiB`, `MAX_ACTIVE_PACKS = 4`, `MAX_RECOVERY_CANDIDATE_PACKS = 4`, `MAX_PACK_DATA_SCAN_BYTES = 256 MiB`, `MAX_RECOVERY_SCAN_BYTES = 265 MiB`, `MAX_VERIFY_SCAN_BYTES = 265 MiB`, pure `SHA-256` only (zero CRC32C).

---

## 1. Scope & Explicit Non-Goals

`axpack` is a single-node, single-writer, immutable content-addressed binary pack store library in safe Rust (`#![forbid(unsafe_code)]` for crate source; Rust `std` internals are outside crate control).

### Explicit Non-Goals
- **NOT** a production RDBMS, distributed store, replicated log, or Byzantine fault-tolerant storage engine.
- **NOT** authenticated encryption, MAC, or FIPS-certified cryptography (`SHA-256` provides content addressing and non-adversarial corruption detection only).
- **NO** `CRC32C` secondary checksum layer in v0.1.0 (pure `SHA-256` only).
- **NO** online compaction, garbage collection, automatic deletion of corrupt/unknown files, multi-writer concurrency, or network server in v0.1.0.
- **NO** power-loss, storage-controller firmware, NFS/SMB, Windows NTFS, or Linux `ext4`/`xfs` hardware durability claims in v0.1.0.

---

## 2. Public Rust API Contract & Single-Pass Operational Budget

```rust
Store::open(root: impl AsRef<Path>, limits: ResourceLimits) -> Result<Store, AxpackError>
Store::open_for_recovery(root: impl AsRef<Path>, limits: ResourceLimits) -> Result<Store, AxpackError>
Store::put(&mut self, bytes: &[u8]) -> Result<ObjectId, AxpackError>
Store::put_batch(&mut self, payloads: &[&[u8]]) -> Result<Vec<ObjectId>, AxpackError>
Store::put_batch_with_timestamp(&mut self, payloads: &[&[u8]], created_unix_s: u64) -> Result<Vec<ObjectId>, AxpackError>
Store::get(&self, id: &ObjectId) -> Result<Vec<u8>, AxpackError>
Store::contains(&self, id: &ObjectId) -> Result<bool, AxpackError>
Store::verify(&self) -> Result<VerificationReport, AxpackError>
Store::recover(&mut self) -> Result<RecoveryReport, AxpackError>
```

### Semantic Contracts
- **`open(root, limits)` / `open_for_recovery(root, limits)`:** Validates `limits`, enforces safe directories (`0700`, non-symlink), acquires single-writer exclusive `store.lock` via atomic-`0600` `O_CREAT | O_EXCL` (`AxpackError::LockContention` on collision). `open()` loads and verifies `manifest.axmf` and committed `.axidx` files; `open_for_recovery()` acquires the lock in an unrecovered state (returning `AxpackError::RecoveryRequired` on `put*`/`get`/`contains`/`verify`) until `recover()` completes cleanly.
- **`put(bytes)` / `put_batch(payloads)`:** Computes `ObjectId = SHA-256(bytes)` and checks `bytes.len() <= limits.max_object_bytes`. If `id` already exists in committed state, **reads and re-verifies** stored bytes match `payload` (never silently accepts on-disk corruption). Deduplicates identical objects within a batch and sorts records canonically by `ObjectId`. Before staging any files, enforces `active_packs < limits.max_active_packs` (`AxpackError::StoreFull`), requires `staging/` to be empty (`AxpackError::UnsafePath`), refuses to overwrite existing destination packs, and checks that total on-disk candidate packs + 1 do not exceed `max_recovery_candidate_packs` (`AxpackError::TooManyCandidatePacks`).
- **`get(id)`:** Looks up `(pack_id, IndexEntry)` in verified index, opens the pack via `lstat`+`fstat` `(dev, ino)` verification, confirms exact pack byte length matches the committed manifest, enforces bounds with checked arithmetic, verifies record magic, zero reserved/flags, stored `object_id == *id`, and **re-hashes payload bytes** (`SHA-256(payload) == *id`).
- **`contains(id)`:** Checks in-memory committed index membership ONLY; `Ok(true)` proves index presence, **NOT** on-disk payload integrity (use `get()` or `verify()` for integrity).
- **`verify()`:** Runs under a single-pass cumulative `IoBudget` bounded by `MAX_VERIFY_SCAN_BYTES = 265 MiB` (`277,872,640 B`) and `MAX_PACK_DATA_SCAN_BYTES = 256 MiB` (`268,435,456 B`). Reads `manifest.axmf` once, each committed `.axidx` once, and each committed `.axpack` once in a strictly forward 16 KiB streaming pass (verifying header, every record frame, payload `SHA-256`, footer `body_sha256`, full-file `pack_sha256`, exact index bijection, and zero trailing bytes). Partial scan NEVER returns `Ok`.
- **`recover()`:** Runs under a single-pass cumulative `IoBudget` bounded by `MAX_RECOVERY_SCAN_BYTES = 265 MiB` and `MAX_PACK_DATA_SCAN_BYTES = 256 MiB`. Enumerates all files in `packs/` and `staging/` (rejecting symlinks/hardlinks); if distinct candidate pack count exceeds `MAX_RECOVERY_CANDIDATE_PACKS` (`4`), fails closed immediately with `AxpackError::TooManyCandidatePacks { found, limit }` without silent truncation or deletion. Inspects `manifest.axmf` (and optional `staging/manifest.tmp` without ever promoting an unrenamed staged manifest over published state), verifies each distinct pack/index at most once, selects ONLY a completely verified published `manifest.axmf` (or empty generation `0` if none exists), and reports uncommitted/orphan artifacts without deleting any file.

---

## 3. On-Disk Binary Layout (Little-Endian, Pure SHA-256)

Every reserved and flag field MUST be zero (non-zero -> `AxpackError::CorruptFormat`).

### 3.1 Pack File (`packs/pack-<pack_id_hex16>.axpack`)
- **Header (`32` B):** `magic[8] = b"AXPKPACK"`, `version: u16 = 1`, `flags: u16 = 0`, `digest_algo: u8 = 1` (`SHA-256`), `reserved[3] = [0; 3]`, `pack_id: u64`, `reserved2[8] = [0; 8]`.
- **Records (`0..=max_pack_entries` sequential records; 48-byte header + unpadded `payload[payload_len]`):**
  - `rec_magic: u32 = 0x5245_4331` (`"REC1"` LE), `flags: u32 = 0`, `object_id: [u8; 32]`, `payload_len: u32` (`<= max_object_bytes`), `reserved: u32 = 0`, followed by `payload[payload_len]`. (`RECORD_OVERHEAD_BYTES = 48` B.)
- **Footer (`48` B):** `footer_magic[8] = b"AXPKEND1"`, `entry_count: u32`, `reserved: u32 = 0`, `body_sha256: [u8; 32]` (`SHA-256` over bytes `0 .. file_len - 48`).
- **Strict Rejection Rules:** Unknown version, non-zero reserved/flags, invalid magic, `payload_len > max_object_bytes`, `entry_count > max_pack_entries`, `file_len > max_pack_bytes`, integer overflow, truncated frame, mismatching `SHA-256(payload)` or footer `body_sha256`, or **any trailing bytes after footer** -> fail closed.

### 3.2 Index File (`packs/pack-<pack_id_hex16>.axidx`)
- **Header (`32` B):** `magic[8] = b"AXPKINDX"`, `version: u16 = 1`, `flags: u16 = 0`, `entry_count: u32`, `pack_id: u64`, `pack_file_len: u64`.
- **Entries (`entry_count × 56` B, strictly ascending unique `object_id`, pairwise non-overlapping spans):**
  - `object_id: [u8; 32]`, `record_offset: u64`, `payload_len: u32`, `flags: u32 = 0`, `reserved: u64 = 0`.
- **Footer (`40` B):** `footer_magic[8] = b"AXIDXEND"`, `body_sha256: [u8; 32]` (`SHA-256` over bytes `0 .. file_len - 40`).

### 3.3 Manifest File (`manifest.axmf`)
- **Header (`40` B):** `magic[8] = b"AXPKMNFT"`, `version: u16 = 1`, `flags: u16 = 0`, `pack_count: u32` (`<= max_active_packs = 4`), `generation: u64`, `created_unix_s: u64`, `reserved: u64 = 0`.
- **Descriptors (`pack_count × 96` B, strictly ascending unique `pack_id`):**
  - `pack_id: u64`, `pack_bytes: u64`, `index_bytes: u32`, `entry_count: u32`, `pack_sha256: [u8; 32]`, `index_sha256: [u8; 32]`, `flags: u64 = 0`.
- **Footer (`40` B):** `footer_magic[8] = b"AXMFTEND"`, `body_sha256: [u8; 32]` (`SHA-256` over bytes `0 .. file_len - 40`).

---

## 4. Concurrency, Path Safety & Durability Scope

See [docs/durability-contract.md](docs/durability-contract.md) and [docs/threat-model.md](docs/threat-model.md).
- **Single-Writer Lock:** Exclusive `O_CREAT | O_EXCL` lockfile (`store.lock`) in store root; symlink and hardlink (`nlink != 1`) rejection; `0700` dirs / `0600` files on Unix.
- **Publish Sequence:**
  1. Check `active_packs < max_active_packs (4)` and verify no destination or orphan staging files exist;
  2. Write new pack & index to exclusive `0600` temp files (`staging/tmp-<id>.pack`, `staging/tmp-<id>.idx`) + `sync_all()`;
  3. Rename to final immutable paths in `packs/` + sync `packs/` directory;
  4. Write new manifest to `staging/manifest.tmp` + `sync_all()`;
  5. Atomic `rename(staging/manifest.tmp -> manifest.axmf)` + sync store root directory.
- **Honest Platform Scope (v0.1.0):** Verified offline on `macOS arm64` (`rustc 1.100.1`). Linux `ext4`/`xfs` crash/durability verification has **not** been executed in v0.1.0, and no power-loss durability guarantee is claimed.
