# `axpack` v0.2.0 — Format, API & Operational-Budget Specification

- **Version:** `0.2.0` (on-disk binary format v1, default geometry shared with v0.1.0)
- **License:** `MIT OR Apache-2.0`
- **Rust Toolchain:** `1.100.1` (`edition = "2024"`, `#![forbid(unsafe_code)]`, `0` external crate dependencies)
- **Default Format-v1 Geometry (`ResourceLimits::v0_1()` / `Default`, shared with v0.1.0):** `MAX_OBJECT_BYTES = 1 MiB`, `MAX_PACK_BYTES = 64 MiB`, `MAX_PACK_ENTRIES = 16,384`, `MAX_INDEX_BYTES = 2 MiB`, `MAX_MANIFEST_BYTES = 64 KiB`, `MAX_ACTIVE_PACKS = 4`, `MAX_RECOVERY_CANDIDATE_PACKS = 4`, `MAX_PACK_DATA_SCAN_BYTES = 256 MiB`, `MAX_RECOVERY_SCAN_BYTES = 265 MiB`, `MAX_VERIFY_SCAN_BYTES = 265 MiB`, pure `SHA-256` only (zero CRC32C).
- **v0.2.0 Runtime Policies:** `MAX_STORE_DIR_ENTRIES = 64` per managed subdirectory (`packs/`, `staging/`), `max_active_packs * 2 <= 64` (`<= 32` active packs in custom profiles), pre-write `packs_entries + 2 <= 64`, and `axpack-lock-v2` cooperative kernel locking. Custom self-consistent `ResourceLimits` profiles passing `ResourceLimits::validate()` are supported.

---

## 1. Scope & Explicit Non-Goals

`axpack` is a single-node, cooperative single-writer, immutable content-addressed binary pack store library in safe Rust (`#![forbid(unsafe_code)]` for crate source; Rust `std` internals are outside crate control).

### Explicit Non-Goals
- **NOT** a production RDBMS, distributed store, replicated log, or Byzantine fault-tolerant storage engine.
- **NOT** authenticated encryption, MAC, or FIPS-certified cryptography (`SHA-256` provides content addressing and non-adversarial corruption detection only).
- **NO** `CRC32C` secondary checksum layer in v0.2.0 (pure `SHA-256` only).
- **NO** online compaction, garbage collection, automatic deletion of corrupt/unknown files, multi-writer concurrency, mixed v0.1.0/v0.2.0 concurrent writers, or network server in v0.2.0.
- **NO** hardware power-loss, storage-controller volatile write-cache, Linux XFS, NFS/SMB, or Windows NTFS durability claims in v0.2.0.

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
- **`open(root, limits)` / `open_for_recovery(root, limits)`:**
  - Validates `limits`, resolves `root` to an immutable canonical absolute path before store I/O (rejecting symlinks and requiring parent directories to remain stable during `Store` lifetime), and enforces Unix permissions (`0700` on existing/created `root`, `packs/`, `staging/`).
  - Lock acquisition sequence on `store.lock`:
    - *Initial creation (Unix):* creates an exclusive `0600` `.store.lock.init.<pid>.<seq>` file, applies fd-based `fchmod 0600`, writes the complete 3-line init record (`axpack-lock-v2\ninit=.store.lock.init.<pid>.<seq>\npid=<pid>\n`) + `sync_all()`, acquires `File::try_lock()`, atomically publishes via `hard_link` to `store.lock` (so `store.lock` never exists at 0 bytes and never overwrites an existing lockfile), unlinks the temp init file, syncs the store root directory, verifies `fstat` + `lstat` (`nlink == 1`, identical `(dev, ino)`), and finalizes the steady-state suffix (`pid=<pid>\n`) past offset `15` via `write_all -> set_len -> sync_all`. If `hard_link` returns `AlreadyExists`, falls through to the existing-file path.
    - *Existing `store.lock` reopen:* pre-open `lstat` (regular file, `nlink` in `1..=2`, `0o7133 == 0`) -> `open(read|write)` (no truncate) -> pre-lock `fstat` (`is_file`, `nlink` in `1..=2`, `0o7133 == 0`, matching `(dev, ino)`) -> non-blocking `File::try_lock()` (`WouldBlock` -> `AxpackError::LockContention`, which indicates a conflicting kernel lock without identifying the holder) -> post-lock `fstat` AND `lstat` re-verification (`is_file`, identical `(dev, ino)`) -> exact 15-byte `axpack-lock-v2\n` prefix check (failing closed without modifying or unlinking anything on legacy non-v2 or empty lockfiles) -> if `nlink == 2` due to a prior crash between `hard_link` and `unlink`, verifies the complete 3-line canonical `init=.store.lock.init.<u32>.<u64>` + matching `pid=<u32>` record inside `store.lock`, performs an O(1) direct `symlink_metadata` check on that exact sibling path (no root directory scan; failing closed untouched on any unrecorded, non-canonical, mismatched, or truncated hardlink; this recovery operates under the `0700` single-owner private root directory trust boundary and prevents accidental unlinking of unrelated files rather than defending against a same-UID attacker with write access to the store root), removes ONLY that verified sibling, syncs root, and re-verifies `nlink == 1` -> fd-based `fchmod 0600` -> overwrites ONLY the optional PID suffix starting at offset `15` via `write_all -> set_len(15 + pid_suffix.len()) -> sync_all()` (never truncating below the 15-byte `axpack-lock-v2\n` prefix, so the v2 header remains intact across `SIGKILL`).
  - The `File` handle remains held in `Store`, is unlocked cleanly on `Drop` without unlinking `store.lock`, and is automatically released by the OS kernel on `SIGKILL (-9)` for cooperative writers on a stable local path when no surviving inherited or duplicated descriptor remains open.
  - `open()` enforces `0600` on `manifest.axmf` and each committed `.axidx` and `.axpack` referenced by `manifest.axmf` (when `manifest.axmf` exists) and verifies committed `.axidx` files. Unreferenced files in `packs/` are permission-checked when enumerated during `recover()` or during new-pack pre-checks in `put*()` (after checking `staging/` is empty); uncommitted files in `staging/` cause new-pack `put*()` to fail closed immediately on non-empty `staging/` without per-entry permission checks and are per-entry permission-checked during `recover()`. `open_for_recovery()` acquires the lock in an unrecovered state (returning `AxpackError::RecoveryRequired` on `put*`/`get`/`contains`/`verify`) until `recover()` succeeds.
- **`put(bytes)` / `put_batch(payloads)`:**
  - Enforces `payloads.len() <= limits.max_pack_entries` BEFORE allocating intermediate batch vectors and `bytes.len() <= limits.max_object_bytes` per item.
  - Empty batches (`put_batch(&[])`) return `Ok(Vec::new())` immediately without disk I/O. A 0-byte payload (`put(b"")`) is a valid object that commits a new pack on first insert and deduplicates thereafter. Committed duplicates are **read and re-verified** against on-disk bytes; if every item in a batch is already committed, returns `Ok(all_ids)` without creating a new pack (bypassing new-pack capacity, directory-count, and `staging/` checks, while uncommitted `staging/` artifacts continue to block any subsequent batch that adds new objects).
  - Whenever at least one new object must be committed, enforces `active_packs < limits.max_active_packs` (`AxpackError::StoreFull`), empty `staging/` (`AxpackError::UnsafePath`), absent destination paths, `packs/` entry permission/safety checks & `packs_entries + 2 <= MAX_STORE_DIR_ENTRIES` (`AxpackError::LimitExceeded`), and `existing_candidates + 1 <= max_recovery_candidate_packs` (`AxpackError::TooManyCandidatePacks`) BEFORE staging any files.
  - After atomic `rename(staging/manifest.tmp -> manifest.axmf)`, immediately transitions `Store` to `unrecovered = true` before `sync_dir(&self.root)`; if root `sync_dir` fails, returns `Err(AxpackError::Io(...))` indicating indeterminate commit visibility and blocks subsequent operations with `RecoveryRequired` until `recover()` or reopen succeeds. Infallible accessors (`generation()`, `active_pack_count()`, `object_count()`) return `0` prior to initial load/recovery and retain the last confirmed pre-commit snapshot after a post-rename root `sync_dir` failure until `recover()` (or reopening) reconciles on-disk state.
- **`get(id)`:** Looks up `(pack_id, IndexEntry)` in the in-memory verified index, opens ONLY that single committed `.axpack` via `lstat`+`fstat` `(dev, ino)` & `0600` Unix policy verification (without re-reading `manifest.axmf` or other packs), confirms exact pack byte length matches the in-memory committed manifest descriptor, checks record framing, and **re-hashes payload bytes** (`SHA-256(payload) == *id`).
- **`contains(id)`:** Checks in-memory committed index membership ONLY; `Ok(true)` proves index presence, **NOT** on-disk payload integrity.
- **`verify()`:** Runs under single-pass cumulative `IoBudget` (`<= max_verify_scan_bytes`, `<= max_pack_data_scan_bytes` — `265 MiB` / `256 MiB` default). Reads `manifest.axmf` once, each committed `.axidx` once, and each committed `.axpack` once in a forward `16 KiB` streaming pass (verifying header, every record frame, payload `SHA-256`, footer `body_sha256`, full-file `pack_sha256`, exact index bijection, and zero trailing bytes). Partial scan NEVER returns `Ok`.
- **`recover()`:** Transitions `Store` to `unrecovered = true` immediately on entry (so any failed `recover()` leaves `Store` gated by `AxpackError::RecoveryRequired` until a subsequent `recover()` succeeds) and runs under single-pass cumulative `IoBudget` (`<= max_recovery_scan_bytes`, `<= max_pack_data_scan_bytes`). Enumerates `packs/` and `staging/` incrementally: rejects `> MAX_STORE_DIR_ENTRIES` (`64`) entries per subdirectory (`AxpackError::LimitExceeded`), rejects symlinks/hardlinks/non-`0600` files, deduplicates canonical pack filenames (`pack-<hex16>.axpack` / `tmp-<hex16>.pack`) by `pack_id` while counting each non-canonical `.axpack`/`.pack` filename as an additional candidate, and fails closed immediately upon observing `> max_recovery_candidate_packs` (`AxpackError::TooManyCandidatePacks`) without deleting files. Selects ONLY a valid, completely verified published `manifest.axmf` (or empty generation `0` when `manifest.axmf` is absent); fails closed on a corrupt `manifest.axmf` (never repairs corrupt manifests and never promotes unrenamed `staging/manifest.tmp`). `IoBudget` charges validated file bytes on successful bounded reads (failed/oversized `staging/manifest.tmp` reads are ignored for manifest-byte charging and still listed as uncommitted).

---

## 3. On-Disk Binary Layout (Format v1 — Little-Endian, Pure SHA-256)

Every reserved and flag field MUST be zero (non-zero -> `AxpackError::CorruptFormat`).

### 3.1 Pack File (`packs/pack-<pack_id_hex16>.axpack`)
- **Header (`32` B):** `magic[8] = b"AXPKPACK"`, `version: u16 = 1`, `flags: u16 = 0`, `digest_algo: u8 = 1` (`SHA-256`), `reserved[3] = [0; 3]`, `pack_id: u64`, `reserved2[8] = [0; 8]`.
- **Records (`0..=max_pack_entries` sequential records; 48-byte header + unpadded `payload[payload_len]`):**
  - `rec_magic: u32 = 0x5245_4331` (mnemonic `"REC1"`, serialized little-endian as exact on-disk wire bytes `[0x31, 0x43, 0x45, 0x52]`, ASCII `"1CER"`), `flags: u32 = 0`, `object_id: [u8; 32]`, `payload_len: u32` (`<= max_object_bytes`), `reserved: u32 = 0`, followed by `payload[payload_len]`. (`RECORD_OVERHEAD_BYTES = 48` B.)
- **Footer (`48` B):** `footer_magic[8] = b"AXPKEND1"`, `entry_count: u32`, `reserved: u32 = 0`, `body_sha256: [u8; 32]` (`SHA-256` over bytes `0 .. file_len - 48`).
- **Strict Rejection Rules:** Unknown version, non-zero reserved/flags, invalid magic, `payload_len > max_object_bytes`, `entry_count > max_pack_entries`, `file_len > max_pack_bytes`, integer overflow, truncated frame, mismatching `SHA-256(payload)` or footer `body_sha256`, or **any trailing bytes after footer** -> fail closed.

### 3.2 Index File (`packs/pack-<pack_id_hex16>.axidx`)
- **Header (`32` B):** `magic[8] = b"AXPKINDX"`, `version: u16 = 1`, `flags: u16 = 0`, `entry_count: u32`, `pack_id: u64`, `pack_file_len: u64`.
- **Entries (`entry_count × 56` B, strictly ascending unique `object_id`, pairwise non-overlapping spans):**
  - `object_id: [u8; 32]`, `record_offset: u64`, `payload_len: u32`, `flags: u32 = 0`, `reserved: u64 = 0`.
- **Footer (`40` B):** `footer_magic[8] = b"AXIDXEND"`, `body_sha256: [u8; 32]` (`SHA-256` over bytes `0 .. file_len - 40`).

### 3.3 Manifest File (`manifest.axmf`)
- **Header (`40` B):** `magic[8] = b"AXPKMNFT"`, `version: u16 = 1`, `flags: u16 = 0`, `pack_count: u32` (`<= max_active_packs`), `generation: u64`, `created_unix_s: u64`, `reserved: u64 = 0`.
- **Descriptors (`pack_count × 96` B, strictly ascending unique `pack_id`):**
  - `pack_id: u64`, `pack_bytes: u64`, `index_bytes: u32`, `entry_count: u32`, `pack_sha256: [u8; 32]`, `index_sha256: [u8; 32]`, `flags: u64 = 0`.
- **Footer (`40` B):** `footer_magic[8] = b"AXMFTEND"`, `body_sha256: [u8; 32]` (`SHA-256` over bytes `0 .. file_len - 40`).

---

## 4. Concurrency, Upgrade Policy, Path Safety & Durability Scope

See [docs/durability-contract.md](docs/durability-contract.md), [docs/threat-model.md](docs/threat-model.md), and [docs/limitations.md](docs/limitations.md).
- **Single-Writer Lock & v0.1.0 -> v0.2.0 Migration Policy:**
  - Rolling/mixed v0.1.0 (`O_CREAT | O_EXCL` presence lockfile) and v0.2.0 (`File::try_lock()` kernel lock with `axpack-lock-v2` header) writers against the same store directory are **strictly prohibited**.
  - **Upgrade:** Stop and independently verify all v0.1.0 writers have exited (do NOT rely on PID alone). If v0.1.0 exited cleanly, `store.lock` is absent and v0.2.0 opens directly and creates `axpack-lock-v2`. If v0.1.0 crashed leaving a legacy `store.lock`, v0.2.0 refuses to open fail-closed without modifying it; remove the legacy file ONLY after confirming zero v0.1.0 writers remain, then run `Store::open_for_recovery()` + `recover()`.
  - **Downgrade:** Because v0.2.0 retains `store.lock` on disk, v0.1.0 fails closed with `LockContention`. Downgrading requires stopping and confirming exit of all v0.2.0 writers before removing `store.lock`.
- **Publish Sequence:**
  1. Check `active_packs < max_active_packs`, empty `staging/`, absent destinations, `packs_entries + 2 <= MAX_STORE_DIR_ENTRIES`, and candidate-pack cap;
  2. Write new pack & index to exclusive `0600` (`fchmod`) temp files (`staging/tmp-<id>.pack`, `staging/tmp-<id>.idx`) + `sync_all()`;
  3. Rename to final immutable paths in `packs/` + sync `packs/` directory;
  4. Write new manifest to `staging/manifest.tmp` + `sync_all()`;
  5. Atomic `rename(staging/manifest.tmp -> manifest.axmf)`, immediately set `unrecovered = true`, sync store root directory, and install in-memory state + clear `unrecovered` ONLY after root sync succeeds.
- **Honest Platform Scope (v0.2.0):** Verified offline with `rustc 1.100.1` on `macOS arm64` (APFS: `27/27` Debug/Release, `basic_roundtrip`, `cargo-deny 0.22.3`, two-process `SIGKILL -9` lock-release & staged-cutpoint recovery) and `Debian 13 Linux arm64` (`ext4`, zero-mount Lima VM under `unshare --net`: `27/27` Debug/Release, `basic_roundtrip`, two-process `SIGKILL -9` lock-release & staged-cutpoint recovery). Hardware power-loss durability, storage-controller volatile write-cache behavior, XFS, NFS/SMB, and Windows NTFS remain unverified and are NOT claimed.
