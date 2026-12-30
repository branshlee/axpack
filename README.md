# `axpack`

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25734599.svg)](https://doi.org/10.5281/zenodo.25734599)

A bounded, single-writer, pure-SHA-256 content-addressed immutable pack store in safe Rust (`#![forbid(unsafe_code)]`, **zero external crate dependencies**, `edition = "2024"`, `rust-version = "1.100.1"`).

`axpack` provides deterministic immutable format-v1 pack/index/manifest binary encoding, verified reads (`get()` always recomputes payload `SHA-256`), and single-pass `IoBudget`-bounded `verify()` and `recover()` routines with conservative capacity-sum upper bounds verified for the default `ResourceLimits::v0_1()` profile (and self-consistency validation for custom profiles).

## Key Properties

- **Safe Rust, Zero External Dependencies:** `#![forbid(unsafe_code)]` across the entire crate; pure Rust `std` with a built-in FIPS 180-4 incremental SHA-256 implementation (`0` third-party crates).
- **Default Format-v1 Bounds (`ResourceLimits::v0_1()` / `Default`, shared by v0.1.0 and v0.2.0):**
  - Max single object: `1 MiB` (`1,048,576 B`)
  - Max pack file: `64 MiB` (`67,108,864 B`) / `16,384` entries
  - Max index file: `2 MiB` (`2,097,152 B`; valid encoded max is `917,576 B`)
  - Max manifest file: `64 KiB` (`65,536 B`; valid encoded max is `464 B`)
  - Max active packs & recovery candidate packs: `4`
  - Single-pass cumulative `IoBudget`: `<= 256 MiB` pack data and `<= 265 MiB` total validated file bytes across manifest + index + pack files under default `ResourceLimits::v0_1()` (conservative capacity-sum upper bound for default `recover()` = `264.125 MiB`, leaving `896 KiB` headroom; geometric ceiling when both manifests are valid format-v1 encodings = `272,106,688 B`, and charged-read ceiling with a valid committed set + arbitrary readable `64 KiB` staged manifest = `272,171,760 B`; directory metadata and working memory are bounded separately).
- **v0.2.0 Runtime Policies (Not Present in v0.1.0):**
  - Pre-allocation raw batch input cap (`payloads.len() <= max_pack_entries` in `put_batch()` and `encode_pack()`, whereas v0.1.0 checked only post-dedup unique entries);
  - Per-subdirectory enumeration cap `MAX_STORE_DIR_ENTRIES = 64` for `packs/` and `staging/` (`max_active_packs * 2 <= 64` in `ResourceLimits::validate()` and pre-write `packs_entries + 2 <= 64`).
- **Fail-Closed Verification & Recovery:**
  - `put_batch(&[])` (empty batch) returns `Ok(Vec::new())` immediately without disk I/O or creating a pack; `put(b"")` (a valid 0-byte object) creates a new pack and increments generation on its first commit, then deduplicates on subsequent commits; any all-deduplicated `put()` / `put_batch()` re-verifies each committed payload on disk and returns without creating a new pack. Whenever a new pack is required, `put()` / `put_batch()` enforce `active_packs < max_active_packs` (`AxpackError::StoreFull`), empty `staging/` (`AxpackError::UnsafePath`), absent destinations, `packs_entries + 2 <= MAX_STORE_DIR_ENTRIES` (`AxpackError::LimitExceeded`), and candidate-pack caps **before** staging files.
  - `get()` opens only the target committed `.axpack` via `lstat`+`fstat` (enforcing `0600` Unix policy and exact byte length matching the in-memory committed manifest descriptor), checks record framing, and recomputes `SHA-256(payload) == object_id` on every read.
  - `verify()` streams every committed pack in one forward pass (`16 KiB` chunk buffer, zero seeks, zero double-reads, zero trailing bytes).
  - `open_for_recovery()`, any indeterminate post-rename root `sync_dir` failure, or any failed `recover()` call gates `put*`/`get`/`contains`/`verify` with `AxpackError::RecoveryRequired` until a subsequent `recover()` succeeds; `recover()` selects ONLY a valid verified `manifest.axmf` (or empty generation `0` when absent), fails closed on corrupt `manifest.axmf` (never repairing corrupt manifests or promoting unrenamed `staging/manifest.tmp`), fails closed immediately on `> max_recovery_candidate_packs` (`AxpackError::TooManyCandidatePacks`), and reports uncommitted artifacts without deleting unknown files.
- **Filesystem & Lock Hygiene (v0.2.0):** Canonical absolute root anchoring at open time; cooperative single-writer OS kernel-enforced exclusive `std::fs::File::try_lock()` on `axpack-lock-v2` `store.lock` (atomic `hard_link` initial publish with complete v2 header + canonical `init=` record so `store.lock` never exists at 0 bytes, O(1) direct cleanup of an interrupted `.store.lock.init.<pid>.<seq>` sibling link only when recorded inside the locked v2 file with matching `(dev, ino)`, offset-15 PID-suffix-only update via `write_all -> set_len -> sync_all` on reopen so `axpack-lock-v2\n` is never cleared across `SIGKILL`, pre- and post-lock `lstat`+`fstat` `(dev, ino)` verification, fd-based `fchmod 0600`, auto-released by kernel on `SIGKILL` when no inherited/duplicated fd survives, fail-closed rejection of legacy non-v2 or empty `store.lock`); strict Unix permissions (`0700` dirs; `0600` on `manifest.axmf` and committed `.axidx`/`.axpack` files on `open()` and `verify()`, on the target `.axpack` on `get()`, on `packs/` entries during new-pack `put*()` pre-checks after verifying `staging/` is empty, and on all `packs/` and `staging/` entries during `recover()`).

## Quick Start (Offline Build, Test & Example)

```bash
# Format check & strict Clippy lints
cargo fmt --check
cargo clippy --offline --all-targets -- -D warnings

# Run all 27 unit + adversarial integration tests (Debug and Release)
cargo test --offline
cargo test --offline --release

# Run end-to-end roundtrip & single-pass verify example
cargo run --offline --example basic_roundtrip
```

Minimal Rust usage (see [`examples/basic_roundtrip.rs`](examples/basic_roundtrip.rs) for the complete exclusive temp-directory RAII wrapper):

```rust
use axpack::Store;
use axpack::format::ResourceLimits;

fn run_demo(dir: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let limits = ResourceLimits::v0_1();
    let mut store = Store::open(dir, limits)?;
    let ids = store.put_batch(&[b"hello axpack", b"bounded systems storage"])?;
    for id in &ids {
        let payload = store.get(id)?;
        println!("Verified {id}: {} bytes", payload.len());
    }
    let report = store.verify()?;
    println!("Verified {} packs, {} objects", report.verified_packs, report.verified_objects);
    Ok(())
}
```

## Documentation

- [specification.md](specification.md) — Public Rust API contract, binary layout (`AXPKPACK` / `AXPKINDX` / `AXPKMNFT`), lock upgrade policy, and strict rejection rules
- [docs/limits-consistency-audit.md](docs/limits-consistency-audit.md) — Static capacity-sum proofs, tight valid-file ceilings, and memory/directory bounds
- [docs/durability-contract.md](docs/durability-contract.md) — Publish sequence, crash-consistency semantics, post-rename sync recovery, and platform verification scope
- [docs/threat-model.md](docs/threat-model.md) — Covered format/budget/memory/path threats and explicit out-of-scope boundaries
- [docs/limitations.md](docs/limitations.md) — Explicit capacity, platform, lock-migration, cryptographic, and single-writer limitations

## Explicit Non-Claims & Platform Verification Scope

- **NOT** a distributed database, replicated log, multi-writer store, or encrypted vault.
- **NOT** cryptographic authentication/MAC or FIPS-validated cryptography (`Sha256` is a pure-Rust FIPS 180-4 implementation used strictly for content addressing and corruption detection).
- **NO** hardware power-loss, disk-firmware, Linux XFS, NFS/SMB, or Windows NTFS durability claims in v0.2.0.
- **Verified Environment (v0.2.0):** Verified strictly offline with `rustc 1.100.1` on both `macOS arm64` (APFS: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `27/27` Debug & Release tests, `basic_roundtrip`, `cargo-deny 0.22.3`, plus two-process `SIGKILL -9` lock-release & staged-cutpoint recovery) and `Debian 13 Linux arm64` (`ext4`, zero-mount Lima VM under `unshare --net`: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `27/27` Debug & Release tests, `basic_roundtrip`, plus two-process `SIGKILL -9` lock-release & staged-cutpoint recovery). Hardware power-cut storage-controller volatility remains outside software test scope.

## License

Dual-licensed under `MIT OR Apache-2.0` (see [LICENSE](LICENSE), [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
