# `axpack`

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25734600.svg)](https://doi.org/10.5281/zenodo.25734600)

A bounded, single-writer, pure-SHA-256 content-addressed immutable pack store in safe Rust (`#![forbid(unsafe_code)]`, **zero external crate dependencies**, `edition = "2024"`, `rust-version = "1.100.1"`).

`axpack` provides deterministic immutable pack/index/manifest binary encoding, verified reads (`get()` always recomputes payload `SHA-256`), and single-pass `IoBudget`-bounded `verify()` and `recover()` routines with mathematically proven worst-case I/O bounds.

## Key Properties

- **Safe Rust, Zero External Dependencies:** `#![forbid(unsafe_code)]` across the entire crate; pure Rust `std` with a built-in FIPS 180-4 incremental SHA-256 implementation (`0` third-party crates).
- **Mathematically Proven v0.1 Bounds (`ResourceLimits::v0_1()` / `Default`):**
  - Max single object: `1 MiB` (`1,048,576 B`)
  - Max pack file: `64 MiB` (`67,108,864 B`) / `16,384` entries
  - Max index file: `2 MiB` (`2,097,152 B`)
  - Max manifest file: `64 KiB` (`65,536 B`)
  - Max active packs & recovery candidate packs: `4`
  - Single-pass cumulative `IoBudget`: `<= 256 MiB` pack data and `<= 265 MiB` total across manifest + index + pack files (worst-case legitimate `recover()` = `264.125 MiB`, leaving `896 KiB` verified headroom).
- **Fail-Closed Verification & Recovery:**
  - `put()` / `put_batch()` enforce `active_packs < max_active_packs` **before** staging files (`AxpackError::StoreFull`), re-verify deduplicated objects on disk, and fail closed if `staging/` is non-empty or adding a pack would exceed `max_recovery_candidate_packs`.
  - `get()` verifies `fd` size against the committed manifest, checks record framing, and recomputes `SHA-256(payload) == object_id` on every read.
  - `verify()` streams every committed pack in one forward pass (16 KiB buffer, zero seeks, zero double-reads, zero trailing bytes).
  - `open_for_recovery()` gates `put`/`get`/`contains`/`verify` with `AxpackError::RecoveryRequired` until `recover()` succeeds; `recover()` fails closed with `AxpackError::TooManyCandidatePacks` if `> 4` candidate packs exist, never promotes an unrenamed `staging/manifest.tmp` over committed state, and reports uncommitted artifacts without deleting unknown files.
- **Filesystem Hygiene:** Single-writer atomic-`0600` `O_CREAT | O_EXCL` `store.lock`, `lstat`+`fstat` `(dev, ino)` verified symlink & hardlink (`nlink != 1`) rejection, and `0700` / `0600` Unix permissions.

## Quick Start (Offline Build, Test & Example)

```bash
# Format check & strict Clippy lints
cargo fmt --check
cargo clippy --offline --all-targets -- -D warnings

# Run all 16 unit + adversarial integration tests (Debug and Release)
cargo test --offline
cargo test --offline --release

# Run end-to-end roundtrip & single-pass verify example
cargo run --offline --example basic_roundtrip
```

Minimal Rust usage (matches [`examples/basic_roundtrip.rs`](examples/basic_roundtrip.rs)):

```rust
use axpack::Store;
use axpack::format::ResourceLimits;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join("axpack_demo");
    let limits = ResourceLimits::v0_1();
    let mut store = Store::open(&dir, limits)?;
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

- [specification.md](specification.md) — Public Rust API contract, binary layout (`AXPKPACK` / `AXPKINDX` / `AXPKMNFT`), and strict rejection rules
- [docs/limits-consistency-audit.md](docs/limits-consistency-audit.md) — Exact static & single-pass `IoBudget` consistency proofs
- [docs/durability-contract.md](docs/durability-contract.md) — Publish sequence, crash-consistency semantics, and explicit platform verification boundaries
- [docs/threat-model.md](docs/threat-model.md) — Covered format/budget/path threats and explicit out-of-scope boundaries
- [docs/limitations.md](docs/limitations.md) — Explicit capacity, platform, cryptographic, and single-writer limitations

## Explicit Non-Claims & Platform Verification Scope

- **NOT** a distributed database, replicated log, multi-writer store, or encrypted vault.
- **NOT** cryptographic authentication/MAC or FIPS-validated cryptography (`Sha256` is a pure-Rust FIPS 180-4 implementation used strictly for content addressing and corruption detection).
- **NO** hardware power-loss, disk-firmware, NFS/SMB, or Windows NTFS durability claims in v0.1.0.
- **Verified Environment (v0.1.0):** Verified strictly offline on `macOS arm64` and `Debian 13 Linux arm64` (under network-isolated `unshare --net` namespaces on `ext4`) with `rustc 1.100.1` (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `16/16` Debug & Release tests, `basic_roundtrip` example, plus Linux `ext4` OS-level `SIGKILL` crash-cutpoint recovery verification). Hardware power-cut storage-controller volatility remains outside v0.1.0 software-VM test scope.

## Citation & Permanent Archive

- **v0.1.0 Permanent DOI (Zenodo):** [`10.5281/zenodo.25734600`](https://doi.org/10.5281/zenodo.25734600)
- **All-Versions Concept DOI:** [`10.5281/zenodo.25734599`](https://doi.org/10.5281/zenodo.25734599)
- See [CITATION.cff](CITATION.cff) for structured citation metadata.

## License

Dual-licensed under `MIT OR Apache-2.0` (see [LICENSE](LICENSE), [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
