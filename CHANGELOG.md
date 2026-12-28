# Changelog

## [0.1.0] - 2026-12-28
- Initial standalone zero-dependency safe-Rust (`#![forbid(unsafe_code)]`) implementation of `axpack`.
- Pure-Rust FIPS 180-4 incremental `Sha256` (`src/digest.rs`), validated against NIST KATs (including 1,000,000-byte `'a'`), chunked streaming splits, and system `shasum -a 256`.
- Neutral little-endian v1 pure-SHA-256 binary format (`AXPKPACK` / `AXPKINDX` / `AXPKMNFT`) with strict zero-reserved/zero-flags validation, checked integer arithmetic, and exact EOF enforcement (zero trailing bytes).
- Frozen v0.1 resource bounds (`ResourceLimits::v0_1()` / `Default`: `<= 1 MiB` object, `<= 64 MiB` pack, `<= 16,384` entries/pack, `<= 2 MiB` index, `<= 64 KiB` manifest, `<= 4` active/candidate packs, `<= 256 MiB` pack scan, `<= 265 MiB` total single-pass `IoBudget`).
- Single-writer exclusive `store.lock` (`O_CREAT | O_EXCL`, atomic `0600`), `lstat`+`fstat` `(dev, ino)` TOCTOU-checked symlink/hardlink rejection, pre-write `StoreFull` and non-empty `staging/` rejection, `RecoveryRequired` state guard on `Store::open_for_recovery()`, streaming single-pass `verify()` (16 KiB buffer), and fail-closed `recover()` (never silently truncating `> 4` candidate packs, never promoting unrenamed `staging/manifest.tmp`, never deleting unknown files).
- Full unit + integration/adversarial test suite (`16/16` tests passing in Debug and Release) and runnable example (`examples/basic_roundtrip.rs`).
