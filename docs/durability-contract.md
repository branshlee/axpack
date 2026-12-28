# Durability Contract — `axpack` v0.1.0

- **Target Design Model:** Local POSIX filesystems (`ext4`/`xfs` targeted for future Linux crash testing; v0.1.0 tested offline on `macOS arm64` APFS only).
- **Current Platform Verification Status:** Verified offline on `macOS arm64` (`rustc 1.100.1`) with unit + adversarial recovery tests simulating interrupted staging and manifest corruption. **Linux `ext4`/`xfs` durability verification has NOT been performed in v0.1.0.**
- **Publish & Recovery Protocol:**
  1. Single-writer exclusive `O_CREAT | O_EXCL` lock (`store.lock`) prevents concurrent mutation (`AxpackError::LockContention`).
  2. Pre-write checks enforce `active_packs < max_active_packs` (`AxpackError::StoreFull`) and refuse to overwrite existing destination or orphan staging artifacts (`AxpackError::UnsafePath`).
  3. Commit sequence: write exclusive `0600` temp pack & index in `staging/` -> `sync_all()` -> rename to immutable names in `packs/` -> sync `packs/` directory -> write `staging/manifest.tmp` -> `sync_all()` -> atomic `rename(staging/manifest.tmp -> manifest.axmf)` -> sync store root directory.
  4. `recover()` enforces the `265 MiB` single-pass `IoBudget` and `<= 4` candidate packs, verifies published `manifest.axmf` (never silently promoting an unrenamed `staging/manifest.tmp`), and lists uncommitted/orphan files without deleting unknown data.
- **Explicit Non-Claims:** Userspace tests do **NOT** prove hardware power-loss safety, storage-controller cache flush behavior, or NFS/SMB/Windows/Linux `ext4`/`xfs` crash durability.
