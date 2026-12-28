# Threat Model — `axpack` v0.1.0

## 1. Threats Addressed
- **Memory Exhaustion / Untrusted Length Allocation:** Never allocates buffers from unvalidated lengths; validates `payload_len`, `entry_count`, and file sizes against `ResourceLimits` with checked arithmetic before allocation.
- **Verify/Recovery I/O Amplification & Double-Read DoS:** Single-pass cumulative `IoBudget` (`<= 265 MiB` total, `<= 256 MiB` pack data, `<= 4` active/candidate packs). Duplicate scans fail with `DoubleReadViolation`; `> 4` candidate packs fail with `TooManyCandidatePacks` without silent truncation or deletion; 5th pack writes fail pre-write with `StoreFull`.
- **Silent Data Corruption:** `get()` always recomputes `SHA-256(payload)`; `put()` re-verifies existing objects on disk before deduplicating; `verify()` validates every committed byte (`manifest`, `index`, `pack` header/records/payloads/footer `body_sha256` and full `pack_sha256`) in one forward pass with zero partial-pass shortcuts.
- **Trailing Garbage / Smuggled Bytes / Truncation:** Exact file-length accounting against `header + records + footer`; any trailing byte, non-zero reserved/flag field, or truncation fails closed.
- **Malformed Index Graphs:** Enforces strictly ascending unique `object_id`, pairwise non-overlapping byte spans, checked offset bounds, and exact pack/index record bijection.
- **Symlink / Hardlink Escape:** Rejects symlinks and hardlinks (`nlink != 1`) inside the store directory and sets `0700`/`0600` Unix permissions.
- **Partial Publish & Staged Artifact Confusion:** Single-writer lock + staged temp writes + atomic manifest rename; `recover()` never promotes unrenamed `staging/manifest.tmp` over committed state and never deletes unknown files.

## 2. Explicit Out-of-Scope Threats
- **Cryptographic Confidentiality & Authenticity:** `SHA-256` is NOT encryption or MAC; an active attacker with write access to the store directory can rewrite both pack and manifest consistently.
- **Power Loss / Kernel / Disk-Controller Behavior:** Userspace file syncing (`sync_all` + directory fsync) does not certify hardware power-loss durability.
- **OS Allocator OOM:** Pre-flight bounds cap allocations (`<= 64 MiB` on `put_batch`, streaming `16 KiB` chunk buffer on `verify`/`recover`), but arbitrary OS OOM recovery is out of scope.
- **Non-Verified Filesystems:** Only verified offline on `macOS arm64` in v0.1.0; Linux `ext4`/`xfs`, NFS/SMB, and Windows NTFS durability are not verified in v0.1.0.
