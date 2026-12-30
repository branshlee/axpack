# Security Policy — `axpack`

## Cryptographic Scope
`axpack` uses pure FIPS 180-4 SHA-256 strictly for content addressing and non-adversarial integrity/corruption detection. It does **NOT** provide confidentiality (encryption), authenticated encryption (AEAD), message authentication codes (MAC), or protection against an active attacker with write access to the store directory.

## Filesystem & Execution Boundaries
- `axpack` anchors `Store::root()` to a canonical absolute path at open time (callers must keep the store root and parent directories private `0700` and stable while `Store` is alive; O(1) recovery of an interrupted `.store.lock.init.<pid>.<seq>` hardlink relies on this single-owner `0700` root write-trust boundary and is not designed to defend against an active same-UID attacker with write access to the store root).
- On Unix, `axpack` rejects symlinks and unauthorized hardlinks, enforces `0700` on existing/created managed directories (`root`, `packs/`, `staging/`), enforces `0600` per operation on the files each operation inspects (`open()` and `verify()` check `manifest.axmf` and committed `.axidx`/`.axpack` files; `get()` opens and checks `0600` on ONLY the target committed `.axpack` without re-reading `manifest.axmf`; new-pack `put*()` rejects immediately on non-empty `staging/` without inspecting per-entry `staging/` permissions and then checks `0600` on `packs/` entries during enumeration; `recover()` checks `0600` on all enumerated `packs/` and `staging/` entries plus `manifest.axmf`), enforces fd-based `fchmod 0600` on all created files, and rejects `store.lock` files carrying special/execute/group-or-other-write bits (`0o7133`) while tightening `store.lock` to `0600` via fd-based `fchmod`.
- `axpack` enforces explicit pre-allocation batch caps (`payloads.len() <= max_pack_entries`), directory entry caps (`MAX_STORE_DIR_ENTRIES = 64` per managed subdirectory, including pre-write `packs_entries + 2 <= 64` and `max_active_packs * 2 <= 64`), and single-pass cumulative `IoBudget` ceilings (`<= 265 MiB` default under `ResourceLimits::v0_1()`).
- `axpack` is a local library crate, not a network service or sandbox.

## Reporting
Please report integrity or format-parsing issues via the repository's private security advisory channel.
