# Security Policy — `axpack`

## Cryptographic Scope
`axpack` uses pure FIPS 180-4 SHA-256 strictly for content addressing and non-adversarial integrity/corruption detection. It does **NOT** provide confidentiality (encryption), authenticated encryption (AEAD), message authentication codes (MAC), or protection against an active attacker with write access to the store directory.

## Filesystem & Execution Boundaries
- `axpack` rejects symlinks and hardlinks (`nlink != 1`) inside the store directory and sets `0700` directory / `0600` file permissions on Unix.
- `axpack` enforces explicit pre-allocation bounds (`ResourceLimits`) and single-pass cumulative `IoBudget` ceilings (`<= 265 MiB`).
- `axpack` is a local library crate, not a network service or sandbox.

## Reporting
Please report integrity or format-parsing issues via the repository's private security advisory channel once published.
