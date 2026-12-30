# Binary Format Specification — `axpack` (Format v1)

The normative format-v1 binary layout (shared by `axpack` v0.1.0 and v0.2.0), byte offsets, little-endian encodings (including `RECORD_MAGIC = 0x5245_4331`, mnemonic `"REC1"`, wire bytes `[0x31, 0x43, 0x45, 0x52]` / `"1CER"`), magic constants, and fail-closed rejection rules are specified in [`../specification.md`](../specification.md) §3, paired with the capacity-sum and `IoBudget` consistency proofs in [`limits-consistency-audit.md`](limits-consistency-audit.md).
