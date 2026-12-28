# `axpack` v0.1.0 — Mathematical & Single-Pass `IoBudget` Consistency Proof

## 1. Frozen v0.1 Parameter Table (`ResourceLimits::v0_1()`)

| Symbol | Frozen Value | Exact Bytes / Count |
| :--- | :--- | ---: |
| `MAX_OBJECT_BYTES` ($O_{\max}$) | `1 MiB` | `1,048,576` B ($2^{20}$) |
| `MAX_PACK_BYTES` ($P_{\max}$) | `64 MiB` | `67,108,864` B ($2^{26}$) |
| `MAX_PACK_ENTRIES` ($N_{\max}$) | `16,384` entries | `16,384` ($2^{14}$) |
| `MAX_INDEX_BYTES` ($I_{\max}$) | `2 MiB` | `2,097,152` B ($2^{21}$) |
| `MAX_MANIFEST_BYTES` ($M_{\max}$) | `64 KiB` | `65,536` B ($2^{16}$) |
| `MAX_ACTIVE_PACKS` ($A_{\max}$) | `4` packs | `4` |
| `MAX_RECOVERY_CANDIDATE_PACKS` ($R_{\text{packs}}$) | `4` packs | `4` |
| `MAX_PACK_DATA_SCAN_BYTES` ($S_{\text{pack}}$) | `256 MiB` | `268,435,456` B ($2^{28}$) |
| `MAX_RECOVERY_SCAN_BYTES` ($R_{\text{scan}}$) | `265 MiB` | `277,872,640` B ($265 \times 2^{20}$) |
| `MAX_VERIFY_SCAN_BYTES` ($V_{\text{scan}}$) | `265 MiB` | `277,872,640` B ($265 \times 2^{20}$) |
| Integrity Digest Algorithm | Pure `SHA-256` | `32` B (pure Rust FIPS 180-4; zero CRC32C) |
| Writer Concurrency | `SINGLE_WRITER` | Exclusive `store.lock` |

---

## 2. Binary Format Geometry

All multi-byte integers are little-endian; reserved and flag fields MUST be zero:
- **Pack File (`.axpack`):** Header $H_p = 32\text{ B}$, Record overhead $F_r = 48\text{ B}$, Footer $T_p = 48\text{ B}$ (`body_sha256` covers header + all records). Fixed overhead $H_p + T_p = 80\text{ B}$.
- **Index File (`.axidx`):** Header $H_i = 32\text{ B}$, Entry $E_i = 56\text{ B}$, Footer $T_i = 40\text{ B}$ (`body_sha256` covers header + all entries). Fixed overhead $H_i + T_i = 72\text{ B}$.
- **Manifest File (`manifest.axmf`):** Header $H_m = 40\text{ B}$, Pack Descriptor $E_m = 96\text{ B}$, Footer $T_m = 40\text{ B}$ (`body_sha256` covers header + all descriptors).

---

## 3. Exact Static & Operational-Budget (`IoBudget`) Consistency Proofs

### Proof 1 — Single-Object Packability ($H_p + F_r + O_{\max} + T_p \le P_{\max}$) — **PASS**
$$32 + 48 + 1,048,576 + 48 = 1,048,704\text{ B} \ll 67,108,864\text{ B}$$
Maximum `1 MiB` objects per `64 MiB` pack: `63` objects (`66,063,392 B`; `64` requires `67,112,016 B > 64 MiB`).

### Proof 2 — Entry Count vs Pack Size ($H_p + N_{\max} \cdot F_r + T_p \le P_{\max}$) — **PASS**
$$80 + 16,384 \times 48 = 786,512\text{ B} \ll 67,108,864\text{ B}.$$

### Proof 3 — Entry Count vs Index Size ($H_i + N_{\max} \cdot E_i + T_i \le I_{\max}$) — **PASS**
$$32 + (16,384 \times 56) + 40 = 917,576\text{ B} \approx 0.875\text{ MiB} \le 2,097,152\text{ B} = 2\text{ MiB}\quad (56.25\%\text{ margin}).$$

### Proof 4 — Active Pack Cap vs Manifest Capacity ($H_m + A_{\max} \cdot E_m + T_m \le M_{\max}$) — **PASS**
$$40 + (4 \times 96) + 40 = 464\text{ B} \ll 65,536\text{ B} = 64\text{ KiB}.$$
Because `pack_count <= MAX_ACTIVE_PACKS (4)` is enforced pre-write (`AxpackError::StoreFull`) and on decode, a store never exceeds `4` active packs (`256 MiB` raw pack data).

### Proof 5 — Single-Pass Operational `IoBudget` Under All Worst-Case Legitimate States — **PASS**

Both `Store::verify()` and `Store::recover()` execute under a cumulative `IoBudget` enforcing:
1. `pack_data_bytes_read <= 256 MiB` (`268,435,456 B`), AND
2. `total_bytes_read = manifest_bytes + index_bytes + pack_data_bytes <= 265 MiB` (`277,872,640 B`), AND
3. **Single-Pass Non-Double-Read Rule:** Every distinct pack and index (`pack_id`) is read **at most once** per `verify()` or `recover()` call; `verify_pack_stream_single_pass()` fuses header check, record/payload `SHA-256`, footer `body_sha256`, and full-file `pack_sha256` into one forward pass using a fixed `16 KiB` chunk buffer.

| Worst-Case Legitimate Scenario | Manifests Read | Distinct Indexes Read | Distinct Packs Read | Pack Data Bytes | Total `IoBudget` Bytes | Ceiling (`265 MiB`) | Headroom |
| :--- | :---: | :---: | :---: | ---: | ---: | ---: | ---: |
| **S1 — Full Store `verify()` (4 max committed packs)** | `1 × 64 KiB` (`464 B` actual) | `4 × 2 MiB` | `4 × 64 MiB` | `268,435,456 B` (`256 MiB`) | **`276,889,600 B`** (`264.0625 MiB`) | `277,872,640 B` | **`+983,040 B` (`960 KiB`)** |
| **S2 — Mid-Publish Crash `recover()` (committed + staged manifest, `<= 4` distinct packs)** | `2 × 64 KiB` | `4 × 2 MiB` (deduplicated) | `4 × 64 MiB` (deduplicated) | `268,435,456 B` (`256 MiB`) | **`276,955,136 B`** (`264.125 MiB`) | `277,872,640 B` | **`+917,504 B` (`896 KiB`)** |

### Proof 6 — Fail-Closed Behavior & Memory Envelope — **PASS**
- **5th Pack Write Attempt:** Pre-flight check rejects with `AxpackError::StoreFull { active_packs: 4, max_active_packs: 4 }` before staging any file.
- **>4 Candidate Packs on Disk:** `recover()` rejects immediately with `AxpackError::TooManyCandidatePacks { found, limit: 4 }` without silent truncation or deleting unknown files.
- **Double-Read Protection:** `IoBudget` tracks visited `pack_id` / `index_id` sets and rejects duplicate reads with `AxpackError::DoubleReadViolation`.
- **Integer Overflow Protection:** All limits are `< 2^29 << u32::MAX < u64::MAX`, with checked arithmetic (`checked_add` / `checked_mul` / `checked_sub`) on all size and offset calculations.
- **Memory Envelope:** Single-pass `verify()` and `recover()` stream packs with a fixed `16 KiB` chunk buffer (read-side buffers bounded by manifest `64 KiB` + index `2 MiB` + `16 KiB` stream chunk); `get()` allocates at most one verified object payload (`<= 1 MiB`); `put_batch()` encodes the new pack in memory bounded by `<= max_pack_bytes` (`64 MiB`).
