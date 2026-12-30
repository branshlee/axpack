# `axpack` (Format v1) — Mathematical & Single-Pass `IoBudget` Consistency Proof

## 1. Default Format-v1 Geometry & v0.2.0 Runtime Policies

### 1A. Shared Format-v1 Default Geometry (`ResourceLimits::v0_1()`, shared by v0.1.0 and v0.2.0)

| Symbol | Default Value | Exact Bytes / Count |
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

### 1B. v0.2.0 Runtime Policies (Not Present in v0.1.0)

| Policy | Value / Constraint | Scope |
| :--- | :--- | :--- |
| `MAX_STORE_DIR_ENTRIES` | `64` entries/subdir | Hard enumeration cap per managed subdir (`packs/` and `staging/` each) |
| Active Pack vs Dir Cap | `max_active_packs * 2 <= 64` (`<= 32`) | Validated by `ResourceLimits::validate()` so every committed `(pack, idx)` pair fits inside `packs/` |
| Pre-Write Dir Capacity Guard | `packs_entries + 2 <= 64` | Enforced before staging a new pack so successful commits remain recoverable |
| Writer Concurrency | `axpack-lock-v2` kernel lock | Cooperative `File::try_lock()` with atomic `hard_link` initial publish & offset-15 suffix PID update |

Custom self-consistent `ResourceLimits` profiles are accepted whenever `ResourceLimits::validate()` passes Proofs 1–5 below plus `max_active_packs * 2 <= MAX_STORE_DIR_ENTRIES`.

---

## 2. Binary Format Geometry (Format v1)

All multi-byte integers are little-endian; reserved and flag fields MUST be zero:
- **Pack File (`.axpack`):** Header $H_p = 32\text{ B}$, Record overhead $F_r = 48\text{ B}$ (`RECORD_MAGIC = 0x5245_4331`, little-endian bytes `[0x31, 0x43, 0x45, 0x52]` / `"1CER"`), Footer $T_p = 48\text{ B}$ (`body_sha256` covers header + all records). Fixed overhead $H_p + T_p = 80\text{ B}$.
- **Index File (`.axidx`):** Header $H_i = 32\text{ B}$, Entry $E_i = 56\text{ B}$, Footer $T_i = 40\text{ B}$ (`body_sha256` covers header + all entries). Fixed overhead $H_i + T_i = 72\text{ B}$.
- **Manifest File (`manifest.axmf`):** Header $H_m = 40\text{ B}$, Pack Descriptor $E_m = 96\text{ B}$, Footer $T_m = 40\text{ B}$ (`body_sha256` covers header + all descriptors).

---

## 3. Static Geometry & Conservative Capacity-Sum `IoBudget` Proofs (Default Profile)

### Proof 1 — Single-Object Packability ($H_p + F_r + O_{\max} + T_p \le P_{\max}$) — **PASS**
$$32 + 48 + 1,048,576 + 48 = 1,048,704\text{ B} \ll 67,108,864\text{ B}$$
Maximum `1 MiB` objects per `64 MiB` pack: `63` objects (`66,063,392 B`; `64` requires `67,112,016 B > 64 MiB`).

### Proof 2 — Entry Count vs Pack Size ($H_p + N_{\max} \cdot F_r + T_p \le P_{\max}$) — **PASS**
$$80 + 16,384 \times 48 = 786,512\text{ B} \ll 67,108,864\text{ B}.$$

### Proof 3 — Entry Count vs Index Size ($H_i + N_{\max} \cdot E_i + T_i \le I_{\max}$) — **PASS**
$$32 + (16,384 \times 56) + 40 = 917,576\text{ B} \approx 0.875\text{ MiB} \le 2,097,152\text{ B} = 2\text{ MiB}\quad (56.25\%\text{ margin}).$$

### Proof 4 — Active Pack Cap vs Manifest Capacity ($H_m + A_{\max} \cdot E_m + T_m \le M_{\max}$) — **PASS**
$$40 + (4 \times 96) + 40 = 464\text{ B} \ll 65,536\text{ B} = 64\text{ KiB}.$$
Because `pack_count <= MAX_ACTIVE_PACKS (4)` is enforced pre-write (`AxpackError::StoreFull`) and on decode, a default-profile store never exceeds `4` active packs (`256 MiB` raw pack data).

### Proof 5 — Single-Pass Operational `IoBudget` Conservative Capacity-Sum Bounds — **PASS**

Both `Store::verify()` and `Store::recover()` execute under a cumulative `IoBudget` charging validated file payload bytes read on successful bounded reads:
1. `pack_data_bytes_read <= max_pack_data_scan_bytes` (`256 MiB` default), AND
2. `total_bytes_read = manifest_bytes + index_bytes + pack_data_bytes <= 265 MiB` (`277,872,640 B` default), AND
3. **Single-Pass Non-Double-Read Rule:** Every distinct pack and index (`pack_id`) is read **at most once** per `verify()` or `recover()` call; `verify_pack_stream_single_pass()` fuses header check, record/payload `SHA-256`, footer `body_sha256`, and full-file `pack_sha256` into one forward pass using a fixed `16 KiB` chunk buffer.
4. **Accounting Note:** `IoBudget` tracks validated file payload bytes charged on successful bounded reads; `staging/manifest.tmp` is bounded-read and charged as raw readable bytes without running `Manifest::decode`, and if an uncommitted `staging/manifest.tmp` fails bounded read (e.g. exceeds `max_manifest_bytes`), the failed read is ignored for manifest-byte charging while the file is still listed as uncommitted (matching `specification.md`). Note also that under default `MAX_ACTIVE_PACKS = 4`, a normal writer refuses a 5th pack pre-write, so `4` committed packs plus a `staging/manifest.tmp` represents a recovery-budget ceiling (e.g. an externally placed or stale staged manifest), not a normal 5th-pack mid-publish state. Directory metadata reads and in-memory working sets are bounded separately (§4).

| Default-Profile Scenario | Conservative Capacity-Sum Bound (`I_max`, `M_max` ceilings) | Valid-Encoding Geometric Ceiling (both manifests valid `464 B`, `917,576 B` idx) | Charged-Read Ceiling (valid committed set + arbitrary readable `64 KiB` staged bytes) | `IoBudget` Ceiling (`265 MiB`) | Conservative Headroom |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **S1 — Full Store `verify()` (`1` manifest + `4` idx + `4` packs)** | **`276,889,600 B`** (`264.0625 MiB`) | `272,106,224 B` | `272,106,224 B` | `277,872,640 B` | **`+983,040 B` (`960 KiB`)** |
| **S2 — Recovery Budget Ceiling (`<= 2` manifests + `4` idx + `4` packs)** | **`276,955,136 B`** (`264.125 MiB`) | `272,106,688 B` | `272,171,760 B` | `277,872,640 B` | **`+917,504 B` (`896 KiB`)** |

---

## 4. Fail-Closed Bounds on Content I/O, Working Memory & Directory Enumeration — **PASS**
- **5th Pack Write Attempt (New Objects):** Pre-flight check rejects with `AxpackError::StoreFull { active_packs: 4, max_active_packs: 4 }` before staging any file.
- **>4 Candidate Packs & Directory Enumeration Cap:** `enumerate_store_candidates()` iterates `packs/` and `staging/` incrementally: rejects `> MAX_STORE_DIR_ENTRIES` (`64`) entries per subdirectory immediately (`AxpackError::LimitExceeded`), deduplicates canonical filenames (`pack-<hex16>.axpack` / `tmp-<hex16>.pack`) by `pack_id`, counts each non-canonical `.axpack`/`.pack` filename as an extra candidate, and fails closed **immediately** upon observing the `(max_recovery_candidate_packs + 1)`-th candidate (`AxpackError::TooManyCandidatePacks`) without silent truncation or deleting unknown files. Before committing a new pack, `put_batch_with_timestamp()` additionally checks `packs_entries + 2 <= MAX_STORE_DIR_ENTRIES` so no successful write can push `packs/` past the recoverable `64`-entry limit.
- **Pre-Allocation Batch Input Cap:** Both `Store::put_batch()` and `encode_pack()` enforce `payloads.len() <= max_pack_entries` BEFORE allocating `all_ids` or `keyed` vectors, preventing unbounded auxiliary allocations on oversized or duplicate-heavy batches.
- **Per-Phase Working-Memory Accounting (Logical Element Counts vs Allocation Capacity):**
  - *Note on `Vec` growth:* Several helper vectors grow via `Vec::push`; Rust's standard `Vec` does not guarantee a fixed capacity growth factor (e.g., an initial non-zero allocation can exceed 1 element), so the bounds below state **logical element counts / logical payload byte lengths**, NOT strict allocator-capacity or RSS upper bounds.
  - *Content stream buffer (`verify()` / `recover()`):* fixed `16 KiB` stack buffer.
  - *Index decode & overlap check (`decode_index()`):* raw index buffer (`<= max_index_bytes` bytes, which in callers like `verify_single_pack_and_index()` stays live alongside decoded entries until the end of that pack's loop iteration), decoded `entries: Vec<IndexEntry>` (`<= max_pack_entries` logical elements), and simultaneous `spans: Vec<(u64, u64)>` (`<= max_pack_entries` logical elements) during non-overlap sorting.
  - *Pack stream verification (`verify_pack_stream_single_pass()`):* caller's decoded index slice (`<= max_pack_entries` logical elements), scanned `records: Vec<IndexEntry>` (`<= max_pack_entries` logical elements), and a simultaneous `sorted_records` clone (`<= max_pack_entries` logical elements) during index-bijection sorting.
  - *Committed store, verify deduplication & recovery maps:* live `Store::index_map` (`<= max_active_packs * max_pack_entries` entries); `verify()` additionally holds a cross-pack deduplication set (`BTreeSet<ObjectId>`, `<= max_active_packs * max_pack_entries` entries); `recover()` builds a second simultaneous `IndexMap` (`<= max_active_packs * max_pack_entries` entries) until atomic in-memory replacement.
  - *Write encoding (`put_batch()` / `encode_pack()`):* pre-capped batch vectors (`<= max_pack_entries` logical elements), encoded pack buffer (`<= max_pack_bytes` bytes), encoded index buffer (`<= max_index_bytes` bytes), and encoded manifest buffer (`<= max_manifest_bytes` bytes).
  - *Directory/recovery report list:* conservative upper bound of `2 * MAX_STORE_DIR_ENTRIES + 1 = 129` reported path items (an item-count upper bound without claiming all `129` occur simultaneously; individual filename byte lengths depend on filesystem directory entries).
- **Double-Read & Integer-Overflow Protection:** `IoBudget` rejects duplicate `pack_id`/`index_id` scans with `AxpackError::DoubleReadViolation`; all format/offset arithmetic uses checked integer ops (`checked_add`/`checked_mul`/`checked_sub`).
