//! Bounded `.axpack` binary encoder, single-pass streaming verifier, and verified record reader.

use std::io::{Read, Seek, SeekFrom};

use crate::digest::{DigestAlgorithm, ObjectId, Sha256, sha256};
use crate::error::AxpackError;
use crate::format::{
    FORMAT_VERSION_V1, PACK_FOOTER_BYTES, PACK_FOOTER_MAGIC, PACK_HEADER_BYTES, PACK_MAGIC,
    RECORD_MAGIC, RECORD_OVERHEAD_BYTES, ResourceLimits,
};
use crate::index::IndexEntry;

/// Decoded 32-byte `.axpack` file header (pure SHA-256; zero CRC32C fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackHeader {
    pub version: u16,
    pub flags: u16,
    pub digest_algo: DigestAlgorithm,
    pub pack_id: u64,
}

impl PackHeader {
    /// Encode a 32-byte little-endian v1 pack header.
    #[must_use]
    pub fn encode(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&PACK_MAGIC);
        out[8..10].copy_from_slice(&self.version.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12] = self.digest_algo as u8;
        // [13..16] reserved = 0
        out[16..24].copy_from_slice(&self.pack_id.to_le_bytes());
        // [24..32] reserved2 = 0
        out
    }

    /// Strictly decode a 32-byte little-endian pack header; rejects bad magic, unknown version,
    /// unknown digest algorithm, or any non-zero flags/reserved bytes (`[13..16]` and `[24..32]`).
    pub fn decode(buf: &[u8]) -> Result<Self, AxpackError> {
        if buf.len() != PACK_HEADER_BYTES as usize {
            return Err(AxpackError::CorruptFormat("pack header length != 32 bytes"));
        }
        if buf[0..8] != PACK_MAGIC {
            return Err(AxpackError::CorruptFormat("invalid pack magic"));
        }
        let version = u16::from_le_bytes([buf[8], buf[9]]);
        if version != FORMAT_VERSION_V1 {
            return Err(AxpackError::CorruptFormat(
                "unsupported pack format version",
            ));
        }
        let flags = u16::from_le_bytes([buf[10], buf[11]]);
        if flags != 0 {
            return Err(AxpackError::CorruptFormat("non-zero pack header flags"));
        }
        let digest_algo = DigestAlgorithm::from_tag(buf[12]).ok_or(AxpackError::CorruptFormat(
            "unsupported digest algorithm tag",
        ))?;
        if buf[13..16] != [0, 0, 0] || buf[24..32] != [0, 0, 0, 0, 0, 0, 0, 0] {
            return Err(AxpackError::CorruptFormat(
                "non-zero reserved bytes in pack header",
            ));
        }
        let pack_id = u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]);
        Ok(Self {
            version,
            flags,
            digest_algo,
            pack_id,
        })
    }
}

/// Encoded deterministic `.axpack` artifact ready for staged writing.
#[derive(Debug, Clone)]
pub struct EncodedPack {
    pub bytes: Vec<u8>,
    pub entries: Vec<IndexEntry>,
    pub pack_sha256: [u8; 32],
}

/// Deterministically encode unique objects sorted by `ObjectId` into a v1 `.axpack` byte buffer.
///
/// Enforces `payloads.len() <= limits.max_pack_entries` BEFORE allocating intermediate vectors
/// so oversized raw batches (even with duplicates) fail closed with bounded memory.
/// Deduplicates identical payloads within the batch so identical logical sets yield bit-for-bit
/// identical `.axpack` and `.axidx` outputs.
pub fn encode_pack(
    pack_id: u64,
    payloads: &[&[u8]],
    limits: &ResourceLimits,
) -> Result<EncodedPack, AxpackError> {
    limits.validate()?;

    let raw_count = u64::try_from(payloads.len())
        .map_err(|_| AxpackError::ArithmeticOverflow("raw batch len u64"))?;
    if raw_count > u64::from(limits.max_pack_entries) {
        return Err(AxpackError::LimitExceeded {
            field: "max_pack_entries",
            actual: raw_count,
            limit: u64::from(limits.max_pack_entries),
        });
    }

    let mut keyed: Vec<(ObjectId, &[u8])> = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let len_u64 = u64::try_from(payload.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("payload len u64"))?;
        if len_u64 > limits.max_object_bytes {
            return Err(AxpackError::LimitExceeded {
                field: "max_object_bytes",
                actual: len_u64,
                limit: limits.max_object_bytes,
            });
        }
        keyed.push((ObjectId::of_bytes(payload), *payload));
    }

    // Sort canonically by ObjectId and deduplicate identical objects deterministically
    keyed.sort_unstable_by_key(|(id, _)| *id);
    keyed.dedup_by(|a, b| a.0 == b.0);

    let entry_count = u32::try_from(keyed.len())
        .map_err(|_| AxpackError::ArithmeticOverflow("pack entry_count"))?;
    if entry_count > limits.max_pack_entries {
        return Err(AxpackError::LimitExceeded {
            field: "max_pack_entries",
            actual: u64::from(entry_count),
            limit: u64::from(limits.max_pack_entries),
        });
    }

    // Pre-calculate exact pack byte size using checked arithmetic before allocating
    let mut total_bytes: u64 = PACK_HEADER_BYTES;
    for (_, payload) in &keyed {
        let plen = u64::try_from(payload.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("payload len"))?;
        total_bytes = total_bytes
            .checked_add(RECORD_OVERHEAD_BYTES)
            .and_then(|v| v.checked_add(plen))
            .ok_or(AxpackError::ArithmeticOverflow("pack body length"))?;
    }
    total_bytes = total_bytes
        .checked_add(PACK_FOOTER_BYTES)
        .ok_or(AxpackError::ArithmeticOverflow("pack total length"))?;
    if total_bytes > limits.max_pack_bytes {
        return Err(AxpackError::LimitExceeded {
            field: "max_pack_bytes",
            actual: total_bytes,
            limit: limits.max_pack_bytes,
        });
    }

    let total_usize = usize::try_from(total_bytes)
        .map_err(|_| AxpackError::ArithmeticOverflow("pack usize length"))?;
    let mut bytes = Vec::with_capacity(total_usize);
    let mut entries = Vec::with_capacity(keyed.len());

    let header = PackHeader {
        version: FORMAT_VERSION_V1,
        flags: 0,
        digest_algo: DigestAlgorithm::Sha256,
        pack_id,
    };
    bytes.extend_from_slice(&header.encode());

    for (id, payload) in &keyed {
        let offset = u64::try_from(bytes.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("record offset"))?;
        let plen_u32 = u32::try_from(payload.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("record payload_len"))?;
        bytes.extend_from_slice(&RECORD_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes()); // flags = 0
        bytes.extend_from_slice(id.as_bytes());
        bytes.extend_from_slice(&plen_u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes()); // reserved = 0
        bytes.extend_from_slice(payload);

        entries.push(IndexEntry {
            object_id: *id,
            record_offset: offset,
            payload_len: plen_u32,
        });
    }

    let body_sha = sha256(&bytes);
    bytes.extend_from_slice(&PACK_FOOTER_MAGIC);
    bytes.extend_from_slice(&entry_count.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes()); // reserved = 0
    bytes.extend_from_slice(&body_sha);

    let pack_sha256 = sha256(&bytes);
    Ok(EncodedPack {
        bytes,
        entries,
        pack_sha256,
    })
}

/// Summary produced by single-pass streaming pack verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPackSummary {
    pub pack_id: u64,
    pub entry_count: u32,
    pub file_len: u64,
    pub pack_sha256: [u8; 32],
    pub records: Vec<IndexEntry>,
}

/// Verify an entire `.axpack` stream in ONE strictly forward pass (zero seeks, zero double-reads).
///
/// Validates:
/// - Exact `file_len` against `limits.max_pack_bytes` and `>= PACK_HEADER_BYTES + PACK_FOOTER_BYTES`;
/// - 32-byte pack header magic, version, zero flags/reserved, digest algo, and optional `expected_pack_id`;
/// - Every record frame header (`RECORD_MAGIC = 0x5245_4331`, mnemonic `"REC1"`, little-endian wire
///   bytes `[0x31, 0x43, 0x45, 0x52]` / ASCII `"1CER"`, zero flags/reserved, `payload_len <= max_object_bytes`),
///   recomputing `SHA-256(payload)` and checking equality with stored `object_id`;
/// - 48-byte footer magic (`AXPKEND1`), `entry_count`, zero reserved, `body_sha256`;
/// - Exact EOF (zero trailing bytes);
/// - Optional exact match against `expected_pack_sha256` and exact bijection with index entries.
pub fn verify_pack_stream_single_pass<R: Read>(
    reader: &mut R,
    file_len: u64,
    expected_pack_id: Option<u64>,
    expected_pack_sha256: Option<[u8; 32]>,
    expected_index_entries: Option<&[IndexEntry]>,
    limits: &ResourceLimits,
) -> Result<VerifiedPackSummary, AxpackError> {
    limits.validate()?;
    if file_len > limits.max_pack_bytes {
        return Err(AxpackError::LimitExceeded {
            field: "max_pack_bytes",
            actual: file_len,
            limit: limits.max_pack_bytes,
        });
    }
    let body_end = file_len
        .checked_sub(PACK_FOOTER_BYTES)
        .ok_or(AxpackError::CorruptFormat("pack shorter than footer"))?;
    if body_end < PACK_HEADER_BYTES {
        return Err(AxpackError::CorruptFormat(
            "pack shorter than header + footer",
        ));
    }

    let mut body_hasher = Sha256::new();
    let mut full_hasher = Sha256::new();

    // 1. Read and validate 32-byte header
    let mut hdr_buf = [0u8; 32];
    read_exact_checked(reader, &mut hdr_buf, "truncated pack header")?;
    let header = PackHeader::decode(&hdr_buf)?;
    if let Some(exp_id) = expected_pack_id
        && header.pack_id != exp_id
    {
        return Err(AxpackError::CorruptFormat("pack header pack_id mismatch"));
    }
    body_hasher.update(&hdr_buf);
    full_hasher.update(&hdr_buf);

    // 2. Stream through record frames strictly up to body_end
    let mut pos: u64 = PACK_HEADER_BYTES;
    let mut records: Vec<IndexEntry> = Vec::new();
    let mut chunk_buf = [0u8; 16_384];

    while pos < body_end {
        let next_count = u32::try_from(records.len())
            .ok()
            .and_then(|v| v.checked_add(1))
            .ok_or(AxpackError::ArithmeticOverflow("record count"))?;
        if next_count > limits.max_pack_entries {
            return Err(AxpackError::LimitExceeded {
                field: "max_pack_entries",
                actual: u64::from(next_count),
                limit: u64::from(limits.max_pack_entries),
            });
        }
        let remaining_body = body_end - pos;
        if remaining_body < RECORD_OVERHEAD_BYTES {
            return Err(AxpackError::CorruptFormat(
                "truncated record header before pack footer",
            ));
        }

        let mut rec_hdr = [0u8; 48];
        read_exact_checked(reader, &mut rec_hdr, "truncated record header")?;
        body_hasher.update(&rec_hdr);
        full_hasher.update(&rec_hdr);

        let rec_magic = u32::from_le_bytes([rec_hdr[0], rec_hdr[1], rec_hdr[2], rec_hdr[3]]);
        if rec_magic != RECORD_MAGIC {
            return Err(AxpackError::CorruptFormat("invalid record magic"));
        }
        if rec_hdr[4..8] != [0u8; 4] || rec_hdr[44..48] != [0u8; 4] {
            return Err(AxpackError::CorruptFormat(
                "non-zero flags or reserved bytes in record header",
            ));
        }
        let mut stored_id = [0u8; 32];
        stored_id.copy_from_slice(&rec_hdr[8..40]);
        let payload_len = u32::from_le_bytes([rec_hdr[40], rec_hdr[41], rec_hdr[42], rec_hdr[43]]);
        if u64::from(payload_len) > limits.max_object_bytes {
            return Err(AxpackError::LimitExceeded {
                field: "max_object_bytes",
                actual: u64::from(payload_len),
                limit: limits.max_object_bytes,
            });
        }

        let rec_end = pos
            .checked_add(RECORD_OVERHEAD_BYTES)
            .and_then(|v| v.checked_add(u64::from(payload_len)))
            .ok_or(AxpackError::ArithmeticOverflow("record_end"))?;
        if rec_end > body_end {
            return Err(AxpackError::CorruptFormat(
                "record payload extends past pack body into footer",
            ));
        }

        // Stream payload in fixed 16 KiB chunks (bounded memory, single pass)
        let mut payload_hasher = Sha256::new();
        let mut left = usize::try_from(payload_len)
            .map_err(|_| AxpackError::ArithmeticOverflow("payload_len usize"))?;
        while left > 0 {
            let take = left.min(chunk_buf.len());
            read_exact_checked(reader, &mut chunk_buf[..take], "truncated record payload")?;
            payload_hasher.update(&chunk_buf[..take]);
            body_hasher.update(&chunk_buf[..take]);
            full_hasher.update(&chunk_buf[..take]);
            left -= take;
        }
        let computed_id = payload_hasher.finalize();
        if computed_id != stored_id {
            return Err(AxpackError::CorruptFormat(
                "record payload SHA-256 mismatch with stored object_id",
            ));
        }

        records.push(IndexEntry {
            object_id: ObjectId::from_bytes(stored_id),
            record_offset: pos,
            payload_len,
        });
        pos = rec_end;
    }

    // 3. Read and verify 48-byte footer
    let mut footer_buf = [0u8; 48];
    read_exact_checked(reader, &mut footer_buf, "truncated pack footer")?;
    full_hasher.update(&footer_buf);

    if footer_buf[0..8] != PACK_FOOTER_MAGIC {
        return Err(AxpackError::CorruptFormat("invalid pack footer magic"));
    }
    let footer_entry_count =
        u32::from_le_bytes([footer_buf[8], footer_buf[9], footer_buf[10], footer_buf[11]]);
    if footer_buf[12..16] != [0u8; 4] {
        return Err(AxpackError::CorruptFormat(
            "non-zero reserved bytes in pack footer",
        ));
    }
    let actual_count = u32::try_from(records.len())
        .map_err(|_| AxpackError::ArithmeticOverflow("actual record count"))?;
    if footer_entry_count != actual_count {
        return Err(AxpackError::CorruptFormat(
            "pack footer entry_count mismatch with actual record count",
        ));
    }
    let computed_body_sha = body_hasher.finalize();
    if footer_buf[16..48] != computed_body_sha {
        return Err(AxpackError::CorruptFormat("pack body_sha256 mismatch"));
    }

    // 4. Reject any trailing bytes past expected file_len / footer (retrying EINTR)
    let mut extra = [0u8; 1];
    loop {
        match reader.read(&mut extra) {
            Ok(0) => break,
            Ok(_) => {
                return Err(AxpackError::CorruptFormat(
                    "unexpected trailing bytes after pack footer",
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(AxpackError::Io(e.to_string())),
        }
    }

    let full_sha = full_hasher.finalize();
    if let Some(exp_sha) = expected_pack_sha256
        && full_sha != exp_sha
    {
        return Err(AxpackError::CorruptFormat(
            "pack full-file SHA-256 mismatch with manifest descriptor",
        ));
    }

    // 5. Reject duplicate object_ids inside the pack unconditionally, and verify index bijection if provided
    let mut sorted_records = records.clone();
    sorted_records.sort_unstable_by_key(|e| e.object_id);
    for pair in sorted_records.windows(2) {
        if pair[0].object_id == pair[1].object_id {
            return Err(AxpackError::CorruptFormat(
                "duplicate object_id inside pack file",
            ));
        }
    }
    if let Some(idx_entries) = expected_index_entries
        && sorted_records != idx_entries
    {
        return Err(AxpackError::CorruptFormat(
            "pack record set does not exactly match index entries",
        ));
    }

    Ok(VerifiedPackSummary {
        pack_id: header.pack_id,
        entry_count: actual_count,
        file_len,
        pack_sha256: full_sha,
        records,
    })
}

/// Seek to `entry.record_offset`, read one record, and strictly verify frame header + payload SHA-256.
pub fn read_verified_record<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    entry: &IndexEntry,
    limits: &ResourceLimits,
) -> Result<Vec<u8>, AxpackError> {
    limits.validate()?;
    if file_len > limits.max_pack_bytes {
        return Err(AxpackError::LimitExceeded {
            field: "max_pack_bytes",
            actual: file_len,
            limit: limits.max_pack_bytes,
        });
    }
    if u64::from(entry.payload_len) > limits.max_object_bytes {
        return Err(AxpackError::LimitExceeded {
            field: "max_object_bytes",
            actual: u64::from(entry.payload_len),
            limit: limits.max_object_bytes,
        });
    }
    let body_end = file_len
        .checked_sub(PACK_FOOTER_BYTES)
        .ok_or(AxpackError::CorruptFormat("pack shorter than footer"))?;
    let rec_end = entry
        .record_offset
        .checked_add(RECORD_OVERHEAD_BYTES)
        .and_then(|v| v.checked_add(u64::from(entry.payload_len)))
        .ok_or(AxpackError::ArithmeticOverflow("read record_end"))?;
    if entry.record_offset < PACK_HEADER_BYTES || rec_end > body_end {
        return Err(AxpackError::CorruptFormat(
            "record offset/length out of pack body bounds",
        ));
    }

    reader
        .seek(SeekFrom::Start(entry.record_offset))
        .map_err(|e| AxpackError::Io(e.to_string()))?;
    let mut rec_hdr = [0u8; 48];
    read_exact_checked(reader, &mut rec_hdr, "truncated record header on get")?;

    let rec_magic = u32::from_le_bytes([rec_hdr[0], rec_hdr[1], rec_hdr[2], rec_hdr[3]]);
    if rec_magic != RECORD_MAGIC {
        return Err(AxpackError::CorruptFormat("invalid record magic on get"));
    }
    if rec_hdr[4..8] != [0u8; 4] || rec_hdr[44..48] != [0u8; 4] {
        return Err(AxpackError::CorruptFormat(
            "non-zero flags/reserved in record header on get",
        ));
    }
    if rec_hdr[8..40] != *entry.object_id.as_bytes() {
        return Err(AxpackError::CorruptFormat(
            "stored record object_id mismatch with index",
        ));
    }
    let stored_len = u32::from_le_bytes([rec_hdr[40], rec_hdr[41], rec_hdr[42], rec_hdr[43]]);
    if stored_len != entry.payload_len {
        return Err(AxpackError::CorruptFormat(
            "stored record payload_len mismatch with index",
        ));
    }

    let len_usize = usize::try_from(stored_len)
        .map_err(|_| AxpackError::ArithmeticOverflow("payload usize"))?;
    let mut payload = vec![0u8; len_usize];
    read_exact_checked(reader, &mut payload, "truncated record payload on get")?;

    let computed = sha256(&payload);
    if computed != *entry.object_id.as_bytes() {
        return Err(AxpackError::CorruptFormat(
            "payload SHA-256 verification failed on get",
        ));
    }
    Ok(payload)
}

fn read_exact_checked<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    eof_msg: &'static str,
) -> Result<(), AxpackError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => return Err(AxpackError::CorruptFormat(eof_msg)),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(AxpackError::Io(e.to_string())),
        }
    }
    Ok(())
}
