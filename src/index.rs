//! Bounded `.axidx` pure-SHA-256 index codec and sorted-uniqueness / non-overlapping validator.

use crate::digest::{ObjectId, sha256};
use crate::error::AxpackError;
use crate::format::{
    FORMAT_VERSION_V1, INDEX_ENTRY_BYTES, INDEX_FOOTER_BYTES, INDEX_FOOTER_MAGIC,
    INDEX_HEADER_BYTES, INDEX_MAGIC, PACK_FOOTER_BYTES, PACK_HEADER_BYTES, RECORD_OVERHEAD_BYTES,
    ResourceLimits,
};

/// Decoded 32-byte `.axidx` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexHeader {
    pub version: u16,
    pub flags: u16,
    pub entry_count: u32,
    pub pack_id: u64,
    pub pack_file_len: u64,
}

/// Single 56-byte on-disk index record locating an immutable object inside a pack (pure SHA-256; zero CRC32C).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexEntry {
    pub object_id: ObjectId,
    pub record_offset: u64,
    pub payload_len: u32,
}

/// Validate strict ascending uniqueness of `object_id`, checked bounds against `pack_file_len`,
/// and pairwise non-overlapping byte intervals `[record_offset, record_end)`.
pub fn validate_index_entries(
    entries: &[IndexEntry],
    pack_file_len: u64,
    limits: &ResourceLimits,
) -> Result<(), AxpackError> {
    let max_entries = usize::try_from(limits.max_pack_entries)
        .map_err(|_| AxpackError::ArithmeticOverflow("max_pack_entries usize conversion"))?;
    if entries.len() > max_entries {
        return Err(AxpackError::LimitExceeded {
            field: "max_pack_entries",
            actual: u64::try_from(entries.len())
                .map_err(|_| AxpackError::ArithmeticOverflow("entries.len u64 conversion"))?,
            limit: u64::from(limits.max_pack_entries),
        });
    }
    if pack_file_len > limits.max_pack_bytes {
        return Err(AxpackError::LimitExceeded {
            field: "max_pack_bytes",
            actual: pack_file_len,
            limit: limits.max_pack_bytes,
        });
    }
    let body_end = pack_file_len
        .checked_sub(PACK_FOOTER_BYTES)
        .ok_or(AxpackError::CorruptFormat("pack shorter than footer"))?;
    if body_end < PACK_HEADER_BYTES {
        return Err(AxpackError::CorruptFormat(
            "pack shorter than header + footer",
        ));
    }

    let mut prev_id: Option<ObjectId> = None;
    let mut spans: Vec<(u64, u64)> = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(prev) = prev_id
            && entry.object_id <= prev
        {
            return Err(AxpackError::CorruptFormat(
                "index entries must be strictly ascending with unique object_id",
            ));
        }
        prev_id = Some(entry.object_id);

        if u64::from(entry.payload_len) > limits.max_object_bytes {
            return Err(AxpackError::LimitExceeded {
                field: "max_object_bytes",
                actual: u64::from(entry.payload_len),
                limit: limits.max_object_bytes,
            });
        }
        if entry.record_offset < PACK_HEADER_BYTES {
            return Err(AxpackError::CorruptFormat(
                "record_offset points inside pack header",
            ));
        }
        let record_end = entry
            .record_offset
            .checked_add(RECORD_OVERHEAD_BYTES)
            .and_then(|v| v.checked_add(u64::from(entry.payload_len)))
            .ok_or(AxpackError::ArithmeticOverflow("record_end"))?;
        if record_end > body_end {
            return Err(AxpackError::CorruptFormat(
                "record extends past pack body into footer/EOF",
            ));
        }
        spans.push((entry.record_offset, record_end));
    }

    spans.sort_unstable_by_key(|&(start, _)| start);
    for pair in spans.windows(2) {
        if pair[1].0 < pair[0].1 {
            return Err(AxpackError::CorruptFormat(
                "index entries reference overlapping byte ranges in pack",
            ));
        }
    }
    Ok(())
}

/// Deterministically encode a validated `.axidx` file and return `(raw_bytes, full_file_sha256)`.
pub fn encode_index(
    pack_id: u64,
    pack_file_len: u64,
    entries: &[IndexEntry],
    limits: &ResourceLimits,
) -> Result<(Vec<u8>, [u8; 32]), AxpackError> {
    limits.validate()?;
    validate_index_entries(entries, pack_file_len, limits)?;
    let entry_count = u32::try_from(entries.len())
        .map_err(|_| AxpackError::ArithmeticOverflow("index entry_count"))?;

    let total_len_u64 = INDEX_HEADER_BYTES
        .checked_add(
            u64::from(entry_count)
                .checked_mul(INDEX_ENTRY_BYTES)
                .ok_or(AxpackError::ArithmeticOverflow("index entries bytes"))?,
        )
        .and_then(|v| v.checked_add(INDEX_FOOTER_BYTES))
        .ok_or(AxpackError::ArithmeticOverflow("index total bytes"))?;
    if total_len_u64 > limits.max_index_bytes {
        return Err(AxpackError::LimitExceeded {
            field: "max_index_bytes",
            actual: total_len_u64,
            limit: limits.max_index_bytes,
        });
    }
    let total_len = usize::try_from(total_len_u64)
        .map_err(|_| AxpackError::ArithmeticOverflow("index usize len"))?;

    let mut buf = Vec::with_capacity(total_len);
    // Header (32 B)
    buf.extend_from_slice(&INDEX_MAGIC);
    buf.extend_from_slice(&FORMAT_VERSION_V1.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // flags = 0
    buf.extend_from_slice(&entry_count.to_le_bytes());
    buf.extend_from_slice(&pack_id.to_le_bytes());
    buf.extend_from_slice(&pack_file_len.to_le_bytes());

    // Entries (entry_count * 56 B)
    for e in entries {
        buf.extend_from_slice(e.object_id.as_bytes());
        buf.extend_from_slice(&e.record_offset.to_le_bytes());
        buf.extend_from_slice(&e.payload_len.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // flags = 0
        buf.extend_from_slice(&0u64.to_le_bytes()); // reserved = 0
    }

    // Footer (40 B)
    let body_sha = sha256(&buf);
    buf.extend_from_slice(&INDEX_FOOTER_MAGIC);
    buf.extend_from_slice(&body_sha);

    let full_sha = sha256(&buf);
    Ok((buf, full_sha))
}

/// Strictly decode, hash-verify, and validate a `.axidx` file buffer.
/// Returns `(header, entries, full_file_sha256)`.
pub fn decode_index(
    raw: &[u8],
    expected_pack_id: Option<u64>,
    limits: &ResourceLimits,
) -> Result<(IndexHeader, Vec<IndexEntry>, [u8; 32]), AxpackError> {
    limits.validate()?;
    let raw_len =
        u64::try_from(raw.len()).map_err(|_| AxpackError::ArithmeticOverflow("index raw len"))?;
    if raw_len > limits.max_index_bytes {
        return Err(AxpackError::LimitExceeded {
            field: "max_index_bytes",
            actual: raw_len,
            limit: limits.max_index_bytes,
        });
    }
    if raw_len < INDEX_HEADER_BYTES + INDEX_FOOTER_BYTES {
        return Err(AxpackError::CorruptFormat(
            "index shorter than header + footer",
        ));
    }

    if raw[0..8] != INDEX_MAGIC {
        return Err(AxpackError::CorruptFormat("invalid index magic"));
    }
    let version = u16::from_le_bytes([raw[8], raw[9]]);
    if version != FORMAT_VERSION_V1 {
        return Err(AxpackError::CorruptFormat(
            "unsupported index format version",
        ));
    }
    let flags = u16::from_le_bytes([raw[10], raw[11]]);
    if flags != 0 {
        return Err(AxpackError::CorruptFormat("non-zero index header flags"));
    }
    let entry_count = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    if entry_count > limits.max_pack_entries {
        return Err(AxpackError::LimitExceeded {
            field: "max_pack_entries",
            actual: u64::from(entry_count),
            limit: u64::from(limits.max_pack_entries),
        });
    }
    let pack_id = u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ]);
    if let Some(exp_id) = expected_pack_id
        && pack_id != exp_id
    {
        return Err(AxpackError::CorruptFormat("index header pack_id mismatch"));
    }
    let pack_file_len = u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ]);

    let expected_len = INDEX_HEADER_BYTES
        .checked_add(
            u64::from(entry_count)
                .checked_mul(INDEX_ENTRY_BYTES)
                .ok_or(AxpackError::ArithmeticOverflow("index expected len"))?,
        )
        .and_then(|v| v.checked_add(INDEX_FOOTER_BYTES))
        .ok_or(AxpackError::ArithmeticOverflow("index total expected len"))?;
    if raw_len != expected_len {
        return Err(AxpackError::CorruptFormat(
            "index file length does not match entry_count (truncated or trailing bytes)",
        ));
    }

    let footer_off = usize::try_from(expected_len - INDEX_FOOTER_BYTES)
        .map_err(|_| AxpackError::ArithmeticOverflow("index footer offset"))?;
    if raw[footer_off..footer_off + 8] != INDEX_FOOTER_MAGIC {
        return Err(AxpackError::CorruptFormat("invalid index footer magic"));
    }
    let computed_body_sha = sha256(&raw[..footer_off]);
    if raw[footer_off + 8..footer_off + 40] != computed_body_sha {
        return Err(AxpackError::CorruptFormat("index body_sha256 mismatch"));
    }

    let mut entries = Vec::with_capacity(entry_count as usize);
    for i in 0..(entry_count as usize) {
        let base = (INDEX_HEADER_BYTES as usize) + i * (INDEX_ENTRY_BYTES as usize);
        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(&raw[base..base + 32]);
        let record_offset = u64::from_le_bytes([
            raw[base + 32],
            raw[base + 33],
            raw[base + 34],
            raw[base + 35],
            raw[base + 36],
            raw[base + 37],
            raw[base + 38],
            raw[base + 39],
        ]);
        let payload_len = u32::from_le_bytes([
            raw[base + 40],
            raw[base + 41],
            raw[base + 42],
            raw[base + 43],
        ]);
        if raw[base + 44..base + 48] != [0u8; 4] || raw[base + 48..base + 56] != [0u8; 8] {
            return Err(AxpackError::CorruptFormat(
                "non-zero flags or reserved bytes in index entry",
            ));
        }
        entries.push(IndexEntry {
            object_id: ObjectId::from_bytes(id_bytes),
            record_offset,
            payload_len,
        });
    }

    validate_index_entries(&entries, pack_file_len, limits)?;

    let full_sha = sha256(raw);
    Ok((
        IndexHeader {
            version,
            flags,
            entry_count,
            pack_id,
            pack_file_len,
        },
        entries,
        full_sha,
    ))
}
