//! Manifest catalog (`manifest.axmf`) binary codec and verification/recovery report types.

use crate::digest::sha256;
use crate::error::AxpackError;
use crate::format::{
    FORMAT_VERSION_V1, MANIFEST_FOOTER_BYTES, MANIFEST_FOOTER_MAGIC, MANIFEST_HEADER_BYTES,
    MANIFEST_MAGIC, MANIFEST_PACK_DESC_BYTES, ResourceLimits,
};

/// Descriptor of one immutable committed pack in `manifest.axmf` (`pack_count <= limits.max_active_packs`, default `4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedPackDescriptor {
    pub pack_id: u64,
    pub pack_bytes: u64,
    pub index_bytes: u32,
    pub entry_count: u32,
    pub pack_sha256: [u8; 32],
    pub index_sha256: [u8; 32],
}

/// Decoded `manifest.axmf` state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub generation: u64,
    pub created_unix_s: u64,
    pub packs: Vec<CommittedPackDescriptor>,
}

impl Manifest {
    /// Deterministically encode a `Manifest` into exact v1 little-endian binary layout.
    pub fn encode(&self, limits: &ResourceLimits) -> Result<Vec<u8>, AxpackError> {
        limits.validate()?;
        let pack_count = u32::try_from(self.packs.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("manifest pack_count"))?;
        if pack_count > limits.max_active_packs {
            return Err(AxpackError::LimitExceeded {
                field: "max_active_packs",
                actual: u64::from(pack_count),
                limit: u64::from(limits.max_active_packs),
            });
        }

        let mut prev_id: Option<u64> = None;
        for desc in &self.packs {
            if let Some(prev) = prev_id
                && desc.pack_id <= prev
            {
                return Err(AxpackError::CorruptFormat(
                    "manifest pack descriptors must be strictly ascending with unique pack_id",
                ));
            }
            prev_id = Some(desc.pack_id);
            if desc.pack_bytes > limits.max_pack_bytes {
                return Err(AxpackError::LimitExceeded {
                    field: "max_pack_bytes",
                    actual: desc.pack_bytes,
                    limit: limits.max_pack_bytes,
                });
            }
            if u64::from(desc.index_bytes) > limits.max_index_bytes {
                return Err(AxpackError::LimitExceeded {
                    field: "max_index_bytes",
                    actual: u64::from(desc.index_bytes),
                    limit: limits.max_index_bytes,
                });
            }
            if desc.entry_count > limits.max_pack_entries {
                return Err(AxpackError::LimitExceeded {
                    field: "max_pack_entries",
                    actual: u64::from(desc.entry_count),
                    limit: u64::from(limits.max_pack_entries),
                });
            }
        }

        let total_len_u64 = MANIFEST_HEADER_BYTES
            .checked_add(
                u64::from(pack_count)
                    .checked_mul(MANIFEST_PACK_DESC_BYTES)
                    .ok_or(AxpackError::ArithmeticOverflow("manifest descriptors size"))?,
            )
            .and_then(|v| v.checked_add(MANIFEST_FOOTER_BYTES))
            .ok_or(AxpackError::ArithmeticOverflow("manifest total size"))?;
        if total_len_u64 > limits.max_manifest_bytes {
            return Err(AxpackError::LimitExceeded {
                field: "max_manifest_bytes",
                actual: total_len_u64,
                limit: limits.max_manifest_bytes,
            });
        }
        let total_len = usize::try_from(total_len_u64)
            .map_err(|_| AxpackError::ArithmeticOverflow("manifest usize length"))?;

        let mut buf = Vec::with_capacity(total_len);
        // Header (40 B)
        buf.extend_from_slice(&MANIFEST_MAGIC);
        buf.extend_from_slice(&FORMAT_VERSION_V1.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // flags = 0
        buf.extend_from_slice(&pack_count.to_le_bytes());
        buf.extend_from_slice(&self.generation.to_le_bytes());
        buf.extend_from_slice(&self.created_unix_s.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes()); // reserved = 0

        // Descriptors (pack_count * 96 B)
        for desc in &self.packs {
            buf.extend_from_slice(&desc.pack_id.to_le_bytes());
            buf.extend_from_slice(&desc.pack_bytes.to_le_bytes());
            buf.extend_from_slice(&desc.index_bytes.to_le_bytes());
            buf.extend_from_slice(&desc.entry_count.to_le_bytes());
            buf.extend_from_slice(&desc.pack_sha256);
            buf.extend_from_slice(&desc.index_sha256);
            buf.extend_from_slice(&0u64.to_le_bytes()); // flags = 0
        }

        // Footer (40 B)
        let body_sha = sha256(&buf);
        buf.extend_from_slice(&MANIFEST_FOOTER_MAGIC);
        buf.extend_from_slice(&body_sha);
        Ok(buf)
    }

    /// Strictly decode and integrity-verify a `manifest.axmf` byte buffer; rejects trailing bytes,
    /// non-zero reserved/flags, unsorted/duplicate pack IDs, limit violations, and `body_sha256` mismatch.
    pub fn decode(raw: &[u8], limits: &ResourceLimits) -> Result<Self, AxpackError> {
        limits.validate()?;
        let raw_len = u64::try_from(raw.len())
            .map_err(|_| AxpackError::ArithmeticOverflow("manifest raw len"))?;
        if raw_len > limits.max_manifest_bytes {
            return Err(AxpackError::LimitExceeded {
                field: "max_manifest_bytes",
                actual: raw_len,
                limit: limits.max_manifest_bytes,
            });
        }
        let min_len = MANIFEST_HEADER_BYTES + MANIFEST_FOOTER_BYTES;
        if raw_len < min_len {
            return Err(AxpackError::CorruptFormat(
                "manifest shorter than header + footer",
            ));
        }

        if raw[0..8] != MANIFEST_MAGIC {
            return Err(AxpackError::CorruptFormat("invalid manifest magic"));
        }
        let version = u16::from_le_bytes([raw[8], raw[9]]);
        if version != FORMAT_VERSION_V1 {
            return Err(AxpackError::CorruptFormat(
                "unsupported manifest format version",
            ));
        }
        let flags = u16::from_le_bytes([raw[10], raw[11]]);
        if flags != 0 {
            return Err(AxpackError::CorruptFormat("non-zero manifest header flags"));
        }
        let pack_count = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        if pack_count > limits.max_active_packs {
            return Err(AxpackError::LimitExceeded {
                field: "max_active_packs",
                actual: u64::from(pack_count),
                limit: u64::from(limits.max_active_packs),
            });
        }
        let generation = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let created_unix_s = u64::from_le_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);
        if raw[32..40] != [0u8; 8] {
            return Err(AxpackError::CorruptFormat(
                "non-zero reserved bytes in manifest header",
            ));
        }

        let expected_len = MANIFEST_HEADER_BYTES
            .checked_add(
                u64::from(pack_count)
                    .checked_mul(MANIFEST_PACK_DESC_BYTES)
                    .ok_or(AxpackError::ArithmeticOverflow("manifest expected len"))?,
            )
            .and_then(|v| v.checked_add(MANIFEST_FOOTER_BYTES))
            .ok_or(AxpackError::ArithmeticOverflow(
                "manifest total expected len",
            ))?;
        if raw_len != expected_len {
            return Err(AxpackError::CorruptFormat(
                "manifest file length does not match header pack_count (truncated or trailing bytes)",
            ));
        }

        let footer_off = usize::try_from(expected_len - MANIFEST_FOOTER_BYTES)
            .map_err(|_| AxpackError::ArithmeticOverflow("manifest footer offset"))?;
        if raw[footer_off..footer_off + 8] != MANIFEST_FOOTER_MAGIC {
            return Err(AxpackError::CorruptFormat("invalid manifest footer magic"));
        }
        let expected_sha = sha256(&raw[..footer_off]);
        if raw[footer_off + 8..footer_off + 40] != expected_sha {
            return Err(AxpackError::CorruptFormat("manifest body_sha256 mismatch"));
        }

        let mut packs = Vec::with_capacity(pack_count as usize);
        let mut prev_id: Option<u64> = None;
        for i in 0..(pack_count as usize) {
            let base = (MANIFEST_HEADER_BYTES as usize) + i * (MANIFEST_PACK_DESC_BYTES as usize);
            let pack_id = u64::from_le_bytes([
                raw[base],
                raw[base + 1],
                raw[base + 2],
                raw[base + 3],
                raw[base + 4],
                raw[base + 5],
                raw[base + 6],
                raw[base + 7],
            ]);
            if let Some(prev) = prev_id
                && pack_id <= prev
            {
                return Err(AxpackError::CorruptFormat(
                    "manifest pack_ids must be strictly ascending and unique",
                ));
            }
            prev_id = Some(pack_id);

            let pack_bytes = u64::from_le_bytes([
                raw[base + 8],
                raw[base + 9],
                raw[base + 10],
                raw[base + 11],
                raw[base + 12],
                raw[base + 13],
                raw[base + 14],
                raw[base + 15],
            ]);
            let index_bytes = u32::from_le_bytes([
                raw[base + 16],
                raw[base + 17],
                raw[base + 18],
                raw[base + 19],
            ]);
            let entry_count = u32::from_le_bytes([
                raw[base + 20],
                raw[base + 21],
                raw[base + 22],
                raw[base + 23],
            ]);
            if pack_bytes > limits.max_pack_bytes {
                return Err(AxpackError::LimitExceeded {
                    field: "max_pack_bytes",
                    actual: pack_bytes,
                    limit: limits.max_pack_bytes,
                });
            }
            if u64::from(index_bytes) > limits.max_index_bytes {
                return Err(AxpackError::LimitExceeded {
                    field: "max_index_bytes",
                    actual: u64::from(index_bytes),
                    limit: limits.max_index_bytes,
                });
            }
            if entry_count > limits.max_pack_entries {
                return Err(AxpackError::LimitExceeded {
                    field: "max_pack_entries",
                    actual: u64::from(entry_count),
                    limit: u64::from(limits.max_pack_entries),
                });
            }

            let mut pack_sha256 = [0u8; 32];
            pack_sha256.copy_from_slice(&raw[base + 24..base + 56]);
            let mut index_sha256 = [0u8; 32];
            index_sha256.copy_from_slice(&raw[base + 56..base + 88]);
            if raw[base + 88..base + 96] != [0u8; 8] {
                return Err(AxpackError::CorruptFormat(
                    "non-zero flags in manifest pack descriptor",
                ));
            }
            packs.push(CommittedPackDescriptor {
                pack_id,
                pack_bytes,
                index_bytes,
                entry_count,
                pack_sha256,
                index_sha256,
            });
        }

        Ok(Self {
            generation,
            created_unix_s,
            packs,
        })
    }
}

/// Machine-readable report returned by `Store::verify()` under cumulative `IoBudget`
/// (bounded by `limits.max_verify_scan_bytes`; `265 MiB` default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub generation: u64,
    pub verified_packs: u32,
    pub verified_objects: u64,
    pub scanned_pack_bytes: u64,
    pub scanned_index_bytes: u64,
    pub scanned_manifest_bytes: u64,
    pub scanned_total_bytes: u64,
    pub complete: bool,
}

/// Machine-readable report returned by `Store::recover()` under cumulative `IoBudget`
/// (bounded by `limits.max_recovery_scan_bytes`; `265 MiB` default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub selected_generation: u64,
    pub inspected_candidate_packs: u32,
    pub scanned_pack_bytes: u64,
    pub scanned_index_bytes: u64,
    pub scanned_manifest_bytes: u64,
    pub scanned_total_bytes: u64,
    pub uncommitted_artifacts_found: Vec<String>,
}
