//! Integration & adversarial test suite covering format invariants, corruption/truncation
//! rejection, IoBudget exhaustion, recovery guards, and strict candidate-pack enforcement.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use axpack::Store;
use axpack::digest::ObjectId;
use axpack::error::AxpackError;
use axpack::format::{
    INDEX_FOOTER_BYTES, INDEX_HEADER_BYTES, MANIFEST_FOOTER_BYTES, MANIFEST_HEADER_BYTES,
    PACK_FOOTER_BYTES, PACK_HEADER_BYTES, RECORD_OVERHEAD_BYTES, ResourceLimits,
};
use axpack::index::{decode_index, encode_index};
use axpack::manifest::{CommittedPackDescriptor, Manifest};
use axpack::pack::{encode_pack, verify_pack_stream_single_pass};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("axpack_int_{tag}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("mkdir");
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn empty_store_verify_and_recover_succeed_cleanly() {
    let lim = ResourceLimits::v0_1();
    let td = TempDir::new("empty");
    let mut store = Store::open(&td.0, lim).expect("open empty");
    assert_eq!(store.generation(), 0);
    assert_eq!(store.active_pack_count(), 0);
    assert_eq!(store.object_count(), 0);
    assert!(!store.contains(&ObjectId::of_bytes(b"x")).expect("contains"));
    assert_eq!(
        store.put_batch(&[]).expect("empty batch"),
        Vec::<ObjectId>::new()
    );

    let vr = store.verify().expect("verify empty");
    assert!(vr.complete);
    assert_eq!(vr.verified_packs, 0);
    assert_eq!(vr.scanned_total_bytes, 0);

    let rr = store.recover().expect("recover empty");
    assert_eq!(rr.selected_generation, 0);
    assert_eq!(rr.inspected_candidate_packs, 0);
    assert!(rr.uncommitted_artifacts_found.is_empty());
}

#[test]
fn pack_byte_limit_enforced_pre_write_under_tight_valid_limits() {
    // Custom consistent tight limits: max_object = 1024 B, max_pack = 4096 B, max_entries = 4
    let tight = ResourceLimits {
        max_object_bytes: 1024,
        max_pack_bytes: 4096,
        max_pack_entries: 4,
        max_index_bytes: 4096,
        max_manifest_bytes: 4096,
        max_active_packs: 2,
        max_recovery_candidate_packs: 2,
        max_pack_data_scan_bytes: 8192,
        max_recovery_scan_bytes: 24_576,
        max_verify_scan_bytes: 24_576,
    };
    tight
        .validate()
        .expect("tight limits mathematically consistent");

    let td = TempDir::new("tight");
    let mut store = Store::open(&td.0, tight).expect("open tight");

    // 4 distinct 1024-byte objects = 32 + 4*(48 + 1024) + 48 = 4368 > 4096 -> MUST fail closed pre-write!
    let a = [1u8; 1024];
    let b = [2u8; 1024];
    let c = [3u8; 1024];
    let d = [4u8; 1024];
    assert!(matches!(
        store.put_batch(&[&a, &b, &c, &d]),
        Err(AxpackError::LimitExceeded {
            field: "max_pack_bytes",
            actual: 4368,
            limit: 4096,
        })
    ));
    assert_eq!(store.active_pack_count(), 0);

    // 3 distinct 1024-byte objects = 32 + 3*(48 + 1024) + 48 = 3296 <= 4096 -> PASS!
    let ids = store.put_batch(&[&a, &b, &c]).expect("3 objs fit");
    assert_eq!(ids.len(), 3);
    assert_eq!(store.active_pack_count(), 1);
    assert_eq!(store.get(&ids[2]).expect("get c"), c);
    assert!(store.verify().expect("verify tight").complete);
}

#[test]
fn manifest_and_index_codecs_reject_all_malformed_variants() {
    let lim = ResourceLimits::v0_1();

    // Valid manifest round-trip
    let mf = Manifest {
        generation: 7,
        created_unix_s: 1_700_000_001,
        packs: vec![CommittedPackDescriptor {
            pack_id: 1,
            pack_bytes: PACK_HEADER_BYTES + PACK_FOOTER_BYTES,
            index_bytes: u32::try_from(INDEX_HEADER_BYTES + INDEX_FOOTER_BYTES).expect("u32"),
            entry_count: 0,
            pack_sha256: [0x11; 32],
            index_sha256: [0x22; 32],
        }],
    };
    let raw_mf = mf.encode(&lim).expect("encode mf");
    assert_eq!(Manifest::decode(&raw_mf, &lim).expect("decode mf"), mf);

    // Bad magic, bad version, non-zero flags, non-zero reserved, bad footer magic, bad sha, trailing byte, truncated
    for &(off, val) in &[
        (0usize, 0xFFu8),                                      // magic
        (8, 2),                                                // version
        (10, 1),                                               // header flags
        (32, 1),                                               // header reserved
        (MANIFEST_HEADER_BYTES as usize + 88, 1),              // descriptor flags
        (raw_mf.len() - MANIFEST_FOOTER_BYTES as usize, 0x00), // footer magic
        (raw_mf.len() - 1, raw_mf[raw_mf.len() - 1] ^ 1),      // body_sha256
    ] {
        let mut bad = raw_mf.clone();
        bad[off] = val;
        assert!(
            matches!(
                Manifest::decode(&bad, &lim),
                Err(AxpackError::CorruptFormat(_))
            ),
            "expected CorruptFormat for manifest mutation at offset {off}"
        );
    }

    // Unsorted / duplicate pack_ids in Manifest::encode
    let mut bad_dup = mf.clone();
    bad_dup.packs.push(mf.packs[0].clone());
    assert!(matches!(
        bad_dup.encode(&lim),
        Err(AxpackError::CorruptFormat(_))
    ));

    // Index codec strict rejections
    let enc = encode_pack(9, &[b"hello", b"world"], &lim).expect("encode pack");
    let (raw_idx, _) =
        encode_index(9, enc.bytes.len() as u64, &enc.entries, &lim).expect("encode idx");
    let (hdr, entries, _) = decode_index(&raw_idx, Some(9), &lim).expect("decode idx");
    assert_eq!(hdr.pack_id, 9);
    assert_eq!(entries, enc.entries);

    // Pack ID mismatch rejected
    assert!(matches!(
        decode_index(&raw_idx, Some(10), &lim),
        Err(AxpackError::CorruptFormat(_))
    ));
    // Non-zero entry reserved byte rejected
    let mut bad_idx = raw_idx.clone();
    bad_idx[(INDEX_HEADER_BYTES as usize) + 50] = 1;
    assert!(matches!(
        decode_index(&bad_idx, Some(9), &lim),
        Err(AxpackError::CorruptFormat(_))
    ));
    // Trailing byte on index rejected
    let mut trail_idx = raw_idx;
    trail_idx.push(0);
    assert!(matches!(
        decode_index(&trail_idx, Some(9), &lim),
        Err(AxpackError::CorruptFormat(_))
    ));
}

#[test]
fn pack_stream_verifier_rejects_corrupt_record_magic_reserved_and_trailing_bytes() {
    let lim = ResourceLimits::v0_1();
    let enc = encode_pack(3, &[b"one", b"two"], &lim).expect("encode");

    // Positive control
    let mut cur = Cursor::new(&enc.bytes);
    let summary = verify_pack_stream_single_pass(
        &mut cur,
        enc.bytes.len() as u64,
        Some(3),
        Some(enc.pack_sha256),
        Some(&enc.entries),
        &lim,
    )
    .expect("valid stream");
    assert_eq!(summary.entry_count, 2);

    // Wrong expected pack_id
    let mut cur2 = Cursor::new(&enc.bytes);
    assert!(matches!(
        verify_pack_stream_single_pass(
            &mut cur2,
            enc.bytes.len() as u64,
            Some(99),
            None,
            None,
            &lim
        ),
        Err(AxpackError::CorruptFormat(_))
    ));

    // Corrupt record magic
    let mut bad_rec = enc.bytes.clone();
    bad_rec[PACK_HEADER_BYTES as usize] ^= 0xFF;
    let mut cur3 = Cursor::new(&bad_rec);
    assert!(matches!(
        verify_pack_stream_single_pass(&mut cur3, bad_rec.len() as u64, Some(3), None, None, &lim),
        Err(AxpackError::CorruptFormat(_))
    ));

    // Corrupt record reserved byte
    let mut bad_res = enc.bytes.clone();
    bad_res[(PACK_HEADER_BYTES + RECORD_OVERHEAD_BYTES - 1) as usize] = 1;
    let mut cur4 = Cursor::new(&bad_res);
    assert!(matches!(
        verify_pack_stream_single_pass(&mut cur4, bad_res.len() as u64, Some(3), None, None, &lim),
        Err(AxpackError::CorruptFormat(_))
    ));

    // Trailing byte past declared file_len
    let mut extra = enc.bytes.clone();
    extra.push(0x99);
    let mut cur5 = Cursor::new(&extra);
    assert!(matches!(
        verify_pack_stream_single_pass(
            &mut cur5,
            enc.bytes.len() as u64,
            Some(3),
            None,
            None,
            &lim
        ),
        Err(AxpackError::CorruptFormat(_))
    ));
}

#[test]
fn recover_fails_closed_when_committed_manifest_is_corrupt_even_if_staged_manifest_exists() {
    let lim = ResourceLimits::v0_1();
    let td = TempDir::new("corrupt_mf");
    {
        let mut s = Store::open(&td.0, lim).expect("open");
        let _ = s.put(b"gen-1-object").expect("put");
    }
    // Copy valid manifest to staging/manifest.tmp, then corrupt committed manifest.axmf
    let mf_bytes = fs::read(td.0.join("manifest.axmf")).expect("read mf");
    fs::write(td.0.join("staging/manifest.tmp"), &mf_bytes).expect("write staged");
    fs::write(td.0.join("manifest.axmf"), b"CORRUPTED_COMMITTED_MANIFEST").expect("corrupt mf");

    let mut s = Store::open_for_recovery(&td.0, lim).expect("open for recovery");
    // Must NEVER silently promote unpublished staging/manifest.tmp over a corrupt committed manifest.axmf!
    assert!(matches!(s.recover(), Err(AxpackError::CorruptFormat(_))));
}

#[test]
fn object_id_hex_validation_rejects_malformed_strings() {
    assert!(matches!(
        ObjectId::from_hex("abc"),
        Err(AxpackError::CorruptFormat(_))
    ));
    let bad_char = "g".repeat(64);
    assert!(matches!(
        ObjectId::from_hex(&bad_char),
        Err(AxpackError::CorruptFormat(_))
    ));
    let valid = "0123456789abcdef".repeat(4);
    let oid = ObjectId::from_hex(&valid).expect("valid hex");
    assert_eq!(oid.to_hex(), valid);
}

#[test]
fn open_for_recovery_gates_operations_until_recover_succeeds() {
    let lim = ResourceLimits::v0_1();
    let td = TempDir::new("recovery_gate");
    let id = {
        let mut s = Store::open(&td.0, lim).expect("open");
        s.put(b"persisted-before-recovery").expect("put")
    };

    let mut rs = Store::open_for_recovery(&td.0, lim).expect("open_for_recovery");
    assert_eq!(rs.get(&id), Err(AxpackError::RecoveryRequired));
    assert_eq!(rs.contains(&id), Err(AxpackError::RecoveryRequired));
    assert_eq!(rs.put(b"blocked-write"), Err(AxpackError::RecoveryRequired));
    assert_eq!(rs.verify(), Err(AxpackError::RecoveryRequired));

    let rep = rs.recover().expect("recover");
    assert_eq!(rep.selected_generation, 1);
    assert_eq!(
        rs.get(&id).expect("get after recover"),
        b"persisted-before-recovery"
    );
    assert!(rs.contains(&id).expect("contains after recover"));
    assert!(rs.verify().expect("verify after recover").complete);
}

#[test]
fn get_rejects_trailing_bytes_and_put_rejects_unrelated_staging_orphan() {
    let lim = ResourceLimits::v0_1();
    let td = TempDir::new("get_trailing_and_staging");
    let mut s = Store::open(&td.0, lim).expect("open");
    let id = s.put(b"original-payload").expect("put");

    // Appending a trailing byte to an open store's committed pack MUST be caught by get()
    let pack_path = td.0.join("packs/pack-0000000000000001.axpack");
    let orig = fs::read(&pack_path).expect("read pack");
    let mut tampered = orig.clone();
    tampered.push(0xAA);
    fs::write(&pack_path, &tampered).expect("write tampered");
    assert!(matches!(s.get(&id), Err(AxpackError::CorruptFormat(_))));
    fs::write(&pack_path, &orig).expect("restore pack");
    assert_eq!(s.get(&id).expect("restored get"), b"original-payload");

    // Any unrelated orphan file in staging/ MUST block put() fail-closed
    let orphan = td.0.join("staging/tmp-00000000000000ff.pack");
    fs::write(&orphan, b"UNRELATED_ORPHAN").expect("write orphan");
    assert!(matches!(
        s.put(b"new-object-blocked"),
        Err(AxpackError::UnsafePath(_))
    ));
    assert_eq!(s.active_pack_count(), 1);
}

#[test]
fn malformed_and_misplaced_pack_filenames_cannot_bypass_candidate_pack_cap() {
    let lim = ResourceLimits::v0_1();
    let td = TempDir::new("malformed_names");
    {
        let mut s = Store::open(&td.0, lim).expect("open");
        let _ = s.put(b"gen-1").expect("put");
    }
    // 1 committed pack + 4 malformed/misplaced pack-like files = 5 distinct candidates (> 4)
    fs::write(td.0.join("packs/pack-+000000000000001.axpack"), b"a").expect("plus");
    fs::write(td.0.join("packs/pack-000000000000000A.axpack"), b"b").expect("upper");
    fs::write(td.0.join("staging/pack-0000000000000001.axpack"), b"c").expect("wrongdir1");
    fs::write(td.0.join("packs/tmp-0000000000000001.pack"), b"d").expect("wrongdir2");

    let mut rs = Store::open_for_recovery(&td.0, lim).expect("open_for_recovery");
    assert_eq!(
        rs.recover(),
        Err(AxpackError::TooManyCandidatePacks { found: 5, limit: 4 })
    );
}

#[test]
fn standalone_pack_stream_verifier_rejects_duplicate_object_id_and_u32_limits_checked() {
    let lim = ResourceLimits::v0_1();

    // Custom limits exceeding v1 u32 wire bounds rejected by validate()
    let mut bad_obj = lim;
    bad_obj.max_object_bytes = u64::from(u32::MAX) + 1;
    assert!(matches!(
        bad_obj.validate(),
        Err(AxpackError::InvalidLimits(_))
    ));
    let mut bad_idx = lim;
    bad_idx.max_index_bytes = u64::from(u32::MAX) + 1;
    assert!(matches!(
        bad_idx.validate(),
        Err(AxpackError::InvalidLimits(_))
    ));

    // Construct a syntactically valid pack containing 2 identical records (duplicate object_id)
    let payload = b"dup-payload";
    let oid = ObjectId::of_bytes(payload);
    let mut raw = Vec::new();
    raw.extend_from_slice(&axpack::format::PACK_MAGIC);
    raw.extend_from_slice(&1u16.to_le_bytes());
    raw.extend_from_slice(&0u16.to_le_bytes());
    raw.push(1u8);
    raw.extend_from_slice(&[0u8; 3]);
    raw.extend_from_slice(&1u64.to_le_bytes());
    raw.extend_from_slice(&[0u8; 8]);
    for _ in 0..2 {
        raw.extend_from_slice(&axpack::format::RECORD_MAGIC.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(oid.as_bytes());
        raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(payload);
    }
    let body_sha = axpack::digest::sha256(&raw);
    raw.extend_from_slice(&axpack::format::PACK_FOOTER_MAGIC);
    raw.extend_from_slice(&2u32.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&body_sha);

    let mut cur = Cursor::new(&raw);
    assert!(matches!(
        verify_pack_stream_single_pass(&mut cur, raw.len() as u64, Some(1), None, None, &lim),
        Err(AxpackError::CorruptFormat(_))
    ));
}
