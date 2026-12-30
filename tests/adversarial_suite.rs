//! Integration & adversarial test suite covering format invariants, corruption/truncation
//! rejection, IoBudget exhaustion, recovery guards, and strict candidate-pack enforcement.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Cursor, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use axpack::Store;
use axpack::digest::ObjectId;
use axpack::error::AxpackError;
use axpack::format::{
    INDEX_FOOTER_BYTES, INDEX_HEADER_BYTES, MANIFEST_FOOTER_BYTES, MANIFEST_HEADER_BYTES,
    MAX_STORE_DIR_ENTRIES, PACK_FOOTER_BYTES, PACK_HEADER_BYTES, RECORD_OVERHEAD_BYTES,
    ResourceLimits,
};
use axpack::index::{decode_index, encode_index};
use axpack::manifest::{CommittedPackDescriptor, Manifest};
use axpack::pack::{encode_pack, verify_pack_stream_single_pass};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for _ in 0..1024 {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = base.join(format!("axpack_int_{tag}_{pid}_{nanos}_{id}"));
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(&p) {
                Ok(()) => {
                    #[cfg(unix)]
                    fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
                    return Self(p);
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("mkdir: {e}"),
            }
        }
        panic!("exhausted unique temp dir names");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_0600(path: &Path, data: &[u8]) {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(path).expect("open 0600");
    #[cfg(unix)]
    f.set_permissions(fs::Permissions::from_mode(0o600))
        .expect("fchmod 0600");
    f.write_all(data).expect("write 0600");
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
    write_0600(&td.0.join("staging/manifest.tmp"), &mf_bytes);
    write_0600(&td.0.join("manifest.axmf"), b"CORRUPTED_COMMITTED_MANIFEST");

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
    write_0600(&orphan, b"UNRELATED_ORPHAN");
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
    write_0600(&td.0.join("packs/pack-+000000000000001.axpack"), b"a");
    write_0600(&td.0.join("packs/pack-000000000000000A.axpack"), b"b");
    write_0600(&td.0.join("staging/pack-0000000000000001.axpack"), b"c");
    write_0600(&td.0.join("packs/tmp-0000000000000001.pack"), b"d");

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

#[test]
fn stale_unheld_lockfile_auto_recovers_while_live_writer_blocks_concurrent_open() {
    let lim = ResourceLimits::v0_1();
    let td = TempDir::new("try_lock_auto_recover");
    let id = {
        let mut s = Store::open(&td.0, lim).expect("open writer 1");
        assert!(matches!(
            Store::open(&td.0, lim),
            Err(AxpackError::LockContention)
        ));
        s.put(b"survives-stale-lockfile").expect("put")
    };
    // v0.2.0 keeps store.lock on disk without unlinking on Drop (no flock unlink race).
    // Even if a stale dead-PID v2 lockfile remains after SIGKILL, open_for_recovery() MUST succeed automatically!
    assert!(td.0.join("store.lock").is_file());
    write_0600(&td.0.join("store.lock"), b"axpack-lock-v2\npid=999999\n");

    let mut rs = Store::open_for_recovery(&td.0, lim).expect("auto-acquire unlocked stale lock");
    assert!(matches!(
        Store::open(&td.0, lim),
        Err(AxpackError::LockContention)
    ));
    let rep = rs.recover().expect("recover");
    assert_eq!(rep.selected_generation, 1);
    assert_eq!(rs.get(&id).expect("get"), b"survives-stale-lockfile");
}

#[test]
fn v0_1_to_v0_2_lock_protocol_migration_rejects_legacy_lock_and_blocks_downgrade() {
    let lim = ResourceLimits::v0_1();
    let td = TempDir::new("lock_v1_v2_migration");
    let id = {
        let mut s = Store::open(&td.0, lim).expect("init store");
        s.put(b"v1-format-payload").expect("put")
    };

    // 1. Simulate active or crashed v0.1.0 writer: legacy presence-only store.lock ("pid=12345\n", no v2 header)
    let legacy_bytes = b"pid=12345\n";
    write_0600(&td.0.join("store.lock"), legacy_bytes);
    assert!(matches!(
        Store::open(&td.0, lim),
        Err(AxpackError::UnsafePath(_))
    ));
    assert!(matches!(
        Store::open_for_recovery(&td.0, lim),
        Err(AxpackError::UnsafePath(_))
    ));
    // Legacy lockfile MUST remain unmodified when rejected fail-closed!
    assert_eq!(
        fs::read(td.0.join("store.lock")).expect("read legacy"),
        legacy_bytes
    );

    // 2. Clean migration after all v0.1.0 writers have exited (store.lock absent): v0.2.0 opens & writes v2 header
    fs::remove_file(td.0.join("store.lock")).expect("simulate clean v0.1 exit");
    {
        let s = Store::open(&td.0, lim).expect("clean v0.2 upgrade");
        assert_eq!(s.get(&id).expect("get migrated"), b"v1-format-payload");
        assert!(s.verify().expect("verify migrated").complete);
    }
    let v2_bytes = fs::read(td.0.join("store.lock")).expect("v2 lock persists");
    assert!(v2_bytes.starts_with(b"axpack-lock-v2\n"));

    // 3. Downgrade safety: because v0.2.0 leaves store.lock on disk, a v0.1.0 O_CREAT|O_EXCL opener fails closed
    let v1_downgrade_attempt = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(td.0.join("store.lock"));
    assert_eq!(
        v1_downgrade_attempt.unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
}

#[test]
fn relative_root_path_stays_anchored_across_chdir_in_child_process() {
    if let Ok(base_str) = std::env::var("AXPACK_CHDIR_CHILD_BASE") {
        let base = PathBuf::from(base_str);
        let dir_a = base.join("dir_a");
        let dir_b = base.join("dir_b");
        std::env::set_current_dir(&dir_a).expect("chdir dir_a");

        // Open store using a RELATIVE path ("shared_name")
        let mut s = Store::open("shared_name", ResourceLimits::v0_1()).expect("open relative");
        assert!(s.root().is_absolute(), "Store::root() must be absolute");

        // Switch working directory to dir_b which also has a "shared_name" directory!
        std::env::set_current_dir(&dir_b).expect("chdir dir_b");
        let id = s.put(b"anchored-to-dir-a").expect("put after chdir");
        assert_eq!(s.get(&id).expect("get after chdir"), b"anchored-to-dir-a");
        assert!(s.verify().expect("verify after chdir").complete);
        return;
    }

    let td = TempDir::new("rel_chdir");
    let dir_a = td.0.join("dir_a");
    let dir_b = td.0.join("dir_b");
    let decoy = dir_b.join("shared_name");
    for d in [&dir_a, &dir_b, &decoy] {
        let mut b = DirBuilder::new();
        #[cfg(unix)]
        b.mode(0o700);
        b.create(d).expect("mkdir");
    }

    let exe = std::env::current_exe().expect("current_exe");
    let status = Command::new(exe)
        .args([
            "--exact",
            "relative_root_path_stays_anchored_across_chdir_in_child_process",
            "--nocapture",
        ])
        .env("AXPACK_CHDIR_CHILD_BASE", &td.0)
        .status()
        .expect("run child");
    assert!(status.success(), "child chdir test failed");

    // Original dir_a/shared_name received the commit; decoy dir_b/shared_name remained completely untouched!
    assert!(dir_a.join("shared_name/manifest.axmf").is_file());
    assert!(!decoy.join("manifest.axmf").exists());
    assert!(!decoy.join("store.lock").exists());
}

#[cfg(unix)]
#[test]
fn unix_permission_contract_enforces_0700_dirs_0600_files_and_retightens_lock() {
    let lim = ResourceLimits::v0_1();
    let td = TempDir::new("unix_perms");

    // 1. Existing non-0700 root dir rejected fail-closed
    fs::set_permissions(&td.0, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    assert!(matches!(
        Store::open(&td.0, lim),
        Err(AxpackError::UnsafePath(_))
    ));
    fs::set_permissions(&td.0, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

    // 2. Empty store (no manifest.axmf) opens cleanly with 0700 dirs and 0600 lock
    {
        let s = Store::open(&td.0, lim).expect("open empty");
        assert_eq!(s.generation(), 0);
        assert_eq!(
            fs::symlink_metadata(td.0.join("packs"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(td.0.join("staging"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(td.0.join("store.lock"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
    }

    // 3. Newly created committed store files satisfy 0600
    let id = {
        let mut s = Store::open(&td.0, lim).expect("open");
        s.put(b"perm-checked-payload").expect("put")
    };
    assert_eq!(
        fs::symlink_metadata(td.0.join("manifest.axmf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );

    // 4. Existing committed data file widened to 0644 rejected fail-closed on open()
    let pack_path = td.0.join("packs/pack-0000000000000001.axpack");
    fs::set_permissions(&pack_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    assert!(matches!(
        Store::open(&td.0, lim),
        Err(AxpackError::UnsafePath(_))
    ));
    fs::set_permissions(&pack_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

    // 5a. Unreferenced 0644 residual file in packs/: open() succeeds without reading it;
    //     recover() and new-pack put() both reject fail-closed with UnsafePath (0600 check).
    let unref = td.0.join("packs/unref-note.txt");
    write_0600(&unref, b"unreferenced");
    fs::set_permissions(&unref, fs::Permissions::from_mode(0o644)).expect("chmod 0644 unref");
    {
        let mut s = Store::open(&td.0, lim).expect("open ignores unreferenced non-committed file");
        assert_eq!(s.get(&id).expect("get committed"), b"perm-checked-payload");
        assert!(matches!(
            s.put(b"new-pack-blocked-by-0644-unref"),
            Err(AxpackError::UnsafePath(msg)) if msg.contains("0600")
        ));
    }
    {
        let mut rs = Store::open_for_recovery(&td.0, lim).expect("open_for_recovery");
        assert!(matches!(
            rs.recover(),
            Err(AxpackError::UnsafePath(msg)) if msg.contains("0600")
        ));
    }
    fs::remove_file(&unref).expect("remove unref");

    // 5b. Uncommitted 0644 file in staging/: distinguish non-empty staging rejection on new-pack
    //     put() vs per-entry 0600 permission check during recover().
    let staged_bad = td.0.join("staging/leftover.tmp");
    write_0600(&staged_bad, b"staged-leftover");
    fs::set_permissions(&staged_bad, fs::Permissions::from_mode(0o644)).expect("chmod 0644 staged");
    {
        let mut s = Store::open(&td.0, lim).expect("open ignores uncommitted staging file");
        assert_eq!(s.get(&id).expect("get committed"), b"perm-checked-payload");
        assert!(matches!(
            s.put(b"new-pack-blocked-by-nonempty-staging"),
            Err(AxpackError::UnsafePath(msg)) if msg.contains("staging directory is not empty")
        ));
    }
    {
        let mut rs = Store::open_for_recovery(&td.0, lim).expect("open_for_recovery");
        assert!(matches!(
            rs.recover(),
            Err(AxpackError::UnsafePath(msg)) if msg.contains("0600")
        ));
    }
    fs::remove_file(&staged_bad).expect("remove staged_bad");

    // 6. World-writable 0666 store.lock rejected fail-closed
    let lock_path = td.0.join("store.lock");
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o666)).expect("chmod 0666");
    assert!(matches!(
        Store::open(&td.0, lim),
        Err(AxpackError::UnsafePath(_))
    ));

    // 7. Group-readable 0640 v2 store.lock is retightened to exact 0600 via fd fchmod
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o640)).expect("chmod 0640");
    {
        let s = Store::open(&td.0, lim).expect("open retightens 0640 lock");
        assert_eq!(s.get(&id).expect("get"), b"perm-checked-payload");
        assert_eq!(
            fs::symlink_metadata(&lock_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
    }
}

#[test]
fn bounded_raw_batch_and_directory_entry_limits_fail_closed_pre_allocation() {
    // Tight valid custom limits with max_pack_entries = 4
    let lim = ResourceLimits {
        max_object_bytes: 1024,
        max_pack_bytes: 4096,
        max_pack_entries: 4,
        max_index_bytes: 512,
        max_manifest_bytes: 1024,
        max_active_packs: 2,
        max_recovery_candidate_packs: 2,
        max_pack_data_scan_bytes: 8192,
        max_recovery_scan_bytes: 16_384,
        max_verify_scan_bytes: 16_384,
    };
    lim.validate().expect("valid tight limits");

    // 1. Raw batch of 5 IDENTICAL duplicates exceeds max_pack_entries=4 -> rejected pre-allocation!
    let dup_batch: Vec<&[u8]> = vec![b"same"; 5];
    assert!(matches!(
        encode_pack(1, &dup_batch, &lim),
        Err(AxpackError::LimitExceeded {
            field: "max_pack_entries",
            actual: 5,
            limit: 4
        })
    ));

    // 2. Raw batch of 5 DISTINCT payloads exceeds max_pack_entries=4 -> rejected pre-allocation!
    let distinct_batch: Vec<&[u8]> = vec![b"d1", b"d2", b"d3", b"d4", b"d5"];
    assert!(matches!(
        encode_pack(1, &distinct_batch, &lim),
        Err(AxpackError::LimitExceeded {
            field: "max_pack_entries",
            actual: 5,
            limit: 4
        })
    ));

    let td = TempDir::new("mem_and_dir_bounds");
    {
        let mut s = Store::open(&td.0, lim).expect("open tight");
        assert!(matches!(
            s.put_batch(&dup_batch),
            Err(AxpackError::LimitExceeded {
                field: "max_pack_entries",
                actual: 5,
                limit: 4
            })
        ));
        assert!(matches!(
            s.put_batch(&distinct_batch),
            Err(AxpackError::LimitExceeded {
                field: "max_pack_entries",
                actual: 5,
                limit: 4
            })
        ));
        assert_eq!(s.active_pack_count(), 0);
    }

    // 3. > MAX_STORE_DIR_ENTRIES non-pack files in staging/ rejected immediately by recover()
    for i in 0..=MAX_STORE_DIR_ENTRIES {
        write_0600(&td.0.join(format!("staging/noise-{i:03}.txt")), b"x");
    }
    let mut rs = Store::open_for_recovery(&td.0, lim).expect("open for recovery");
    assert!(matches!(
        rs.recover(),
        Err(AxpackError::LimitExceeded {
            field: "max_store_dir_entries",
            ..
        })
    ));
}

#[test]
fn put_prechecks_packs_dir_entry_capacity_for_62_63_64_and_custom_max_active_packs() {
    let lim = ResourceLimits::v0_1();

    // Case A: 62 existing non-pack files in packs/ -> put succeeds (62 + 2 = 64) and recover() PASSES
    {
        let td = TempDir::new("packs_cap_62");
        let mut s = Store::open(&td.0, lim).expect("open 62");
        for i in 0..62 {
            write_0600(&td.0.join(format!("packs/note-{i:03}.txt")), b"n");
        }
        let id = s.put(b"fits-at-64").expect("62 + 2 = 64 succeeds");
        assert_eq!(s.generation(), 1);
        assert_eq!(fs::read_dir(td.0.join("packs")).unwrap().count(), 64);
        drop(s);

        let mut rs = Store::open_for_recovery(&td.0, lim).expect("reopen 62");
        let rep = rs.recover().expect("recover at 64 entries succeeds");
        assert_eq!(rep.selected_generation, 1);
        assert_eq!(rs.get(&id).expect("get"), b"fits-at-64");
    }

    // Cases B & C: 63 and 64 existing entries in packs/ -> put fails closed BEFORE staging/commit
    for (existing_count, expected_actual) in [(63usize, 65u64), (64usize, 66u64)] {
        let td = TempDir::new(&format!("packs_cap_{existing_count}"));
        let mut s = Store::open(&td.0, lim).expect("open");
        let committed_id = s.put(b"initial-committed").expect("initial commit");
        // initial commit wrote 2 files (pack + idx); top up to existing_count total entries in packs/
        for i in 0..(existing_count - 2) {
            write_0600(&td.0.join(format!("packs/note-{i:03}.txt")), b"n");
        }
        assert_eq!(
            fs::read_dir(td.0.join("packs")).unwrap().count(),
            existing_count
        );
        let mf_before = fs::read(td.0.join("manifest.axmf")).expect("mf before");

        assert_eq!(
            s.put(b"would-overflow-packs-dir"),
            Err(AxpackError::LimitExceeded {
                field: "max_store_dir_entries",
                actual: expected_actual,
                limit: MAX_STORE_DIR_ENTRIES as u64,
            })
        );
        // Manifest, packs/ count, and staging/ MUST be completely unchanged
        assert_eq!(fs::read(td.0.join("manifest.axmf")).unwrap(), mf_before);
        assert_eq!(
            fs::read_dir(td.0.join("packs")).unwrap().count(),
            existing_count
        );
        assert_eq!(fs::read_dir(td.0.join("staging")).unwrap().count(), 0);
        assert_eq!(s.generation(), 1);
        drop(s);

        let mut rs = Store::open_for_recovery(&td.0, lim).expect("reopen after reject");
        let rep = rs.recover().expect("recover remains valid after reject");
        assert_eq!(rep.selected_generation, 1);
        assert_eq!(rs.get(&committed_id).expect("get"), b"initial-committed");
    }

    // Case D: Custom ResourceLimits with max_active_packs = 33 (> MAX_STORE_DIR_ENTRIES / 2) MUST be rejected;
    //         max_active_packs = 32 is accepted, commits 32 packs (64 entries), blocks 33rd with StoreFull, and recovers!
    let custom_33 = ResourceLimits {
        max_object_bytes: 1,
        max_pack_bytes: 129,
        max_pack_entries: 1,
        max_index_bytes: 128,
        max_manifest_bytes: 3_248,
        max_active_packs: 33,
        max_recovery_candidate_packs: 33,
        max_pack_data_scan_bytes: 4_257,
        max_verify_scan_bytes: 11_729,
        max_recovery_scan_bytes: 14_977,
    };
    assert!(matches!(
        custom_33.validate(),
        Err(AxpackError::InvalidLimits(_))
    ));

    let custom_32 = ResourceLimits {
        max_object_bytes: 1,
        max_pack_bytes: 129,
        max_pack_entries: 1,
        max_index_bytes: 128,
        max_manifest_bytes: 3_152,
        max_active_packs: 32,
        max_recovery_candidate_packs: 32,
        max_pack_data_scan_bytes: 4_128,
        max_verify_scan_bytes: 11_376,
        max_recovery_scan_bytes: 14_528,
    };
    custom_32.validate().expect("32 active packs valid");
    let td32 = TempDir::new("custom_32_packs");
    let mut ids = Vec::new();
    {
        let mut s = Store::open(&td32.0, custom_32).expect("open 32");
        for b in 0u8..32 {
            ids.push(s.put(&[b]).expect("commit pack"));
        }
        assert_eq!(s.active_pack_count(), 32);
        assert_eq!(fs::read_dir(td32.0.join("packs")).unwrap().count(), 64);
        assert_eq!(
            s.put(&[32u8]),
            Err(AxpackError::StoreFull {
                active_packs: 32,
                max_active_packs: 32,
            })
        );
    }
    let mut rs = Store::open_for_recovery(&td32.0, custom_32).expect("reopen 32");
    let rep = rs.recover().expect("recover 32 packs");
    assert_eq!(rep.selected_generation, 32);
    assert_eq!(rs.get(&ids[31]).expect("get 31"), &[31u8]);
}

#[test]
fn v2_lock_protocol_preserves_header_across_reopen_partial_pid_empty_and_interrupted_init_link() {
    let lim = ResourceLimits::v0_1();
    let td = TempDir::new("v2_lock_header_durability");
    let lock_path = td.0.join("store.lock");

    // 0. Simulated crash BEFORE hard_link (orphan 0-byte .store.lock.init.* with store.lock absent)
    //    does NOT block initial Store::open() or corrupt store.lock creation.
    #[cfg(unix)]
    {
        write_0600(&td.0.join(".store.lock.init.888888.0"), b"");
    }

    // 1. Initial creation leaves zero new .store.lock.init.* files for current PID, nlink == 1, 0600, full v2 header
    let id = {
        let mut s = Store::open(&td.0, lim).expect("initial open");
        let own_prefix = format!(".store.lock.init.{}.", std::process::id());
        let init_leftovers: Vec<_> = fs::read_dir(&td.0)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(&own_prefix))
            .collect();
        assert!(init_leftovers.is_empty(), "init temp link must be unlinked");
        s.put(b"lock-durability-object").expect("put")
    };
    let expected_body = format!("axpack-lock-v2\npid={}\n", std::process::id());
    assert_eq!(fs::read(&lock_path).unwrap(), expected_body.as_bytes());
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(&lock_path).unwrap();
        assert_eq!(meta.nlink(), 1);
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
    }

    // 2. Partial/truncated/overlong PID suffixes AFTER intact `axpack-lock-v2\n` header reopen cleanly
    for simulated_mid_update in [
        b"axpack-lock-v2\n".as_slice(),
        b"axpack-lock-v2\npid=1".as_slice(),
        b"axpack-lock-v2\npid=999999999999\ntrailing".as_slice(),
    ] {
        write_0600(&lock_path, simulated_mid_update);
        {
            let s = Store::open(&td.0, lim).expect("reopen with intact v2 prefix");
            assert_eq!(s.get(&id).expect("get"), b"lock-durability-object");
        }
        assert_eq!(fs::read(&lock_path).unwrap(), expected_body.as_bytes());
    }

    // 3. Interrupted initial hard_link recovery (nlink == 2 with exact recorded canonical init name)
    //    and strict rejection of ALL unrecorded/non-canonical/mismatched hardlinks untouched!
    #[cfg(unix)]
    {
        // 3a. Valid interrupted init record (exact 3-line init record synced before hard_link)
        //     recovers cleanly back to nlink == 1 with steady-state body (init= cleared).
        let init_name = ".store.lock.init.999999.0";
        let init_sibling = td.0.join(init_name);
        write_0600(
            &lock_path,
            format!("axpack-lock-v2\ninit={init_name}\npid=999999\n").as_bytes(),
        );
        fs::hard_link(&lock_path, &init_sibling).expect("simulate interrupted init hard_link");
        assert_eq!(fs::symlink_metadata(&lock_path).unwrap().nlink(), 2);
        {
            let s = Store::open(&td.0, lim).expect("recover valid interrupted init hardlink");
            assert_eq!(s.get(&id).expect("get"), b"lock-durability-object");
        }
        assert!(!init_sibling.exists());
        assert_eq!(fs::symlink_metadata(&lock_path).unwrap().nlink(), 1);
        assert_eq!(fs::read(&lock_path).unwrap(), expected_body.as_bytes());

        // 3b. Hardlink on steady-state store.lock (no init= line): canonical name, non-canonical
        //     prefix spoof (.store.lock.init.backup), and arbitrary name MUST ALL fail closed untouched!
        for bad_alias_name in [
            ".store.lock.init.999999.0",
            ".store.lock.init.backup",
            "evil-hardlink-alias",
        ] {
            let alias = td.0.join(bad_alias_name);
            fs::hard_link(&lock_path, &alias).expect("create unrecorded hardlink");
            assert!(matches!(
                Store::open(&td.0, lim),
                Err(AxpackError::UnsafePath(_))
            ));
            assert!(matches!(
                Store::open_for_recovery(&td.0, lim),
                Err(AxpackError::UnsafePath(_))
            ));
            assert!(alias.exists(), "must NOT unlink {bad_alias_name}");
            assert_eq!(fs::read(&lock_path).unwrap(), expected_body.as_bytes());
            fs::remove_file(&alias).expect("cleanup alias");
        }

        // 3c. Mismatched init record, non-canonical leading-zero init record, and truncated/partial
        //     v2 header with nlink == 2 MUST ALL fail closed without unlinking anything!
        let neg_cases: &[(&str, &[u8])] = &[
            (
                ".store.lock.init.777777.0",
                b"axpack-lock-v2\ninit=.store.lock.init.999999.0\npid=999999\n",
            ),
            (
                ".store.lock.init.0099.0",
                b"axpack-lock-v2\ninit=.store.lock.init.0099.0\npid=0099\n",
            ),
            (".store.lock.init.999999.0", b"axpack-lock-v2\n"),
            (".store.lock.init.999999.0", b"axpack-lock-v2\npid=999999"),
        ];
        for (alias_name, bad_body) in neg_cases {
            write_0600(&lock_path, bad_body);
            let alias = td.0.join(alias_name);
            fs::hard_link(&lock_path, &alias).expect("create neg hardlink");
            assert!(matches!(
                Store::open(&td.0, lim),
                Err(AxpackError::UnsafePath(_))
            ));
            assert!(matches!(
                Store::open_for_recovery(&td.0, lim),
                Err(AxpackError::UnsafePath(_))
            ));
            assert!(alias.exists(), "must NOT unlink {alias_name}");
            assert_eq!(fs::read(&lock_path).unwrap(), *bad_body);
            fs::remove_file(&alias).expect("cleanup neg alias");
        }

        // 3d. Root directory with 64 entries, 65 entries (empty), AND 65 entries (committed v1
        //     upgrade) ALL recover deterministically in O(1) via both open() and open_for_recovery(),
        //     preserving every prior orphan and every committed object across repeated reopens!
        for (label, with_committed, prior_orphans, expected_root_entries) in [
            ("root_64_empty", false, 60usize, 64usize),
            ("root_65_empty", false, 61usize, 65usize),
            ("root_65_committed_upgrade", true, 60usize, 65usize),
        ] {
            let td_case = TempDir::new(label);
            let committed_id = if with_committed {
                let cid = {
                    let mut s = Store::open(&td_case.0, lim).expect("seed committed");
                    s.put(b"survives-65-entry-root-upgrade").expect("put")
                };
                // Simulate clean v0.1 exit before v0.2 upgrade (store.lock absent, manifest.axmf present)
                fs::remove_file(td_case.0.join("store.lock")).expect("remove lock");
                Some(cid)
            } else {
                // Ensure packs/ and staging/ exist cleanly
                for sub in ["packs", "staging"] {
                    let p = td_case.0.join(sub);
                    let mut db = DirBuilder::new();
                    db.mode(0o700);
                    db.create(&p).expect("mkdir sub");
                }
                None
            };

            for i in 0..prior_orphans {
                write_0600(
                    &td_case.0.join(format!(".store.lock.init.700001.{i}")),
                    b"axpack-lock-v2\ninit=.store.lock.init.700001.0\npid=700001\n",
                );
            }
            let active_init = ".store.lock.init.700002.0";
            let active_init_path = td_case.0.join(active_init);
            let case_lock = td_case.0.join("store.lock");
            write_0600(
                &active_init_path,
                format!("axpack-lock-v2\ninit={active_init}\npid=700002\n").as_bytes(),
            );
            fs::hard_link(&active_init_path, &case_lock).expect("link case lock");
            assert_eq!(
                fs::read_dir(&td_case.0).unwrap().count(),
                expected_root_entries
            );

            // First recovery via open_for_recovery() + recover()
            {
                let mut rs = Store::open_for_recovery(&td_case.0, lim)
                    .expect("open_for_recovery succeeds even at 65 root entries");
                let rep = rs.recover().expect("recover");
                if let Some(cid) = committed_id {
                    assert_eq!(rep.selected_generation, 1);
                    assert_eq!(
                        rs.get(&cid).expect("get committed"),
                        b"survives-65-entry-root-upgrade"
                    );
                } else {
                    assert_eq!(rep.selected_generation, 0);
                }
            }
            assert!(!active_init_path.exists());
            assert_eq!(fs::symlink_metadata(&case_lock).unwrap().nlink(), 1);
            // All prior orphan files MUST remain completely untouched!
            for i in 0..prior_orphans {
                assert!(
                    td_case
                        .0
                        .join(format!(".store.lock.init.700001.{i}"))
                        .is_file()
                );
            }

            // Re-stage interrupted link and verify Store::open() + repeated reopen also succeed!
            write_0600(
                &case_lock,
                format!("axpack-lock-v2\ninit={active_init}\npid=700002\n").as_bytes(),
            );
            fs::hard_link(&case_lock, &active_init_path).expect("relink case lock");
            assert_eq!(
                fs::read_dir(&td_case.0).unwrap().count(),
                expected_root_entries
            );
            {
                let s = Store::open(&td_case.0, lim).expect("Store::open succeeds at 65 entries");
                if let Some(cid) = committed_id {
                    assert_eq!(
                        s.get(&cid).expect("get after open"),
                        b"survives-65-entry-root-upgrade"
                    );
                    assert!(s.verify().expect("verify").complete);
                }
            }
            assert!(!active_init_path.exists());
            let s2 = Store::open(&td_case.0, lim).expect("repeated reopen succeeds");
            if let Some(cid) = committed_id {
                assert_eq!(
                    s2.get(&cid).expect("get after repeat reopen"),
                    b"survives-65-entry-root-upgrade"
                );
            }
        }
    }

    // 4. Pre-existing 0-byte empty store.lock MUST still fail closed untouched!
    write_0600(&lock_path, b"");
    assert!(matches!(
        Store::open(&td.0, lim),
        Err(AxpackError::UnsafePath(_))
    ));
    assert!(matches!(
        Store::open_for_recovery(&td.0, lim),
        Err(AxpackError::UnsafePath(_))
    ));
    assert_eq!(fs::read(&lock_path).unwrap(), b"");
}

#[test]
fn failed_recover_on_open_store_enters_unrecovered_and_blocks_until_clean_recover() {
    let lim = ResourceLimits::v0_1();
    let td = TempDir::new("failed_recover_gates_store");
    let mut s = Store::open(&td.0, lim).expect("open");
    let id1 = s.put(b"gen-1-before-corrupt-recover").expect("put gen 1");
    assert_eq!(s.generation(), 1);
    assert_eq!(s.active_pack_count(), 1);
    assert_eq!(s.object_count(), 1);
    assert!(
        s.recover()
            .expect("clean recover succeeds")
            .selected_generation
            == 1
    );

    // Save valid manifest, then inject corruption into committed manifest.axmf on disk.
    let mf_path = td.0.join("manifest.axmf");
    let valid_mf = fs::read(&mf_path).expect("read valid mf");
    write_0600(&mf_path, b"CORRUPTED_MANIFEST_BYTES");

    // Calling recover() on the already-open Store MUST fail AND transition Store to unrecovered!
    assert!(matches!(s.recover(), Err(AxpackError::CorruptFormat(_))));
    assert_eq!(s.get(&id1), Err(AxpackError::RecoveryRequired));
    assert_eq!(s.contains(&id1), Err(AxpackError::RecoveryRequired));
    assert_eq!(
        s.put(b"blocked-after-failed-recover"),
        Err(AxpackError::RecoveryRequired)
    );
    assert_eq!(s.verify(), Err(AxpackError::RecoveryRequired));
    // Infallible accessors retain the last confirmed snapshot until clean recover() completes.
    assert_eq!(s.generation(), 1);
    assert_eq!(s.active_pack_count(), 1);
    assert_eq!(s.object_count(), 1);

    // Restore valid committed manifest.axmf -> clean recover() succeeds and unlocks normal ops!
    write_0600(&mf_path, &valid_mf);
    let rep = s.recover().expect("clean recover after restore");
    assert_eq!(rep.selected_generation, 1);
    assert_eq!(
        s.get(&id1).expect("get restored"),
        b"gen-1-before-corrupt-recover"
    );
    assert!(s.contains(&id1).expect("contains restored"));
    let id2 = s.put(b"gen-2-after-clean-recover").expect("put gen 2");
    assert_eq!(s.generation(), 2);
    assert_eq!(
        s.get(&id2).expect("get gen 2"),
        b"gen-2-after-clean-recover"
    );
    assert!(s.verify().expect("verify gen 2").complete);
}
