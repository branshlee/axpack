//! Minimal end-to-end example demonstrating deterministic write, verified read, and bounded verify.

use axpack::Store;
use axpack::format::ResourceLimits;
use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;

struct OwnedTempDir {
    path: PathBuf,
}

impl OwnedTempDir {
    fn create_exclusive(prefix: &str) -> std::io::Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for attempt in 0u64..1024 {
            let candidate = base.join(format!("{prefix}_{pid}_{nanos}_{attempt}"));
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "could not allocate unique temporary directory",
        ))
    }
}

impl Drop for OwnedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = OwnedTempDir::create_exclusive("axpack_example")?;
    let limits = ResourceLimits::v0_1();
    {
        let mut store = Store::open(&dir.path, limits)?;
        let ids = store.put_batch(&[b"hello axpack", b"bounded systems storage"])?;
        println!(
            "Committed {} objects in pack generation {}",
            ids.len(),
            store.generation()
        );

        for id in &ids {
            let payload = store.get(id)?;
            println!("Verified {id}: {} bytes", payload.len());
        }

        let report = store.verify()?;
        println!(
            "Single-pass verify complete: {} packs, {} objects, {} bytes scanned (budget <= {} bytes)",
            report.verified_packs,
            report.verified_objects,
            report.scanned_total_bytes,
            limits.max_verify_scan_bytes
        );
    }
    Ok(())
}
