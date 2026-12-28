//! Minimal end-to-end example demonstrating deterministic write, verified read, and bounded verify.

use axpack::Store;
use axpack::format::ResourceLimits;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("axpack_example_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let limits = ResourceLimits::v0_1();
    {
        let mut store = Store::open(&dir, limits)?;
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

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
