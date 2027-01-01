//! Returning freed heap memory to the kernel.
//!
//! glibc keeps freed memory for reuse, one arena per thread: after a log scan
//! or an attack the daemon held several hundred MB it no longer used, which
//! counts against `MemoryHigh` / `MemoryMax` of the unit.

use std::time::Duration;

/// How often the daemon returns unused memory on its own.
const INTERVAL: Duration = Duration::from_secs(600);

/// Give unused heap pages back to the kernel (no-op outside glibc). Takes
/// milliseconds; call it from a blocking context.
pub fn release_unused() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: `malloc_trim` takes no pointers and is thread-safe (MT-Safe).
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Periodic [`release_unused`], for memory freed outside log scans (detector
/// tables shrinking after an attack).
pub fn spawn_periodic() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        loop {
            tokio::time::sleep(INTERVAL).await;
            let _ = tokio::task::spawn_blocking(release_unused).await;
        }
    })
}
