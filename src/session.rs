use crate::profile::resolved_cache_dir;
use crate::types::{now_rfc3339, EvidenceGap, EvidenceItem, EvidenceTier, HopTrace, ReadDepth};
use chrono::{DateTime, Utc};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[cfg(unix)]
mod platform_lock {
    use std::fs::{File, OpenOptions};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;

    pub struct FileLockGuard {
        file: File,
    }

    #[cfg(test)]
    thread_local! {
        static BEFORE_FLOCK_TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            std::cell::RefCell::new(None);
    }

    #[cfg(test)]
    pub(super) fn set_before_flock_test_hook(hook: Option<Box<dyn FnMut()>>) {
        BEFORE_FLOCK_TEST_HOOK.with(|cell| {
            *cell.borrow_mut() = hook;
        });
    }

    fn run_before_flock_test_hook() {
        #[cfg(test)]
        BEFORE_FLOCK_TEST_HOOK.with(|cell| {
            if let Some(hook) = cell.borrow_mut().as_mut() {
                hook();
            }
        });
    }

    fn file_matches_path(file: &File, lock_path: &Path) -> bool {
        let Ok(file_meta) = file.metadata() else {
            return false;
        };
        let Ok(path_meta) = std::fs::metadata(lock_path) else {
            return false;
        };
        file_meta.dev() == path_meta.dev() && file_meta.ino() == path_meta.ino()
    }

    fn unlock_file(file: &File) {
        let fd = file.as_raw_fd();
        unsafe {
            let _ = libc::flock(fd, libc::LOCK_UN);
        }
    }

    impl FileLockGuard {
        pub fn acquire(lock_path: &Path) -> std::io::Result<Self> {
            Self::acquire_inner(lock_path, false)
        }

        pub fn try_acquire(lock_path: &Path) -> std::io::Result<Option<Self>> {
            loop {
                let file = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(false)
                    .open(lock_path)?;
                run_before_flock_test_hook();
                let fd = file.as_raw_fd();
                loop {
                    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
                    if rc == 0 {
                        if file_matches_path(&file, lock_path) {
                            return Ok(Some(Self { file }));
                        }
                        unlock_file(&file);
                        break;
                    }
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    {
                        return Ok(None);
                    }
                    if err.kind() != std::io::ErrorKind::Interrupted {
                        return Err(err);
                    }
                }
            }
        }

        pub(super) fn acquire_inner(lock_path: &Path, bounded: bool) -> std::io::Result<Self> {
            let start = std::time::Instant::now();
            let flags = if bounded {
                libc::LOCK_EX | libc::LOCK_NB
            } else {
                libc::LOCK_EX
            };
            loop {
                if bounded && start.elapsed() >= std::time::Duration::from_secs(15) {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                let file = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(false)
                    .open(lock_path)?;
                run_before_flock_test_hook();
                let fd = file.as_raw_fd();
                loop {
                    let rc = unsafe { libc::flock(fd, flags) };
                    if rc == 0 {
                        if file_matches_path(&file, lock_path) {
                            return Ok(Self { file });
                        }
                        unlock_file(&file);
                        break;
                    }
                    let err = std::io::Error::last_os_error();
                    if bounded && start.elapsed() >= std::time::Duration::from_secs(15) {
                        return Err(std::io::ErrorKind::TimedOut.into());
                    }
                    if bounded
                        && (err.kind() == std::io::ErrorKind::WouldBlock
                            || err.raw_os_error() == Some(libc::EWOULDBLOCK))
                    {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                        continue;
                    }
                    if err.kind() != std::io::ErrorKind::Interrupted {
                        return Err(err);
                    }
                }
            }
        }

        pub(super) fn owns_path(&self, lock_path: &Path) -> bool {
            file_matches_path(&self.file, lock_path)
        }
    }

    impl Drop for FileLockGuard {
        fn drop(&mut self) {
            unlock_file(&self.file);
        }
    }
}

#[cfg(not(unix))]
mod platform_lock {
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    const LOCK_TIMEOUT: Duration = Duration::from_secs(15);
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    // Keep the mandatory lock outside the empty lock file's readable range.
    const LOCK_OFFSET: u32 = 0x7FFF_FFFF;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            h_file: *mut c_void,
            flags: u32,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn UnlockFileEx(
            h_file: *mut c_void,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }

    fn lock_byte(file: &File) -> std::io::Result<bool> {
        let mut overlapped: Overlapped = unsafe { std::mem::zeroed() };
        overlapped.offset = LOCK_OFFSET;
        let ok = unsafe {
            LockFileEx(
                file.as_raw_handle().cast(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION) {
            return Ok(false);
        }
        Err(err)
    }

    fn unlock_byte(file: &File) {
        let mut overlapped: Overlapped = unsafe { std::mem::zeroed() };
        overlapped.offset = LOCK_OFFSET;
        unsafe {
            let _ = UnlockFileEx(file.as_raw_handle().cast(), 0, 1, 0, &mut overlapped);
        }
    }

    pub struct FileLockGuard {
        file: File,
        path: PathBuf,
    }

    impl FileLockGuard {
        pub fn acquire(lock_path: &Path) -> std::io::Result<Self> {
            let start = Instant::now();
            let mut backoff_ms = 5u64;
            loop {
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .open(lock_path)?;
                if lock_byte(&file)? {
                    return Ok(Self {
                        file,
                        path: lock_path.to_path_buf(),
                    });
                }
                if start.elapsed() >= LOCK_TIMEOUT {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("timed out waiting for lock file {}", lock_path.display()),
                    ));
                }
                std::thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(50);
            }
        }
    }

    impl FileLockGuard {
        pub fn try_acquire(lock_path: &Path) -> std::io::Result<Option<Self>> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(lock_path)?;
            if lock_byte(&file)? {
                return Ok(Some(Self {
                    file,
                    path: lock_path.to_path_buf(),
                }));
            }
            Ok(None)
        }
    }

    impl FileLockGuard {
        pub(super) fn owns_path(&self, lock_path: &Path) -> bool {
            self.path == lock_path && lock_path.exists()
        }
    }

    impl Drop for FileLockGuard {
        fn drop(&mut self) {
            unlock_byte(&self.file);
        }
    }

    pub(super) fn is_lock_active(lock_path: &Path) -> bool {
        let Ok(file) = OpenOptions::new().read(true).write(true).open(lock_path) else {
            return false;
        };
        match lock_byte(&file) {
            Ok(true) => {
                unlock_byte(&file);
                false
            }
            Ok(false) => true,
            Err(_) => false,
        }
    }
}

pub use platform_lock::FileLockGuard;

/// Bound contention on an existing research directory to fifteen seconds.
pub fn acquire_file_lock_timeout(path: &Path) -> Result<FileLockGuard> {
    #[cfg(unix)]
    return Ok(FileLockGuard::acquire_inner(path, true)?);
    #[cfg(windows)]
    acquire_file_lock(path)
}

/// Acquires an exclusive file lock on `lock_path` (creating parent dirs as needed).
pub fn acquire_file_lock(lock_path: &Path) -> Result<FileLockGuard> {
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create lock dir {}", parent.display()))?;
    }
    FileLockGuard::acquire(lock_path)
        .with_context(|| format!("failed to lock {}", lock_path.display()))
}

/// Non-blocking lock acquisition; returns `Ok(None)` when another holder is active.
pub fn try_acquire_file_lock(lock_path: &Path) -> Result<Option<FileLockGuard>> {
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create lock dir {}", parent.display()))?;
    }
    FileLockGuard::try_acquire(lock_path)
        .with_context(|| format!("failed to inspect lock {}", lock_path.display()))
}

/// Read-only check whether an existing lock file is currently held by a live process.
pub fn is_lock_active(lock_path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;
        loop {
            let Ok(file) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(lock_path)
            else {
                return false;
            };
            let fd = file.as_raw_fd();
            loop {
                let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    let matches = file
                        .metadata()
                        .ok()
                        .zip(std::fs::metadata(lock_path).ok())
                        .is_some_and(|(held, named)| {
                            held.dev() == named.dev() && held.ino() == named.ino()
                        });
                    unsafe {
                        let _ = libc::flock(fd, libc::LOCK_UN);
                    }
                    if matches {
                        return false;
                    }
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                {
                    return true;
                }
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return false;
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        platform_lock::is_lock_active(lock_path)
    }
}

/// Atomically writes `bytes` to `target` via sibling temp file -> `sync_all()` -> `rename()`.
/// On Windows, safely handles existing `target` replacement via backup swap under the held lock.
pub fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("failed to create dir {}", parent.display()))?;
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        fname,
        std::process::id(),
        &Uuid::new_v4().to_string()[..8]
    );
    let tmp_path = parent.join(tmp_name);
    {
        let mut f = File::create(&tmp_path)
            .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
        f.write_all(bytes)
            .with_context(|| format!("failed to write temp file {}", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("failed to fsync temp file {}", tmp_path.display()))?;
    }
    match std::fs::rename(&tmp_path, target) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            #[cfg(windows)]
            {
                if target.exists() {
                    let backup_path = parent.join(format!(
                        ".{}.bak.{}.{}",
                        fname,
                        std::process::id(),
                        &Uuid::new_v4().to_string()[..8]
                    ));
                    let moved_old = std::fs::rename(target, &backup_path).is_ok();
                    if !moved_old {
                        let _ = std::fs::remove_file(target);
                    }
                    match std::fs::rename(&tmp_path, target) {
                        Ok(()) => {
                            if moved_old {
                                let _ = std::fs::remove_file(&backup_path);
                            }
                            return Ok(());
                        }
                        Err(second_err) => {
                            if moved_old {
                                let _ = std::fs::rename(&backup_path, target);
                            }
                            let _ = std::fs::remove_file(&tmp_path);
                            return Err(second_err).with_context(|| {
                                format!(
                                    "failed to replace {} -> {}",
                                    tmp_path.display(),
                                    target.display()
                                )
                            });
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&tmp_path);
            Err(first_err).with_context(|| {
                format!(
                    "failed to rename {} -> {}",
                    tmp_path.display(),
                    target.display()
                )
            })
        }
    }
}

/// Atomically writes `bytes` to `target` with mode `0o600` on Unix (temp file -> fsync -> rename).
pub fn atomic_write_bytes_mode_0600(target: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let parent = target.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create dir {}", parent.display()))?;
        let fname = target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file");
        let tmp_name = format!(
            ".{}.tmp.{}.{}",
            fname,
            std::process::id(),
            &Uuid::new_v4().to_string()[..8]
        );
        let tmp_path = parent.join(tmp_name);
        {
            let mut f = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)
                .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
            f.write_all(bytes)
                .with_context(|| format!("failed to write temp file {}", tmp_path.display()))?;
            f.sync_all()
                .with_context(|| format!("failed to fsync temp file {}", tmp_path.display()))?;
        }
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        if let Err(err) = std::fs::rename(&tmp_path, target) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err).with_context(|| {
                format!(
                    "failed to rename {} -> {}",
                    tmp_path.display(),
                    target.display()
                )
            });
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        atomic_write_bytes(target, bytes)
    }
}

pub fn cache_root() -> PathBuf {
    resolved_cache_dir()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionLedger {
    pub session_id: String,
    pub question: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_sources: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_restrictions: Vec<String>,
    pub tried_queries: Vec<String>,
    pub read_locators: Vec<String>,
    pub evidence_items: Vec<EvidenceItem>,
    pub open_gaps: Vec<EvidenceGap>,
    pub counter_evidence_checked: bool,
    pub hop_trace: Vec<HopTrace>,
    pub created_at: String,
    pub updated_at: String,
}

impl SessionLedger {
    pub fn new(session_id: impl Into<String>, question: impl Into<String>) -> Self {
        let now = now_rfc3339();
        Self {
            session_id: session_id.into(),
            question: question.into(),
            explicit_sources: None,
            status: None,
            session_restrictions: Vec::new(),
            tried_queries: Vec::new(),
            read_locators: Vec::new(),
            evidence_items: Vec::new(),
            open_gaps: Vec::new(),
            counter_evidence_checked: false,
            hop_trace: Vec::new(),
            created_at: now.clone(),
            updated_at: now,
        }
    }

    fn sanitize_session_id(session_id: &str) -> String {
        session_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    pub fn session_path(session_id: &str) -> PathBuf {
        Self::session_path_in(&cache_root(), session_id)
    }

    pub fn session_path_in(cache_dir: &Path, session_id: &str) -> PathBuf {
        let safe_id = Self::sanitize_session_id(session_id);
        cache_dir.join("sessions").join(format!("{}.json", safe_id))
    }

    pub fn is_restrictions_subset(item_restrictions: &[String], allowed_taint: &[String]) -> bool {
        item_restrictions
            .iter()
            .all(|r| allowed_taint.iter().any(|a| a == r))
    }

    /// Returns a taint-isolated ledger path when `taint` is non-empty so tainted
    /// tenants NEVER write to or overwrite the shared untainted `sessions/<id>.json`.
    pub fn session_path_for_taint_in(
        cache_dir: &Path,
        session_id: &str,
        taint: &[String],
    ) -> PathBuf {
        let mut norm = Vec::new();
        crate::types::merge_restrictions(&mut norm, taint.iter().cloned());
        if norm.is_empty() {
            return Self::session_path_in(cache_dir, session_id);
        }
        let safe_id = Self::sanitize_session_id(session_id);
        let taint_hash = &crate::channels::sha256_hex(norm.join("\x1f").as_bytes())[..16];
        cache_dir
            .join("sessions")
            .join(format!("tainted-{}", taint_hash))
            .join(format!("{}.json", safe_id))
    }

    pub fn session_lock_path(session_id: &str) -> PathBuf {
        let safe_id = Self::sanitize_session_id(session_id);
        cache_root()
            .join("sessions")
            .join(format!("{}.lock", safe_id))
    }

    pub fn lock_path_for(path: &Path) -> PathBuf {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("session");
        path.parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!("{}.lock", stem))
    }

    pub fn load_or_create(session_id: &str, question: &str) -> Self {
        let path = Self::session_path(session_id);
        Self::load_or_create_at(&path, session_id, question)
    }

    pub fn load_or_create_at(path: &Path, session_id: &str, question: &str) -> Self {
        let _guard = acquire_file_lock(&Self::lock_path_for(path)).ok();
        if path.is_file() {
            if let Ok(raw) = std::fs::read_to_string(path) {
                if let Ok(mut ledger) = serde_json::from_str::<SessionLedger>(&raw) {
                    ledger.question = question.to_string();
                    return ledger;
                }
            }
        }
        Self::new(session_id, question)
    }

    /// Concurrency-safe read-modify-write under exclusive file lock + atomic write.
    pub fn update_locked_at<F>(
        path: &Path,
        session_id: &str,
        question: &str,
        mutator: F,
    ) -> Result<Self>
    where
        F: FnOnce(&mut Self),
    {
        let _guard = acquire_file_lock(&Self::lock_path_for(path))?;
        let mut ledger = if path.is_file() {
            match std::fs::read_to_string(path)
                .ok()
                .and_then(|raw| serde_json::from_str::<SessionLedger>(&raw).ok())
            {
                Some(mut existing) => {
                    existing.question = question.to_string();
                    existing
                }
                None => Self::new(session_id, question),
            }
        } else {
            Self::new(session_id, question)
        };
        mutator(&mut ledger);
        ledger.updated_at = now_rfc3339();
        let data = serde_json::to_string_pretty(&ledger)?;
        atomic_write_bytes(path, data.as_bytes())?;
        Ok(ledger)
    }

    pub fn save(&mut self) -> Result<PathBuf> {
        let path = Self::session_path(&self.session_id);
        self.save_to(&path)?;
        Ok(path)
    }

    pub fn save_to(&mut self, path: &Path) -> Result<()> {
        let _guard = acquire_file_lock(&Self::lock_path_for(path))?;
        self.updated_at = now_rfc3339();
        let data = serde_json::to_string_pretty(self)?;
        let res = if !self.session_restrictions.is_empty() {
            atomic_write_bytes_mode_0600(path, data.as_bytes())
        } else {
            atomic_write_bytes(path, data.as_bytes())
        };
        res.with_context(|| format!("failed to write session ledger {}", path.display()))?;
        Ok(())
    }

    pub fn record_query(&mut self, q: &str) {
        let trimmed = q.trim().to_string();
        if !trimmed.is_empty() && !self.tried_queries.contains(&trimmed) {
            self.tried_queries.push(trimmed);
        }
    }

    pub fn record_read_locator(&mut self, canonical_key: &str) {
        if !self.read_locators.iter().any(|k| k == canonical_key) {
            self.read_locators.push(canonical_key.to_string());
        }
    }

    /// Merges incoming evidence items by `canonical_key` (and source for scout leads).
    /// Upgrades `SnippetOnly` to `PartialWindow`/`FullText` when a fuller excerpt arrives.
    pub fn upsert_evidence(&mut self, incoming: Vec<EvidenceItem>) {
        for item in incoming {
            if let Some(existing) = self
                .evidence_items
                .iter_mut()
                .find(|e| e.canonical_key == item.canonical_key && e.tier == item.tier)
            {
                let should_upgrade_depth =
                    depth_rank(item.read_depth) > depth_rank(existing.read_depth);
                if should_upgrade_depth {
                    existing.read_depth = item.read_depth;
                    if item.excerpt.is_some() {
                        existing.excerpt = item.excerpt;
                    }
                }
                if existing.published_at.is_none() && item.published_at.is_some() {
                    existing.published_at = item.published_at;
                }
                if existing.updated_at.is_none() && item.updated_at.is_some() {
                    existing.updated_at = item.updated_at;
                }
                for l in item.extracted_leads {
                    if !existing.extracted_leads.contains(&l) {
                        existing.extracted_leads.push(l);
                    }
                }
                if item.relevance_score > existing.relevance_score {
                    existing.relevance_score = item.relevance_score;
                }
                crate::types::merge_restrictions(&mut existing.restrictions, item.restrictions);
            } else {
                self.evidence_items.push(item);
            }
        }
    }

    /// Strictly counts independent PRIMARY source families (`ScoutLead` = 0 votes, injected = 0 votes).
    pub fn independent_primary_families(&self) -> usize {
        count_independent_primary_families(&self.evidence_items)
    }

    pub fn unresolved_gap_count(&self) -> usize {
        self.open_gaps.iter().filter(|g| !g.resolved).count()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcReport {
    pub dry_run: bool,
    pub days: u64,
    pub sessions_scanned: usize,
    pub expired_sessions: usize,
    pub expired_sessions_removed: usize,
    pub orphan_locks: usize,
    pub orphan_locks_removed: usize,
    pub skipped_active_locks: usize,
    pub skipped_held_sessions: usize,
    pub operations_bytes: u64,
    pub operations_rotated: bool,
    pub operations_archive: Option<String>,
}

impl Default for GcReport {
    fn default() -> Self {
        Self {
            dry_run: true,
            days: 14,
            sessions_scanned: 0,
            expired_sessions: 0,
            expired_sessions_removed: 0,
            orphan_locks: 0,
            orphan_locks_removed: 0,
            skipped_active_locks: 0,
            skipped_held_sessions: 0,
            operations_bytes: 0,
            operations_rotated: false,
            operations_archive: None,
        }
    }
}

fn collect_session_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            collect_session_files(&path, out);
        } else if ft.is_file() {
            out.push(path);
        }
    }
}

fn session_expired_at(path: &Path, cutoff_ms: i64) -> bool {
    let embedded_ms = std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|value| {
            value
                .get("updated_at")
                .or_else(|| value.get("created_at"))
                .and_then(|v| v.as_str())
                .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
                .map(|dt| dt.with_timezone(&Utc).timestamp_millis())
        });
    let mtime_ms = std::fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|t| t.duration_since(std::time::SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64);
    let anchor = match (embedded_ms, mtime_ms) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    anchor.is_some_and(|timestamp| timestamp < cutoff_ms)
}

fn gc_cutoff_ms(days: u64) -> i64 {
    let now_ms = Utc::now().timestamp_millis();
    let days_ms = days.saturating_mul(86_400_000).min(i64::MAX as u64) as i64;
    now_ms.saturating_sub(days_ms)
}

fn gc_cache_inner(
    cache_dir: &Path,
    days: u64,
    apply: bool,
    before_session_lock: &mut dyn FnMut(&Path),
    before_orphan_lock: &mut dyn FnMut(&Path),
) -> Result<GcReport> {
    let mut report = GcReport {
        dry_run: !apply,
        days,
        ..Default::default()
    };
    let rotation = crate::telemetry::rotate_operations_log_in(
        cache_dir,
        crate::telemetry::OPERATIONS_ROTATE_BYTES,
        apply,
    )?;
    report.operations_bytes = rotation.bytes;
    report.operations_rotated = rotation.rotated;
    report.operations_archive = rotation.archive;

    let sessions_dir = cache_dir.join("sessions");
    if !sessions_dir.is_dir() {
        return Ok(report);
    }
    let mut files = Vec::new();
    collect_session_files(&sessions_dir, &mut files);
    files.sort();
    let cutoff_ms = gc_cutoff_ms(days);

    let lock_files: Vec<PathBuf> = files
        .iter()
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("lock"))
        .cloned()
        .collect();
    let json_files: Vec<PathBuf> = files
        .iter()
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .cloned()
        .collect();

    for json_path in &json_files {
        report.sessions_scanned += 1;
        if !session_expired_at(json_path, cutoff_ms) {
            continue;
        }
        let lock_path = SessionLedger::lock_path_for(json_path);
        if lock_path.exists() && is_lock_active(&lock_path) {
            report.skipped_held_sessions += 1;
            continue;
        }
        if !apply {
            report.expired_sessions += 1;
            continue;
        }
        before_session_lock(json_path);
        let Some(guard) = try_acquire_file_lock(&lock_path)? else {
            report.skipped_held_sessions += 1;
            continue;
        };
        if !guard.owns_path(&lock_path)
            || !json_path.exists()
            || !session_expired_at(json_path, gc_cutoff_ms(days))
        {
            drop(guard);
            continue;
        }
        std::fs::remove_file(json_path)?;
        report.expired_sessions += 1;
        report.expired_sessions_removed += 1;
        if guard.owns_path(&lock_path) {
            let _ = std::fs::remove_file(&lock_path);
        }
        drop(guard);
    }

    for lock_path in &lock_files {
        if !lock_path.exists() {
            continue;
        }
        let json_path = lock_path.with_extension("json");
        if json_path.exists() {
            continue;
        }
        if is_lock_active(lock_path) {
            report.skipped_active_locks += 1;
            continue;
        }
        if !apply {
            report.orphan_locks += 1;
            continue;
        }
        before_orphan_lock(lock_path);
        match try_acquire_file_lock(lock_path)? {
            Some(guard) => {
                if !guard.owns_path(lock_path)
                    || json_path.exists()
                    || !lock_path.exists()
                {
                    drop(guard);
                    continue;
                }
                std::fs::remove_file(lock_path)?;
                report.orphan_locks += 1;
                report.orphan_locks_removed += 1;
                drop(guard);
            }
            None => {
                report.skipped_active_locks += 1;
            }
        }
    }
    Ok(report)
}

/// Cleans expired session ledgers and orphan locks, and rotates the operations log.
/// Default (`apply=false`) is strictly read-only: no files or directories are created or changed.
pub fn gc_cache(cache_dir: &Path, days: u64, apply: bool) -> Result<GcReport> {
    gc_cache_inner(
        cache_dir,
        days,
        apply,
        &mut |_| {},
        &mut |_| {},
    )
}

fn depth_rank(d: ReadDepth) -> u8 {
    match d {
        ReadDepth::SnippetOnly => 0,
        ReadDepth::PartialWindow => 1,
        ReadDepth::FullText => 2,
    }
}

/// Minimum relevance score required for a primary item to count as an independent
/// corroborating source family (excludes low-score noise hits).
pub const MIN_CORROBORATING_SCORE: f64 = 0.25;

/// Echo-chamber invariant: ONLY non-injected `EvidenceTier::Primary` items with
/// `relevance_score >= 0.25` contribute independent `source_family` votes.
/// `ScoutLead` items contribute strictly `0` votes.
pub fn count_independent_primary_families(items: &[EvidenceItem]) -> usize {
    let mut families = BTreeSet::new();
    for it in items {
        if it.tier == EvidenceTier::Primary
            && !it.injection_flagged
            && it.relevance_score >= MIN_CORROBORATING_SCORE
        {
            families.insert(it.source_family.clone());
        }
    }
    families.len()
}

#[cfg(test)]
mod gc_concurrency_tests {
    use super::*;

    fn write_test_ledger(path: &Path, updated_at: &str) {
        let mut ledger = SessionLedger::new("sid", "question");
        ledger.created_at = updated_at.to_string();
        ledger.updated_at = updated_at.to_string();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, serde_json::to_vec(&ledger).unwrap()).unwrap();
    }

    #[test]
    fn gc_apply_rechecks_expiry_under_lock_and_keeps_refreshed_session() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path();
        let json_path = cache.join("sessions").join("refreshed.json");
        let old_ts = (Utc::now() - chrono::Duration::days(30)).to_rfc3339();
        write_test_ledger(&json_path, &old_ts);

        let mut refreshed = false;
        let mut before_session = |path: &Path| {
            if !refreshed {
                refreshed = true;
                write_test_ledger(path, &Utc::now().to_rfc3339());
            }
        };
        let mut noop = |_path: &Path| {};
        let report = gc_cache_inner(cache, 14, true, &mut before_session, &mut noop).unwrap();

        assert!(refreshed);
        assert!(json_path.exists(), "refreshed session must not be deleted");
        assert_eq!(report.expired_sessions, 0);
        assert_eq!(report.expired_sessions_removed, 0);
        let saved: SessionLedger =
            serde_json::from_slice(&std::fs::read(&json_path).unwrap()).unwrap();
        assert_eq!(saved.question, "question");
    }

    #[test]
    fn gc_apply_rechecks_orphan_under_lock_and_keeps_lock_when_session_appears() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path();
        let sessions = cache.join("sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        let lock_path = sessions.join("reappeared.lock");
        let json_path = sessions.join("reappeared.json");
        std::fs::write(&lock_path, b"").unwrap();

        let mut before_orphan = |lock: &Path| {
            write_test_ledger(&lock.with_extension("json"), &Utc::now().to_rfc3339());
        };
        let mut noop = |_path: &Path| {};
        let report = gc_cache_inner(cache, 14, true, &mut noop, &mut before_orphan).unwrap();

        assert!(json_path.exists());
        assert!(lock_path.exists(), "lock for reappeared session must not be removed");
        assert_eq!(report.orphan_locks, 0);
        assert_eq!(report.orphan_locks_removed, 0);
    }

    #[cfg(unix)]
    #[test]
    fn lock_acquirer_verifies_inode_after_unlink_and_retries_new_path() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let lock_path = tmp.path().join("sessions").join("inode.lock");
        std::fs::create_dir_all(lock_path.parent().unwrap()).unwrap();
        let guard = acquire_file_lock(&lock_path).unwrap();
        let old_ino = std::fs::metadata(&lock_path).unwrap().ino();

        let hook_path = lock_path.clone();
        let mut held_guard = Some(guard);
        platform_lock::set_before_flock_test_hook(Some(Box::new(move || {
            if let Some(guard) = held_guard.take() {
                std::fs::remove_file(&hook_path).unwrap();
                drop(guard);
            }
        })));
        let new_guard = acquire_file_lock(&lock_path).unwrap();
        platform_lock::set_before_flock_test_hook(None);

        assert!(lock_path.exists(), "retry must recreate the lock path");
        let new_ino = std::fs::metadata(&lock_path).unwrap().ino();
        assert_ne!(old_ino, new_ino, "retry must acquire the new inode, not stale unlinked fd");
        assert!(new_guard.owns_path(&lock_path));
    }
}
