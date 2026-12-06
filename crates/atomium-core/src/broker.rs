use crate::sqlite_security::SecureSqliteConnection;
use anyhow::Result;
use atomium_protocol::{
    CandidateDiffSummary, CandidateSnapshot, CandidateStatus, ExportResult, FileChangeKind,
    FileDiffEntry, SnapshotFileEntry, WorkspaceImportLimits, WorkspaceSnapshot,
};
use rusqlite::params;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

mod fd;
mod gc;
mod names;
mod staging;
mod transaction;

const MAX_DIFF_TEXT_BYTES: usize = 256 * 1024;

/// Daemon-side hard ceilings for caller-supplied workspace import/freeze limits.
/// The defaults are lower; callers may tighten but never loosen beyond these caps.
pub const MAX_WORKSPACE_IMPORT_FILES: u32 = 16_384;
pub const MAX_WORKSPACE_IMPORT_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_WORKSPACE_IMPORT_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DIFF_LINES_PER_FILE: usize = 2000;
const MAX_WORKSPACE_IMPORT_DEPTH: usize = 64;
const MAX_WORKSPACE_IMPORT_DIRS: u32 = 4096;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("symlink_rejected: symlink not permitted at {0}")]
    SymlinkRejected(String),

    #[error("special_file_rejected: unsupported special file at {0}")]
    SpecialFileRejected(String),

    #[error("path_traversal_rejected: invalid relative path {0}")]
    PathTraversalRejected(String),

    #[error("reserved_path: {0}")]
    ReservedPath(String),
    #[error("case_fold_collision: {0}")]
    CaseFoldCollision(String),
    #[error("case_only_rename_unsupported: {0}")]
    CaseOnlyRename(String),

    #[error("limit_exceeded: {0}")]
    LimitExceeded(String),

    #[error("invalid_directory: {0}")]
    InvalidDirectory(String),

    #[error("not_found: {0}")]
    NotFound(String),

    #[error("digest_mismatch: {0}")]
    DigestMismatch(String),

    #[error("candidate_invalidated: {0}")]
    CandidateInvalidated(String),

    #[error("already_exported: {0}")]
    AlreadyExported(String),

    #[error("export_inconsistent: {0}")]
    ExportInconsistent(String),

    #[error("baseline_conflict: {detail}")]
    BaselineConflict {
        detail: String,
        expected_baseline_digest: String,
        actual_target_digest: String,
        drifted_paths: Vec<String>,
    },

    #[error("io_error: {0}")]
    Io(#[from] std::io::Error),

    #[error("storage_error: {0}")]
    Storage(String),
}

impl BrokerError {
    pub fn rpc_code(&self) -> i32 {
        match self {
            Self::BaselineConflict { .. } => -32010,
            Self::CandidateInvalidated(_) | Self::AlreadyExported(_) => -32011,
            Self::ExportInconsistent(_) => -32018,
            Self::ReservedPath(_)
            | Self::CaseFoldCollision(_)
            | Self::CaseOnlyRename(_)
            | Self::SymlinkRejected(_)
            | Self::SpecialFileRejected(_)
            | Self::PathTraversalRejected(_)
            | Self::LimitExceeded(_)
            | Self::InvalidDirectory(_) => -32012,
            Self::DigestMismatch(_) => -32001,
            Self::NotFound(_) => -32004,
            Self::Io(_) | Self::Storage(_) => -32000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ImportedTree {
    pub files: Vec<SnapshotFileEntry>,
    pub baseline_digest: String,
    pub file_count: u32,
    pub total_bytes: u64,
    pub excluded_count: u32,
}

/// Validates a relative path contains strictly normal segments (no `..`, `.`, empty segments, root, or NUL).
pub fn validate_relative_path(rel: &str) -> std::result::Result<PathBuf, BrokerError> {
    if rel.is_empty() || rel.contains('\0') || rel.starts_with('/') || rel.contains('\\') {
        return Err(BrokerError::PathTraversalRejected(rel.to_string()));
    }
    let mut clean = PathBuf::new();
    let mut count = 0usize;
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(BrokerError::PathTraversalRejected(rel.to_string()));
        }
        clean.push(seg);
        count += 1;
    }
    if count == 0 {
        return Err(BrokerError::PathTraversalRejected(rel.to_string()));
    }
    for comp in clean.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(BrokerError::PathTraversalRejected(rel.to_string()));
        }
    }
    Ok(clean)
}

/// Deterministically computes the SHA-256 tree digest over sorted file entries
/// (lexicographical relative path, file type `regular`, executable bit, byte length, content SHA-256).
pub fn compute_tree_digest(entries: &[SnapshotFileEntry]) -> String {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.relative_path.as_bytes().cmp(b.relative_path.as_bytes()));

    let mut hasher = Sha256::new();
    hasher.update(b"atomium-tree-v1\n");
    for entry in &sorted {
        hasher.update(entry.relative_path.as_bytes());
        hasher.update(b"\0regular\0");
        hasher.update(if entry.executable { b"1\0" } else { b"0\0" });
        hasher.update(entry.size_bytes.to_le_bytes());
        hasher.update(b"\0");
        hasher.update(entry.sha256.as_bytes());
        hasher.update(b"\n");
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn validate_workspace_import_limits(
    limits: &WorkspaceImportLimits,
) -> std::result::Result<(), BrokerError> {
    if limits.max_files > MAX_WORKSPACE_IMPORT_FILES {
        return Err(BrokerError::LimitExceeded(format!(
            "max_files {} exceeds daemon ceiling {}",
            limits.max_files, MAX_WORKSPACE_IMPORT_FILES
        )));
    }
    if limits.max_total_bytes > MAX_WORKSPACE_IMPORT_TOTAL_BYTES {
        return Err(BrokerError::LimitExceeded(format!(
            "max_total_bytes {} exceeds daemon ceiling {}",
            limits.max_total_bytes, MAX_WORKSPACE_IMPORT_TOTAL_BYTES
        )));
    }
    if limits.max_file_bytes > MAX_WORKSPACE_IMPORT_FILE_BYTES {
        return Err(BrokerError::LimitExceeded(format!(
            "max_file_bytes {} exceeds daemon ceiling {}",
            limits.max_file_bytes, MAX_WORKSPACE_IMPORT_FILE_BYTES
        )));
    }
    Ok(())
}

#[cfg(test)]
fn scan_directory_tree(
    root: &Path,
    limits: &WorkspaceImportLimits,
) -> std::result::Result<(Vec<SnapshotFileEntry>, u64, u32), BrokerError> {
    scan(&fd::Dir::workspace(root)?, limits, false)
}

fn scan(
    root: &fd::Dir,
    limits: &WorkspaceImportLimits,
    candidate: bool,
) -> Result<(Vec<SnapshotFileEntry>, u64, u32), BrokerError> {
    scan_into(root, limits, candidate, &[])
}

fn scan_into(
    root: &fd::Dir,
    limits: &WorkspaceImportLimits,
    candidate: bool,
    destinations: &[(fd::Dir, bool)],
) -> Result<(Vec<SnapshotFileEntry>, u64, u32), BrokerError> {
    scan_into_excluding(root, limits, candidate, destinations, &[], None)
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq)]
enum ChunkRead {
    Scan,
    Diff,
}

#[cfg(test)]
type ChunkHook = (ChunkRead, Box<dyn FnOnce()>);

#[cfg(test)]
thread_local! {
    static CHUNK_HOOK: std::cell::RefCell<Option<ChunkHook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_chunk_hook(point: ChunkRead) {
    CHUNK_HOOK.with_borrow_mut(|hook| {
        if hook.as_ref().is_some_and(|(at, _)| *at == point) {
            (hook.take().unwrap().1)();
        }
    });
}

fn controller_overlap() -> BrokerError {
    BrokerError::InvalidDirectory("workspace source overlaps controller storage".into())
}

fn scan_into_excluding(
    root: &fd::Dir,
    limits: &WorkspaceImportLimits,
    candidate: bool,
    destinations: &[(fd::Dir, bool)],
    excluded_identities: &[fd::Id],
    controller: Option<fd::Id>,
) -> Result<(Vec<SnapshotFileEntry>, u64, u32), BrokerError> {
    struct Scan<'a> {
        excluded_identities: &'a [fd::Id],
        controller: Option<fd::Id>,
        destinations: &'a [(fd::Dir, bool)],
        buffer: [u8; 64 * 1024],
        limits: &'a WorkspaceImportLimits,
        candidate: bool,
        files: Vec<SnapshotFileEntry>,
        total: u64,
        excluded: u32,
        dirs: u32,
    }
    impl Scan<'_> {
        fn walk(
            &mut self,
            dir: &fd::Dir,
            prefix: &str,
            depth: usize,
            names_only: bool,
        ) -> Result<(), BrokerError> {
            if depth > MAX_WORKSPACE_IMPORT_DEPTH {
                return Err(BrokerError::LimitExceeded("directory depth".into()));
            }
            if self.dirs > MAX_WORKSPACE_IMPORT_DIRS {
                return Err(BrokerError::LimitExceeded("directory count".into()));
            }
            let mut spellings = BTreeSet::new();
            for name in dir.names()? {
                let rel = format!("{prefix}{name}");
                validate_relative_path(&rel)?;
                if !spellings.insert(names::key(&name)) {
                    return Err(BrokerError::CaseFoldCollision(rel));
                }
                let reserved = names::reserved(&name);
                if reserved && self.candidate {
                    return Err(BrokerError::ReservedPath(rel));
                }
                let stat = dir
                    .stat(&name)?
                    .ok_or_else(|| BrokerError::InvalidDirectory(rel.clone()))?;
                if self.controller == Some(fd::stat_id(&stat)) {
                    return Err(controller_overlap());
                }
                if self.excluded_identities.contains(&fd::stat_id(&stat)) {
                    continue;
                }
                let kind = stat.st_mode & libc::S_IFMT;
                if (reserved && matches!(kind, libc::S_IFREG | libc::S_IFDIR))
                    || (!self.candidate && kind == libc::S_IFDIR && names::cache(&name))
                {
                    self.excluded += 1;
                    continue;
                }
                // Under an excluded candidate cache only names enter policy checks.
                // No file contents or symlink targets from that subtree are read.
                if names_only && kind != libc::S_IFDIR {
                    continue;
                }
                match kind {
                    libc::S_IFLNK => return Err(BrokerError::SymlinkRejected(rel)),
                    libc::S_IFDIR => {
                        self.dirs += 1;
                        let child = dir.child(&name)?;
                        if !fd::same_stat(&stat, &child.0)? {
                            return Err(BrokerError::InvalidDirectory(rel));
                        }
                        self.walk(
                            &child,
                            &format!("{rel}/"),
                            depth + 1,
                            names_only || names::cache(&name),
                        )?;
                    }
                    libc::S_IFREG => {
                        if self.files.len() >= self.limits.max_files as usize {
                            return Err(BrokerError::LimitExceeded("file count".into()));
                        }
                        let file = dir.regular(&name)?;
                        if !fd::same_stat(&stat, &file)? {
                            return Err(BrokerError::InvalidDirectory(rel));
                        }
                        let limit = self
                            .limits
                            .max_file_bytes
                            .min(self.limits.max_total_bytes - self.total);
                        let limit_name = if limit == self.limits.max_file_bytes {
                            "max_file_bytes"
                        } else {
                            "max_total_bytes"
                        };
                        let before = file.metadata()?;
                        if before.len() > limit {
                            return Err(BrokerError::LimitExceeded(limit_name.into()));
                        }
                        let executable = before.permissions().mode() & 0o111 != 0;
                        let mut outputs = Vec::new();
                        for (root, read_only) in self.destinations {
                            let parent = root.parent(&rel, true)?.expect("creation requested");
                            let output = parent.create(transaction::leaf(&rel))?;
                            outputs.push((parent, output, *read_only));
                        }
                        let mut source = &file;
                        let mut size_bytes = 0_u64;
                        let mut hash = Sha256::new();
                        loop {
                            let left = limit - size_bytes;
                            let chunk =
                                (self.buffer.len() as u64).min(left.saturating_add(1)) as usize;
                            let n = match source.read(&mut self.buffer[..chunk]) {
                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                result => result?,
                            };
                            if n == 0 {
                                break;
                            }
                            if n as u64 > left {
                                return Err(BrokerError::LimitExceeded(limit_name.into()));
                            }
                            size_bytes += n as u64;
                            hash.update(&self.buffer[..n]);
                            for (_, output, _) in &mut outputs {
                                output.write_all(&self.buffer[..n])?;
                            }
                            #[cfg(test)]
                            run_chunk_hook(ChunkRead::Scan);
                        }
                        let after = file.metadata()?;
                        if after.nlink() != 1
                            || before.len() != size_bytes
                            || after.len() != size_bytes
                            || (after.mode() & 0o111 != 0) != executable
                            || dir.stat(&name)?.as_ref().map(fd::stat_id)
                                != Some(fd::stat_id(&stat))
                            || before.ctime() != after.ctime()
                            || before.ctime_nsec() != after.ctime_nsec()
                        {
                            return Err(BrokerError::InvalidDirectory(
                                "file changed while reading".into(),
                            ));
                        }
                        for (parent, output, read_only) in outputs {
                            let mode = match (read_only, executable) {
                                (true, true) => 0o500,
                                (true, false) => 0o400,
                                (false, true) => 0o700,
                                (false, false) => 0o600,
                            };
                            output.set_permissions(fs::Permissions::from_mode(mode))?;
                            if read_only {
                                output.sync_all()?;
                                parent.0.sync_all()?;
                            }
                        }
                        self.total += size_bytes;
                        self.files.push(SnapshotFileEntry {
                            relative_path: rel,
                            size_bytes,
                            executable,
                            sha256: hex::encode(hash.finalize()),
                        });
                    }
                    _ => return Err(BrokerError::SpecialFileRejected(rel)),
                }
            }
            Ok(())
        }
    }
    let mut scan = Scan {
        excluded_identities,
        controller,
        destinations,
        buffer: [0; 64 * 1024],
        limits,
        candidate,
        files: Vec::new(),
        total: 0,
        excluded: 0,
        dirs: 0,
    };
    scan.walk(root, "", 0, false)?;
    scan.files
        .sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok((scan.files, scan.total, scan.excluded))
}

/// Publish a fully staged sibling tree and restore the previous generation if
/// persisting its metadata fails. All renames stay below the pinned parent.
fn publish_tree<T>(
    staged: &Path,
    destination: &Path,
    persist: impl FnOnce() -> Result<T, BrokerError>,
) -> Result<T, BrokerError> {
    let destination = fd::absolute(destination)?;
    let staged = fd::absolute(staged)?;
    let parent = fd::Dir::root(destination.parent().expect("absolute destination"))?;
    if staged.parent() != destination.parent() {
        return Err(BrokerError::InvalidDirectory(
            "staging parent differs".into(),
        ));
    }
    let source = staged
        .file_name()
        .and_then(|s| s.to_str())
        .expect("staging leaf");
    let target = destination
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| BrokerError::InvalidDirectory("destination leaf".into()))?;
    let existing = parent.stat(target)?.is_some();
    if existing {
        parent.child(target)?;
    }
    parent.move_entry(source, target, existing)?;
    match persist() {
        Ok(result) => {
            if existing {
                parent.remove_tree(source)?;
            }
            Ok(result)
        }
        Err(error) => {
            if existing {
                parent.move_entry(source, target, true)?;
            } else {
                parent.move_entry(target, source, false)?;
            }
            Err(error)
        }
    }
}

fn staging_sibling(destination: &Path) -> Result<PrivateTree, BrokerError> {
    let absolute = fd::absolute(destination)?;
    let parent = absolute
        .parent()
        .ok_or_else(|| BrokerError::InvalidDirectory("destination parent".into()))?;
    let name = format!(".staging-{}", uuid::Uuid::now_v7());
    PrivateTree::create(parent, &name)
}

/// Validate and copy regular files from `source_dir` into `dest_dir`, enforcing symlink,
/// special-file, traversal, exclusion, and size/count rules.
pub fn import_workspace(
    source_dir: &Path,
    dest_dir: &Path,
    limits: &WorkspaceImportLimits,
) -> std::result::Result<ImportedTree, BrokerError> {
    validate_workspace_import_limits(limits)?;
    let staging = staging_sibling(dest_dir)?;
    let (files, total_bytes, excluded_count) = scan_into_excluding(
        &fd::Dir::workspace(source_dir)?,
        limits,
        false,
        &[(fd::Dir::root(staging.path())?, false)],
        &staging.lease.identities(),
        None,
    )?;
    publish_tree(staging.path(), dest_dir, || Ok(()))?;

    let baseline_digest = compute_tree_digest(&files);
    let file_count = files.len() as u32;

    Ok(ImportedTree {
        files,
        baseline_digest,
        file_count,
        total_bytes,
        excluded_count,
    })
}

fn is_probably_binary(bytes: &[u8]) -> bool {
    if bytes.contains(&0) {
        return true;
    }
    std::str::from_utf8(bytes).is_err()
}

/// Produces a deterministic unified diff between two UTF-8 strings.
fn unified_diff_text(rel_path: &str, old_text: Option<&str>, new_text: Option<&str>) -> String {
    let old_lines: Vec<&str> = old_text.map(|s| s.lines().collect()).unwrap_or_default();
    let new_lines: Vec<&str> = new_text.map(|s| s.lines().collect()).unwrap_or_default();

    let mut out = String::new();
    match (old_text, new_text) {
        (None, Some(_)) => {
            out.push_str("--- /dev/null\n");
            out.push_str(&format!("+++ b/{rel_path}\n"));
            out.push_str(&format!("@@ -0,0 +1,{} @@\n", new_lines.len()));
            for line in &new_lines {
                out.push('+');
                out.push_str(line);
                out.push('\n');
            }
            return out;
        }
        (Some(_), None) => {
            out.push_str(&format!("--- a/{rel_path}\n"));
            out.push_str("+++ /dev/null\n");
            out.push_str(&format!("@@ -1,{} +0,0 @@\n", old_lines.len()));
            for line in &old_lines {
                out.push('-');
                out.push_str(line);
                out.push('\n');
            }
            return out;
        }
        (None, None) => return out,
        (Some(_), Some(_)) => {}
    }

    out.push_str(&format!("--- a/{rel_path}\n"));
    out.push_str(&format!("+++ b/{rel_path}\n"));

    // For very large files, fall back to a bounded whole-file hunk to avoid O(N*M) memory.
    if old_lines.len() > MAX_DIFF_LINES_PER_FILE || new_lines.len() > MAX_DIFF_LINES_PER_FILE {
        out.push_str(&format!(
            "@@ -1,{} +1,{} @@\n",
            old_lines.len(),
            new_lines.len()
        ));
        for line in old_lines.iter().take(100) {
            out.push('-');
            out.push_str(line);
            out.push('\n');
        }
        if old_lines.len() > 100 {
            out.push_str(&format!(
                "... ({} more removed lines)\n",
                old_lines.len() - 100
            ));
        }
        for line in new_lines.iter().take(100) {
            out.push('+');
            out.push_str(line);
            out.push('\n');
        }
        if new_lines.len() > 100 {
            out.push_str(&format!(
                "... ({} more added lines)\n",
                new_lines.len() - 100
            ));
        }
        return out;
    }

    // Standard LCS diff for clean, deterministic line-level unified output.
    let m = old_lines.len();
    let n = new_lines.len();
    let mut dp = vec![vec![0u32; n + 1]; m + 1];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            if old_lines[i] == new_lines[j] {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }

    #[derive(Clone, Copy)]
    enum Op<'a> {
        Equal(&'a str),
        Delete(&'a str),
        Insert(&'a str),
    }

    let mut ops = Vec::with_capacity(m + n);
    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        if old_lines[i] == new_lines[j] {
            ops.push(Op::Equal(old_lines[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(Op::Delete(old_lines[i]));
            i += 1;
        } else {
            ops.push(Op::Insert(new_lines[j]));
            j += 1;
        }
    }
    while i < m {
        ops.push(Op::Delete(old_lines[i]));
        i += 1;
    }
    while j < n {
        ops.push(Op::Insert(new_lines[j]));
        j += 1;
    }

    out.push_str(&format!("@@ -1,{m} +1,{n} @@\n"));
    for op in ops {
        match op {
            Op::Equal(l) => {
                out.push(' ');
                out.push_str(l);
                out.push('\n');
            }
            Op::Delete(l) => {
                out.push('-');
                out.push_str(l);
                out.push('\n');
            }
            Op::Insert(l) => {
                out.push('+');
                out.push_str(l);
                out.push('\n');
            }
        }
    }
    out
}

fn diff_text(dir: &fd::Dir, entry: &SnapshotFileEntry) -> Result<Option<Vec<u8>>, BrokerError> {
    if entry.size_bytes > MAX_WORKSPACE_IMPORT_FILE_BYTES {
        return Err(BrokerError::LimitExceeded("max_file_bytes".into()));
    }
    if entry.size_bytes <= MAX_DIFF_TEXT_BYTES as u64 {
        let bytes = transaction::snapshot_bytes(dir, entry)?;
        return Ok((!is_probably_binary(&bytes)).then_some(bytes));
    }
    names::allowed(&entry.relative_path)?;
    let parent = dir
        .parent(&entry.relative_path, false)?
        .ok_or_else(|| BrokerError::DigestMismatch(entry.relative_path.clone()))?;
    let leaf = transaction::leaf(&entry.relative_path);
    parent.exact(leaf)?;
    let stat = parent
        .stat(leaf)?
        .ok_or_else(|| BrokerError::DigestMismatch(entry.relative_path.clone()))?;
    let mut file = parent.regular(leaf)?;
    let before = file.metadata()?;
    if !fd::same_stat(&stat, &file)?
        || before.len() != entry.size_bytes
        || (before.mode() & 0o111 != 0) != entry.executable
    {
        return Err(BrokerError::DigestMismatch(entry.relative_path.clone()));
    }
    let mut buffer = [0; 64 * 1024];
    let mut hash = Sha256::new();
    let mut total = 0_u64;
    loop {
        let n = match file.read(&mut buffer) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > entry.size_bytes {
            return Err(BrokerError::DigestMismatch(entry.relative_path.clone()));
        }
        hash.update(&buffer[..n]);
        #[cfg(test)]
        run_chunk_hook(ChunkRead::Diff);
    }
    let after = file.metadata()?;
    if total != entry.size_bytes
        || hex::encode(hash.finalize()) != entry.sha256
        || after.nlink() != 1
        || parent.stat(leaf)?.as_ref().map(fd::stat_id) != Some(fd::stat_id(&stat))
        || after.len() != total
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || (after.mode() & 0o111 != 0) != entry.executable
    {
        return Err(BrokerError::DigestMismatch(entry.relative_path.clone()));
    }
    Ok(None)
}

fn compute_diff_summary(
    baseline_dir: &Path,
    baseline_files: &[SnapshotFileEntry],
    baseline_digest: &str,
    candidate_dir: &Path,
    candidate_files: &[SnapshotFileEntry],
    candidate_digest: &str,
) -> std::result::Result<CandidateDiffSummary, BrokerError> {
    let baseline = fd::Dir::root(baseline_dir)?;
    let frozen = fd::Dir::root(candidate_dir)?;
    let base_map: BTreeMap<&str, &SnapshotFileEntry> = baseline_files
        .iter()
        .map(|f| (f.relative_path.as_str(), f))
        .collect();
    let cand_map: BTreeMap<&str, &SnapshotFileEntry> = candidate_files
        .iter()
        .map(|f| (f.relative_path.as_str(), f))
        .collect();

    let mut all_paths: BTreeSet<&str> = BTreeSet::new();
    all_paths.extend(base_map.keys().copied());
    all_paths.extend(cand_map.keys().copied());

    let mut entries = Vec::new();
    let mut added_files = 0u32;
    let mut modified_files = 0u32;
    let mut deleted_files = 0u32;
    let mut combined_diff = String::new();

    for rel_path in all_paths {
        let b = base_map.get(rel_path).copied();
        let c = cand_map.get(rel_path).copied();

        match (b, c) {
            (None, Some(cf)) => {
                added_files += 1;
                let bytes = diff_text(&frozen, cf)?;
                let is_bin = bytes.is_none();
                let file_diff = if is_bin {
                    combined_diff.push_str(&format!("Binary file b/{rel_path} added\n"));
                    None
                } else {
                    let text = std::str::from_utf8(bytes.as_deref().expect("text file"))
                        .expect("validated UTF-8");
                    let d = unified_diff_text(rel_path, None, Some(text));
                    combined_diff.push_str(&d);
                    Some(d)
                };
                entries.push(FileDiffEntry {
                    relative_path: rel_path.to_string(),
                    kind: FileChangeKind::Added,
                    baseline_sha256: None,
                    candidate_sha256: Some(cf.sha256.clone()),
                    baseline_executable: None,
                    candidate_executable: Some(cf.executable),
                    is_binary: is_bin,
                    unified_diff: file_diff,
                });
            }
            (Some(bf), None) => {
                deleted_files += 1;
                let bytes = diff_text(&baseline, bf)?;
                let is_bin = bytes.is_none();
                let file_diff = if is_bin {
                    combined_diff.push_str(&format!("Binary file a/{rel_path} deleted\n"));
                    None
                } else {
                    let text = std::str::from_utf8(bytes.as_deref().expect("text file"))
                        .expect("validated UTF-8");
                    let d = unified_diff_text(rel_path, Some(text), None);
                    combined_diff.push_str(&d);
                    Some(d)
                };
                entries.push(FileDiffEntry {
                    relative_path: rel_path.to_string(),
                    kind: FileChangeKind::Deleted,
                    baseline_sha256: Some(bf.sha256.clone()),
                    candidate_sha256: None,
                    baseline_executable: Some(bf.executable),
                    candidate_executable: None,
                    is_binary: is_bin,
                    unified_diff: file_diff,
                });
            }
            (Some(bf), Some(cf)) if bf.sha256 != cf.sha256 || bf.executable != cf.executable => {
                modified_files += 1;
                let old_bytes = diff_text(&baseline, bf)?;
                let new_bytes = diff_text(&frozen, cf)?;
                let is_bin = old_bytes.is_none() || new_bytes.is_none();
                let file_diff = if is_bin {
                    combined_diff.push_str(&format!(
                        "Binary files a/{rel_path} and b/{rel_path} differ\n"
                    ));
                    None
                } else {
                    let old_t = std::str::from_utf8(old_bytes.as_deref().expect("text file"))
                        .expect("validated UTF-8");
                    let new_t = std::str::from_utf8(new_bytes.as_deref().expect("text file"))
                        .expect("validated UTF-8");
                    let mut d = if bf.sha256 != cf.sha256 {
                        unified_diff_text(rel_path, Some(old_t), Some(new_t))
                    } else {
                        String::new()
                    };
                    if bf.executable != cf.executable {
                        d.push_str(&format!(
                            "mode change {}: executable {} -> {}\n",
                            rel_path, bf.executable, cf.executable
                        ));
                    }
                    combined_diff.push_str(&d);
                    Some(d)
                };
                entries.push(FileDiffEntry {
                    relative_path: rel_path.to_string(),
                    kind: FileChangeKind::Modified,
                    baseline_sha256: Some(bf.sha256.clone()),
                    candidate_sha256: Some(cf.sha256.clone()),
                    baseline_executable: Some(bf.executable),
                    candidate_executable: Some(cf.executable),
                    is_binary: is_bin,
                    unified_diff: file_diff,
                });
            }
            _ => {}
        }
    }

    let patch_digest = patch_digest(baseline_digest, candidate_digest, &entries);
    Ok(CandidateDiffSummary {
        added_files,
        modified_files,
        deleted_files,
        patch_digest,
        unified_diff: combined_diff,
        entries,
    })
}

fn patch_digest(
    baseline_digest: &str,
    candidate_digest: &str,
    entries: &[FileDiffEntry],
) -> String {
    // Deterministic patch digest over baseline, candidate, and every change entry.
    let mut hasher = Sha256::new();
    hasher.update(b"atomium-patch-v1\n");
    hasher.update(baseline_digest.as_bytes());
    hasher.update(b"\n");
    hasher.update(candidate_digest.as_bytes());
    hasher.update(b"\n");
    for e in entries {
        let kind_tag = match e.kind {
            FileChangeKind::Added => "A",
            FileChangeKind::Modified => "M",
            FileChangeKind::Deleted => "D",
        };
        hasher.update(kind_tag.as_bytes());
        hasher.update(b"\0");
        hasher.update(e.relative_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(e.baseline_sha256.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"\0");
        hasher.update(e.candidate_sha256.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"\0");
        hasher.update(match e.baseline_executable {
            Some(true) => b"1",
            Some(false) => b"0",
            None => b"-",
        });
        hasher.update(b"\0");
        hasher.update(match e.candidate_executable {
            Some(true) => b"1",
            Some(false) => b"0",
            None => b"-",
        });
        hasher.update(b"\n");
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn find_drifted_paths(expected: &[SnapshotFileEntry], actual: &[SnapshotFileEntry]) -> Vec<String> {
    let exp_map: BTreeMap<&str, &SnapshotFileEntry> = expected
        .iter()
        .map(|f| (f.relative_path.as_str(), f))
        .collect();
    let act_map: BTreeMap<&str, &SnapshotFileEntry> = actual
        .iter()
        .map(|f| (f.relative_path.as_str(), f))
        .collect();
    let mut paths: BTreeSet<&str> = BTreeSet::new();
    paths.extend(exp_map.keys().copied());
    paths.extend(act_map.keys().copied());

    let mut drifted = Vec::new();
    for p in paths {
        match (exp_map.get(p), act_map.get(p)) {
            (Some(e), Some(a)) if e.sha256 == a.sha256 && e.executable == a.executable => {}
            _ => drifted.push(p.to_string()),
        }
    }
    drifted
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ExportJournalOperation {
    #[serde(default)]
    prepared: bool,
    op: String,
    final_path: String,
    temp_path: Option<String>,
    backup_path: Option<String>,
    expected_sha256: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ExportJournal {
    #[serde(default)]
    evidence: Option<transaction::Evidence>,
    phase: String,
    export_id: String,
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default)]
    receipt: Option<ExportResult>,
    workspace_id: String,
    target_dir: String,
    operations: Vec<ExportJournalOperation>,
    done_ops: Vec<usize>,
    post_verify_ok: Option<bool>,
    error: Option<String>,
}

fn write_export_journal(export_dir: &Path, journal: &ExportJournal) -> std::io::Result<()> {
    #[cfg(test)]
    if EXPORT_JOURNAL_FAIL_PHASE.with(|hook| {
        hook.borrow()
            .as_deref()
            .is_some_and(|phases| phases.split(',').any(|phase| phase == journal.phase))
    }) && EXPORT_JOURNAL_FAIL_AFTER_OPS.with(|hook| journal.done_ops.len() >= hook.get())
    {
        return Err(std::io::Error::other("injected journal write failure"));
    }
    let dir = fd::Dir::ensure(export_dir).map_err(std::io::Error::other)?;
    let bytes = crate::private_paths::to_string(journal)
        .map_err(std::io::Error::other)?
        .into_bytes();
    if bytes.len() as u64 > MAX_WORKSPACE_IMPORT_TOTAL_BYTES {
        return Err(std::io::Error::other("journal too large"));
    }
    let mut file = dir.journal_temp().map_err(std::io::Error::other)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    dir.rename("journal.json.tmp", "journal.json")
        .map_err(std::io::Error::other)?;
    #[cfg(test)]
    if EXPORT_JOURNAL_FAIL_AFTER_RENAME
        .with(|hook| hook.borrow().as_deref() == Some(journal.phase.as_str()))
    {
        return Err(std::io::Error::other(
            "injected journal directory sync failure",
        ));
    }
    dir.0.sync_all()?;
    Ok(())
}

#[cfg(test)]
fn read_export_journal(path: &Path) -> std::result::Result<ExportJournal, BrokerError> {
    let parent = fd::Dir::root(
        path.parent()
            .ok_or_else(|| BrokerError::InvalidDirectory("journal needs parent".into()))?,
    )?;
    let file = parent.regular("journal.json")?;
    decode_journal(&file)
}

fn decode_journal(file: &File) -> Result<ExportJournal, BrokerError> {
    let bytes = fd::bytes(file, MAX_WORKSPACE_IMPORT_TOTAL_BYTES)?;
    crate::private_paths::from_str(
        std::str::from_utf8(&bytes).map_err(|e| BrokerError::Storage(e.to_string()))?,
    )
    .map_err(|e| BrokerError::Storage(e.to_string()))
}

#[cfg(test)]
fn record_temp_file_creation(file: &File, rollback: bool) {
    TEMP_FILE_CREATIONS.with(|created| {
        if let Some(counts) = created.borrow_mut().as_mut() {
            let metadata = file.metadata().expect("stat newly created temporary file");
            assert_eq!(
                metadata.len(),
                0,
                "check permissions before writing content"
            );
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            counts[usize::from(rollback)] += 1;
        }
    });
}

#[cfg(test)]
thread_local! {
    static TEMP_FILE_CREATIONS: std::cell::RefCell<Option<[usize; 2]>> = const { std::cell::RefCell::new(None) };
    static EXPORT_JOURNAL_FAIL_PHASE: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
    static EXPORT_JOURNAL_FAIL_AFTER_OPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static EXPORT_JOURNAL_FAIL_AFTER_RENAME: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
    static EXPORT_ROLLBACK_FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static EXPORT_COMPLETION_FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static EXPORT_INCONSISTENCY_FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static EXPORT_POST_VERIFY_FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static EXPORT_PREPARE_FAIL_AT_OP: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
    static EXPORT_COMMIT_FAIL_AFTER_OPS: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

fn export_file_mode(existing_mode: Option<u32>, executable: bool) -> u32 {
    if let Some(mode) = existing_mode {
        let preserved = mode & 0o777;
        if executable {
            let x_from_read = (preserved & 0o444) >> 2;
            let existing_x = preserved & 0o111;
            let allowed_x = if existing_x == 0 {
                x_from_read
            } else {
                existing_x & x_from_read
            };
            (preserved & !0o111) | allowed_x
        } else {
            preserved & !0o111
        }
    } else if executable {
        0o755
    } else {
        0o644
    }
}

fn export_receipt(candidate: &CandidateSnapshot, approval_id: &str, target: &Path) -> ExportResult {
    ExportResult {
        exported: true,
        approval_id: approval_id.to_string(),
        candidate_id: candidate.candidate_id.clone(),
        workspace_id: candidate.workspace_id.clone(),
        target_dir: target.to_string_lossy().into_owned(),
        baseline_digest: candidate.baseline_digest.clone(),
        candidate_digest: candidate.candidate_digest.clone(),
        patch_digest: candidate.patch_digest.clone(),
        applied_added: candidate.diff.added_files,
        applied_modified: candidate.diff.modified_files,
        applied_deleted: candidate.diff.deleted_files,
        post_verify_ok: Some(true),
        exported_at_ms: now_ms(),
    }
}

/// Owns one freshly created tree until it has been durably published.
pub struct PrivateTree {
    path: Option<PathBuf>,
    lease: staging::Lease,
}
impl PrivateTree {
    fn create(parent: &Path, name: &str) -> Result<Self, BrokerError> {
        Self::create_owned(parent, name, None)
    }
    fn create_owned(parent: &Path, name: &str, owner: Option<&str>) -> Result<Self, BrokerError> {
        let lease = staging::Lease::create(parent, name, owner)?;
        Ok(Self {
            path: Some(parent.join(name)),
            lease,
        })
    }
    pub fn path(&self) -> &Path {
        self.path.as_deref().expect("owned staging")
    }
}
impl Drop for PrivateTree {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            if self.lease.remove_tree(path).is_err() {
                self.lease.published = true;
                eprintln!("broker_staging_cleanup_failed");
            }
        }
    }
}

pub struct PreparedCandidate {
    pub snapshot: CandidateSnapshot,
    tree: PrivateTree,
}
impl PreparedCandidate {
    fn keep(mut self) -> CandidateSnapshot {
        self.tree.path.take();
        self.snapshot
    }
}

pub struct WorkspaceBroker {
    db_path: PathBuf,
    broker_dir: PathBuf,
    gc_owner: String,
    pending_exports: Mutex<BTreeMap<String, BTreeSet<String>>>,
    candidate_files: Mutex<()>,
    broker_root: fd::Dir,
}

impl WorkspaceBroker {
    pub fn open(db_path: impl AsRef<Path>, broker_dir: impl AsRef<Path>) -> Result<Self> {
        let db_path = db_path.as_ref().to_path_buf();
        let broker_dir = fd::absolute(broker_dir.as_ref())?;
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let broker_root = fd::Dir::ensure(&broker_dir)?;
        broker_root
            .0
            .set_permissions(fs::Permissions::from_mode(0o700))?;

        let conn = SecureSqliteConnection::open(&db_path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS broker_gc_owner (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                owner_id TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS workspace_snapshots (
                workspace_id     TEXT PRIMARY KEY,
                source_dir       TEXT NOT NULL,
                baseline_digest  TEXT NOT NULL,
                snapshot_json    TEXT NOT NULL,
                created_at_ms    INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_workspace_snapshots_created
                ON workspace_snapshots(created_at_ms DESC);

            CREATE TABLE IF NOT EXISTS workspace_vm_generation (
                workspace_id TEXT NOT NULL, run_id TEXT PRIMARY KEY, baseline_digest TEXT NOT NULL, credential_guard TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS candidate_snapshots (
                candidate_id     TEXT PRIMARY KEY,
                workspace_id     TEXT NOT NULL,
                run_id           TEXT,
                candidate_digest TEXT NOT NULL,
                status           TEXT NOT NULL,
                snapshot_json    TEXT NOT NULL,
                created_at_ms    INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_candidate_snapshots_workspace
                ON candidate_snapshots(workspace_id, created_at_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_candidate_snapshots_digest
                ON candidate_snapshots(candidate_digest);

            CREATE TABLE IF NOT EXISTS export_receipts (
                approval_id      TEXT PRIMARY KEY,
                candidate_id     TEXT NOT NULL,
                workspace_id     TEXT NOT NULL,
                receipt_json     TEXT NOT NULL,
                exported_at_ms   INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS workspace_export_inconsistencies (
                workspace_id     TEXT PRIMARY KEY,
                reason           TEXT NOT NULL,
                created_at_ms    INTEGER NOT NULL
            );
            "#,
        )?;

        conn.execute(
            "INSERT OR IGNORE INTO broker_gc_owner VALUES (1,?1)",
            [uuid::Uuid::now_v7().to_string()],
        )?;
        let gc_owner = conn.query_row(
            "SELECT owner_id FROM broker_gc_owner WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let broker = Self {
            db_path,
            gc_owner,
            broker_dir,
            pending_exports: Mutex::new(BTreeMap::new()),
            candidate_files: Mutex::new(()),
            broker_root,
        };
        broker.visit_journals(|_, journal| {
            if journal.phase != "committed" && journal.phase != "rolled_back" {
                broker.track_pending_export(&journal);
            }
        })?;
        broker.prune_invalidated_candidates(None)?;
        broker.reap_orphan_staging()?;
        Ok(broker)
    }

    fn visit_journals(
        &self,
        mut visit: impl FnMut(PathBuf, ExportJournal),
    ) -> Result<(), BrokerError> {
        let exports = self.broker_dir.join("exports");
        let root = match fd::Dir::root(&exports) {
            Err(BrokerError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            result => result?,
        };

        for name in root.names()? {
            let dir = root.child(&name)?;
            let path = exports.join(&name);
            let file = match dir.regular("journal.json") {
                Err(BrokerError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
                result => result?,
            };
            let journal = decode_journal(&file)?;
            visit(path, journal);
        }
        Ok(())
    }

    pub fn import_and_record(
        &self,
        source_dir: &Path,
        workspace_id: Option<String>,
        limits: Option<WorkspaceImportLimits>,
    ) -> std::result::Result<WorkspaceSnapshot, BrokerError> {
        let limits = limits.unwrap_or_default();
        let ws_id = workspace_id.unwrap_or_else(|| format!("ws-{}", uuid::Uuid::now_v7()));
        validate_broker_id("workspace_id", &ws_id)?;

        let canonical_source = fd::absolute(source_dir)?;
        let source = fd::Dir::workspace(&canonical_source)?;
        validate_workspace_import_limits(&limits)?;
        let controller = fd::id(&self.broker_root.0)?;
        if source.has_ancestor(controller)? || self.broker_root.has_ancestor(fd::id(&source.0)?)? {
            return Err(controller_overlap());
        }
        let mut conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        conn.pragma_update(None, "busy_timeout", 5000)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        check_workspace_spelling(&conn, &ws_id)?;
        let workspaces = self.broker_dir.join("workspaces");
        {
            // Different databases can share the same namespace. Claim the on-disk
            // spelling under its directory lock before creating any generation.
            let namespace = fd::Dir::ensure(&workspaces)?;
            staging::flock(&namespace.0, libc::LOCK_EX)?;
            namespace.exact(&ws_id)?;
            if namespace.stat(&ws_id)?.is_none() {
                namespace.mkdir(&ws_id)?;
            }
        }
        let parent = workspaces.join(&ws_id);
        let staged = PrivateTree::create_owned(
            &parent,
            &format!(".staging-{}", uuid::Uuid::now_v7()),
            Some(&self.gc_owner),
        )?;
        let baseline_dir = staged.path().join("baseline");
        let working_dir = staged.path().join("working");
        let root = fd::Dir::root(staged.path())?;
        let destinations = [
            (root.mkdir("baseline")?, true),
            (root.mkdir("working")?, false),
        ];
        let (files, total_bytes, excluded_count) = scan_into_excluding(
            &source,
            &limits,
            false,
            &destinations,
            &[],
            Some(controller),
        )?;
        let snapshot = WorkspaceSnapshot {
            workspace_id: ws_id.clone(),
            source_dir: canonical_source.to_string_lossy().into_owned(),
            baseline_dir: baseline_dir.to_string_lossy().into_owned(),
            working_dir: working_dir.to_string_lossy().into_owned(),
            baseline_digest: compute_tree_digest(&files),
            file_count: files.len() as u32,
            total_bytes,
            excluded_count,
            files,
            created_at_ms: now_ms(),
        };

        let mut record =
            serde_json::to_value(&snapshot).map_err(|e| BrokerError::Storage(e.to_string()))?;
        record["broker_root_id"] = serde_json::to_value(fd::id(&source.0)?)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let json = crate::private_paths::to_string(&record)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        check_workspace_spelling(&tx, &ws_id)?;
        tx.execute(
            "DELETE FROM workspace_vm_generation WHERE workspace_id=?1",
            [&snapshot.workspace_id],
        )
        .map_err(|e| BrokerError::Storage(e.to_string()))?;
        tx.execute(
            r#"INSERT INTO workspace_snapshots (workspace_id, source_dir, baseline_digest, snapshot_json, created_at_ms)
               VALUES (?1, ?2, ?3, ?4, ?5)
               ON CONFLICT(workspace_id) DO UPDATE SET
                 source_dir = excluded.source_dir,
                 baseline_digest = excluded.baseline_digest,
                 snapshot_json = excluded.snapshot_json,
                 created_at_ms = excluded.created_at_ms"#,
            params![
                &snapshot.workspace_id,
                crate::private_paths::display_path(&snapshot.source_dir),
                &snapshot.baseline_digest,
                json,
                snapshot.created_at_ms
            ],
        )
        .map_err(|e| BrokerError::Storage(e.to_string()))?;

        tx.commit()
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut staged = staged;
        staged.path.take();
        staged.lease.published = true;
        drop(staged);
        self.collect_after_commit(Some(&snapshot.workspace_id));
        Ok(snapshot)
    }

    pub fn storage_dir(&self) -> &Path {
        &self.broker_dir
    }

    pub fn get_workspace(
        &self,
        workspace_id: &str,
    ) -> std::result::Result<Option<WorkspaceSnapshot>, BrokerError> {
        let conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT snapshot_json FROM workspace_snapshots WHERE workspace_id = ?1")
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![workspace_id])
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| BrokerError::Storage(e.to_string()))?
        {
            let json: String = row
                .get(0)
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            let snap: WorkspaceSnapshot = crate::private_paths::from_str(&json)
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            Ok(Some(snap))
        } else {
            Ok(None)
        }
    }

    pub fn list_workspaces(&self) -> std::result::Result<Vec<WorkspaceSnapshot>, BrokerError> {
        let conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT snapshot_json FROM workspace_snapshots ORDER BY created_at_ms DESC, workspace_id DESC",
            )
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let items = stmt
            .query_map([], |r| {
                let json: String = r.get(0)?;
                crate::private_paths::from_str::<WorkspaceSnapshot>(&json).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })
            })
            .map_err(|e| BrokerError::Storage(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        Ok(items)
    }

    /// Freezes `run_workspace_dir` (or workspace's `working_dir`) into a controller-owned read-only
    /// candidate snapshot, computes deterministic `candidate_digest` and `patch_digest`, persists it,
    /// and invalidates any previous `Frozen` candidates for the same workspace.
    ///
    /// Returns `(new_candidate, invalidated_candidate_ids)`.
    pub fn freeze_candidate(
        &self,
        workspace_id: &str,
        run_workspace_dir: Option<&Path>,
        run_id: Option<String>,
        limits: Option<WorkspaceImportLimits>,
    ) -> std::result::Result<(CandidateSnapshot, Vec<String>), BrokerError> {
        let workspace = self.get_workspace(workspace_id)?.ok_or_else(|| {
            BrokerError::NotFound(format!("workspace_id not found: {workspace_id}"))
        })?;

        let working = run_workspace_dir.unwrap_or_else(|| Path::new(&workspace.working_dir));
        let pending = self.prepare_candidate(
            &workspace,
            working,
            run_id,
            limits.unwrap_or_default(),
            &self.broker_dir.join("candidates"),
        )?;
        let invalidated = self.invalidate_workspace_candidates(workspace_id)?;
        self.upsert_candidate(&pending.snapshot)?;
        Ok((pending.keep(), invalidated))
    }

    pub fn vm_workspace_run(&self, workspace_id: &str) -> Result<Option<String>> {
        use rusqlite::OptionalExtension;
        Ok(SecureSqliteConnection::open(&self.db_path)?
            .query_row(
                "SELECT run_id FROM workspace_vm_generation WHERE workspace_id=?1 ORDER BY rowid DESC LIMIT 1",
                [workspace_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    fn stream_root(&self) -> Result<PathBuf, BrokerError> {
        let db = fd::absolute(&self.db_path)?;
        Ok(self
            .broker_dir
            .join("vm-streams")
            .join(hex::encode(Sha256::digest(
                db.as_os_str().as_encoded_bytes(),
            ))))
    }

    /// Called under the daemon instance lock, before accepting any connections.
    pub fn recover_unpublished_trees(&self) -> Result<(), BrokerError> {
        for (directory, prefix) in [("streams", ""), ("candidates", "cand-")] {
            let root = match fd::Dir::root(&self.stream_root()?.join(directory)) {
                Err(BrokerError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
                other => other?,
            };
            for name in root.names()? {
                if name
                    .strip_prefix(prefix)
                    .and_then(|id| uuid::Uuid::parse_str(id).ok())
                    .is_none()
                {
                    continue;
                }
                if directory == "streams" || self.get_candidate(&name)?.is_none() {
                    root.remove_tree(&name)?;
                }
            }
        }
        Ok(())
    }

    pub fn bind_vm_workspace(
        &self,
        ws: &WorkspaceSnapshot,
        run_id: &str,
        guard: &str,
    ) -> Result<()> {
        SecureSqliteConnection::open(&self.db_path)?.execute(
            "INSERT INTO workspace_vm_generation VALUES (?1,?2,?3,?4)",
            params![ws.workspace_id, run_id, ws.baseline_digest, guard],
        )?;
        Ok(())
    }

    pub fn vm_binding_matches(&self, ws: &str, run: &str, baseline: &str) -> Result<bool> {
        Ok(SecureSqliteConnection::open(&self.db_path)?.query_row(
            "SELECT EXISTS(SELECT 1 FROM workspace_vm_generation WHERE workspace_id=?1 AND run_id=?2 AND baseline_digest=?3)",params![ws,run,baseline],|r|r.get(0))?)
    }
    pub fn vm_credential_guard(&self, ws: &str, run: &str) -> Result<String> {
        Ok(SecureSqliteConnection::open(&self.db_path)?.query_row("SELECT credential_guard FROM workspace_vm_generation WHERE workspace_id=?1 AND run_id=?2",params![ws,run],|r|r.get(0))?)
    }
    pub fn save_vm_credential_guard(&self, ws: &str, run: &str, guard: &str) -> Result<()> {
        let c = SecureSqliteConnection::open_with_busy_timeout(
            &self.db_path,
            std::time::Duration::from_millis(200),
        )?;
        anyhow::ensure!(c.execute("UPDATE workspace_vm_generation SET credential_guard=?3 WHERE workspace_id=?1 AND run_id=?2",params![ws,run,guard])?==1,"workspace generation superseded");
        Ok(())
    }

    pub fn stream_staging(&self) -> Result<PrivateTree, BrokerError> {
        let root = self.stream_root()?.join("streams");
        let name = uuid::Uuid::now_v7().to_string();
        PrivateTree::create_owned(&root, &name, Some(&self.gc_owner))
    }

    pub fn prepare_stream_candidate(
        &self,
        workspace: &WorkspaceSnapshot,
        source: &Path,
        run_id: String,
        limits: WorkspaceImportLimits,
    ) -> Result<PreparedCandidate, BrokerError> {
        self.prepare_candidate(
            workspace,
            source,
            Some(run_id),
            limits,
            &self.stream_root()?.join("candidates"),
        )
    }
    fn prepare_candidate(
        &self,
        workspace: &WorkspaceSnapshot,
        source_working_dir: &Path,
        run_id: Option<String>,
        limits: WorkspaceImportLimits,
        root: &Path,
    ) -> Result<PreparedCandidate, BrokerError> {
        validate_workspace_import_limits(&limits)?;
        let _generation_lease = self.lease_workspace(workspace)?;
        let candidate_id = format!("cand-{}", uuid::Uuid::now_v7());
        let tree = PrivateTree::create_owned(root, &candidate_id, Some(&self.gc_owner))?;
        let frozen_dir = tree.path().join("snapshot");
        let frozen = fd::Dir::root(tree.path())?.mkdir("snapshot")?;
        let (files, total_bytes, _excluded) = scan_into(
            &fd::Dir::root(source_working_dir)?,
            &limits,
            true,
            &[(frozen, true)],
        )?;
        let candidate_digest = compute_tree_digest(&files);
        let file_count = files.len() as u32;

        let diff = compute_diff_summary(
            Path::new(&workspace.baseline_dir),
            &workspace.files,
            &workspace.baseline_digest,
            &frozen_dir,
            &files,
            &candidate_digest,
        )?;

        let candidate = CandidateSnapshot {
            crash_consistent_only: false,
            retained_disk_id: None,
            source_disk_sha256: None,
            candidate_id: candidate_id.clone(),
            workspace_id: workspace.workspace_id.clone(),
            run_id,
            frozen_dir: frozen_dir.to_string_lossy().into_owned(),
            baseline_digest: workspace.baseline_digest.clone(),
            candidate_digest: candidate_digest.clone(),
            patch_digest: diff.patch_digest.clone(),
            status: CandidateStatus::Frozen,
            file_count,
            total_bytes,
            files,
            diff,
            created_at_ms: now_ms(),
        };

        Ok(PreparedCandidate {
            snapshot: candidate,
            tree,
        })
    }

    /// The staged bytes and diff are complete before this short SQLite transaction.
    pub fn publish_stream(&self, pending: PreparedCandidate) -> Result<CandidateSnapshot> {
        let candidate = &pending.snapshot;
        let mut conn = SecureSqliteConnection::open_with_busy_timeout(
            &self.db_path,
            std::time::Duration::from_millis(200),
        )?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current: String = tx.query_row(
            "SELECT baseline_digest FROM workspace_snapshots WHERE workspace_id=?1",
            [&candidate.workspace_id],
            |r| r.get(0),
        )?;
        anyhow::ensure!(current == candidate.baseline_digest, "baseline changed");
        let matches:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM workspace_vm_generation WHERE workspace_id=?1 AND run_id=?2 AND baseline_digest=?3)",params![candidate.workspace_id,candidate.run_id,candidate.baseline_digest],|r|r.get(0))?;
        anyhow::ensure!(matches, "workspace generation superseded");
        tx.execute("DELETE FROM pending_approvals WHERE json_extract(request_json,'$.candidate_id') IN (SELECT candidate_id FROM candidate_snapshots WHERE workspace_id=?1 AND status='frozen')", [&candidate.workspace_id])?;
        tx.execute("UPDATE candidate_snapshots SET status='invalidated', snapshot_json=json_set(snapshot_json,'$.status','invalidated') WHERE workspace_id=?1 AND status='frozen'",[&candidate.workspace_id])?;
        tx.execute("INSERT INTO candidate_snapshots (candidate_id,workspace_id,run_id,candidate_digest,status,snapshot_json,created_at_ms) VALUES (?1,?2,?3,?4,'frozen',?5,?6)",params![candidate.candidate_id,candidate.workspace_id,candidate.run_id,candidate.candidate_digest,crate::private_paths::to_string(candidate)?,candidate.created_at_ms])?;
        tx.commit()?;
        let candidate = pending.keep();
        self.collect_after_commit(Some(&candidate.workspace_id));
        Ok(candidate)
    }

    fn upsert_candidate(
        &self,
        candidate: &CandidateSnapshot,
    ) -> std::result::Result<(), BrokerError> {
        let conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        conn.pragma_update(None, "busy_timeout", 5000)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let status_json = serde_json::to_string(&candidate.status)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let status_str = status_json.trim_matches('"');
        let json = crate::private_paths::to_string(candidate)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        conn.execute(
            r#"INSERT INTO candidate_snapshots
               (candidate_id, workspace_id, run_id, candidate_digest, status, snapshot_json, created_at_ms)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
               ON CONFLICT(candidate_id) DO UPDATE SET
                 status = excluded.status,
                 snapshot_json = excluded.snapshot_json"#,
            params![
                &candidate.candidate_id,
                &candidate.workspace_id,
                &candidate.run_id,
                &candidate.candidate_digest,
                status_str,
                json,
                candidate.created_at_ms
            ],
        )
        .map_err(|e| BrokerError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn invalidate_workspace_candidates(
        &self,
        workspace_id: &str,
    ) -> std::result::Result<Vec<String>, BrokerError> {
        let (invalidated, _) = self.invalidate_candidates(workspace_id, false)?;
        self.collect_after_commit(Some(workspace_id));
        Ok(invalidated)
    }

    pub fn invalidate_run_candidates(
        &self,
        run_id: &str,
    ) -> std::result::Result<Vec<String>, BrokerError> {
        let (invalidated, workspaces) = self.invalidate_candidates(run_id, true)?;
        for workspace in workspaces {
            self.collect_after_commit(Some(&workspace));
        }
        Ok(invalidated)
    }

    fn invalidate_candidates(
        &self,
        id: &str,
        by_run: bool,
    ) -> Result<(Vec<String>, BTreeSet<String>), BrokerError> {
        let conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|error| BrokerError::Storage(error.to_string()))?;
        let sql = if by_run {
            "UPDATE candidate_snapshots SET status='invalidated', snapshot_json=json_set(snapshot_json,'$.status','invalidated') WHERE run_id=?1 AND status='frozen' RETURNING candidate_id,workspace_id"
        } else {
            "UPDATE candidate_snapshots SET status='invalidated', snapshot_json=json_set(snapshot_json,'$.status','invalidated') WHERE workspace_id=?1 AND status='frozen' RETURNING candidate_id,workspace_id"
        };
        let mut query = conn
            .prepare(sql)
            .map_err(|error| BrokerError::Storage(error.to_string()))?;
        let mut rows = query
            .query([id])
            .map_err(|error| BrokerError::Storage(error.to_string()))?;
        let mut invalidated = Vec::new();
        let mut workspaces = BTreeSet::new();
        while let Some(row) = rows
            .next()
            .map_err(|error| BrokerError::Storage(error.to_string()))?
        {
            invalidated.push(
                row.get(0)
                    .map_err(|error| BrokerError::Storage(error.to_string()))?,
            );
            workspaces.insert(
                row.get(1)
                    .map_err(|error| BrokerError::Storage(error.to_string()))?,
            );
        }
        Ok((invalidated, workspaces))
    }

    pub fn get_candidate(
        &self,
        candidate_id: &str,
    ) -> std::result::Result<Option<CandidateSnapshot>, BrokerError> {
        let conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT snapshot_json FROM candidate_snapshots WHERE candidate_id = ?1")
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![candidate_id])
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| BrokerError::Storage(e.to_string()))?
        {
            let json: String = row
                .get(0)
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            let snap: CandidateSnapshot = crate::private_paths::from_str(&json)
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            Ok(Some(snap))
        } else {
            Ok(None)
        }
    }

    /// Look up the latest candidate matching `candidate_digest` (for read-only reviewer / builder pickup).
    pub fn get_candidate_by_digest(
        &self,
        candidate_digest: &str,
    ) -> std::result::Result<Option<CandidateSnapshot>, BrokerError> {
        let conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT snapshot_json FROM candidate_snapshots WHERE candidate_digest = ?1 ORDER BY created_at_ms DESC LIMIT 1",
            )
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![candidate_digest])
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| BrokerError::Storage(e.to_string()))?
        {
            let json: String = row
                .get(0)
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            let snap: CandidateSnapshot = crate::private_paths::from_str(&json)
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            Ok(Some(snap))
        } else {
            Ok(None)
        }
    }

    pub fn list_candidates(
        &self,
        workspace_id: Option<&str>,
    ) -> std::result::Result<Vec<CandidateSnapshot>, BrokerError> {
        let conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let items = if let Some(ws_id) = workspace_id {
            let mut stmt = conn
                .prepare(
                    "SELECT snapshot_json FROM candidate_snapshots WHERE workspace_id = ?1 ORDER BY created_at_ms DESC, candidate_id DESC",
                )
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            let collected = stmt
                .query_map(params![ws_id], |r| {
                    let json: String = r.get(0)?;
                    crate::private_paths::from_str::<CandidateSnapshot>(&json).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            0,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })
                })
                .map_err(|e| BrokerError::Storage(e.to_string()))?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            collected
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT snapshot_json FROM candidate_snapshots ORDER BY created_at_ms DESC, candidate_id DESC",
                )
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            let collected = stmt
                .query_map([], |r| {
                    let json: String = r.get(0)?;
                    crate::private_paths::from_str::<CandidateSnapshot>(&json).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            0,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })
                })
                .map_err(|e| BrokerError::Storage(e.to_string()))?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            collected
        };
        Ok(items)
    }

    pub fn workspace_export_inconsistency(
        &self,
        workspace_id: &str,
    ) -> std::result::Result<Option<String>, BrokerError> {
        if self
            .pending_exports
            .lock()
            .expect("pending export lock poisoned")
            .contains_key(workspace_id)
        {
            return Ok(Some(
                "an export journal requires recovery before another export".into(),
            ));
        }
        let conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT reason FROM workspace_export_inconsistencies WHERE workspace_id = ?1")
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![workspace_id])
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| BrokerError::Storage(e.to_string()))?
        {
            Ok(Some(
                row.get::<_, String>(0)
                    .map_err(|e| BrokerError::Storage(e.to_string()))?,
            ))
        } else {
            Ok(None)
        }
    }

    fn mark_workspace_export_inconsistent(
        &self,
        workspace_id: &str,
        reason: &str,
    ) -> std::result::Result<(), BrokerError> {
        #[cfg(test)]
        if EXPORT_INCONSISTENCY_FAIL.with(|hook| hook.get()) {
            return Err(BrokerError::Storage(
                "injected inconsistency write failure".into(),
            ));
        }
        let conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        conn.execute(
            r#"INSERT INTO workspace_export_inconsistencies (workspace_id, reason, created_at_ms)
               VALUES (?1, ?2, ?3)
               ON CONFLICT(workspace_id) DO UPDATE SET reason = excluded.reason, created_at_ms = excluded.created_at_ms"#,
            params![workspace_id, reason, now_ms()],
        )
        .map_err(|e| BrokerError::Storage(e.to_string()))?;
        Ok(())
    }

    fn track_pending_export(&self, journal: &ExportJournal) {
        self.pending_exports
            .lock()
            .expect("pending export lock poisoned")
            .entry(journal.workspace_id.clone())
            .or_default()
            .insert(journal.export_id.clone());
    }

    fn finish_export_journal(
        &self,
        export_dir: &Path,
        journal: &ExportJournal,
    ) -> std::result::Result<(), BrokerError> {
        write_export_journal(export_dir, journal).map_err(|err| {
            BrokerError::ExportInconsistent(format!(
                "workspace {} requires export journal recovery: {err}",
                journal.workspace_id
            ))
        })?;
        self.forget_pending_export(journal);
        Ok(())
    }

    fn forget_pending_export(&self, journal: &ExportJournal) {
        let mut pending = self
            .pending_exports
            .lock()
            .expect("pending export lock poisoned");
        if let Some(exports) = pending.get_mut(&journal.workspace_id) {
            exports.remove(&journal.export_id);
            if exports.is_empty() {
                pending.remove(&journal.workspace_id);
            }
        }
    }

    fn quarantine_export(
        &self,
        export_dir: &Path,
        journal: &mut ExportJournal,
        reason: String,
    ) -> BrokerError {
        self.track_pending_export(journal);
        journal.phase = "inconsistent".into();
        journal.error = Some(reason.clone());
        let mut errors = vec![reason];
        if let Err(err) = write_export_journal(export_dir, journal) {
            errors.push(format!("could not persist inconsistent journal: {err}"));
        }
        if let Err(err) =
            self.mark_workspace_export_inconsistent(&journal.workspace_id, &errors.join("; "))
        {
            errors.push(format!("could not persist workspace quarantine: {err}"));
        }
        BrokerError::ExportInconsistent(format!(
            "workspace {} export requires reconciliation: {}",
            journal.workspace_id,
            errors.join("; ")
        ))
    }

    fn rollback_export(
        &self,
        export_dir: &Path,
        journal: &mut ExportJournal,
    ) -> std::result::Result<(), BrokerError> {
        let interrupted = journal.phase.clone();
        if journal.phase != "preparing" {
            journal.phase = "rolling_back".into();
            if let Err(err) = write_export_journal(export_dir, journal) {
                journal.error = Some(format!(
                    "{}; could not persist rollback intent: {err}",
                    journal.error.as_deref().unwrap_or("export interrupted")
                ));
            }
        }
        let rollback = transaction::rollback(journal, export_dir, &interrupted)
            .map_err(|e| e.to_string())
            .and_then(|()| {
                if let Some(receipt) = &journal.receipt {
                    self.save_export_completion(receipt, false)
                        .map_err(|err| err.to_string())?;
                }
                Ok(())
            });
        if let Err(reason) = rollback {
            return Err(self.quarantine_export(export_dir, journal, reason));
        }
        journal.phase = "rolled_back".into();
        self.finish_export_journal(export_dir, journal)
    }

    /// Recover interrupted exports before allowing new mutations of their workspaces.
    pub fn recover_interrupted_exports(&self) -> Vec<(String, String)> {
        let mut inconsistent = Vec::new();
        let visitation = self.visit_journals(|export_dir, mut journal| {
            if journal.phase == "committed" || journal.phase == "rolled_back" {
                let pending = self
                    .pending_exports
                    .lock()
                    .expect("pending export lock poisoned")
                    .get(&journal.workspace_id)
                    .is_some_and(|exports| exports.contains(&journal.export_id));
                if pending {
                    let validation = self
                        .bind_recovery(&journal, &export_dir)
                        .and_then(|()| transaction::terminal(&mut journal));
                    if let Err(err) = validation {
                        let error =
                            self.quarantine_export(&export_dir, &mut journal, err.to_string());
                        inconsistent.push((journal.workspace_id.clone(), error.to_string()));
                        return;
                    }
                    if let Err(err) = self.finish_export_journal(&export_dir, &journal) {
                        inconsistent.push((journal.workspace_id.clone(), err.to_string()));
                    }
                }
                return;
            }
            self.track_pending_export(&journal);
            let binding = self.bind_recovery(&journal, &export_dir);
            let recovery = if let Err(error) = binding {
                Err(self.quarantine_export(&export_dir, &mut journal, error.to_string()))
            } else if journal.phase == "inconsistent" {
                let reason = journal
                    .error
                    .clone()
                    .unwrap_or_else(|| "export recovery failed".into());
                Err(self.quarantine_export(&export_dir, &mut journal, reason))
            } else if journal.phase == "verifying" && transaction::verify(&mut journal).is_ok() {
                (|| -> std::result::Result<(), BrokerError> {
                    if let Err(e) = transaction::verify_backups(&journal, &export_dir)
                        .and_then(|()| transaction::cleanup(&mut journal))
                    {
                        return Err(self.quarantine_export(
                            &export_dir,
                            &mut journal,
                            e.to_string(),
                        ));
                    }
                    let receipt = journal.receipt.as_ref().ok_or_else(|| {
                        BrokerError::Storage("verifying journal lacks receipt".into())
                    })?;
                    self.save_export_completion(receipt, true)?;
                    journal.phase = "committed".into();
                    journal.post_verify_ok = Some(true);
                    self.finish_export_journal(&export_dir, &journal)
                })()
            } else if matches!(
                journal.phase.as_str(),
                "preparing" | "prepared" | "committing" | "verifying" | "rolling_back"
            ) {
                self.rollback_export(&export_dir, &mut journal)
            } else {
                let reason = format!("unknown export phase: {}", journal.phase);
                Err(self.quarantine_export(&export_dir, &mut journal, reason))
            };
            if let Err(err) = recovery {
                inconsistent.push((journal.workspace_id.clone(), err.to_string()));
            }
        });
        if let Err(err) = visitation {
            inconsistent.push((String::new(), err.to_string()));
        }
        self.collect_after_commit(None);
        inconsistent
    }

    fn bind_recovery(&self, journal: &ExportJournal, dir: &Path) -> Result<(), BrokerError> {
        let ev = journal.evidence.as_ref().ok_or_else(|| {
            BrokerError::ExportInconsistent("historical journal lacks inode evidence".into())
        })?;
        let candidate = self
            .get_candidate(&ev.candidate_id)?
            .ok_or_else(|| BrokerError::NotFound("journal candidate".into()))?;
        let ws = self
            .get_workspace(&journal.workspace_id)?
            .ok_or_else(|| BrokerError::NotFound("journal workspace".into()))?;
        self.check_imported_root(&ws, &fd::Dir::root(Path::new(&ws.source_dir))?)?;
        transaction::bind(journal, dir, &candidate, &ws)
    }

    fn check_imported_root(
        &self,
        workspace: &WorkspaceSnapshot,
        root: &fd::Dir,
    ) -> Result<(), BrokerError> {
        let conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let json: Option<String> = conn.query_row(
            "SELECT json_extract(snapshot_json, '$.broker_root_id') FROM workspace_snapshots WHERE workspace_id = ?1",
            [&workspace.workspace_id], |row| row.get(0)).map_err(|e| BrokerError::Storage(e.to_string()))?;
        if let Some(json) = json {
            let expected: fd::Id =
                serde_json::from_str(&json).map_err(|e| BrokerError::Storage(e.to_string()))?;
            if fd::id(&root.0)? != expected {
                return Err(BrokerError::ExportInconsistent(
                    "imported root identity changed".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn validate_export_plan(
        &self,
        candidate: &CandidateSnapshot,
        workspace: &WorkspaceSnapshot,
    ) -> Result<(), BrokerError> {
        if let Some(reason) = self.workspace_export_inconsistency(&workspace.workspace_id)? {
            return Err(BrokerError::ExportInconsistent(reason));
        }
        let root = fd::Dir::workspace(Path::new(&workspace.source_dir))?;
        self.check_imported_root(workspace, &root)?;
        transaction::Evidence::plan(&root, candidate, workspace)?;
        Ok(())
    }

    /// Re-verifies candidate integrity and host target baseline digest before applying approved
    /// changes atomically (temp file + fsync + rename). Aborts with `BrokerError::BaselineConflict`
    /// and zero partial writes if any host file changed since import.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_export_candidate(
        &self,
        approval_id: &str,
        candidate_id: &str,
        expected_candidate_digest: &str,
        expected_baseline_digest: Option<&str>,
        expected_patch_digest: Option<&str>,
        target_dir: &Path,
    ) -> std::result::Result<ExportResult, BrokerError> {
        let result = {
            let _candidate_files = self
                .candidate_files
                .lock()
                .expect("candidate files lock poisoned");
            self.export_candidate_locked(
                approval_id,
                candidate_id,
                expected_candidate_digest,
                expected_baseline_digest,
                expected_patch_digest,
                target_dir,
            )
        };
        self.collect_after_commit(None);
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn export_candidate_locked(
        &self,
        approval_id: &str,
        candidate_id: &str,
        expected_candidate_digest: &str,
        expected_baseline_digest: Option<&str>,
        expected_patch_digest: Option<&str>,
        target_dir: &Path,
    ) -> std::result::Result<ExportResult, BrokerError> {
        let candidate = self.get_candidate(candidate_id)?.ok_or_else(|| {
            BrokerError::NotFound(format!("candidate_id not found: {candidate_id}"))
        })?;
        let workspace = self
            .get_workspace(&candidate.workspace_id)?
            .ok_or_else(|| {
                BrokerError::NotFound(format!(
                    "workspace_id not found: {}",
                    candidate.workspace_id
                ))
            })?;

        if let Some(reason) = self.workspace_export_inconsistency(&candidate.workspace_id)? {
            return Err(BrokerError::ExportInconsistent(format!(
                "workspace {} requires manual reconciliation: {reason}",
                candidate.workspace_id
            )));
        }

        match candidate.status {
            CandidateStatus::Frozen => {}
            CandidateStatus::Invalidated => {
                return Err(BrokerError::CandidateInvalidated(format!(
                    "candidate {candidate_id} has been invalidated by a newer freeze or cancellation"
                )));
            }
            CandidateStatus::Exported => {
                return Err(BrokerError::AlreadyExported(format!(
                    "candidate {candidate_id} has already been exported"
                )));
            }
        }

        if candidate.candidate_digest != expected_candidate_digest {
            return Err(BrokerError::DigestMismatch(format!(
                "candidate_digest mismatch: expected {}, stored {}",
                expected_candidate_digest, candidate.candidate_digest
            )));
        }
        if let Some(exp_base) = expected_baseline_digest {
            if candidate.baseline_digest != exp_base {
                return Err(BrokerError::DigestMismatch(format!(
                    "baseline_digest mismatch: expected {}, stored {}",
                    exp_base, candidate.baseline_digest
                )));
            }
        }
        if let Some(exp_patch) = expected_patch_digest {
            if candidate.patch_digest != exp_patch {
                return Err(BrokerError::DigestMismatch(format!(
                    "patch_digest mismatch: expected {}, stored {}",
                    exp_patch, candidate.patch_digest
                )));
            }
        }

        let canonical_target = fd::absolute(target_dir)?;
        if canonical_target != Path::new(&workspace.source_dir) {
            return Err(BrokerError::InvalidDirectory(
                "export target differs from imported root".into(),
            ));
        }
        let target = fd::Dir::workspace(&canonical_target)?;
        self.check_imported_root(&workspace, &target)?;
        let evidence = transaction::Evidence::plan(&target, &candidate, &workspace)?;
        // 1. Re-verify frozen snapshot integrity on disk before trusting its bytes.
        let frozen_dir = PathBuf::from(&candidate.frozen_dir);
        let limits = WorkspaceImportLimits {
            max_files: MAX_WORKSPACE_IMPORT_FILES,
            max_total_bytes: MAX_WORKSPACE_IMPORT_TOTAL_BYTES,
            max_file_bytes: MAX_WORKSPACE_IMPORT_FILE_BYTES,
        };
        let frozen = fd::Dir::root(&frozen_dir)?;
        let (frozen_scanned, _, _) = scan(&frozen, &limits, true)?;
        let frozen_entries: Vec<SnapshotFileEntry> = frozen_scanned;
        let recomputed_candidate_digest = compute_tree_digest(&frozen_entries);
        if recomputed_candidate_digest != candidate.candidate_digest {
            return Err(BrokerError::DigestMismatch(format!(
                "frozen snapshot integrity failed: expected {}, recomputed {}",
                candidate.candidate_digest, recomputed_candidate_digest
            )));
        }

        // 2. Re-hash current host target directory and enforce exact baseline_digest match.
        let (target_scanned, _, _) = scan(&target, &limits, false)?;
        let target_entries: Vec<SnapshotFileEntry> = target_scanned;
        let actual_target_digest = compute_tree_digest(&target_entries);

        if actual_target_digest != candidate.baseline_digest {
            let drifted_paths = find_drifted_paths(&workspace.files, &target_entries);
            return Err(BrokerError::BaselineConflict {
                detail: format!(
                    "target directory baseline drifted (expected {}, actual {}); drifted paths: {}",
                    candidate.baseline_digest,
                    actual_target_digest,
                    if drifted_paths.is_empty() {
                        "<none>".to_string()
                    } else {
                        drifted_paths.join(", ")
                    }
                ),
                expected_baseline_digest: candidate.baseline_digest.clone(),
                actual_target_digest,
                drifted_paths,
            });
        }

        // 3. Prepare all writes and backups, then persist a crash-recovery journal before
        // mutating the host target. Temp files remain on the same filesystem as their final
        // destination so each commit step is an atomic rename.
        if approval_id.is_empty()
            || approval_id.contains('/')
            || approval_id.contains('\\')
            || approval_id.contains("..")
        {
            return Err(BrokerError::PathTraversalRejected(approval_id.to_string()));
        }
        let export_id = format!("exp-{}", uuid::Uuid::now_v7());
        let export_dir = self.broker_dir.join("exports").join(&export_id);
        let backup_root = export_dir.join("backup");
        let operations = transaction::operations(&candidate, &canonical_target, &backup_root);
        let mut journal = ExportJournal {
            evidence: Some(evidence),
            phase: "preparing".into(),
            export_id,
            approval_id: Some(approval_id.to_string()),
            receipt: None,
            workspace_id: candidate.workspace_id.clone(),
            target_dir: canonical_target.to_string_lossy().into_owned(),
            operations,
            done_ops: Vec::new(),
            post_verify_ok: None,
            error: None,
        };
        transaction::bind(&journal, &export_dir, &candidate, &workspace)?;
        self.track_pending_export(&journal);
        if let Err(err) = write_export_journal(&export_dir, &journal) {
            // No host mutations precede the first journal. A failure before publication
            // can be retried immediately, while a published journal must be recovered.
            match fd::Dir::root(&export_dir).and_then(|d| d.regular("journal.json")) {
                Err(BrokerError::Io(probe_err))
                    if probe_err.kind() == std::io::ErrorKind::NotFound =>
                {
                    self.forget_pending_export(&journal);
                    return Err(BrokerError::Io(err));
                }
                Ok(_) => {
                    return Err(BrokerError::ExportInconsistent(format!(
                        "workspace {} requires initial journal recovery: {err}",
                        journal.workspace_id
                    )));
                }
                Err(probe_err) => {
                    return Err(BrokerError::ExportInconsistent(format!(
                        "workspace {} initial journal failed: {err}; cannot determine publication: {probe_err}",
                        journal.workspace_id
                    )));
                }
            }
        }

        let prepare_res = (|| -> std::result::Result<(), BrokerError> {
            let backup = fd::Dir::ensure(&backup_root)?;
            for (index, entry) in candidate.diff.entries.iter().enumerate() {
                #[cfg(test)]
                if EXPORT_PREPARE_FAIL_AT_OP.with(|hook| hook.get()) == Some(index) {
                    return Err(BrokerError::Io(std::io::Error::other(
                        "injected prepare failure",
                    )));
                }
                transaction::prepare(&mut journal, index, entry, &frozen, &backup, &export_dir)?;
            }
            Ok(())
        })();

        if let Err(err) = prepare_res {
            journal.error = Some(err.to_string());
            self.rollback_export(&export_dir, &mut journal)?;
            return Err(err);
        }

        journal.phase = "prepared".into();
        if let Err(err) = write_export_journal(&export_dir, &journal) {
            journal.error = Some(err.to_string());
            self.rollback_export(&export_dir, &mut journal)?;
            return Err(BrokerError::Io(err));
        }
        if let Err(err) = transaction::ready(&mut journal, &export_dir) {
            return Err(self.quarantine_export(&export_dir, &mut journal, err.to_string()));
        }
        journal.phase = "committing".into();
        if let Err(err) = write_export_journal(&export_dir, &journal) {
            journal.error = Some(err.to_string());
            self.rollback_export(&export_dir, &mut journal)?;
            return Err(BrokerError::Io(err));
        }

        // 4. Commit one operation at a time. Every completed operation is appended to the
        // fsynced journal before the next operation starts, so startup recovery can reverse
        // exactly the host mutations that completed.
        let mut commit_error: Option<BrokerError> = None;
        for index in 0..journal.operations.len() {
            #[cfg(test)]
            if EXPORT_COMMIT_FAIL_AFTER_OPS
                .with(|limit| limit.get())
                .is_some_and(|limit| journal.done_ops.len() == limit)
            {
                commit_error = Some(BrokerError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected export commit failure",
                )));
                break;
            }

            let execution = transaction::commit(&mut journal, index);
            if let Err(err) = execution {
                commit_error = Some(err);
                break;
            }

            journal.done_ops.push(index);
            if let Err(err) = write_export_journal(&export_dir, &journal) {
                commit_error = Some(BrokerError::Io(err));
                break;
            }
        }

        if let Some(err) = commit_error {
            journal.error = Some(err.to_string());
            self.rollback_export(&export_dir, &mut journal)?;
            return Err(err);
        }

        journal.phase = "verifying".into();
        journal.receipt = Some(export_receipt(&candidate, approval_id, &canonical_target));
        if let Err(err) = write_export_journal(&export_dir, &journal) {
            journal.error = Some(err.to_string());
            self.rollback_export(&export_dir, &mut journal)?;
            return Err(BrokerError::Io(err));
        }

        // 5. Post-commit verification: re-scan affected files and compare their SHA-256 values.
        let post_verify_ok = transaction::verify(&mut journal).is_ok();
        #[cfg(test)]
        let post_verify_ok = post_verify_ok && !EXPORT_POST_VERIFY_FAIL.with(|hook| hook.get());
        journal.post_verify_ok = Some(post_verify_ok);

        if !post_verify_ok {
            let verify_err = BrokerError::DigestMismatch(
                "post-export verification failed; attempting rollback".into(),
            );
            journal.error = Some(verify_err.to_string());
            self.rollback_export(&export_dir, &mut journal)?;
            return Err(verify_err);
        }

        if let Err(err) = transaction::cleanup(&mut journal) {
            return Err(self.quarantine_export(&export_dir, &mut journal, err.to_string()));
        }
        let receipt = journal
            .receipt
            .clone()
            .expect("verifying journal has receipt");
        self.save_export_completion(&receipt, true).map_err(|err| {
            BrokerError::ExportInconsistent(format!(
                "workspace {} requires completion recovery: {err}",
                candidate.workspace_id
            ))
        })?;
        journal.phase = "committed".into();
        self.finish_export_journal(&export_dir, &journal)?;
        // Backups remain available until both durable completion records exist.
        fd::Dir::root(&export_dir)?.remove_tree("backup")?;
        Ok(receipt)
    }

    fn save_export_completion(
        &self,
        receipt: &ExportResult,
        exported: bool,
    ) -> std::result::Result<(), BrokerError> {
        #[cfg(test)]
        if EXPORT_COMPLETION_FAIL.with(|hook| hook.get()) {
            return Err(BrokerError::Storage(
                "injected completion write failure".into(),
            ));
        }
        let mut candidate = self
            .get_candidate(&receipt.candidate_id)?
            .ok_or_else(|| BrokerError::NotFound("export candidate missing".into()))?;
        candidate.status = if exported {
            CandidateStatus::Exported
        } else {
            CandidateStatus::Frozen
        };
        let snapshot = crate::private_paths::to_string(&candidate)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        conn.pragma_update(None, "busy_timeout", 5000)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        tx.execute("UPDATE candidate_snapshots SET status = ?1, snapshot_json = ?2 WHERE candidate_id = ?3",
            params![if exported { "exported" } else { "frozen" }, snapshot, receipt.candidate_id])
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        if exported {
            let json = crate::private_paths::to_string(receipt)
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            tx.execute(
                "INSERT INTO export_receipts (approval_id, candidate_id, workspace_id, receipt_json, exported_at_ms) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(approval_id) DO UPDATE SET receipt_json = excluded.receipt_json",
                params![receipt.approval_id, receipt.candidate_id, receipt.workspace_id, json, receipt.exported_at_ms])
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
        } else {
            tx.execute(
                "DELETE FROM export_receipts WHERE approval_id = ?1 AND candidate_id = ?2",
                params![receipt.approval_id, receipt.candidate_id],
            )
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_export_receipt(
        &self,
        approval_id: &str,
    ) -> std::result::Result<Option<ExportResult>, BrokerError> {
        let conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT receipt_json FROM export_receipts WHERE approval_id = ?1")
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![approval_id])
            .map_err(|e| BrokerError::Storage(e.to_string()))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| BrokerError::Storage(e.to_string()))?
        {
            let json: String = row
                .get(0)
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            let receipt: ExportResult = crate::private_paths::from_str(&json)
                .map_err(|e| BrokerError::Storage(e.to_string()))?;
            Ok(Some(receipt))
        } else {
            Ok(None)
        }
    }
}

fn check_workspace_spelling(conn: &rusqlite::Connection, id: &str) -> Result<(), BrokerError> {
    let collision = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM workspace_snapshots WHERE lower(workspace_id)=lower(?1) AND workspace_id!=?1)",
        [id], |row| row.get::<_, bool>(0),
    ).map_err(|e| BrokerError::Storage(e.to_string()))?;
    if collision {
        return Err(BrokerError::CaseFoldCollision(id.into()));
    }
    Ok(())
}

fn validate_broker_id(kind: &str, id: &str) -> std::result::Result<(), BrokerError> {
    if id.is_empty()
        || id.len() > 80
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(BrokerError::PathTraversalRejected(format!(
            "invalid {kind}: {id}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod export_recovery_tests {
    use super::*;
    use atomium_protocol::WorkspaceImportLimits;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(prefix: &str) -> Self {
            let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "atomium-broker-{prefix}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn open_broker(root: &Path) -> WorkspaceBroker {
        WorkspaceBroker::open(root.join("atomium.sqlite"), root.join("broker")).unwrap()
    }

    struct ExportFailures;

    impl Drop for ExportFailures {
        fn drop(&mut self) {
            EXPORT_JOURNAL_FAIL_PHASE.with(|hook| *hook.borrow_mut() = None);
            EXPORT_JOURNAL_FAIL_AFTER_OPS.with(|hook| hook.set(0));
            EXPORT_COMMIT_FAIL_AFTER_OPS.with(|hook| hook.set(None));
            EXPORT_COMPLETION_FAIL.with(|hook| hook.set(false));
            EXPORT_INCONSISTENCY_FAIL.with(|hook| hook.set(false));
            EXPORT_POST_VERIFY_FAIL.with(|hook| hook.set(false));
            EXPORT_ROLLBACK_FAIL.with(|hook| hook.set(false));
            EXPORT_JOURNAL_FAIL_AFTER_RENAME.with(|hook| *hook.borrow_mut() = None);
        }
    }

    fn export_test_candidate(
        broker: &WorkspaceBroker,
        candidate: &CandidateSnapshot,
        host: &Path,
    ) -> std::result::Result<ExportResult, BrokerError> {
        broker.verify_and_export_candidate(
            "appr-journal-failure",
            &candidate.candidate_id,
            &candidate.candidate_digest,
            None,
            None,
            host,
        )
    }

    fn host_tree_digest(path: &Path) -> String {
        let (scanned, _, _) = scan_directory_tree(path, &WorkspaceImportLimits::default()).unwrap();
        let entries: Vec<SnapshotFileEntry> = scanned;
        compute_tree_digest(&entries)
    }

    fn freeze_single_file_workspace(
        root: &Path,
        name: &str,
        baseline: &[u8],
        updated: &[u8],
    ) -> (
        WorkspaceBroker,
        WorkspaceSnapshot,
        atomium_protocol::CandidateSnapshot,
        PathBuf,
    ) {
        let host = root.join("host");
        fs::create_dir_all(&host).unwrap();
        fs::write(host.join(name), baseline).unwrap();
        let broker = open_broker(root);
        let ws = broker.import_and_record(&host, None, None).unwrap();
        fs::write(Path::new(&ws.working_dir).join(name), updated).unwrap();
        let (candidate, _) = broker
            .freeze_candidate(&ws.workspace_id, None, None, None)
            .unwrap();
        (broker, ws, candidate, host)
    }

    mod resources {
        use super::*;
        include!("broker/resource_tests.rs");
    }

    mod hardening {
        use super::*;
        include!("broker/hardening_tests.rs");
    }

    #[test]
    fn export_preserves_existing_permissions_and_can_remove_executable_bit() {
        let root = TestDir::new("permissions");
        let host = root.path.join("host");
        fs::create_dir_all(&host).unwrap();
        fs::write(host.join("secret.txt"), b"old secret file contents").unwrap();
        fs::write(host.join("tool.sh"), b"#!/bin/sh\necho old\n").unwrap();
        fs::set_permissions(host.join("secret.txt"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(host.join("tool.sh"), fs::Permissions::from_mode(0o755)).unwrap();

        let broker = open_broker(&root.path);
        let ws = broker.import_and_record(&host, None, None).unwrap();
        let working = PathBuf::from(&ws.working_dir);
        fs::write(working.join("secret.txt"), b"new secret file contents").unwrap();
        fs::write(working.join("tool.sh"), b"#!/bin/sh\necho new\n").unwrap();
        fs::set_permissions(working.join("tool.sh"), fs::Permissions::from_mode(0o644)).unwrap();

        let (candidate, _) = broker
            .freeze_candidate(&ws.workspace_id, None, None, None)
            .unwrap();
        let receipt = broker
            .verify_and_export_candidate(
                "appr-permissions",
                &candidate.candidate_id,
                &candidate.candidate_digest,
                Some(&candidate.baseline_digest),
                Some(&candidate.patch_digest),
                &host,
            )
            .unwrap();
        assert_eq!(receipt.post_verify_ok, Some(true));
        assert_eq!(
            fs::metadata(host.join("secret.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
        assert_eq!(
            fs::metadata(host.join("tool.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644
        );
    }

    #[test]
    fn injected_nth_commit_failure_rolls_host_back_to_baseline_digest() {
        let root = TestDir::new("rollback");
        let host = root.path.join("host");
        fs::create_dir_all(&host).unwrap();
        for name in ["a.txt", "b.txt", "c.txt"] {
            fs::write(host.join(name), format!("old-{name}")).unwrap();
        }
        let broker = open_broker(&root.path);
        let ws = broker.import_and_record(&host, None, None).unwrap();
        let working = PathBuf::from(&ws.working_dir);
        for name in ["a.txt", "b.txt", "c.txt"] {
            fs::write(working.join(name), format!("new-{name}")).unwrap();
        }
        let (candidate, _) = broker
            .freeze_candidate(&ws.workspace_id, None, None, None)
            .unwrap();

        EXPORT_COMMIT_FAIL_AFTER_OPS.with(|limit| limit.set(Some(1)));
        let result = broker.verify_and_export_candidate(
            "appr-injected-failure",
            &candidate.candidate_id,
            &candidate.candidate_digest,
            Some(&candidate.baseline_digest),
            Some(&candidate.patch_digest),
            &host,
        );
        EXPORT_COMMIT_FAIL_AFTER_OPS.with(|limit| limit.set(None));

        assert!(result.is_err(), "injected commit failure must fail export");
        assert_eq!(host_tree_digest(&host), candidate.baseline_digest);
        for name in ["a.txt", "b.txt", "c.txt"] {
            assert_eq!(
                fs::read_to_string(host.join(name)).unwrap(),
                format!("old-{name}")
            );
        }
    }

    fn prepared_export(
        broker: &WorkspaceBroker,
        ws: &WorkspaceSnapshot,
        candidate: &CandidateSnapshot,
    ) -> (PathBuf, ExportJournal) {
        let target = Path::new(&ws.source_dir);
        let dir = broker.broker_dir.join("exports/exp-interrupted");
        let backup_root = dir.join("backup");
        fs::create_dir_all(&backup_root).unwrap();
        let backup = fd::Dir::root(&backup_root).unwrap();
        let frozen = fd::Dir::root(Path::new(&candidate.frozen_dir)).unwrap();
        let mut journal = ExportJournal {
            evidence: Some(
                transaction::Evidence::plan(&fd::Dir::root(target).unwrap(), candidate, ws)
                    .unwrap(),
            ),
            phase: "preparing".into(),
            export_id: "exp-interrupted".into(),
            approval_id: Some("appr-fixture".into()),
            receipt: None,
            workspace_id: ws.workspace_id.clone(),
            target_dir: ws.source_dir.clone(),
            operations: transaction::operations(candidate, target, &backup_root),
            done_ops: vec![],
            post_verify_ok: None,
            error: None,
        };
        for (i, e) in candidate.diff.entries.iter().enumerate() {
            transaction::prepare(&mut journal, i, e, &frozen, &backup, &dir).unwrap();
        }
        journal.phase = "prepared".into();
        write_export_journal(&dir, &journal).unwrap();
        (dir, journal)
    }

    #[test]
    fn startup_recovery_rolls_back_prepared_journal() {
        let root = TestDir::new("prepared");
        let (broker, ws, candidate, host) =
            freeze_single_file_workspace(&root.path, "a", b"original", b"updated");
        let (dir, j) = prepared_export(&broker, &ws, &candidate);
        assert!(broker.recover_interrupted_exports().is_empty());
        assert_eq!(fs::read(host.join("a")).unwrap(), b"original");
        assert!(!Path::new(j.operations[0].temp_path.as_ref().unwrap()).exists());
        assert_eq!(
            read_export_journal(&dir.join("journal.json"))
                .unwrap()
                .phase,
            "rolled_back"
        );
    }

    #[test]
    fn startup_recovery_infers_commit_operations_missing_from_done_ops() {
        let root = TestDir::new("missing-done");
        let host = root.path.join("host");
        fs::create_dir(&host).unwrap();
        for name in ["a", "b"] {
            fs::write(host.join(name), b"old").unwrap();
        }
        let broker = open_broker(&root.path);
        let ws = broker.import_and_record(&host, None, None).unwrap();
        fs::write(Path::new(&ws.working_dir).join("a"), b"new").unwrap();
        fs::remove_file(Path::new(&ws.working_dir).join("b")).unwrap();
        let candidate = broker
            .freeze_candidate(&ws.workspace_id, None, None, None)
            .unwrap()
            .0;
        let (dir, mut journal) = prepared_export(&broker, &ws, &candidate);
        journal.phase = "committing".into();
        transaction::commit(&mut journal, 0).unwrap();
        journal.done_ops.push(0);
        write_export_journal(&dir, &journal).unwrap();
        transaction::commit(&mut journal, 1).unwrap();
        assert!(broker.recover_interrupted_exports().is_empty());
        assert_eq!(host_tree_digest(&host), ws.baseline_digest);
    }

    #[test]
    fn rollback_failure_marks_workspace_inconsistent_and_rejects_next_export() {
        let root = TestDir::new("inconsistent");
        let (broker, ws, candidate, host) =
            freeze_single_file_workspace(&root.path, "a.txt", b"original", b"updated");
        let export_dir = broker.broker_dir.join("exports").join("appr-bad-rollback");
        fs::create_dir_all(&export_dir).unwrap();
        let missing_backup = export_dir.join("backup").join("missing.txt");
        let journal = ExportJournal {
            evidence: None,
            phase: "committing".into(),
            export_id: "appr-bad-rollback".into(),
            approval_id: None,
            receipt: None,
            workspace_id: ws.workspace_id.clone(),
            target_dir: host.to_string_lossy().into_owned(),
            operations: vec![ExportJournalOperation {
                prepared: true,
                op: "write".into(),
                final_path: host.join("a.txt").to_string_lossy().into_owned(),
                temp_path: None,
                backup_path: Some(missing_backup.to_string_lossy().into_owned()),
                expected_sha256: None,
            }],
            done_ops: vec![0],
            post_verify_ok: None,
            error: None,
        };
        write_export_journal(&export_dir, &journal).unwrap();

        let inconsistent = broker.recover_interrupted_exports();
        assert_eq!(inconsistent.len(), 1);
        assert_eq!(inconsistent[0].0, ws.workspace_id);
        assert!(broker
            .workspace_export_inconsistency(&ws.workspace_id)
            .unwrap()
            .is_some());

        let err = broker
            .verify_and_export_candidate(
                "appr-after-inconsistent",
                &candidate.candidate_id,
                &candidate.candidate_digest,
                Some(&candidate.baseline_digest),
                Some(&candidate.patch_digest),
                &host,
            )
            .unwrap_err();
        assert!(
            matches!(err, BrokerError::ExportInconsistent(_)),
            "expected ExportInconsistent, got {err:?}"
        );
    }
    #[test]
    fn review_export_mode_truth_table() {
        // Existing x permissions bound any expansion. Only readable identities may gain x.
        for (mode, executable, expected) in [
            (0o600, false, 0o600),
            (0o600, true, 0o700),
            (0o644, false, 0o644),
            (0o644, true, 0o755),
            (0o744, false, 0o644),
            (0o744, true, 0o744),
            (0o4755, false, 0o644),
            (0o4755, true, 0o755),
        ] {
            assert_eq!(
                export_file_mode(Some(mode), executable),
                expected,
                "mode {mode:o}"
            );
        }
    }

    #[test]
    fn legacy_ambiguous_preparing_journal_keeps_staged_files_in_quarantine() {
        let root = TestDir::new("prepare-partial");
        let (broker, ws, _candidate, host) =
            freeze_single_file_workspace(&root.path, "a.txt", b"original", b"updated");
        let export_dir = broker.broker_dir.join("exports").join("exp-partial");
        let temp = host.join(".atomium-export-prepared.tmp");
        fs::write(&temp, b"staged").unwrap();
        let journal = serde_json::json!({
            "phase": "preparing", "export_id": "exp-partial",
            "workspace_id": ws.workspace_id, "target_dir": host,
            "operations": [
                {"op":"write", "final_path":host.join("a.txt"),
                 "temp_path":temp, "backup_path":export_dir.join("backup/a.txt"),
                 "expected_sha256":null, "prepared":true},
                {"op":"write", "final_path":host.join("new/sub/file.txt"),
                 "temp_path":host.join("new/sub/.temp"),
                 "backup_path":null, "expected_sha256":null, "prepared":false},
                {"op":"delete", "final_path":host.join("a.txt"),
                 "temp_path":null, "backup_path":export_dir.join("backup/missing"),
                 "expected_sha256":null, "prepared":false}
            ], "done_ops":[], "post_verify_ok":null, "error":null
        });
        fs::create_dir_all(&export_dir).unwrap();
        fs::write(
            export_dir.join("journal.json"),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();
        assert_eq!(broker.recover_interrupted_exports().len(), 1);
        assert!(broker
            .workspace_export_inconsistency(&ws.workspace_id)
            .unwrap()
            .is_some());
        assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"original");
        assert_eq!(fs::read(temp).unwrap(), b"staged");
    }

    #[test]
    fn export_and_rollback_temp_files_are_private_under_permissive_umask() {
        const CHILD_MARKER: &str = "ATOMIUM_TEST_TEMP_PERMISSION_CHILD";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "broker::export_recovery_tests::export_and_rollback_temp_files_are_private_under_permissive_umask",
                    "--test-threads=1",
                ])
                .env(CHILD_MARKER, "1")
                .output()
                .expect("start isolated permissions test");
            assert!(
                output.status.success(),
                "permissions subprocess failed: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stdout)
                    .contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
                "permissions subprocess must execute exactly one test"
            );
            return;
        }

        // Only this filtered subprocess changes the process-wide mask.
        unsafe {
            libc::umask(0);
        }
        for original_mode in [0o600, 0o755] {
            for rollback in [false, true] {
                let root = TestDir::new("private-temp");
                let host = root.path.join("host");
                fs::create_dir_all(&host).unwrap();
                fs::write(host.join("a.txt"), b"original").unwrap();
                fs::set_permissions(
                    host.join("a.txt"),
                    fs::Permissions::from_mode(original_mode),
                )
                .unwrap();
                let broker = open_broker(&root.path);
                let ws = broker.import_and_record(&host, None, None).unwrap();
                fs::write(Path::new(&ws.working_dir).join("a.txt"), b"updated").unwrap();
                fs::write(Path::new(&ws.working_dir).join("b.txt"), b"added").unwrap();
                let candidate = broker
                    .freeze_candidate(&ws.workspace_id, None, None, None)
                    .unwrap()
                    .0;
                TEMP_FILE_CREATIONS.with(|created| *created.borrow_mut() = Some([0, 0]));
                let failures = ExportFailures;
                EXPORT_POST_VERIFY_FAIL.with(|hook| hook.set(rollback));
                let result = export_test_candidate(&broker, &candidate, &host);
                drop(failures);
                assert_eq!(result.is_err(), rollback);
                TEMP_FILE_CREATIONS.with(|created| {
                    let counts = created
                        .borrow_mut()
                        .take()
                        .expect("creation observer enabled");
                    assert_eq!(
                        counts,
                        [2, 0],
                        "rollback exchanges the original inode back into place"
                    );
                });
                assert_eq!(
                    fs::metadata(host.join("a.txt"))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    original_mode
                );
                if rollback {
                    assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"original");
                    assert!(!host.join("b.txt").exists());
                } else {
                    assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"updated");
                    assert_eq!(fs::read(host.join("b.txt")).unwrap(), b"added");
                    assert_eq!(
                        fs::metadata(host.join("b.txt"))
                            .unwrap()
                            .permissions()
                            .mode()
                            & 0o777,
                        0o644
                    );
                }
            }
        }
    }

    #[test]
    fn opening_broker_propagates_journal_read_errors() {
        let root = TestDir::new("journal-read-error");
        let broker = open_broker(&root.path);
        fs::create_dir_all(
            broker
                .broker_dir
                .join("exports/exp-unreadable/journal.json"),
        )
        .unwrap();
        assert!(WorkspaceBroker::open(&broker.db_path, &broker.broker_dir).is_err());
    }

    #[test]
    fn first_journal_failure_before_publication_allows_immediate_retry() {
        let root = TestDir::new("initial-journal-missing");
        let (broker, _ws, candidate, host) =
            freeze_single_file_workspace(&root.path, "a.txt", b"original", b"updated");
        fs::create_dir_all(broker.broker_dir.join("exports")).unwrap();
        let failures = ExportFailures;
        EXPORT_JOURNAL_FAIL_PHASE.with(|hook| *hook.borrow_mut() = Some("preparing".into()));
        assert!(matches!(
            export_test_candidate(&broker, &candidate, &host),
            Err(BrokerError::Io(_))
        ));
        assert!(broker
            .workspace_export_inconsistency(&candidate.workspace_id)
            .unwrap()
            .is_none());
        assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"original");
        for entry in fs::read_dir(broker.broker_dir.join("exports")).unwrap() {
            assert!(matches!(
                fs::symlink_metadata(entry.unwrap().path().join("journal.json")),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound
            ));
        }
        drop(failures);
        export_test_candidate(&broker, &candidate, &host).unwrap();
        let reopened = open_broker(&root.path);
        assert!(reopened.recover_interrupted_exports().is_empty());
        assert!(reopened
            .workspace_export_inconsistency(&candidate.workspace_id)
            .unwrap()
            .is_none());
        assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"updated");
    }

    #[test]
    fn first_journal_sync_failure_blocks_until_recovery_in_current_or_new_instance() {
        for reopen in [false, true] {
            let root = TestDir::new("initial-journal-published");
            let (broker, _ws, candidate, host) =
                freeze_single_file_workspace(&root.path, "a.txt", b"original", b"updated");
            let failures = ExportFailures;
            EXPORT_JOURNAL_FAIL_AFTER_RENAME
                .with(|hook| *hook.borrow_mut() = Some("preparing".into()));
            assert!(matches!(
                export_test_candidate(&broker, &candidate, &host),
                Err(BrokerError::ExportInconsistent(_))
            ));
            assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"original");
            assert!(matches!(
                export_test_candidate(&broker, &candidate, &host),
                Err(BrokerError::ExportInconsistent(_))
            ));
            drop(failures);
            let broker = if reopen {
                open_broker(&root.path)
            } else {
                broker
            };
            assert!(matches!(
                export_test_candidate(&broker, &candidate, &host),
                Err(BrokerError::ExportInconsistent(_))
            ));
            let other_host = root.path.join("other-host");
            fs::create_dir_all(&other_host).unwrap();
            fs::write(other_host.join("b.txt"), b"old").unwrap();
            let other_ws = broker.import_and_record(&other_host, None, None).unwrap();
            fs::write(Path::new(&other_ws.working_dir).join("b.txt"), b"new").unwrap();
            let other = broker
                .freeze_candidate(&other_ws.workspace_id, None, None, None)
                .unwrap()
                .0;
            broker
                .verify_and_export_candidate(
                    "appr-unrelated-initial-failure",
                    &other.candidate_id,
                    &other.candidate_digest,
                    None,
                    None,
                    &other_host,
                )
                .unwrap();
            assert!(broker.recover_interrupted_exports().is_empty());
            assert!(broker.recover_interrupted_exports().is_empty());
            assert!(broker
                .workspace_export_inconsistency(&candidate.workspace_id)
                .unwrap()
                .is_none());
            export_test_candidate(&broker, &candidate, &host).unwrap();
            assert!(open_broker(&root.path)
                .recover_interrupted_exports()
                .is_empty());
            assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"updated");
            assert_eq!(fs::read(other_host.join("b.txt")).unwrap(), b"new");
        }
    }

    #[test]
    fn journal_intent_failures_still_rollback_and_allow_safe_retry() {
        for phase in [
            "prepared",
            "committing",
            "committing_done",
            "rolling_back",
            "verifying",
            "post_verify",
        ] {
            let root = TestDir::new("journal-intent");
            let (broker, _ws, candidate, host) =
                freeze_single_file_workspace(&root.path, "a.txt", b"original", b"updated");
            fs::set_permissions(host.join("a.txt"), fs::Permissions::from_mode(0o600)).unwrap();
            let failures = ExportFailures;
            let fail_phase = match phase {
                "post_verify" => "rolling_back",
                "committing_done" => "committing",
                _ => phase,
            };
            EXPORT_JOURNAL_FAIL_AFTER_OPS
                .with(|hook| hook.set(usize::from(phase == "committing_done")));
            EXPORT_JOURNAL_FAIL_PHASE.with(|hook| *hook.borrow_mut() = Some(fail_phase.into()));
            if phase == "rolling_back" {
                EXPORT_COMMIT_FAIL_AFTER_OPS.with(|hook| hook.set(Some(1)));
                // Two mutations make the second operation fail after the first changed the host.
                let ws = broker
                    .get_workspace(&candidate.workspace_id)
                    .unwrap()
                    .unwrap();
                fs::write(Path::new(&ws.working_dir).join("b.txt"), b"added").unwrap();
            }
            let candidate = if phase == "rolling_back" {
                broker
                    .freeze_candidate(&candidate.workspace_id, None, None, None)
                    .unwrap()
                    .0
            } else {
                candidate
            };
            EXPORT_POST_VERIFY_FAIL.with(|hook| hook.set(phase == "post_verify"));
            let result = export_test_candidate(&broker, &candidate, &host);
            drop(failures);
            assert!(result.is_err());
            assert_eq!(host_tree_digest(&host), candidate.baseline_digest);
            assert_eq!(
                fs::metadata(host.join("a.txt"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert!(broker
                .workspace_export_inconsistency(&candidate.workspace_id)
                .unwrap()
                .is_none());
            export_test_candidate(&broker, &candidate, &host).unwrap();
            let reopened = open_broker(&root.path);
            assert!(reopened.recover_interrupted_exports().is_empty());
            assert!(reopened.recover_interrupted_exports().is_empty());
            assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"updated");
        }
    }

    #[test]
    fn unresolved_rollback_journal_blocks_retry_until_recovery_is_durable() {
        let root = TestDir::new("journal-terminal");
        let (broker, _ws, candidate, host) =
            freeze_single_file_workspace(&root.path, "a.txt", b"original", b"updated");
        let failures = ExportFailures;
        EXPORT_POST_VERIFY_FAIL.with(|hook| hook.set(true));
        EXPORT_JOURNAL_FAIL_PHASE
            .with(|hook| *hook.borrow_mut() = Some("rolling_back,rolled_back".into()));
        assert!(matches!(
            export_test_candidate(&broker, &candidate, &host),
            Err(BrokerError::ExportInconsistent(_))
        ));
        assert_eq!(host_tree_digest(&host), candidate.baseline_digest);
        assert!(matches!(
            export_test_candidate(&broker, &candidate, &host),
            Err(BrokerError::ExportInconsistent(_))
        ));
        drop(failures);
        let reopened = open_broker(&root.path);
        assert!(matches!(
            export_test_candidate(&reopened, &candidate, &host),
            Err(BrokerError::ExportInconsistent(_))
        ));
        let other_host = root.path.join("other-host");
        fs::create_dir_all(&other_host).unwrap();
        fs::write(other_host.join("b.txt"), b"old").unwrap();
        let other_ws = reopened.import_and_record(&other_host, None, None).unwrap();
        fs::write(Path::new(&other_ws.working_dir).join("b.txt"), b"new").unwrap();
        let other_candidate = reopened
            .freeze_candidate(&other_ws.workspace_id, None, None, None)
            .unwrap()
            .0;
        reopened
            .verify_and_export_candidate(
                "appr-other-workspace",
                &other_candidate.candidate_id,
                &other_candidate.candidate_digest,
                None,
                None,
                &other_host,
            )
            .unwrap();
        assert!(reopened
            .workspace_export_inconsistency(&candidate.workspace_id)
            .unwrap()
            .is_some());
        assert!(reopened.recover_interrupted_exports().is_empty());
        assert!(reopened.recover_interrupted_exports().is_empty());
        assert_eq!(fs::read(other_host.join("b.txt")).unwrap(), b"new");
        export_test_candidate(&reopened, &candidate, &host).unwrap();
        assert!(reopened.recover_interrupted_exports().is_empty());
        assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"updated");
    }

    #[test]
    fn renamed_terminal_journal_sync_failure_keeps_gate_until_retry_is_durable() {
        let root = TestDir::new("journal-sync");
        let (broker, _ws, candidate, host) =
            freeze_single_file_workspace(&root.path, "a.txt", b"original", b"updated");
        let failures = ExportFailures;
        EXPORT_JOURNAL_FAIL_AFTER_RENAME.with(|hook| *hook.borrow_mut() = Some("committed".into()));
        assert!(matches!(
            export_test_candidate(&broker, &candidate, &host),
            Err(BrokerError::ExportInconsistent(_))
        ));
        assert!(broker
            .workspace_export_inconsistency(&candidate.workspace_id)
            .unwrap()
            .is_some());
        assert_eq!(broker.recover_interrupted_exports().len(), 1);
        drop(failures);
        assert!(broker.recover_interrupted_exports().is_empty());
        assert!(broker
            .workspace_export_inconsistency(&candidate.workspace_id)
            .unwrap()
            .is_none());
        assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"updated");
    }

    #[test]
    fn completion_errors_preserve_verifying_export_for_idempotent_recovery() {
        for phase in ["database", "committed"] {
            let root = TestDir::new("completion-error");
            let (broker, _ws, candidate, host) =
                freeze_single_file_workspace(&root.path, "a.txt", b"original", b"updated");
            let failures = ExportFailures;
            EXPORT_COMPLETION_FAIL.with(|hook| hook.set(phase == "database"));
            EXPORT_JOURNAL_FAIL_PHASE.with(|hook| *hook.borrow_mut() = Some(phase.into()));
            assert!(matches!(
                export_test_candidate(&broker, &candidate, &host),
                Err(BrokerError::ExportInconsistent(_))
            ));
            assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"updated");
            assert_eq!(
                broker
                    .get_export_receipt("appr-journal-failure")
                    .unwrap()
                    .is_some(),
                phase == "committed"
            );
            assert!(matches!(
                export_test_candidate(&broker, &candidate, &host),
                Err(BrokerError::ExportInconsistent(_))
            ));
            drop(failures);
            let reopened = open_broker(&root.path);
            assert!(reopened.recover_interrupted_exports().is_empty());
            assert!(reopened.recover_interrupted_exports().is_empty());
            assert!(reopened
                .workspace_export_inconsistency(&candidate.workspace_id)
                .unwrap()
                .is_none());
            assert_eq!(
                reopened
                    .get_candidate(&candidate.candidate_id)
                    .unwrap()
                    .unwrap()
                    .status,
                CandidateStatus::Exported
            );
            assert!(reopened
                .get_export_receipt("appr-journal-failure")
                .unwrap()
                .is_some());
            let conn = SecureSqliteConnection::open(&reopened.db_path).unwrap();
            let count: usize = conn
                .query_row("SELECT count(*) FROM export_receipts", [], |row| row.get(0))
                .unwrap();
            assert_eq!(count, 1);
            assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"updated");
        }
    }

    #[test]
    fn rollback_and_quarantine_write_failures_remain_blocked_after_reopen() {
        let root = TestDir::new("quarantine-error");
        let (broker, _ws, candidate, host) =
            freeze_single_file_workspace(&root.path, "a.txt", b"original", b"updated");
        let failures = ExportFailures;
        EXPORT_POST_VERIFY_FAIL.with(|hook| hook.set(true));
        EXPORT_ROLLBACK_FAIL.with(|hook| hook.set(true));
        EXPORT_INCONSISTENCY_FAIL.with(|hook| hook.set(true));
        EXPORT_JOURNAL_FAIL_PHASE
            .with(|hook| *hook.borrow_mut() = Some("rolling_back,inconsistent".into()));
        assert!(matches!(
            export_test_candidate(&broker, &candidate, &host),
            Err(BrokerError::ExportInconsistent(_))
        ));
        assert!(matches!(
            export_test_candidate(&broker, &candidate, &host),
            Err(BrokerError::ExportInconsistent(_))
        ));
        drop(failures);
        let reopened = open_broker(&root.path);
        assert!(matches!(
            export_test_candidate(&reopened, &candidate, &host),
            Err(BrokerError::ExportInconsistent(_))
        ));
        assert!(reopened.recover_interrupted_exports().is_empty());
        assert!(reopened.recover_interrupted_exports().is_empty());
        assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"updated");
        assert!(reopened
            .workspace_export_inconsistency(&candidate.workspace_id)
            .unwrap()
            .is_none());
    }

    #[test]
    fn review_retry_same_approval_after_commit_rollback() {
        let root = TestDir::new("retry");
        let (broker, _ws, candidate, host) =
            freeze_single_file_workspace(&root.path, "a.txt", b"original", b"updated");
        EXPORT_COMMIT_FAIL_AFTER_OPS.with(|limit| limit.set(Some(0)));
        let first = broker.verify_and_export_candidate(
            "appr-retry",
            &candidate.candidate_id,
            &candidate.candidate_digest,
            None,
            None,
            &host,
        );
        EXPORT_COMMIT_FAIL_AFTER_OPS.with(|limit| limit.set(None));
        assert!(first.is_err());
        let receipt = broker
            .verify_and_export_candidate(
                "appr-retry",
                &candidate.candidate_id,
                &candidate.candidate_digest,
                None,
                None,
                &host,
            )
            .unwrap();
        assert_eq!(receipt.post_verify_ok, Some(true));
        assert_eq!(
            fs::read_dir(broker.broker_dir.join("exports"))
                .unwrap()
                .count(),
            2
        );
    }

    #[test]
    fn review_rolling_back_recovery_resumes_idempotently() {
        let root = TestDir::new("rolling-back");
        let (broker, ws, candidate, host) =
            freeze_single_file_workspace(&root.path, "a", b"old", b"new");
        let (dir, mut journal) = prepared_export(&broker, &ws, &candidate);
        transaction::commit(&mut journal, 0).unwrap();
        journal.done_ops.push(0);
        journal.phase = "rolling_back".into();
        write_export_journal(&dir, &journal).unwrap();
        assert!(broker.recover_interrupted_exports().is_empty());
        assert!(broker.recover_interrupted_exports().is_empty());
        assert_eq!(host_tree_digest(&host), ws.baseline_digest);
    }

    #[test]
    fn review_verifying_recovery_finishes_receipt_and_candidate() {
        let root = TestDir::new("verifying");
        let (broker, ws, candidate, host) =
            freeze_single_file_workspace(&root.path, "a.txt", b"original", b"updated");
        let (dir, mut journal) = prepared_export(&broker, &ws, &candidate);
        transaction::commit(&mut journal, 0).unwrap();
        journal.done_ops.push(0);
        journal.phase = "verifying".into();
        journal.receipt = Some(export_receipt(
            &candidate,
            "appr-fixture",
            Path::new(&ws.source_dir),
        ));
        write_export_journal(&dir, &journal).unwrap();
        assert_eq!(fs::read(host.join("a.txt")).unwrap(), b"updated");
        assert!(broker.recover_interrupted_exports().is_empty());
        assert_eq!(
            broker
                .get_candidate(&candidate.candidate_id)
                .unwrap()
                .unwrap()
                .status,
            CandidateStatus::Exported
        );
        assert_eq!(
            broker
                .get_export_receipt("appr-fixture")
                .unwrap()
                .unwrap()
                .post_verify_ok,
            Some(true)
        );
        assert!(broker.recover_interrupted_exports().is_empty());
    }

    #[test]
    fn review_prepare_failures_restore_baseline_and_allow_immediate_retry() {
        for failure_index in [0, 2, 3] {
            let root = TestDir::new("prepare-injection");
            let host = root.path.join("host");
            fs::create_dir_all(&host).unwrap();
            for name in ["a", "b", "c"] {
                fs::write(host.join(name), b"old").unwrap();
            }
            let broker = open_broker(&root.path);
            let ws = broker.import_and_record(&host, None, None).unwrap();
            let working = Path::new(&ws.working_dir);
            for name in ["a", "b", "c"] {
                fs::write(working.join(name), b"new").unwrap();
            }
            fs::create_dir_all(working.join("new/sub")).unwrap();
            fs::write(working.join("new/sub/file"), b"added").unwrap();
            let (candidate, _) = broker
                .freeze_candidate(&ws.workspace_id, None, None, None)
                .unwrap();
            EXPORT_PREPARE_FAIL_AT_OP.with(|hook| hook.set(Some(failure_index)));
            let result = broker.verify_and_export_candidate(
                "appr-prepare",
                &candidate.candidate_id,
                &candidate.candidate_digest,
                None,
                None,
                &host,
            );
            EXPORT_PREPARE_FAIL_AT_OP.with(|hook| hook.set(None));
            assert!(result.is_err());
            assert_eq!(host_tree_digest(&host), candidate.baseline_digest);
            assert!(broker
                .workspace_export_inconsistency(&ws.workspace_id)
                .unwrap()
                .is_none());
            assert!(broker
                .verify_and_export_candidate(
                    "appr-prepare",
                    &candidate.candidate_id,
                    &candidate.candidate_digest,
                    None,
                    None,
                    &host
                )
                .is_ok());
        }
    }

    #[test]
    fn review_export_clears_suid_on_modified_file() {
        let root = TestDir::new("suid");
        let (broker, _ws, candidate, host) =
            freeze_single_file_workspace(&root.path, "a.txt", b"original", b"updated");
        fs::set_permissions(host.join("a.txt"), fs::Permissions::from_mode(0o4755)).unwrap();
        // The snapshot tracks only executable status, so make the candidate agree with this baseline.
        let working = Path::new(
            &broker
                .get_workspace(&candidate.workspace_id)
                .unwrap()
                .unwrap()
                .working_dir,
        )
        .to_path_buf();
        fs::set_permissions(working.join("a.txt"), fs::Permissions::from_mode(0o755)).unwrap();
        // Reimport to capture the executable bit in the baseline, then freeze the modified content.
        let ws = broker.import_and_record(&host, None, None).unwrap();
        fs::write(Path::new(&ws.working_dir).join("a.txt"), b"updated").unwrap();
        let (candidate, _) = broker
            .freeze_candidate(&ws.workspace_id, None, None, None)
            .unwrap();
        broker
            .verify_and_export_candidate(
                "appr-suid",
                &candidate.candidate_id,
                &candidate.candidate_digest,
                None,
                None,
                &host,
            )
            .unwrap();
        assert_eq!(
            fs::metadata(host.join("a.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
    }
    #[test]
    fn verifying_drift_preserves_foreign_content_and_backup() {
        let root = TestDir::new("verify-drift");
        let (broker, ws, candidate, host) =
            freeze_single_file_workspace(&root.path, "a", b"old", b"new");
        let (dir, mut journal) = prepared_export(&broker, &ws, &candidate);
        transaction::commit(&mut journal, 0).unwrap();
        journal.done_ops.push(0);
        journal.phase = "verifying".into();
        journal.receipt = Some(export_receipt(
            &candidate,
            "appr-fixture",
            Path::new(&ws.source_dir),
        ));
        write_export_journal(&dir, &journal).unwrap();
        fs::write(host.join("a"), b"other").unwrap();
        assert_eq!(broker.recover_interrupted_exports().len(), 1);
        assert_eq!(fs::read(host.join("a")).unwrap(), b"other");
        assert_eq!(fs::read(dir.join("backup/a")).unwrap(), b"old");
        assert!(broker.get_export_receipt("appr-fixture").unwrap().is_none());
    }

    #[test]
    fn review_verification_rejects_symlink_with_candidate_contents() {
        let root = TestDir::new("verify-symlink");
        let (broker, ws, candidate, host) =
            freeze_single_file_workspace(&root.path, "file", b"old", b"new");
        let (_, mut journal) = prepared_export(&broker, &ws, &candidate);
        transaction::commit(&mut journal, 0).unwrap();
        assert!(transaction::verify(&mut journal).is_ok());
        fs::rename(host.join("file"), root.path.join("fixture")).unwrap();
        std::os::unix::fs::symlink(root.path.join("fixture"), host.join("file")).unwrap();
        assert!(transaction::verify(&mut journal).is_err());
    }
}
