use super::*;
use fd::{Dir, Id};
use serde::{Deserialize, Serialize};
type R<T> = Result<T, BrokerError>;

fn inconsistent() -> BrokerError {
    BrokerError::ExportInconsistent("export identity, path plan or contents changed".into())
}
pub(super) fn leaf(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap()
}
fn parent_name(rel: &str) -> &str {
    rel.rsplit_once('/').map_or("", |p| p.0)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Image {
    id: Id,
    sha: String,
    mode: u32,
    len: u64,
}

fn read_image(dir: &Dir, name: &str, limit: u64) -> R<Option<(Image, Vec<u8>)>> {
    dir.exact(name)?;
    let Some(stat) = dir.stat(name)? else {
        return Ok(None);
    };
    if stat.st_mode & libc::S_IFMT == libc::S_IFLNK {
        return Err(BrokerError::SymlinkRejected(name.into()));
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(BrokerError::CaseFoldCollision(name.into()));
    }
    let file = dir.regular(name)?;
    if !fd::same_stat(&stat, &file)? {
        return Err(inconsistent());
    }
    let data = fd::bytes(&file, limit)?;
    let image = Image {
        id: fd::id(&file)?,
        sha: hex::encode(Sha256::digest(&data)),
        mode: file.metadata()?.permissions().mode() & 0o7777,
        len: data.len() as u64,
    };
    Ok(Some((image, data)))
}

pub(super) fn snapshot_bytes(dir: &Dir, entry: &SnapshotFileEntry) -> R<Vec<u8>> {
    names::allowed(&entry.relative_path)?;
    let parent = dir
        .parent(&entry.relative_path, false)?
        .ok_or_else(inconsistent)?;
    let (img, data) = read_image(
        &parent,
        leaf(&entry.relative_path),
        entry.size_bytes.min(MAX_WORKSPACE_IMPORT_FILE_BYTES),
    )?
    .ok_or_else(inconsistent)?;
    if img.sha != entry.sha256
        || img.len != entry.size_bytes
        || (img.mode & 0o111 != 0) != entry.executable
    {
        return Err(BrokerError::DigestMismatch(entry.relative_path.clone()));
    }
    Ok(data)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Evidence {
    pub candidate_id: String,
    root: Id,
    parents: BTreeMap<String, Id>,
    originals: Vec<Option<Image>>,
    staged: Vec<Option<Image>>,
}

fn paths(candidate: &CandidateSnapshot, workspace: &WorkspaceSnapshot) -> R<()> {
    names::manifest(candidate.files.iter().map(|f| f.relative_path.as_str()))?;
    names::manifest(workspace.files.iter().map(|f| f.relative_path.as_str()))?;
    let entries = &candidate.diff.entries;
    let deleted: BTreeSet<_> = entries
        .iter()
        .filter(|e| matches!(e.kind, FileChangeKind::Deleted))
        .map(|e| names::key(&e.relative_path))
        .collect();
    for e in entries {
        names::allowed(&e.relative_path)?;
        if matches!(e.kind, FileChangeKind::Added)
            && deleted.contains(&names::key(&e.relative_path))
        {
            return Err(BrokerError::CaseOnlyRename(e.relative_path.clone()));
        }
    }
    names::manifest(entries.iter().map(|e| e.relative_path.as_str()))?;
    // Rebind historical diff rows to both stored manifests, including unchanged
    // files. A valid hash of a snapshot alone cannot authorize a different diff.
    let mut baseline: BTreeMap<_, _> = workspace
        .files
        .iter()
        .map(|f| (&f.relative_path, f))
        .collect();
    let mut frozen: BTreeMap<_, _> = candidate
        .files
        .iter()
        .map(|f| (&f.relative_path, f))
        .collect();
    for e in entries {
        let old = baseline.remove(&e.relative_path);
        let new = frozen.remove(&e.relative_path);
        let valid_kind = matches!(
            (&e.kind, old, new),
            (FileChangeKind::Added, None, Some(_))
                | (FileChangeKind::Modified, Some(_), Some(_))
                | (FileChangeKind::Deleted, Some(_), None)
        );
        if !valid_kind
            || old.map(|f| &f.sha256) != e.baseline_sha256.as_ref()
            || new.map(|f| &f.sha256) != e.candidate_sha256.as_ref()
            || old.map(|f| f.executable) != e.baseline_executable
            || new.map(|f| f.executable) != e.candidate_executable
        {
            return Err(inconsistent());
        }
    }
    if candidate.diff.patch_digest != candidate.patch_digest
        || patch_digest(
            &candidate.baseline_digest,
            &candidate.candidate_digest,
            entries,
        ) != candidate.patch_digest
        || baseline != frozen
        || compute_tree_digest(&candidate.files) != candidate.candidate_digest
        || compute_tree_digest(&workspace.files) != candidate.baseline_digest
        || workspace.baseline_digest != candidate.baseline_digest
    {
        return Err(inconsistent());
    }
    Ok(())
}

impl Evidence {
    pub fn plan(
        root: &Dir,
        candidate: &CandidateSnapshot,
        workspace: &WorkspaceSnapshot,
    ) -> R<Self> {
        paths(candidate, workspace)?;
        let mut evidence = Self {
            candidate_id: candidate.candidate_id.clone(),
            root: fd::id(&root.0)?,
            parents: BTreeMap::new(),
            originals: Vec::new(),
            staged: vec![None; candidate.diff.entries.len()],
        };
        let mut inodes = BTreeSet::new();
        let mut budget = MAX_WORKSPACE_IMPORT_TOTAL_BYTES;
        for e in &candidate.diff.entries {
            let parent = evidence.walk(root, &e.relative_path, Walk::Plan)?;
            let original = match parent {
                Some(dir) => read_image(
                    &dir,
                    leaf(&e.relative_path),
                    budget.min(MAX_WORKSPACE_IMPORT_FILE_BYTES),
                )?
                .map(|p| p.0),
                None => None,
            };
            if let Some(img) = &original {
                budget -= img.len;
                if !inodes.insert(img.id) {
                    return Err(BrokerError::CaseFoldCollision(e.relative_path.clone()));
                }
            }
            evidence.originals.push(original);
        }
        evidence.unique_parents()?;
        Ok(evidence)
    }

    fn unique_parents(&self) -> R<()> {
        let mut ids = BTreeSet::from([self.root]);
        for (path, id) in &self.parents {
            if !ids.insert(*id) {
                return Err(BrokerError::CaseFoldCollision(path.clone()));
            }
        }
        Ok(())
    }

    fn walk(&mut self, root: &Dir, rel: &str, mode: Walk) -> R<Option<Dir>> {
        if fd::id(&root.0)? != self.root {
            return Err(inconsistent());
        }
        let mut dir = Dir(root.0.try_clone()?);
        let mut prefix = String::new();
        for part in parent_name(rel).split('/').filter(|s| !s.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            dir.exact(part)?;
            let expected = self.parents.get(&prefix).copied();
            match dir.stat(part)? {
                Some(stat) => {
                    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
                        return Err(BrokerError::CaseFoldCollision(prefix));
                    }
                    dir = dir.child(part)?;
                    let id = fd::id(&dir.0)?;
                    if mode == Walk::Plan {
                        if self
                            .parents
                            .insert(prefix.clone(), id)
                            .is_some_and(|previous| previous != id)
                        {
                            return Err(inconsistent());
                        }
                    } else if expected != Some(id) {
                        return Err(inconsistent());
                    }
                }
                None if expected.is_some() => return Err(inconsistent()),
                None if mode == Walk::Create => {
                    dir = dir.mkdir(part)?;
                    self.parents.insert(prefix.clone(), fd::id(&dir.0)?);
                }
                None => return Ok(None),
            }
        }
        Ok(Some(dir))
    }
}

#[derive(PartialEq, Eq, Copy, Clone)]
enum Walk {
    Plan,
    Create,
    Verify,
}

pub(super) fn operations(
    candidate: &CandidateSnapshot,
    target: &Path,
    backup: &Path,
) -> Vec<ExportJournalOperation> {
    candidate
        .diff
        .entries
        .iter()
        .map(|e| {
            let rel = &e.relative_path;
            let final_path = target.join(rel);
            let temp = final_path.with_file_name(format!(
                ".atomium-export-{}.tmp",
                uuid::Uuid::now_v7().simple()
            ));
            ExportJournalOperation {
                prepared: false,
                op: if matches!(e.kind, FileChangeKind::Deleted) {
                    "delete"
                } else {
                    "write"
                }
                .into(),
                final_path: final_path.to_str().unwrap().into(),
                temp_path: Some(temp.to_str().unwrap().into()),
                backup_path: e
                    .baseline_sha256
                    .as_ref()
                    .map(|_| backup.join(rel).to_str().unwrap().into()),
                expected_sha256: e.candidate_sha256.clone(),
            }
        })
        .collect()
}

fn root(j: &ExportJournal) -> R<Dir> {
    let d = Dir::root(Path::new(&j.target_dir))?;
    if fd::id(&d.0)? != j.evidence.as_ref().ok_or_else(inconsistent)?.root {
        return Err(inconsistent());
    }
    Ok(d)
}

/// Journal strings are assertions only. Every final and backup path is derived
/// from the workspace and frozen candidate before any host operation is used.
pub(super) fn bind(
    j: &ExportJournal,
    dir: &Path,
    c: &CandidateSnapshot,
    ws: &WorkspaceSnapshot,
) -> R<()> {
    paths(c, ws)?;
    let ev = j.evidence.as_ref().ok_or_else(inconsistent)?;
    ev.unique_parents()?;
    let n = c.diff.entries.len();
    if j.workspace_id != c.workspace_id
        || j.workspace_id != ws.workspace_id
        || ev.candidate_id != c.candidate_id
        || Path::new(&j.target_dir) != Path::new(&ws.source_dir)
        || dir.file_name().and_then(|n| n.to_str()) != Some(&j.export_id)
        || (j.phase == "verifying" && (j.receipt.is_none() || j.done_ops.len() != n))
        || (matches!(j.phase.as_str(), "preparing" | "prepared") && !j.done_ops.is_empty())
        || j.operations.len() != n
        || ev.originals.len() != n
        || ev.staged.len() != n
        || j.done_ops
            .iter()
            .enumerate()
            .any(|(idx, done)| *done != idx || idx >= n)
    {
        return Err(inconsistent());
    }
    if let Some(r) = &j.receipt {
        if Some(&r.approval_id) != j.approval_id.as_ref()
            || r.candidate_id != c.candidate_id
            || r.workspace_id != ws.workspace_id
            || r.target_dir != j.target_dir
            || r.baseline_digest != c.baseline_digest
            || r.candidate_digest != c.candidate_digest
            || r.patch_digest != c.patch_digest
            || !r.exported
            || r.post_verify_ok != Some(true)
            || r.applied_added != c.diff.added_files
            || r.applied_modified != c.diff.modified_files
            || r.applied_deleted != c.diff.deleted_files
        {
            return Err(inconsistent());
        }
    }
    let mut all_paths = Vec::with_capacity(2 * n);
    for (idx, (op, e)) in j.operations.iter().zip(&c.diff.entries).enumerate() {
        let rel = &e.relative_path;
        let final_path = Path::new(&ws.source_dir).join(rel);
        let temp = Path::new(op.temp_path.as_ref().ok_or_else(inconsistent)?);
        let tmp = temp
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(inconsistent)?;
        let valid_tmp = tmp
            .strip_prefix(".atomium-export-")
            .and_then(|s| s.strip_suffix(".tmp"))
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()));
        let backup = e
            .baseline_sha256
            .as_ref()
            .map(|_| dir.join("backup").join(rel));
        if final_path.to_str() != Some(&op.final_path)
            || !valid_tmp
            || final_path.with_file_name(tmp).to_str() != temp.to_str()
            || backup.as_deref() != op.backup_path.as_deref().map(Path::new)
            || op.expected_sha256 != e.candidate_sha256
            || op.op
                != if matches!(e.kind, FileChangeKind::Deleted) {
                    "delete"
                } else {
                    "write"
                }
            || ev.originals[idx].as_ref().map(|i| &i.sha) != e.baseline_sha256.as_ref()
            || (op.prepared && ev.staged[idx].is_some() != e.candidate_sha256.is_some())
            || (matches!(j.phase.as_str(), "prepared" | "committing" | "verifying") && !op.prepared)
            || ev.staged[idx]
                .as_ref()
                .is_some_and(|i| Some(&i.sha) != e.candidate_sha256.as_ref())
        {
            return Err(inconsistent());
        }
        all_paths.push(rel.clone());
        all_paths.push(Path::new(rel).with_file_name(tmp).to_str().unwrap().into());
    }
    names::manifest(all_paths.iter().map(String::as_str))?;
    root(j)?;
    Ok(())
}

pub(super) fn prepare(
    j: &mut ExportJournal,
    idx: usize,
    e: &FileDiffEntry,
    frozen: &Dir,
    backup: &Dir,
    dir: &Path,
) -> R<()> {
    let root = root(j)?;
    let rel = &e.relative_path;
    let ev = j.evidence.as_mut().unwrap();
    let parent = ev
        .walk(&root, rel, Walk::Create)?
        .ok_or_else(inconsistent)?;
    // Persist identities of newly created parents before staging any file there.
    write_export_journal(dir, j)?;
    let ev = j.evidence.as_ref().unwrap();
    let orig = &ev.originals[idx];
    let old = read_image(&parent, leaf(rel), MAX_WORKSPACE_IMPORT_FILE_BYTES)?;
    if old.as_ref().map(|p| &p.0) != orig.as_ref() {
        return Err(inconsistent());
    }
    if let Some((image, data)) = old {
        let dest = backup.parent(rel, true)?.unwrap();
        let mut file = dest.create(leaf(rel))?;
        file.write_all(&data)?;
        // The original inode is retained for rollback. Keep private backups private.
        file.sync_all()?;
        dest.0.sync_all()?;
        if Some(&image.sha) != e.baseline_sha256.as_ref() {
            return Err(inconsistent());
        }
    }
    let temp = leaf(j.operations[idx].temp_path.as_ref().unwrap());
    parent.exact(temp)?;
    if parent.stat(temp)?.is_some() {
        return Err(inconsistent());
    }
    if let Some(expected) = &e.candidate_sha256 {
        let source = frozen.parent(rel, false)?.ok_or_else(inconsistent)?;
        let (image, bytes) = read_image(&source, leaf(rel), MAX_WORKSPACE_IMPORT_FILE_BYTES)?
            .ok_or_else(inconsistent)?;
        if &image.sha != expected {
            return Err(inconsistent());
        }
        let mut file = parent.create(temp)?;
        #[cfg(test)]
        record_temp_file_creation(&file, false);
        file.write_all(&bytes)?;
        let mode = export_file_mode(
            orig.as_ref().map(|i| i.mode),
            e.candidate_executable.unwrap(),
        );
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        parent.0.sync_all()?;
        j.evidence.as_mut().unwrap().staged[idx] = Some(Image {
            id: fd::id(&file)?,
            mode,
            ..image
        });
    }
    j.operations[idx].prepared = true;
    write_export_journal(dir, j)?;
    Ok(())
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum State {
    Original,
    Ready,
    Applied,
    Clean,
}

fn inspect(j: &mut ExportJournal, idx: usize) -> R<(State, Option<Dir>)> {
    let root = root(j)?;
    let op = &j.operations[idx];
    let rel = Path::new(&op.final_path)
        .strip_prefix(&j.target_dir)
        .map_err(|_| inconsistent())?
        .to_str()
        .ok_or_else(inconsistent)?;
    names::allowed(rel)?;
    let ev = j.evidence.as_mut().ok_or_else(inconsistent)?;
    let parent = ev.walk(&root, rel, Walk::Verify)?;
    let (final_img, temp_img) = if let Some(p) = &parent {
        let image = |name: &str| -> R<Option<Image>> {
            Ok(read_image(p, name, MAX_WORKSPACE_IMPORT_FILE_BYTES)?.map(|p| p.0))
        };
        (
            image(leaf(rel))?,
            image(leaf(op.temp_path.as_ref().ok_or_else(inconsistent)?))?,
        )
    } else {
        (None, None)
    };
    let before = &ev.originals[idx];
    let after = &ev.staged[idx];
    let state = if &final_img == before && temp_img.is_none() {
        if op.prepared && op.op == "delete" {
            State::Ready
        } else {
            State::Original
        }
    } else if op.prepared && &final_img == before && &temp_img == after {
        State::Ready
    } else if op.prepared && &final_img == after && &temp_img == before {
        State::Applied
    } else if matches!(j.phase.as_str(), "verifying" | "committed")
        && op.prepared
        && &final_img == after
        && temp_img.is_none()
    {
        State::Clean
    } else {
        return Err(inconsistent());
    };
    Ok((state, parent))
}

fn move_op(j: &ExportJournal, idx: usize, parent: &Dir, forward: bool) -> R<()> {
    let op = &j.operations[idx];
    let name = leaf(&op.final_path);
    let tmp = leaf(op.temp_path.as_ref().unwrap());
    let existing = j.evidence.as_ref().unwrap().originals[idx].is_some();
    let deleting = op.op == "delete";
    let (from, to) = if deleting == forward {
        (name, tmp)
    } else {
        (tmp, name)
    };
    parent.move_entry(from, to, existing && !deleting)
}

pub(super) fn ready(j: &mut ExportJournal, export_dir: &Path) -> R<()> {
    verify_backups(j, export_dir)?;
    root(j)?;
    for idx in 0..j.operations.len() {
        if inspect(j, idx)?.0 != State::Ready {
            return Err(inconsistent());
        }
    }
    Ok(())
}

pub(super) fn terminal(j: &mut ExportJournal) -> R<()> {
    if j.phase == "committed" {
        return verify(j);
    }
    root(j)?;
    for idx in 0..j.operations.len() {
        let state = inspect(j, idx)?.0;
        if state != State::Original && !(state == State::Ready && j.operations[idx].op == "delete")
        {
            return Err(inconsistent());
        }
    }
    Ok(())
}

pub(super) fn commit(j: &mut ExportJournal, idx: usize) -> R<()> {
    let (state, parent) = inspect(j, idx)?;
    if state != State::Ready {
        return Err(inconsistent());
    }
    move_op(j, idx, &parent.ok_or_else(inconsistent)?, true)?;
    if inspect(j, idx)?.0 != State::Applied {
        return Err(inconsistent());
    }
    Ok(())
}

pub(super) fn verify(j: &mut ExportJournal) -> R<()> {
    root(j)?;
    for idx in 0..j.operations.len() {
        if !matches!(inspect(j, idx)?.0, State::Applied | State::Clean) {
            return Err(inconsistent());
        }
    }
    Ok(())
}

pub(super) fn cleanup(j: &mut ExportJournal) -> R<()> {
    verify(j)?;
    for idx in 0..j.operations.len() {
        let (state, dir) = inspect(j, idx)?;
        if let Some(original) = &j.evidence.as_ref().unwrap().originals[idx] {
            if state == State::Applied {
                dir.ok_or_else(inconsistent)?.unlink_inode(
                    leaf(j.operations[idx].temp_path.as_ref().unwrap()),
                    original.id,
                )?;
            }
        }
    }
    verify(j)
}

pub(super) fn verify_backups(j: &ExportJournal, export_dir: &Path) -> R<()> {
    for idx in 0..j.operations.len() {
        if j.operations[idx].prepared {
            if let Some(before) = &j.evidence.as_ref().unwrap().originals[idx] {
                let backup = Dir::root(&export_dir.join("backup"))?;
                let rel = Path::new(&j.operations[idx].final_path)
                    .strip_prefix(&j.target_dir)
                    .map_err(|_| inconsistent())?
                    .to_str()
                    .unwrap();
                let parent = backup.parent(rel, false)?.ok_or_else(inconsistent)?;
                let (image, _) = read_image(
                    &parent,
                    leaf(rel),
                    before.len.min(MAX_WORKSPACE_IMPORT_FILE_BYTES),
                )?
                .ok_or_else(inconsistent)?;
                if image.sha != before.sha {
                    return Err(inconsistent());
                }
            }
        }
    }
    Ok(())
}

pub(super) fn rollback(j: &mut ExportJournal, export_dir: &Path, interrupted: &str) -> R<()> {
    #[cfg(test)]
    if EXPORT_ROLLBACK_FAIL.with(|hook| hook.get()) {
        return Err(inconsistent());
    }
    verify_backups(j, export_dir)?;
    let mut states = Vec::new();
    for idx in 0..j.operations.len() {
        let state = inspect(j, idx)?.0;
        if state == State::Clean {
            return Err(inconsistent());
        }
        states.push(state);
    }
    // Atomic moves and a durable append between ops permit only a committed
    // prefix. Reverse-order rollback preserves that invariant across crashes.
    let mut pending_seen = false;
    for state in &states {
        if *state == State::Applied && pending_seen {
            return Err(inconsistent());
        }
        pending_seen |= *state != State::Applied;
    }
    let applied = states.iter().take_while(|s| **s == State::Applied).count();
    if (matches!(interrupted, "preparing" | "prepared") && applied != 0)
        || (interrupted == "committing" && applied > j.done_ops.len() + 1)
    {
        return Err(inconsistent());
    }
    for idx in (0..states.len()).rev() {
        let (state, dir) = inspect(j, idx)?;
        if state != states[idx] {
            return Err(inconsistent());
        }
        if state == State::Applied {
            move_op(j, idx, &dir.ok_or_else(inconsistent)?, false)?;
        }
        let (state, dir) = inspect(j, idx)?;
        if state == State::Ready && j.operations[idx].op == "write" {
            dir.ok_or_else(inconsistent)?.unlink_inode(
                leaf(j.operations[idx].temp_path.as_ref().unwrap()),
                j.evidence.as_ref().unwrap().staged[idx]
                    .as_ref()
                    .ok_or_else(inconsistent)?
                    .id,
            )?;
        } else if !matches!(state, State::Ready | State::Original) {
            return Err(inconsistent());
        }
    }
    Ok(())
}
