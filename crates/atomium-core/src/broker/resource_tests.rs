#[test]
fn streaming_import_handles_deep_trees_and_nested_destination_without_copying_its_lease() {
    let root = TestDir::new("streaming-depth");
    let source = root.path.join("source");
    let mut deepest = source.clone();
    for _ in 0..MAX_WORKSPACE_IMPORT_DEPTH {
        deepest.push("a");
    }
    fs::create_dir_all(&deepest).unwrap();
    fs::write(deepest.join("payload"), vec![7; 2 * 1024 * 1024]).unwrap();
    let destination = source.join("copy");
    let result =
        import_workspace(&source, &destination, &WorkspaceImportLimits::default()).unwrap();
    assert_eq!(result.file_count, 1);
    assert_eq!(result.total_bytes, 2 * 1024 * 1024);
    assert_eq!(
        result.files[0].sha256,
        hex::encode(Sha256::digest(vec![7; 2 * 1024 * 1024]))
    );
    assert_eq!(fs::read_dir(&source).unwrap().count(), 2);
}

#[test]
fn failed_streaming_import_preserves_existing_tree_and_metadata() {
    let root = TestDir::new("streaming-failure");
    let source = root.path.join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a"), b"old").unwrap();
    let broker = open_broker(&root.path);
    let old = broker
        .import_and_record(&source, Some("stable".into()), None)
        .unwrap();
    let conn = SecureSqliteConnection::open(&broker.db_path).unwrap();
    conn.execute_batch("CREATE TRIGGER reject_import BEFORE INSERT ON workspace_snapshots BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
    fs::write(source.join("a"), b"new").unwrap();
    assert!(broker
        .import_and_record(&source, Some("stable".into()), None)
        .is_err());
    assert_eq!(
        broker
            .get_workspace("stable")
            .unwrap()
            .unwrap()
            .baseline_digest,
        old.baseline_digest
    );
    assert_eq!(
        fs::read(Path::new(&old.baseline_dir).join("a")).unwrap(),
        b"old"
    );
    assert_eq!(
        fs::read_dir(broker.broker_dir.join("workspaces/stable"))
            .unwrap()
            .count(),
        2
    );
    let destination = root.path.join("destination");
    fs::create_dir(&destination).unwrap();
    fs::write(destination.join("sentinel"), b"preserved").unwrap();
    assert!(import_workspace(
        &source,
        &destination,
        &WorkspaceImportLimits {
            max_file_bytes: 1,
            ..Default::default()
        }
    )
    .is_err());
    assert_eq!(
        fs::read(destination.join("sentinel")).unwrap(),
        b"preserved"
    );
    assert!(broker.import_and_record(&root.path, None, None).is_err());
}

#[test]
fn generation_gc_preserves_current_leased_and_pending_exports_and_reaps_proven_orphans() {
    let root = TestDir::new("generation-gc");
    let source = root.path.join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a"), b"one").unwrap();
    let broker = open_broker(&root.path);
    let first = broker
        .import_and_record(&source, Some("stable".into()), None)
        .unwrap();
    let lease = broker.lease_workspace(&first).unwrap();
    fs::write(source.join("a"), b"two").unwrap();
    let second = broker
        .import_and_record(&source, Some("stable".into()), None)
        .unwrap();
    assert!(Path::new(&first.baseline_dir).exists());
    broker
        .pending_exports
        .lock()
        .unwrap()
        .insert("STABLE".into(), BTreeSet::from(["pending".into()]));
    drop(lease);
    broker.reap_orphan_staging().unwrap();
    assert!(Path::new(&first.baseline_dir).exists());
    broker.pending_exports.lock().unwrap().clear();
    assert_eq!(broker.reap_orphan_staging().unwrap(), 1);
    assert!(!Path::new(&first.baseline_dir).exists());
    assert!(Path::new(&second.baseline_dir).exists());
    let active = broker.stream_staging().unwrap();
    let active_path = active.path().to_path_buf();
    assert_eq!(broker.reap_orphan_staging().unwrap(), 0);
    assert!(active_path.exists());
    let mut orphan = broker.stream_staging().unwrap();
    let orphan_path = orphan.path.take().unwrap();
    orphan.lease.published = true;
    drop(orphan);
    let unknown = orphan_path
        .parent()
        .unwrap()
        .join(uuid::Uuid::now_v7().to_string());
    fs::create_dir(&unknown).unwrap();
    fs::write(unknown.join("sentinel"), b"unknown").unwrap();
    assert_eq!(broker.reap_orphan_staging().unwrap(), 1);
    assert!(!orphan_path.exists());
    assert!(active_path.exists() && unknown.join("sentinel").exists());
    drop(active);
    drop(broker);
    let reopened = open_broker(&root.path);
    assert_eq!(
        reopened
            .get_workspace("stable")
            .unwrap()
            .unwrap()
            .baseline_digest,
        second.baseline_digest
    );
    assert!(Path::new(&second.baseline_dir).exists());
}

#[test]
fn staging_creation_never_removes_a_preexisting_directory() {
    let root = TestDir::new("staging-collision");
    let name = format!(".staging-{}", uuid::Uuid::now_v7());
    fs::create_dir(root.path.join(&name)).unwrap();
    fs::write(root.path.join(&name).join("sentinel"), b"preserved").unwrap();
    assert!(staging::Lease::create(&root.path, &name, None).is_err());
    assert_eq!(
        fs::read(root.path.join(&name).join("sentinel")).unwrap(),
        b"preserved"
    );
    assert!(!root.path.join(format!(".lease-{name}")).exists());
}

#[test]
fn invalidated_candidate_gc_keeps_five_per_workspace_and_summary_rows() {
    let root = TestDir::new("candidate-gc");
    let (broker, workspace, first, _) =
        freeze_single_file_workspace(&root.path, "a", b"old", b"new");
    let mut candidates = vec![first];
    for _ in 0..8 {
        candidates.push(
            broker
                .freeze_candidate(&workspace.workspace_id, None, Some("run".into()), None)
                .unwrap()
                .0,
        );
    }
    assert_eq!(
        broker
            .list_candidates(Some(&workspace.workspace_id))
            .unwrap()
            .len(),
        9
    );
    for (index, candidate) in candidates.iter().enumerate() {
        assert_eq!(Path::new(&candidate.frozen_dir).exists(), index >= 3);
    }
    broker.invalidate_run_candidates("run").unwrap();
    assert!(!Path::new(&candidates[3].frozen_dir).exists());
    assert!(candidates[4..]
        .iter()
        .all(|candidate| Path::new(&candidate.frozen_dir).exists()));
    let conn = SecureSqliteConnection::open(&broker.db_path).unwrap();
    assert_eq!(
        conn.query_row("SELECT count(*) FROM candidate_snapshots", [], |row| row
            .get::<_, usize>(
            0
        ))
        .unwrap(),
        9
    );
}

#[test]
fn candidate_gc_preserves_foreign_legacy_paths_and_export_evidence() {
    let root = TestDir::new("candidate-gc-boundary");
    let (broker, workspace, first, _) =
        freeze_single_file_workspace(&root.path, "a", b"old", b"new");
    let foreign = root.path.join("foreign/snapshot");
    fs::create_dir_all(&foreign).unwrap();
    fs::write(foreign.join("sentinel"), b"preserved").unwrap();
    let mut legacy = first.clone();
    legacy.status = CandidateStatus::Invalidated;
    legacy.frozen_dir = foreign.to_string_lossy().into_owned();
    broker.upsert_candidate(&legacy).unwrap();
    let other = root.path.join("other");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("a"), b"other").unwrap();
    let other_workspace = broker.import_and_record(&other, None, None).unwrap();
    let other_candidate = broker
        .freeze_candidate(&other_workspace.workspace_id, None, None, None)
        .unwrap()
        .0;
    for _ in 0..8 {
        broker
            .freeze_candidate(&workspace.workspace_id, None, None, None)
            .unwrap();
    }
    assert_eq!(fs::read(foreign.join("sentinel")).unwrap(), b"preserved");
    assert!(Path::new(&other_candidate.frozen_dir).exists());
    assert!(broker
        .get_candidate(&legacy.candidate_id)
        .unwrap()
        .is_some());
    let mut exported = broker
        .list_candidates(Some(&workspace.workspace_id))
        .unwrap()[1]
        .clone();
    exported.status = CandidateStatus::Invalidated;
    let conn = SecureSqliteConnection::open(&broker.db_path).unwrap();
    conn.execute(
        "INSERT INTO export_receipts VALUES ('fixture',?1,?2,'{}',0)",
        params![exported.candidate_id, workspace.workspace_id],
    )
    .unwrap();
    for _ in 0..7 {
        broker
            .freeze_candidate(&workspace.workspace_id, None, None, None)
            .unwrap();
    }
    assert!(Path::new(&exported.frozen_dir).exists());
}

#[test]
fn stream_publication_prunes_its_candidate_root_and_retries_after_pending_export() {
    let root = TestDir::new("stream-candidate-gc");
    let (broker, workspace, _, _) = freeze_single_file_workspace(&root.path, "a", b"old", b"new");
    SecureSqliteConnection::open(&broker.db_path)
        .unwrap()
        .execute_batch("CREATE TABLE IF NOT EXISTS pending_approvals (request_json TEXT);")
        .unwrap();
    broker
        .bind_vm_workspace(&workspace, "vm-run", "[]")
        .unwrap();
    broker.pending_exports.lock().unwrap().insert(
        workspace.workspace_id.clone(),
        BTreeSet::from(["pending".into()]),
    );
    let mut candidates = Vec::new();
    for _ in 0..9 {
        let pending = broker
            .prepare_stream_candidate(
                &workspace,
                Path::new(&workspace.working_dir),
                "vm-run".into(),
                Default::default(),
            )
            .unwrap();
        candidates.push(broker.publish_stream(pending).unwrap());
    }
    assert!(candidates
        .iter()
        .all(|candidate| Path::new(&candidate.frozen_dir).exists()));
    broker.pending_exports.lock().unwrap().clear();
    broker.collect_storage().unwrap();
    for (index, candidate) in candidates.iter().enumerate() {
        assert_eq!(Path::new(&candidate.frozen_dir).exists(), index >= 3);
    }
}

#[test]
fn large_diff_images_are_verified_in_chunks_and_keep_binary_diff_contract() {
    let root = TestDir::new("large-diff");
    let bytes = vec![b'a'; MAX_DIFF_TEXT_BYTES + 1];
    let changed = vec![b'b'; bytes.len()];
    let (broker, workspace, candidate, _) =
        freeze_single_file_workspace(&root.path, "large", &bytes, &changed);
    assert!(candidate.diff.entries[0].is_binary);
    assert!(candidate.diff.entries[0].unified_diff.is_none());
    let frozen = fd::Dir::root(Path::new(&candidate.frozen_dir)).unwrap();
    assert!(diff_text(&frozen, &candidate.files[0]).unwrap().is_none());
    let mut oversized = candidate.files[0].clone();
    oversized.size_bytes = MAX_WORKSPACE_IMPORT_FILE_BYTES + 1;
    assert!(matches!(
        diff_text(&frozen, &oversized),
        Err(BrokerError::LimitExceeded(_))
    ));
    let file = Path::new(&candidate.frozen_dir).join("large");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&file, &bytes).unwrap();
    assert!(matches!(
        diff_text(&frozen, &candidate.files[0]),
        Err(BrokerError::DigestMismatch(_))
    ));
    fs::write(&file, &changed).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(
        diff_text(&frozen, &candidate.files[0]),
        Err(BrokerError::DigestMismatch(_))
    ));
    let old = broker
        .get_workspace(&workspace.workspace_id)
        .unwrap()
        .unwrap();
    assert_eq!(old.baseline_digest, workspace.baseline_digest);
}

#[test]
fn shared_broker_gc_keeps_generations_owned_by_other_databases_and_unknown_markers() {
    let root = TestDir::new("broker-db-owner");
    let source = root.path.join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a"), b"one").unwrap();
    let shared = root.path.join("shared");
    let first = WorkspaceBroker::open(root.path.join("first.sqlite"), &shared).unwrap();
    let a = first
        .import_and_record(&source, Some("same".into()), None)
        .unwrap();
    let second = WorkspaceBroker::open(root.path.join("second.sqlite"), &shared).unwrap();
    let b = second
        .import_and_record(&source, Some("same".into()), None)
        .unwrap();
    assert_ne!(first.gc_owner, second.gc_owner);
    first.collect_storage().unwrap();
    second.collect_storage().unwrap();
    assert!(Path::new(&a.baseline_dir).join("a").exists());
    assert!(Path::new(&b.baseline_dir).join("a").exists());
    let parent = shared.join("workspaces/same");
    let name = format!(".staging-{}", uuid::Uuid::now_v7());
    let unknown = fd::Dir::root(&parent).unwrap().mkdir(&name).unwrap();
    fs::write(parent.join(&name).join("sentinel"), b"historical").unwrap();
    fs::write(
        parent.join(format!(".lease-{name}")),
        serde_json::to_vec(&fd::id(&unknown.0).unwrap()).unwrap(),
    )
    .unwrap();
    let first_owner = first.gc_owner.clone();
    drop(first);
    drop(second);
    let first = WorkspaceBroker::open(root.path.join("first.sqlite"), &shared).unwrap();
    let second = WorkspaceBroker::open(root.path.join("second.sqlite"), &shared).unwrap();
    assert_eq!(first.gc_owner, first_owner);
    assert!(Path::new(&a.working_dir).join("a").exists());
    assert!(Path::new(&b.working_dir).join("a").exists());
    fs::write(source.join("a"), b"two").unwrap();
    first
        .import_and_record(&source, Some("same".into()), None)
        .unwrap();
    assert!(!Path::new(&a.baseline_dir).exists());
    assert!(Path::new(&b.baseline_dir).join("a").exists());
    second.collect_storage().unwrap();
    assert_eq!(
        fs::read(parent.join(&name).join("sentinel")).unwrap(),
        b"historical"
    );
}

#[test]
fn export_completion_catches_up_candidate_collection_skipped_during_a_busy_export() {
    let root = TestDir::new("candidate-gc-catchup");
    let (broker, workspace, first, host) =
        freeze_single_file_workspace(&root.path, "a", b"old", b"new");
    let busy = broker.candidate_files.lock().unwrap();
    let mut current = first.clone();
    for _ in 0..8 {
        current = broker
            .freeze_candidate(&workspace.workspace_id, None, None, None)
            .unwrap()
            .0;
    }
    assert!(Path::new(&first.frozen_dir).exists());
    drop(busy);
    broker
        .verify_and_export_candidate(
            "catchup",
            &current.candidate_id,
            &current.candidate_digest,
            None,
            None,
            &host,
        )
        .unwrap();
    assert!(!Path::new(&first.frozen_dir).exists());
    assert!(Path::new(&current.frozen_dir).exists());
    assert_eq!(fs::read(host.join("a")).unwrap(), b"new");
}

#[test]
fn committed_import_and_publication_report_success_when_collection_fails_then_retry() {
    use std::os::unix::fs::symlink;
    let root = TestDir::new("gc-postcommit");
    let source = root.path.join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a"), b"one").unwrap();
    let broker = open_broker(&root.path);
    let workspace = broker
        .import_and_record(&source, Some("stable".into()), None)
        .unwrap();
    let marker = broker
        .broker_dir
        .join("workspaces")
        .join(format!(".lease-.staging-{}", uuid::Uuid::now_v7()));
    symlink(&source, &marker).unwrap();
    fs::write(source.join("a"), b"two").unwrap();
    let imported = broker
        .import_and_record(&source, Some("stable".into()), None)
        .unwrap();
    assert_ne!(workspace.baseline_digest, imported.baseline_digest);
    assert_eq!(
        broker
            .get_workspace("stable")
            .unwrap()
            .unwrap()
            .baseline_digest,
        imported.baseline_digest
    );
    SecureSqliteConnection::open(&broker.db_path)
        .unwrap()
        .execute_batch("CREATE TABLE IF NOT EXISTS pending_approvals (request_json TEXT);")
        .unwrap();
    broker.bind_vm_workspace(&imported, "vm-run", "[]").unwrap();
    let pending = broker
        .prepare_stream_candidate(
            &imported,
            Path::new(&imported.working_dir),
            "vm-run".into(),
            Default::default(),
        )
        .unwrap();
    let candidate = broker.publish_stream(pending).unwrap();
    assert!(broker
        .get_candidate(&candidate.candidate_id)
        .unwrap()
        .is_some());
    assert!(broker.collect_storage().is_err());
    fs::remove_file(marker).unwrap();
    broker.collect_storage().unwrap();
    assert!(!Path::new(&workspace.baseline_dir).exists());
    assert!(Path::new(&imported.baseline_dir).exists());
}

#[test]
fn import_rejects_case_aliases_with_one_or_two_databases() {
    for shared in [false, true] {
        let root = TestDir::new("workspace-spelling");
        let broker = open_broker(&root.path);
        let source = root.path.join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("a"), b"active").unwrap();
        let id = if shared { "Same" } else { "Foo" };
        let ws = broker
            .import_and_record(&source, Some(id.into()), None)
            .unwrap();
        let second = shared.then(|| {
            WorkspaceBroker::open(root.path.join("other.sqlite"), &broker.broker_dir).unwrap()
        });
        assert!(matches!(
            second.as_ref().unwrap_or(&broker).import_and_record(
                &source,
                Some(id.to_ascii_lowercase()),
                None
            ),
            Err(BrokerError::CaseFoldCollision(_))
        ));
        for dir in [ws.baseline_dir, ws.working_dir] {
            assert_eq!(fs::read(Path::new(&dir).join("a")).unwrap(), b"active");
        }
        assert_eq!(
            fs::read_dir(broker.broker_dir.join("workspaces").join(id))
                .unwrap()
                .count(),
            2
        );
    }
}

#[test]
fn reopening_legacy_workspace_spellings_preserves_active_generations() {
    let root = TestDir::new("legacy-spelling");
    let broker = open_broker(&root.path);
    let source = root.path.join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a"), b"active").unwrap();
    broker
        .import_and_record(&source, Some("Foo".into()), None)
        .unwrap();
    fs::write(source.join("a"), b"second").unwrap();
    let second = broker
        .import_and_record(&source, Some("Other".into()), None)
        .unwrap();
    let namespace = broker.broker_dir.join("workspaces");
    if namespace.join("foo").exists() {
        // Both generations share one physical parent on a folding filesystem.
        let other = namespace.join("Other");
        for entry in fs::read_dir(&other).unwrap() {
            let entry = entry.unwrap();
            fs::rename(entry.path(), namespace.join("Foo").join(entry.file_name())).unwrap();
        }
        fs::remove_dir(other).unwrap();
    } else {
        fs::rename(namespace.join("Other"), namespace.join("foo")).unwrap();
    }
    let conn = SecureSqliteConnection::open(&broker.db_path).unwrap();
    conn.execute(
        "UPDATE workspace_snapshots SET workspace_id='foo', snapshot_json=json_set(snapshot_json,
         '$.workspace_id','foo','$.baseline_dir',?1,'$.working_dir',?2) WHERE workspace_id='Other'",
        params![
            second.baseline_dir.replace("/Other/", "/foo/"),
            second.working_dir.replace("/Other/", "/foo/")
        ],
    )
    .unwrap();
    drop(conn);
    drop(broker);
    let reopened = open_broker(&root.path);
    reopened.collect_storage().unwrap();
    for (id, contents) in [("Foo", b"active"), ("foo", b"second")] {
        let workspace = reopened.get_workspace(id).unwrap().unwrap();
        for dir in [workspace.baseline_dir, workspace.working_dir] {
            assert_eq!(fs::read(Path::new(&dir).join("a")).unwrap(), contents);
        }
    }
}

#[test]
fn import_rejects_controller_and_its_ancestors_and_descendants_by_identity() {
    let root = TestDir::new("controller-overlap");
    let parent = root.path.join("Café");
    let controller = parent.join("Broker");
    let child = controller.join("child");
    fs::create_dir_all(&child).unwrap();
    fs::write(child.join("sentinel"), b"private fixture").unwrap();
    let broker = WorkspaceBroker::open(root.path.join("state.sqlite"), &controller).unwrap();
    let mut sources = vec![parent.clone(), controller.clone(), child];
    for spelling in ["CAFÉ", "Cafe\u{301}"] {
        let alias = root.path.join(spelling);
        if alias.join("BROKER").is_dir() {
            sources.extend([
                alias.clone(),
                alias.join("BROKER"),
                alias.join("BROKER/child"),
            ]);
        }
    }
    for source in sources {
        assert!(matches!(broker.import_and_record(&source, None, None),
            Err(BrokerError::InvalidDirectory(msg)) if msg == "workspace source overlaps controller storage"));
        assert!(!controller.join("workspaces").exists());
    }
    // A nested mount of the controller presents the same child identity.
    let scan_root = fd::Dir::root(&parent).unwrap();
    assert!(
        matches!(scan_into_excluding(&scan_root, &Default::default(), false, &[], &[], Some(fd::id(&broker.broker_root.0).unwrap())),
        Err(BrokerError::InvalidDirectory(msg)) if msg == "workspace source overlaps controller storage")
    );
}

#[test]
fn candidate_gc_refuses_replaced_or_public_directory() {
    for replace in [false, true] {
        let root = TestDir::new("unsafe-candidate-gc");
        let (broker, ws, first, _) = freeze_single_file_workspace(&root.path, "a", b"old", b"new");
        let candidate = Path::new(&first.frozen_dir).parent().unwrap();
        let held = broker.candidate_files.lock().unwrap();
        for _ in 0..7 {
            broker
                .freeze_candidate(&ws.workspace_id, None, None, None)
                .unwrap();
        }
        drop(held);
        assert_eq!(
            broker
                .get_candidate(&first.candidate_id)
                .unwrap()
                .unwrap()
                .status,
            CandidateStatus::Invalidated
        );
        if replace {
            let saved = root.path.join("saved");
            fs::rename(candidate, &saved).unwrap();
            std::os::unix::fs::symlink(saved, candidate).unwrap();
        } else {
            fs::set_permissions(candidate, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(matches!(
            broker.collect_storage(),
            Err(BrokerError::InvalidDirectory(_))
        ));
        assert_eq!(fs::read(candidate.join("snapshot/a")).unwrap(), b"new");
        assert_eq!(candidate.is_symlink(), replace);
    }
}

#[test]
fn exported_status_alone_protects_a_persisted_candidate() {
    let root = TestDir::new("exported-gc");
    let (broker, ws, mut first, _) = freeze_single_file_workspace(&root.path, "a", b"old", b"new");
    first.status = CandidateStatus::Exported;
    broker.upsert_candidate(&first).unwrap();
    for _ in 0..8 {
        broker
            .freeze_candidate(&ws.workspace_id, None, None, None)
            .unwrap();
    }
    assert_eq!(
        broker
            .get_candidate(&first.candidate_id)
            .unwrap()
            .unwrap()
            .status,
        CandidateStatus::Exported
    );
    assert_eq!(
        fs::read(Path::new(&first.frozen_dir).join("a")).unwrap(),
        b"new"
    );
}
