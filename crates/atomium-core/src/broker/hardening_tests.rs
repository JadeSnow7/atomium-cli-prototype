fn rejected<T>(result: Result<T, BrokerError>, kind: &str) {
    let error = result.err().expect("expected broker rejection");
    assert_eq!(error.rpc_code(), -32012);
    assert!(error.to_string().starts_with(kind), "wrong rejection kind");
}

#[test]
fn candidate_reserved_names_and_host_exclusions() {
    for rel in [
        "sub/.GIT/hooks/pre-commit",
        ".Git/config",
        ".git",
        "nested/.ENV",
        ".ENV.local",
        "cert.PEM",
        "nested/private.KEY",
    ] {
        let root = TestDir::new("reserved");
        let host = root.path.join("host");
        fs::create_dir_all(host.join(".git")).unwrap();
        fs::write(host.join(".git/config"), b"fixture").unwrap();
        fs::write(host.join(".env"), b"fixture").unwrap();
        let broker = open_broker(&root.path);
        let ws = broker.import_and_record(&host, None, None).unwrap();
        assert_eq!((ws.excluded_count, ws.file_count), (2, 0));
        let path = Path::new(&ws.working_dir).join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"fixture").unwrap();
        rejected(
            broker.freeze_candidate(&ws.workspace_id, None, None, None),
            "reserved_path",
        );
    }
}

#[test]
fn historical_manifest_checks_sibling_spellings_and_prefixes() {
    for (left, right) in [
        ("Foo.rs", "foo.rs"),
        ("café/x", "cafe\u{301}/y"),
        ("STRASSE/x", "Straße/y"),
        ("prefix", "prefix/child"),
    ] {
        let root = TestDir::new("manifest");
        let (broker, _, mut candidate, host) =
            freeze_single_file_workspace(&root.path, "base", b"old", b"new");
        let mut entry = candidate.files[0].clone();
        entry.relative_path = left.into();
        candidate.files.push(entry.clone());
        entry.relative_path = right.into();
        candidate.files.push(entry);
        broker.upsert_candidate(&candidate).unwrap();
        rejected(
            export_test_candidate(&broker, &candidate, &host),
            "case_fold_collision",
        );
    }
}

#[test]
fn case_only_rename_rejected_before_journal() {
    let root = TestDir::new("rename");
    let (broker, ws, _, host) = freeze_single_file_workspace(&root.path, "foo.rs", b"old", b"new");
    let dir = Path::new(&ws.working_dir);
    fs::rename(dir.join("foo.rs"), dir.join("Foo.rs")).unwrap();
    let (candidate, _) = broker
        .freeze_candidate(&ws.workspace_id, None, None, None)
        .unwrap();
    rejected(
        export_test_candidate(&broker, &candidate, &host),
        "case_only_rename_unsupported",
    );
    assert!(!broker.broker_dir.join("exports").exists());
    assert_eq!(fs::read(host.join("foo.rs")).unwrap(), b"old");
}

#[test]
fn hardlinked_source_is_rejected() {
    let root = TestDir::new("links");
    let host = root.path.join("host");
    fs::create_dir(&host).unwrap();
    fs::write(root.path.join("fixture"), b"data").unwrap();
    fs::hard_link(root.path.join("fixture"), host.join("item")).unwrap();
    rejected(
        open_broker(&root.path).import_and_record(&host, None, None),
        "special_file_rejected",
    );
}

#[test]
fn scan_copy_uses_verified_bytes_after_leaf_or_ancestor_replacement() {
    use std::os::unix::fs::symlink;
    for swap_dir in [false, true] {
        let root = TestDir::new("snapshot-fd");
        let host = root.path.join("host");
        fs::create_dir_all(host.join("sub")).unwrap();
        fs::write(host.join("sub/file"), b"original").unwrap();
        let (scanned, _, _) =
            scan_directory_tree(&host, &WorkspaceImportLimits::default()).unwrap();
        fs::rename(host.join("sub"), root.path.join("original")).unwrap();
        if swap_dir {
            fs::create_dir(root.path.join("replacement")).unwrap();
            fs::write(root.path.join("replacement/file"), b"other").unwrap();
            symlink(root.path.join("replacement"), host.join("sub")).unwrap();
        } else {
            fs::create_dir(host.join("sub")).unwrap();
            symlink(root.path.join("fixture"), host.join("sub/file")).unwrap();
        }
        let dest = root.path.join("dest");
        copy_scanned_tree(&scanned, &dest, true).unwrap();
        assert_eq!(fs::read(dest.join("sub/file")).unwrap(), b"original");
    }
}

#[test]
fn scan_copy_does_not_reread_growing_inode() {
    let root = TestDir::new("growth");
    let host = root.path.join("host");
    fs::create_dir(&host).unwrap();
    fs::write(host.join("item"), b"a").unwrap();
    let limits = WorkspaceImportLimits {
        max_file_bytes: 1,
        max_total_bytes: 1,
        max_files: 1,
    };
    let (scanned, _, _) = scan_directory_tree(&host, &limits).unwrap();
    fs::write(host.join("item"), b"grown").unwrap();
    let dest = root.path.join("dest");
    copy_scanned_tree(&scanned, &dest, false).unwrap();
    assert_eq!(fs::read(dest.join("item")).unwrap(), b"a");
}

#[test]
fn interrupted_export_with_aliased_plan_preserves_files_and_backup() {
    let root = TestDir::new("recovery-alias");
    let (broker, ws, candidate, host) =
        freeze_single_file_workspace(&root.path, "file", b"old", b"new");
    fs::write(Path::new(&ws.working_dir).join("second"), b"added").unwrap();
    let candidate = broker
        .freeze_candidate(&candidate.workspace_id, None, None, None)
        .unwrap()
        .0;
    let guard = ExportFailures;
    EXPORT_COMPLETION_FAIL.with(|fail| fail.set(true));
    assert!(matches!(
        export_test_candidate(&broker, &candidate, &host),
        Err(BrokerError::ExportInconsistent(_))
    ));
    drop(guard);
    let dir = fs::read_dir(broker.broker_dir.join("exports"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut journal = read_export_journal(&dir.join("journal.json")).unwrap();
    journal.operations[1].final_path = Path::new(&journal.target_dir)
        .join("FILE")
        .to_str()
        .unwrap()
        .to_owned();
    write_export_journal(&dir, &journal).unwrap();
    assert_eq!(broker.recover_interrupted_exports().len(), 1);
    assert!(broker
        .workspace_export_inconsistency(&ws.workspace_id)
        .unwrap()
        .is_some());
    assert_eq!(fs::read(host.join("file")).unwrap(), b"new");
    assert_eq!(fs::read(dir.join("backup/file")).unwrap(), b"old");
}

#[test]
fn limits_stop_at_first_excess_byte_during_read() {
    use std::io::{self, Read};
    struct GrowingFile {
        file: File,
        writer: File,
        read: usize,
    }
    impl Read for GrowingFile {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.read == 1 {
                self.writer.write_all(b"additional fixture bytes")?;
            }
            let n = self.file.read(buf)?;
            self.read += n;
            Ok(n)
        }
    }
    let root = TestDir::new("bounded-read");
    let path = root.path.join("file");
    fs::write(&path, b"a").unwrap();
    let mut file = GrowingFile {
        file: File::open(&path).unwrap(),
        writer: fs::OpenOptions::new().append(true).open(path).unwrap(),
        read: 0,
    };
    assert!(matches!(
        fd::bounded_read(&mut file, 1),
        Err(BrokerError::LimitExceeded(_))
    ));
    assert_eq!(file.read, 2);
}

#[test]
fn recovery_detects_replaced_root_or_parent_before_touching_other_ops() {
    for replace_root in [true, false] {
        let root = TestDir::new("id-drift");
        let host = root.path.join("host");
        fs::create_dir_all(host.join("sub")).unwrap();
        for rel in ["first", "sub/file"] {
            fs::write(host.join(rel), b"old").unwrap();
        }
        let broker = open_broker(&root.path);
        let ws = broker.import_and_record(&host, None, None).unwrap();
        for rel in ["first", "sub/file"] {
            fs::write(Path::new(&ws.working_dir).join(rel), b"new").unwrap();
        }
        let candidate = broker
            .freeze_candidate(&ws.workspace_id, None, None, None)
            .unwrap()
            .0;
        let (dir, mut journal) = prepared_export(&broker, &ws, &candidate);
        journal.phase = "committing".into();
        transaction::commit(&mut journal, 0).unwrap();
        write_export_journal(&dir, &journal).unwrap();
        let replaced = if replace_root {
            host.clone()
        } else {
            host.join("sub")
        };
        fs::rename(&replaced, root.path.join("previous")).unwrap();
        fs::create_dir(&replaced).unwrap();
        fs::write(replaced.join("file"), b"fixture").unwrap();
        assert_eq!(broker.recover_interrupted_exports().len(), 1);
        assert_eq!(fs::read(replaced.join("file")).unwrap(), b"fixture");
        assert_eq!(fs::read(dir.join("backup/first")).unwrap(), b"old");
        if !replace_root {
            assert_eq!(fs::read(host.join("first")).unwrap(), b"new");
        }
    }
}

#[test]
fn unicode_canonical_caseless_key_matches_equivalent_spellings() {
    for (a, b) in [
        ("Ά", "α\u{301}"),
        ("Straße", "STRASSE"),
        ("ς", "Σ"),
        ("ᾲ", "α\u{300}ι"),
        ("가", "\u{1100}\u{1161}"),
        ("a\u{315}\u{300}", "à\u{315}"),
    ] {
        assert_eq!(names::key(a), names::key(b));
    }
    assert_ne!(names::key("¹"), names::key("1"));
}

#[test]
fn legacy_reserved_diff_is_refused_at_both_plan_entries() {
    let root = TestDir::new("legacy-reserved");
    let (broker, ws, mut candidate, host) =
        freeze_single_file_workspace(&root.path, "file", b"old", b"new");
    candidate.diff.entries[0].relative_path = "nested/.GiT/config".into();
    broker.upsert_candidate(&candidate).unwrap();
    rejected(
        broker.validate_export_plan(&candidate, &ws),
        "reserved_path",
    );
    rejected(
        export_test_candidate(&broker, &candidate, &host),
        "reserved_path",
    );
    assert_eq!(fs::read(host.join("file")).unwrap(), b"old");
    assert!(!broker.broker_dir.join("exports").exists());
}

#[test]
fn commit_refuses_symlink_substitution_even_with_matching_contents() {
    use std::os::unix::fs::symlink;
    for ancestor in [true, false] {
        let root = TestDir::new("commit-symlink");
        let host = root.path.join("host");
        fs::create_dir_all(host.join("sub")).unwrap();
        fs::write(host.join("sub/file"), b"old").unwrap();
        let broker = open_broker(&root.path);
        let ws = broker.import_and_record(&host, None, None).unwrap();
        fs::write(Path::new(&ws.working_dir).join("sub/file"), b"new").unwrap();
        let candidate = broker
            .freeze_candidate(&ws.workspace_id, None, None, None)
            .unwrap()
            .0;
        let (dir, mut journal) = prepared_export(&broker, &ws, &candidate);
        let path = host.join(if ancestor { "sub" } else { "sub/file" });
        let previous = root.path.join("previous");
        fs::rename(&path, &previous).unwrap();
        symlink(&previous, &path).unwrap();
        assert!(transaction::commit(&mut journal, 0).is_err());
        assert_eq!(broker.recover_interrupted_exports().len(), 1);
        assert_eq!(fs::read(host.join("sub/file")).unwrap(), b"old");
        assert_eq!(fs::read(dir.join("backup/sub/file")).unwrap(), b"old");
    }
}

#[test]
fn candidate_cache_keeps_artifacts_excluded_and_checks_nested_reserved_names() {
    let root = TestDir::new("nested-cache");
    let (broker, ws, _, _) = freeze_single_file_workspace(&root.path, "file", b"old", b"new");
    let cache = Path::new(&ws.working_dir).join("target/debug");
    fs::create_dir_all(&cache).unwrap();
    fs::write(cache.join("artifact"), b"ignored").unwrap();
    let accepted = broker
        .freeze_candidate(&ws.workspace_id, None, None, None)
        .unwrap()
        .0;
    assert_eq!(accepted.file_count, 1);
    fs::create_dir(cache.join(".GIT")).unwrap();
    rejected(
        broker.freeze_candidate(&ws.workspace_id, None, None, None),
        "reserved_path",
    );
}
