//! Home-relative paths at persistence boundaries retain the directory capability
//! without recording the host account name.
use serde::{de::DeserializeOwned, Serialize};
use std::path::{Path, PathBuf};

#[cfg(test)]
thread_local! {
    static TEST_HOME: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

fn home() -> Option<PathBuf> {
    #[cfg(test)]
    if let Some(home) = TEST_HOME.with(|slot| slot.borrow().clone()) {
        return Some(home);
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.parent().is_some())
}

pub fn display_path(path: &str) -> String {
    let Some(home) = home() else {
        return path.to_owned();
    };
    let Ok(relative) = Path::new(path).strip_prefix(home) else {
        return path.to_owned();
    };
    if relative.as_os_str().is_empty() {
        "~".into()
    } else {
        format!("~/{}", relative.to_string_lossy())
    }
}

pub fn display_text(text: &str) -> String {
    match home().and_then(|p| p.into_os_string().into_string().ok()) {
        Some(home) => text.replace(&home, "~"),
        None => text.to_owned(),
    }
}

pub fn expand_path(path: &str) -> PathBuf {
    match (path.strip_prefix("~/"), home()) {
        (Some(relative), Some(home)) => home.join(relative),
        (None, Some(home)) if path == "~" => home,
        _ => PathBuf::from(path),
    }
}

fn path_field(key: &str) -> bool {
    matches!(
        key,
        "source_dir"
            | "baseline_dir"
            | "working_dir"
            | "frozen_dir"
            | "target_dir"
            | "final_path"
            | "temp_path"
            | "backup_path"
    )
}

fn transform(value: &mut serde_json::Value, expand: bool) {
    match value {
        serde_json::Value::Object(object) => {
            for (key, value) in object {
                if let serde_json::Value::String(text) = value {
                    if path_field(key) {
                        *text = if expand {
                            expand_path(text).to_string_lossy().into_owned()
                        } else {
                            display_path(text)
                        };
                    } else if !expand && key == "summary" {
                        *text = display_text(text);
                    }
                } else {
                    transform(value, expand);
                }
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                transform(value, expand);
            }
        }
        _ => (),
    }
}

pub(crate) fn to_string<T: Serialize>(value: &T) -> serde_json::Result<String> {
    let mut value = serde_json::to_value(value)?;
    transform(&mut value, false);
    serde_json::to_string(&value)
}

pub(crate) fn from_str<T: DeserializeOwned>(value: &str) -> serde_json::Result<T> {
    let mut value = serde_json::from_str(value)?;
    transform(&mut value, true);
    serde_json::from_value(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApprovalStore, LeaseManager, WorkspaceBroker};
    use atomium_protocol::{ApprovalRequest, TaskEventPayload};
    use std::fs;

    #[test]
    fn stored_paths_expand_but_review_text_and_unrelated_values_are_preserved() {
        let home = PathBuf::from("/synthetic/home");
        TEST_HOME.with(|slot| *slot.borrow_mut() = Some(home));
        let original = serde_json::json!({
            "source_dir":"/synthetic/home/project", "frozen_dir":"/synthetic/home/broker/snapshot",
            "operations":[{"final_path":"/synthetic/home/project/a", "temp_path":null}],
            "receipt":{"target_dir":"/synthetic/home/project"},
            "summary":"Export to /synthetic/home/project", "relative_path":"home/sample", "sha256":"synthetic"
        });
        let stored = to_string(&original).unwrap();
        assert!(!stored.contains("/synthetic/home"));
        let decoded: serde_json::Value = from_str(&stored).unwrap();
        assert_eq!(decoded["source_dir"], original["source_dir"]);
        assert_eq!(decoded["operations"], original["operations"]);
        assert_eq!(decoded["receipt"], original["receipt"]);
        assert_eq!(decoded["summary"], "Export to ~/project");
        assert_eq!(decoded["relative_path"], original["relative_path"]);
        let legacy: serde_json::Value = from_str(&original.to_string()).unwrap();
        assert_eq!(legacy, original);
        TEST_HOME.with(|slot| *slot.borrow_mut() = None);
    }

    #[test]
    fn workspace_candidate_approval_event_and_receipt_exclude_the_home_marker() {
        let root = std::env::temp_dir().join(format!("private-paths-{}", uuid::Uuid::now_v7()));
        let marker = format!("synthetic-home-{}", uuid::Uuid::now_v7());
        let home = root.join(&marker);
        fs::create_dir_all(home.join("project")).unwrap();
        let home = home.canonicalize().unwrap();
        TEST_HOME.with(|slot| *slot.borrow_mut() = Some(home.clone()));
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                TEST_HOME.with(|slot| *slot.borrow_mut() = None);
            }
        }
        let _restore = Restore;
        let db = root.join("state.sqlite");
        let leases = LeaseManager::open(&db).unwrap();
        let approvals = ApprovalStore::open(&db).unwrap();
        let broker = WorkspaceBroker::open(&db, home.join("broker")).unwrap();
        let source = home.join("project");
        fs::write(source.join("sample"), b"original").unwrap();
        let ws = broker.import_and_record(&source, None, None).unwrap();
        fs::write(Path::new(&ws.working_dir).join("sample"), b"updated").unwrap();
        let (candidate, _) = broker
            .freeze_candidate(&ws.workspace_id, None, None, None)
            .unwrap();
        let approval = ApprovalRequest {
            approval_id: "appr-private".into(),
            run_id: "run-private".into(),
            candidate_id: Some(candidate.candidate_id.clone()),
            action_kind: "export_patch".into(),
            candidate_digest: candidate.candidate_digest.clone(),
            baseline_digest: Some(candidate.baseline_digest.clone()),
            patch_digest: Some(candidate.patch_digest.clone()),
            target_dir: Some(ws.source_dir.clone()),
            summary: format!("Export to {}", ws.source_dir),
            created_at_ms: 1,
        };
        approvals.insert(&approval).unwrap();
        let event = leases
            .append_event(
                &approval.run_id,
                &TaskEventPayload::ApprovalRequested {
                    request: approval.clone(),
                },
            )
            .unwrap();
        assert!(!serde_json::to_string(&event).unwrap().contains(&marker));
        assert!(
            !serde_json::to_string(&leases.query_events_after(0).unwrap())
                .unwrap()
                .contains(&marker)
        );
        let receipt = broker
            .verify_and_export_candidate(
                &approval.approval_id,
                &candidate.candidate_id,
                &candidate.candidate_digest,
                Some(&candidate.baseline_digest),
                Some(&candidate.patch_digest),
                &source,
            )
            .unwrap();
        assert_eq!(fs::read(source.join("sample")).unwrap(), b"updated");
        assert_eq!(
            broker
                .get_workspace(&ws.workspace_id)
                .unwrap()
                .unwrap()
                .source_dir,
            ws.source_dir
        );
        assert_eq!(
            broker
                .get_candidate(&candidate.candidate_id)
                .unwrap()
                .unwrap()
                .frozen_dir,
            candidate.frozen_dir
        );
        assert_eq!(
            broker
                .get_export_receipt(&approval.approval_id)
                .unwrap()
                .unwrap()
                .target_dir,
            receipt.target_dir
        );
        assert_eq!(
            approvals
                .get(&approval.approval_id)
                .unwrap()
                .unwrap()
                .target_dir,
            approval.target_dir
        );
        fn inspect_tree(root: &Path, marker: &[u8]) {
            for entry in fs::read_dir(root).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    inspect_tree(&path, marker);
                } else if path.is_file() {
                    let bytes = fs::read(path).unwrap();
                    assert!(
                        !bytes.windows(marker.len()).any(|chunk| chunk == marker),
                        "home marker reached persistent storage"
                    );
                }
            }
        }
        broker
            .bind_vm_workspace(&ws, "run-private-stream", "[]")
            .unwrap();
        let mut staged = broker
            .prepare_stream_candidate(
                &ws,
                Path::new(&ws.working_dir),
                "run-private-stream".into(),
                Default::default(),
            )
            .unwrap();
        staged.snapshot.crash_consistent_only = true;
        staged.snapshot.retained_disk_id = Some("run-private-stream".into());
        staged.snapshot.source_disk_sha256 = Some("00".repeat(32));
        let recovered = broker.publish_stream(staged).unwrap();
        assert_eq!(
            broker
                .get_candidate(&recovered.candidate_id)
                .unwrap()
                .unwrap()
                .frozen_dir,
            recovered.frozen_dir
        );
        inspect_tree(&root, marker.as_bytes());
        fs::remove_dir_all(root).unwrap();
    }
}
