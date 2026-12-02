use super::*;
pub(super) use atomium_vm_proto::workspace_names::{key, reserved};

pub(super) fn cache(name: &str) -> bool {
    matches!(key(name).as_str(), "target" | "node_modules" | ".build")
}

pub(super) fn allowed(rel: &str) -> Result<(), BrokerError> {
    validate_relative_path(rel)?;
    let cache_ancestor = rel
        .rsplit_once('/')
        .is_some_and(|(parent, _)| parent.split('/').any(cache));
    if cache_ancestor || rel.split('/').any(reserved) {
        return Err(BrokerError::ReservedPath(rel.into()));
    }
    Ok(())
}

/// Include implicit directories, so differing parent spellings cannot merge
/// two distinct subtrees on a case- or normalization-insensitive volume.
pub(super) fn manifest<'a>(paths: impl Iterator<Item = &'a str>) -> Result<(), BrokerError> {
    let mut nodes = BTreeMap::new();
    for path in paths {
        allowed(path)?;
        let mut prefix = String::new();
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            prefix.push('/');
            prefix.push_str(&key(part));
            let dir = parts.peek().is_some();
            if let Some(old) = nodes.insert(prefix.clone(), (part, dir)) {
                if !dir || old != (part, true) {
                    return Err(BrokerError::CaseFoldCollision(path.into()));
                }
            }
        }
    }
    Ok(())
}
