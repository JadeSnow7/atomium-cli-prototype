use super::*;
use crate::redact::{RunLogRedactor, SecretRedactor};
use atomium_core::{EncryptedVault, LeaseMode, LeaseRequest};
use atomium_gateway::egress::l3::{FixedOrigin, Gateway};
use atomium_protocol::{CredentialSpec, IdentityProfile, OAuthStorageMode};

pub(super) struct Services {
    pub session: String,
    pub gateway: Gateway,
}
pub(super) struct Credentials {
    pub services: Arc<Services>,
    pub redactor: Arc<Mutex<RunLogRedactor>>,
    pub projection: Option<(String, Vec<u8>)>,
    _lease: ProfileLease,
}
struct ProfileLease {
    state: Arc<DaemonState>,
    run: String,
}
impl Drop for ProfileLease {
    fn drop(&mut self) {
        if self.state.leases.release_all(&self.run).is_err() {
            tracing::error!("VM credential lease release failed");
        }
    }
}

fn collect_leaves(
    value: &serde_json::Value,
    guard: &mut SecretRedactor,
    sensitive: bool,
) -> Result<()> {
    match value {
        serde_json::Value::Object(fields) => {
            for (key, v) in fields {
                let known = atomium_core::credential_key_is_sensitive(key)
                    || key.eq_ignore_ascii_case("OPENAI_API_KEY");
                collect_leaves(v, guard, sensitive || known)?;
            }
        }
        serde_json::Value::Array(list) => {
            for v in list {
                collect_leaves(v, guard, sensitive)?;
            }
        }
        serde_json::Value::String(s) => {
            ensure!(!sensitive || s.len() >= 8, "short projected credential");
            if s.len() >= 8 {
                guard.add_secret_bytes(s.as_bytes());
            }
        }
        serde_json::Value::Null => (),
        _ => ensure!(!sensitive, "invalid projected credential"),
    }
    Ok(())
}

fn locale(req: &mut RunStartRequest, profile: &IdentityProfile) -> Result<()> {
    if let Some(zone) = &profile.locale_policy.timezone {
        ensure!(
            zone.len() <= 128
                && zone.split('/').all(|s| !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-+".contains(&b))),
            "invalid timezone"
        );
        req.env.insert("TZ".into(), zone.clone());
    }
    if let Some(lang) = &profile.locale_policy.lang {
        ensure!(
            lang.len() <= 64
                && lang.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && lang
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.@".contains(&b)),
            "invalid locale"
        );
        for key in ["LANG", "LC_ALL"] {
            req.env.insert(key.into(), lang.clone());
        }
    }
    Ok(())
}

impl Credentials {
    pub fn prepare(
        state: &Arc<DaemonState>,
        vm: &SandboxInstance,
        session: String,
        profile: &IdentityProfile,
        req: &mut RunStartRequest,
    ) -> Result<Self, RpcErr> {
        let (resource, mode) = match &profile.credential {
            CredentialSpec::OauthSnapshot {
                mode: OAuthStorageMode::IsolatedFile { .. },
                ..
            } => ("oauth", LeaseMode::Exclusive),
            CredentialSpec::Injected { .. } | CredentialSpec::ApiKey { .. } => {
                ("cred", LeaseMode::Shared)
            }
            _ => return Err(unavailable()),
        };
        state
            .leases
            .acquire_all(
                &vm.id,
                vec![LeaseRequest {
                    resource_key: format!("profile:{}:{resource}", profile.id),
                    mode,
                }],
                i64::MAX / 4,
            )
            .map_err(|_| (-32009, "profile credential busy".into(), None))?;
        let lease = ProfileLease {
            state: state.clone(),
            run: vm.id.clone(),
        };
        // Re-read after acquiring the same lease used by host recapture.
        let current = state
            .profiles
            .get(&profile.id)
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        if serde_json::to_value(profile).unwrap() != serde_json::to_value(&current).unwrap() {
            return Err(unavailable());
        }
        let setup = || -> Result<Self> {
            #[cfg(all(test, target_os = "macos"))]
            let test_loopback = state.l3.hooks.test_loopback.load(Ordering::SeqCst);
            #[cfg(not(all(test, target_os = "macos")))]
            let test_loopback = false;
            ensure!(
                profile.egress.upstream_proxy_id.is_none() || req.upstream_proxy_addr.is_some(),
                "upstream binding unavailable"
            );
            locale(req, profile)?;
            let mut guard = SecretRedactor::default();
            let mut fixed = None;
            let mut projection = None;
            let mut allowed_hosts = req
                .allowed_egress_hosts
                .iter()
                .map(|h| atomium_gateway::normalize_allowlist_pattern(h).context("invalid host"))
                .collect::<Result<Vec<_>>>()?;
            match &profile.credential {
                CredentialSpec::Injected {
                    vault_blob_id,
                    upstream_origin,
                    inject,
                } => {
                    let bytes = state.vault.read_blob(vault_blob_id)?;
                    fixed = Some(FixedOrigin::new(
                        upstream_origin,
                        inject,
                        &bytes,
                        test_loopback,
                    )?);
                    #[cfg(all(test, target_os = "macos"))]
                    if let Some(cert) = state.l3.hooks.test_ca.lock().unwrap().clone() {
                        fixed.as_mut().unwrap().trust_physical_fixture(cert)?;
                    }
                    if allowed_hosts.is_empty() {
                        allowed_hosts.push(
                            url::Url::parse(upstream_origin)?
                                .host_str()
                                .context("no host")?
                                .trim_matches(['[', ']'])
                                .into(),
                        );
                    }
                    guard.add_secret_bytes(&bytes);
                    let local = "http://127.0.0.1:9180";
                    req.env.insert("ATOMIUM_BASE_URL".into(), local.into());
                    match profile.agent_kind.as_str() {
                        "claude-code" | "claude" => {
                            req.env.insert("ANTHROPIC_BASE_URL".into(), local.into());
                        }
                        "codex" | "openai" => {
                            req.env
                                .insert("OPENAI_BASE_URL".into(), format!("{local}/v1"));
                        }
                        _ => (),
                    }
                }
                CredentialSpec::ApiKey {
                    vault_secret_id, ..
                } => {
                    let bytes = state.vault.read_blob(vault_secret_id)?;
                    ensure!(bytes.len() >= 16, "invalid API credential");
                    guard.add_secret_bytes(&bytes);
                }
                CredentialSpec::OauthSnapshot {
                    vault_blob_id,
                    mode: OAuthStorageMode::IsolatedFile { relative_home_path },
                    content_digest,
                    ..
                } => {
                    ensure!(
                        relative_home_path.len() <= 1024
                            && relative_home_path.split('/').all(|s| !s.is_empty()
                                && s != "."
                                && s != ".."
                                && !s.chars().any(char::is_control)),
                        "invalid projection path"
                    );
                    let raw = state.vault.read_blob(vault_blob_id)?;
                    ensure!(
                        EncryptedVault::digest_hex(&raw) == *content_digest,
                        "snapshot changed"
                    );
                    let decoded = atomium_core::decode_agy_oauth_for_file(&raw)?;
                    ensure!(
                        decoded.len() <= atomium_vm_proto::MAX_PROJECTION_BYTES,
                        "projection too large"
                    );
                    let json = serde_json::from_slice::<serde_json::Value>(&decoded)?;
                    ensure!(json.is_object(), "invalid credential object");
                    guard.add_secret_bytes(&raw);
                    guard.add_secret_bytes(&decoded);
                    collect_leaves(&json, &mut guard, false)?;
                    projection = Some((relative_home_path.clone(), decoded));
                }
                _ => unreachable!(),
            }
            let mut known = state
                .portals
                .upstream_credentials
                .lock()
                .map_err(|_| anyhow::anyhow!("guard unavailable"))?
                .clone();
            {
                let mut registry = state
                    .l3
                    .known_credentials
                    .lock()
                    .map_err(|_| anyhow::anyhow!("guard unavailable"))?;
                registry.extend_known_credentials(&guard);
                known.extend_known_credentials(&registry);
            }
            for value in std::iter::once(&req.program)
                .chain(req.args.iter())
                .chain(req.env.keys())
                .chain(req.env.values())
            {
                ensure!(
                    !known.contains_known_credential(value.as_bytes()),
                    "credential in command"
                );
            }
            Ok(Self {
                services: Arc::new(Services {
                    session,
                    gateway: Gateway {
                        fixed,
                        allowed_hosts,
                        upstream_proxy: req.upstream_proxy_addr.clone(),
                        test_loopback,
                    },
                }),
                projection,
                redactor: Arc::new(Mutex::new(RunLogRedactor::new(guard, false))),
                _lease: lease,
            })
        };
        setup().map_err(|_| unavailable())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn projection_registers_short_leaves_and_encodings_and_rejects_short_tokens() {
        use base64::Engine;
        let token = uuid::Uuid::now_v7().simple().to_string()[..8].to_owned();
        let mut guard = SecretRedactor::default();
        let json = serde_json::json!({"OPENAI_API_KEY":null,"nested":[{"access_token":token}]});
        collect_leaves(&json, &mut guard, false).unwrap();
        assert!(guard.contains_known_credential(token.as_bytes()));
        assert!(guard.contains_known_credential(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(&token)
                .as_bytes()
        ));
        let short = serde_json::json!({"tokens":{"refresh_token":&token[..7]}});
        assert!(collect_leaves(&short, &mut guard, false).is_err());
    }
}
