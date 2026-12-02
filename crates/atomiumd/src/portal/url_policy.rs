use atomium_core::EncryptedVault;
use atomium_protocol::{GrantScope, UrlTarget};
use percent_encoding::percent_decode_str;
use std::{collections::BTreeMap, sync::OnceLock};
use url::{Host, Url};

use crate::redact::{shannon_entropy_bits_per_byte, SecretRedactor};

pub(super) const PUBLIC_QUERY: [&str; 4] = ["client_id", "redirect_uri", "response_type", "scope"];

pub(super) struct ValidUrl {
    pub(super) raw: String,
    pub(super) canonical: Url,
    encoded_path: bool,
}

impl ValidUrl {
    pub(super) fn parse(raw: &str) -> Result<Self, &'static str> {
        let tail = raw.strip_prefix("https://").ok_or("scheme")?;
        if raw.len() > 4096
            || raw
                .bytes()
                .any(|b| !(0x21..=0x7e).contains(&b) || b == b'\\')
        {
            return Err("invalid_bytes");
        }
        let authority_end = tail.find(['/', '?', '#']).unwrap_or(tail.len());
        let authority = &tail[..authority_end];
        if authority.is_empty() || authority.contains('@') {
            return Err("authority");
        }
        let path = tail[authority_end..]
            .split(['?', '#'])
            .next()
            .expect("split includes first item");
        let mut encoded_path = false;
        for segment in path.split('/') {
            let segment = segment.to_ascii_lowercase();
            if matches!(
                segment.as_str(),
                "." | ".." | "%2e" | ".%2e" | "%2e." | "%2e%2e"
            ) {
                return Err("dot_segment");
            }
            encoded_path |= ["%2f", "%5c", "%2e"]
                .iter()
                .any(|needle| segment.contains(needle));
        }
        let canonical = Url::parse(raw).map_err(|_| "parse_failed")?;
        if !matches!(canonical.host(), Some(Host::Domain(host)) if valid_domain(host))
            || canonical.port_or_known_default() != Some(443)
        {
            return Err("host_or_port");
        }
        Ok(Self {
            raw: raw.into(),
            canonical,
            encoded_path,
        })
    }

    pub(super) fn matches_scope(&self, scope: &GrantScope) -> bool {
        let GrantScope::UrlOpen {
            host, path_prefix, ..
        } = scope;
        let path = percent_decode_str(self.canonical.path()).decode_utf8_lossy();
        let path_prefix = percent_decode_str(path_prefix).decode_utf8_lossy();
        self.canonical.host_str() == Some(host)
            && (path == path_prefix
                || path
                    .strip_prefix(path_prefix.as_ref())
                    .is_some_and(|suffix| path_prefix.ends_with('/') || suffix.starts_with('/')))
    }

    pub(super) fn matches(&self, scope: &GrantScope) -> bool {
        let GrantScope::UrlOpen {
            host,
            path_prefix,
            query,
        } = scope;
        let path = self.canonical.path();
        if self.encoded_path
            || self.canonical.host_str() != Some(host)
            || !(path == path_prefix
                || path
                    .strip_prefix(path_prefix)
                    .is_some_and(|suffix| path_prefix.ends_with('/') || suffix.starts_with('/')))
            || self.canonical.fragment().is_some()
        {
            return false;
        }
        let mut matched = BTreeMap::new();
        for (key, value) in self.canonical.query_pairs() {
            if !query.allowed_keys.iter().any(|allowed| *allowed == key)
                || matched.insert(key, value).is_some()
            {
                return false;
            }
        }
        query.pinned.iter().all(|pin| {
            matched
                .get(pin.key.as_str())
                .is_some_and(|value| *value == pin.value)
        })
    }

    pub(super) fn target(&self, redactor: &SecretRedactor) -> UrlTarget {
        let url = &self.canonical;
        UrlTarget {
            scheme: "https".into(),
            host: redact_segments(url.host_str().expect("validated host"), '.', redactor),
            port: 443,
            path_redacted: truncate(redact_segments(url.path(), '/', redactor), 256),
            url_digest: format!(
                "sha256:{}",
                EncryptedVault::digest_hex(url.as_str().as_bytes())
            ),
            query_key_count: url.query_pairs().count() as u32,
            has_fragment: url.fragment().is_some(),
        }
    }
}

fn valid_domain(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub(super) fn validate_scope(scope: &GrantScope) -> Result<(), &'static str> {
    let GrantScope::UrlOpen {
        host,
        path_prefix,
        query,
    } = scope;
    if !valid_domain(host)
        || host.split('.').any(|part| part.starts_with("xn--"))
        || !matches!(Host::parse(host), Ok(Host::Domain(domain)) if domain == *host)
    {
        return Err("invalid_grant_host");
    }
    let candidate = ValidUrl::parse(&format!("https://{host}{path_prefix}"))?;
    if candidate.encoded_path
        || candidate.canonical.path() != path_prefix
        || candidate.canonical.host_str() != Some(host)
        || candidate.canonical.query().is_some()
        || candidate.canonical.fragment().is_some()
    {
        return Err("invalid_grant_path");
    }
    let mut pins = std::collections::HashSet::new();
    for pin in &query.pinned {
        if !PUBLIC_QUERY.contains(&pin.key.as_str())
            || !query.allowed_keys.contains(&pin.key)
            || !pins.insert(&pin.key)
            || pin.value.len() > 256
            || pin.value.chars().any(char::is_control)
        {
            return Err("invalid_query_pin");
        }
    }
    Ok(())
}

fn high_entropy(token: &str) -> bool {
    if token.len() < 24 {
        return false;
    }
    let classes = [
        token.bytes().any(|b| b.is_ascii_lowercase()),
        token.bytes().any(|b| b.is_ascii_uppercase()),
        token.bytes().any(|b| b.is_ascii_digit()),
        token.bytes().any(|b| !b.is_ascii_alphanumeric()),
    ];
    static TOKEN: OnceLock<regex::Regex> = OnceLock::new();
    let encoded = TOKEN.get_or_init(|| {
        regex::Regex::new(r"^(?:[0-9a-fA-F]{24,}|[A-Za-z0-9+/]{24,}={0,2}|[A-Za-z0-9_-]{24,})$")
            .expect("valid token pattern")
    });
    (classes.into_iter().filter(|class| *class).count() >= 2 && encoded.is_match(token))
        || shannon_entropy_bits_per_byte(token) >= 3.5
}

fn segment_redaction(token: &str, redactor: &SecretRedactor) -> String {
    let decoded = percent_decode_str(token).decode_utf8_lossy();
    if high_entropy(token)
        || high_entropy(&decoded)
        || redactor.contains_known_credential(token.as_bytes())
        || redactor.contains_known_credential(decoded.as_bytes())
    {
        let digest = EncryptedVault::digest_hex(token.as_bytes());
        return format!("<seg:sha256:{}>", &digest[..12]);
    }
    redactor.redact(token)
}

fn redact_segments(text: &str, separator: char, redactor: &SecretRedactor) -> String {
    let text = redactor.redact(text);
    text.split(separator)
        .map(|segment| redact_text(segment, usize::MAX, redactor))
        .collect::<Vec<_>>()
        .join(&separator.to_string())
}

pub(super) fn redact_text(text: &str, n: usize, redactor: &SecretRedactor) -> String {
    static TOKENS: OnceLock<regex::Regex> = OnceLock::new();
    let pattern = TOKENS
        .get_or_init(|| regex::Regex::new(r"[A-Za-z0-9+/=_%\-]+").expect("valid token pattern"));
    let decoded = percent_decode_str(text).collect::<Vec<_>>();
    if redactor.contains_known_credential(text.as_bytes())
        || redactor.contains_known_credential(&decoded)
    {
        let digest = EncryptedVault::digest_hex(text.as_bytes());
        return format!("<seg:sha256:{}>", &digest[..12]);
    }
    let text = redactor.redact(text);
    truncate(
        pattern
            .replace_all(&text, |capture: &regex::Captures<'_>| {
                segment_redaction(&capture[0], redactor)
            })
            .into_owned(),
        n,
    )
}

pub(super) fn truncate(mut text: String, n: usize) -> String {
    if text.len() > n {
        let mut end = n;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use atomium_protocol::{QueryPin, UrlQueryPolicy};

    #[test]
    fn checks_raw_authority_before_normalization() {
        for raw in [
            "http://example.com/",
            "file:///tmp/local",
            "javascript:noop",
            "data:text/plain,fixture",
            "ssh://example.com/",
            "smb://example.com/",
            "vscode://example.com/",
            "x-custom://example.com/",
            "https:example.com",
            "https:/example.com",
            "HTTPS://example.com",
            "https://user@example.com/",
            "https://user:example@example.com/",
            "https://@example.com/",
            "https://:@example.com/",
            "https:///example.com/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://2130706433/",
            "https://0x7f.1/",
            "https://0177.0.0.1/",
            "https://localhost/",
            "https://intranet/",
            "https://example.com./",
            "https://example.com:8443/",
            "https://example.com:0/",
            "https://example.com:80/",
            "https://example.com/\0",
            "https://example.com/\r\n",
            "https://example.com/\t",
            "https://example.com/ ",
            "https://example.com/\\",
            "https://example.com/✨",
            "https://example.com/a/../b",
            "https://example.com/a/./b",
            "https://example.com/a/%2e%2e/b",
            "https://example.com/a/.%2E/b",
            "https://example.com/a/%2E/b",
        ] {
            assert!(
                ValidUrl::parse(raw).is_err(),
                "guard accepted an invalid URL"
            );
        }
        let too_long = format!("https://example.com/{}", "a".repeat(4096));
        assert!(ValidUrl::parse(&too_long).is_err());
        assert_eq!(
            ValidUrl::parse("https://EXAMPLE.COM:443/")
                .unwrap()
                .canonical
                .as_str(),
            "https://example.com/"
        );
    }

    #[test]
    fn matches_exact_domains_segments_queries_and_fragment_policy() {
        let scope = GrantScope::UrlOpen {
            host: "auth.example.com".into(),
            path_prefix: "/oauth/".into(),
            query: UrlQueryPolicy {
                allowed_keys: vec!["client_id".into(), "state".into()],
                pinned: vec![QueryPin {
                    key: "client_id".into(),
                    value: "public-id".into(),
                }],
                allow_fragment: false,
            },
        };
        assert!(validate_scope(&scope).is_ok());
        let accepted = ValidUrl::parse(
            "https://AUTH.example.com/oauth/start?client_id=public-id&state=fixture",
        )
        .unwrap();
        assert!(accepted.matches(&scope));
        for url in [
            "https://auth.example.com.invalid/oauth/start?client_id=public-id",
            "https://x.auth.example.com/oauth/start?client_id=public-id",
            "https://auth.example.com/oauthx?client_id=public-id",
            "https://auth.example.com/oauth/a%2fb?client_id=public-id",
            "https://auth.example.com/oauth/a%5cb?client_id=public-id",
            "https://auth.example.com/oauth/x%2Ey?client_id=public-id",
            "https://auth.example.com/oauth/start?q=fixture&client_id=public-id",
            "https://auth.example.com/oauth/start?client_id=another-id",
            "https://auth.example.com/oauth/start?client_id=public-id&client_id=public-id",
            "https://auth.example.com/oauth/start?client_id=public-id#fragment",
        ] {
            assert!(!ValidUrl::parse(url).unwrap().matches(&scope));
        }
        for host in [
            "*.example.com",
            "127.0.0.1",
            "xn--bcher-kva.example",
            "EXAMPLE.COM",
        ] {
            let mut rejected = scope.clone();
            let GrantScope::UrlOpen { host: value, .. } = &mut rejected;
            *value = host.into();
            assert!(validate_scope(&rejected).is_err());
        }
        for key in [
            "code",
            "STATE",
            "token",
            "code_challenge",
            "nonce",
            "client_secret",
            "password_hash",
        ] {
            let mut rejected = scope.clone();
            let GrantScope::UrlOpen { query, .. } = &mut rejected;
            query.allowed_keys.push(key.into());
            query.pinned[0].key = key.into();
            assert_eq!(validate_scope(&rejected), Err("invalid_query_pin"));
        }
    }
}
