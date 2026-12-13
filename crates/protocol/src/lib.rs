//! Versioned wire types and discovery URL rules shared by the module and resolver.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{error::Error, fmt};
use url::Url;

pub const MAX_AGENT_URL_BYTES: usize = 2_048;
pub const MAX_KEY_ID_BYTES: usize = 512;
pub const MAX_RESOLVE_BODY_BYTES: usize = 8 * 1_024;
pub const DIRECTORY_PATH: &str = "/.well-known/http-message-signatures-directory";
/// Resolver response header carrying conservative remaining cache freshness.
pub const CACHE_VALID_FOR_HEADER: &str = "x-web-bot-auth-cache-valid-for-ms";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum ResolverApiVersion {
    #[serde(rename = "v2")]
    V2,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveRequest {
    pub api_version: ResolverApiVersion,
    pub agent_url: String,
    pub key_id: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "kty", deny_unknown_fields)]
pub enum PublicKey {
    #[serde(rename = "AKP")]
    MlDsa44 {
        alg: AkpAlgorithm,
        #[serde(rename = "pub")]
        public_key: String,
    },
    #[serde(rename = "OKP")]
    Ed25519 { crv: OkpCurve, x: String },
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum AkpAlgorithm {
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum OkpCurve {
    Ed25519,
}

impl PublicKey {
    pub fn ml_dsa_44(public_key: String) -> Self {
        Self::MlDsa44 {
            alg: AkpAlgorithm::MlDsa44,
            public_key,
        }
    }

    pub fn ed25519(x: String) -> Self {
        Self::Ed25519 {
            crv: OkpCurve::Ed25519,
            x,
        }
    }

    /// Canonical members in lexicographic order per RFC 9964 and RFC 8037.
    pub fn b64_thumbprint(&self) -> String {
        let canonical = match self {
            Self::MlDsa44 { public_key, .. } => {
                format!(r#"{{"alg":"ML-DSA-44","kty":"AKP","pub":"{public_key}"}}"#)
            }
            Self::Ed25519 { x, .. } => format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#),
        };
        URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
    }

    pub fn is_valid_public_key(&self) -> bool {
        let (encoded, len) = match self {
            Self::MlDsa44 { public_key, .. } => (public_key, 1312),
            Self::Ed25519 { x, .. } => (x, 32),
        };
        Some(encoded.len()) == base64::encoded_len(len, false)
            && URL_SAFE_NO_PAD
                .decode(encoded)
                .is_ok_and(|bytes| bytes.len() == len)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryTarget {
    pub fetch_url: Url,
    pub normalized_identifier: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryUrlError {
    TooLong,
    InvalidUrl,
    InvalidScheme,
    MissingHost,
    UserInfo,
}

impl fmt::Display for DiscoveryUrlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TooLong => "agent URL exceeds 2048 bytes",
            Self::InvalidUrl => "agent URL is not a valid URL",
            Self::InvalidScheme => "agent URL must use HTTPS",
            Self::MissingHost => "agent URL must contain a host",
            Self::UserInfo => "agent URL must not contain user information",
        })
    }
}

impl Error for DiscoveryUrlError {}

pub fn parse_discovery_target(value: &str) -> Result<DiscoveryTarget, DiscoveryUrlError> {
    if value.len() > MAX_AGENT_URL_BYTES {
        return Err(DiscoveryUrlError::TooLong);
    }
    let mut url = Url::parse(value).map_err(|_| DiscoveryUrlError::InvalidUrl)?;
    if url.scheme() != "https" {
        return Err(DiscoveryUrlError::InvalidScheme);
    }
    if url.host_str().is_none() {
        return Err(DiscoveryUrlError::MissingHost);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DiscoveryUrlError::UserInfo);
    }
    url.set_fragment(None);
    let mut normalized = url.clone();
    normalized.set_query(None);
    normalized.set_fragment(None);
    let normalized_path = normalize_path(normalized.path());
    normalized.set_path(&normalized_path);
    Ok(DiscoveryTarget {
        fetch_url: url,
        normalized_identifier: normalized.to_string(),
    })
}

fn normalize_path(path: &str) -> String {
    remove_dot_segments(&normalize_percent_encoding(path))
}

fn normalize_percent_encoding(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut normalized = String::with_capacity(value.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            let byte = (high << 4) | low;
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                normalized.push(byte as char);
            } else {
                normalized.push('%');
                normalized.push(hex_digit(high));
                normalized.push(hex_digit(low));
            }
            index += 3;
            continue;
        }
        normalized.push(bytes[index] as char);
        index += 1;
    }
    normalized
}

fn remove_dot_segments(path: &str) -> String {
    let mut input = path.to_owned();
    let mut output = String::new();

    while !input.is_empty() {
        if input == "." || input == ".." {
            input.clear();
        } else if let Some(rest) = input.strip_prefix("../") {
            input = rest.to_owned();
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest.to_owned();
        } else if input == "/." {
            input.replace_range(..2, "/");
        } else if let Some(rest) = input.strip_prefix("/./") {
            input = format!("/{rest}");
        } else if input == "/.." {
            input.replace_range(..3, "/");
            remove_last_path_segment(&mut output);
        } else if let Some(rest) = input.strip_prefix("/../") {
            input = format!("/{rest}");
            remove_last_path_segment(&mut output);
        } else {
            let segment_end = input[1..].find('/').map_or(input.len(), |index| index + 1);
            output.push_str(&input[..segment_end]);
            input.drain(..segment_end);
        }
    }

    output
}

fn remove_last_path_segment(output: &mut String) {
    if let Some(separator) = output.rfind('/') {
        output.truncate(separator);
    } else {
        output.clear();
    }
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn hex_digit(value: u8) -> char {
    match value {
        0..=9 => (b'0' + value) as char,
        _ => (b'A' + value - 10) as char,
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResolveResponse {
    Resolved {
        normalized_identifier: String,
        jwk: PublicKey,
    },
    KeyNotFound {
        normalized_identifier: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    const X: &str = include_str!("../../../tests/vectors/ml-dsa-44.pub");

    #[test]
    fn request_wire_format_is_exact() {
        let request = ResolveRequest {
            api_version: ResolverApiVersion::V2,
            agent_url: "https://agent.example/keys?generation=2".into(),
            key_id: "thumbprint".into(),
        };
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            include_str!("../tests/wire/resolve-request.json").trim(),
        );
    }

    #[test]
    fn unknown_resolver_api_version_is_rejected() {
        let request =
            include_str!("../tests/wire/resolve-request.json").replace("\"v2\"", "\"v1\"");
        assert!(serde_json::from_str::<ResolveRequest>(&request).is_err());
    }

    #[test]
    fn response_rejects_incompatible_or_private_keys() {
        let wire = include_str!("../tests/wire/resolve-resolved.json");
        for invalid in [
            wire.replace("AKP", "OKP"),
            wire.replace("ML-DSA-44", "ML-DSA-65"),
            wire.replace(r#""pub":"TEST_PUB""#, r#""pub":"TEST_PUB","priv":"seed""#),
        ] {
            assert!(serde_json::from_str::<ResolveResponse>(&invalid).is_err());
        }
    }

    #[test]
    fn resolved_response_wire_format_is_exact() {
        let response = ResolveResponse::Resolved {
            normalized_identifier: "https://agent.example/keys".into(),
            jwk: PublicKey::ml_dsa_44(X.into()),
        };
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            include_str!("../tests/wire/resolve-resolved.json")
                .trim()
                .replace("TEST_PUB", X),
        );
    }

    #[test]
    fn key_not_found_response_wire_format_is_exact() {
        let response = ResolveResponse::KeyNotFound {
            normalized_identifier: "https://agent.example/keys".into(),
        };
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            include_str!("../tests/wire/resolve-key-not-found.json").trim(),
        );
    }

    #[test]
    fn discovery_queries_are_fetch_only() {
        let target =
            parse_discovery_target("https://agent.example/keys?generation=2#fragment").unwrap();
        assert_eq!(
            target.fetch_url.as_str(),
            "https://agent.example/keys?generation=2"
        );
        assert_eq!(target.normalized_identifier, "https://agent.example/keys");
    }

    #[test]
    fn normalized_identifier_uses_url_case_and_default_port_rules() {
        let target =
            parse_discovery_target("HTTPS://AGENT.EXAMPLE:443/keys?generation=2#fragment").unwrap();
        assert_eq!(
            target.fetch_url.as_str(),
            "https://agent.example/keys?generation=2"
        );
        assert_eq!(target.normalized_identifier, "https://agent.example/keys");
    }

    #[test]
    fn normalized_identifier_decodes_unreserved_path_escapes_and_removes_dot_segments() {
        let target =
            parse_discovery_target("https://agent.example/keys/%7e/./current/../final").unwrap();
        assert_eq!(
            target.normalized_identifier,
            "https://agent.example/keys/~/final"
        );
    }

    #[test]
    fn normalized_identifier_keeps_reserved_path_escapes() {
        let target = parse_discovery_target("https://agent.example/keys/%2f").unwrap();
        assert_eq!(
            target.normalized_identifier,
            "https://agent.example/keys/%2F"
        );
    }

    #[test]
    fn origin_is_fetched_directly() {
        assert_eq!(
            parse_discovery_target("https://agent.example/")
                .unwrap()
                .fetch_url
                .path(),
            "/"
        );
    }
    #[test]
    fn public_key_requires_exact_encoded_size() {
        for n in [1311, 1312, 1313] {
            assert_eq!(
                PublicKey::ml_dsa_44(URL_SAFE_NO_PAD.encode(vec![0; n])).is_valid_public_key(),
                n == 1312
            );
        }
    }

    #[test]
    fn ed25519_wire_key_is_strict_and_uses_the_rfc_thumbprint() {
        let wire =
            r#"{"kty":"OKP","crv":"Ed25519","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}"#;
        let key: PublicKey = serde_json::from_str(wire).unwrap();
        assert_eq!(serde_json::to_string(&key).unwrap(), wire);
        assert!(key.is_valid_public_key());
        assert_eq!(
            key.b64_thumbprint(),
            "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
        );
        for invalid in [
            wire.replace("Ed25519", "X25519"),
            wire.replace("OKP", "AKP"),
            wire.replace(r#""x":"#, r#""d":"secret","x":"#),
        ] {
            assert!(serde_json::from_str::<PublicKey>(&invalid).is_err());
        }
        for n in [31, 32, 33] {
            assert_eq!(
                PublicKey::ed25519(URL_SAFE_NO_PAD.encode(vec![0; n])).is_valid_public_key(),
                n == 32
            );
        }
    }

    #[test]
    fn thumbprint_is_independent_of_verifier_dependency() {
        assert_eq!(
            PublicKey::ml_dsa_44(X.into()).b64_thumbprint(),
            "WgrJwmEEBt10jxJoaK-kys5EEuKYY1LJpdci01GQZTg"
        );
    }
}
