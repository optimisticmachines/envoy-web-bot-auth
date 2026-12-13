//! Resource wire representations and bounded JWKS parsing.

use super::fetch::{FetchError, FetchErrorKind, is_directory_url};
use serde::Deserialize;
use std::collections::HashMap;
use url::Url;
use web_bot_auth_protocol::PublicKey;

pub(super) type ParsedResource = HashMap<String, PublicKey>;

#[derive(Deserialize)]
struct FetchedJwks {
    keys: Vec<FetchedJwk>,
}

#[derive(Deserialize)]
struct FetchedJwk {
    kty: String,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(rename = "pub")]
    public_key: Option<String>,
    crv: Option<String>,
    x: Option<String>,
}

pub(super) fn parse_resource(
    fetched_url: &Url,
    body: &[u8],
    max_keys: usize,
) -> Result<ParsedResource, FetchError> {
    let jwks: FetchedJwks = serde_json::from_slice(body)
        .map_err(|_| FetchError::new(FetchErrorKind::InvalidResource))?;
    parse_keys(jwks, max_keys, is_directory_url(fetched_url))
}

fn parse_keys(
    jwks: FetchedJwks,
    max_keys: usize,
    directory: bool,
) -> Result<ParsedResource, FetchError> {
    if jwks.keys.len() > max_keys {
        return Err(FetchError::new(FetchErrorKind::InvalidResource));
    }
    let mut keys = HashMap::new();
    let invalid = || FetchError::new(FetchErrorKind::InvalidResource);
    for key in jwks.keys {
        let jwk = match (key.kty.as_str(), key.alg.as_deref(), key.crv.as_deref()) {
            ("AKP", Some("ML-DSA-44"), _) => {
                PublicKey::ml_dsa_44(key.public_key.ok_or_else(invalid)?)
            }
            ("OKP", None | Some("Ed25519" | "EdDSA"), Some("Ed25519")) => {
                PublicKey::ed25519(key.x.ok_or_else(invalid)?)
            }
            _ => continue,
        };
        if !jwk.is_valid_public_key() {
            return Err(invalid());
        }
        // Only the computed thumbprint can select a key, even for generic JWKS
        // documents that use operator-defined kid labels.
        let thumbprint = jwk.b64_thumbprint();
        if directory && key.kid.is_some_and(|kid| kid != thumbprint) {
            return Err(invalid());
        }
        keys.insert(thumbprint, jwk);
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    const X: &str = include_str!("../../../tests/vectors/ml-dsa-44.pub");
    const THUMBPRINT: &str = "WgrJwmEEBt10jxJoaK-kys5EEuKYY1LJpdci01GQZTg";

    fn parse(url: &str, body: &str) -> Result<ParsedResource, FetchError> {
        parse_resource(
            &Url::parse(url).expect("test URL is valid"),
            body.as_bytes(),
            8,
        )
    }

    #[test]
    fn ignores_other_algorithms_and_rejects_invalid_ml_dsa_keys() {
        let url = "https://agent.example/keys";
        assert!(
            parse(url, r#"{"keys":[{"kty":"OKP","crv":"X25519","x":"old"}]}"#)
                .unwrap()
                .is_empty()
        );
        assert!(
            parse(
                url,
                r#"{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"AA"}]}"#
            )
            .is_err()
        );
        assert!(parse(url, r#"{"jwks_uri":"https://other.example"}"#).is_err());
    }

    #[test]
    fn ed25519_selection_uses_the_key_thumbprint_and_checks_declared_algorithms() {
        let url = "https://agent.example/keys";
        let body = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"alias","alg":"Ed25519","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}]}"#;
        let keys = parse(url, body).unwrap();
        assert!(!keys.contains_key("alias"));
        assert!(keys.contains_key("poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"));
        assert!(
            parse(
                url,
                &body.replace(r#""alg":"Ed25519""#, r#""alg":"ML-DSA-44""#)
            )
            .unwrap()
            .is_empty()
        );
        assert!(parse(url, &body.replace("JrQL", "??")).is_err());
        assert!(
            parse(
                "https://agent.example/.well-known/http-message-signatures-directory",
                body
            )
            .is_err()
        );
    }

    #[test]
    fn directory_kid_must_be_the_thumbprint() {
        let url = "https://agent.example/.well-known/http-message-signatures-directory";
        let body = format!(
            r#"{{"keys":[{{"kty":"AKP","alg":"ML-DSA-44","kid":"{THUMBPRINT}","pub":"{X}"}}]}}"#
        );
        let keys = parse(url, &body).unwrap();
        assert_eq!(keys.get(THUMBPRINT), Some(&PublicKey::ml_dsa_44(X.into())));

        let invalid = body.replace(THUMBPRINT, "operator-label");
        assert_eq!(
            parse(url, &invalid)
                .expect_err("directory kid must match the key thumbprint")
                .kind,
            FetchErrorKind::InvalidResource
        );
    }
}
