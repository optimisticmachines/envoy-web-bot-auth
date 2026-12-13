//! Resource wire representations and bounded JWKS parsing.

use super::fetch::{FetchError, FetchErrorKind, is_directory_url};
use serde::Deserialize;
use url::Url;
use web_bot_auth_protocol::MlDsa44Jwk;

pub(super) type ParsedResource = Vec<ResourceKeyEntry>;

#[derive(Clone, Debug)]
pub(super) struct ResourceKeyEntry {
    pub(super) jwk: MlDsa44Jwk,
    pub(super) kid: Option<String>,
}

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
) -> Result<Vec<ResourceKeyEntry>, FetchError> {
    if jwks.keys.len() > max_keys {
        return Err(FetchError::new(FetchErrorKind::InvalidResource));
    }
    jwks.keys
        .into_iter()
        .filter(|key| key.kty == "AKP" && key.alg.as_deref() == Some("ML-DSA-44"))
        .map(|key| {
            let kid = key.kid;
            let jwk = MlDsa44Jwk::new(
                key.public_key
                    .ok_or_else(|| FetchError::new(FetchErrorKind::InvalidResource))?,
            );
            if !jwk.is_valid_public_key() {
                return Err(FetchError::new(FetchErrorKind::InvalidResource));
            }
            if directory
                && kid
                    .as_deref()
                    .is_some_and(|kid| kid != jwk.b64_thumbprint())
            {
                return Err(FetchError::new(FetchErrorKind::InvalidResource));
            }
            Ok(ResourceKeyEntry { jwk, kid })
        })
        .collect()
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
            parse(url, r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"old"}]}"#)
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
    fn directory_kid_is_retained_and_must_be_the_thumbprint() {
        let url = "https://agent.example/.well-known/http-message-signatures-directory";
        let body = format!(
            r#"{{"keys":[{{"kty":"AKP","alg":"ML-DSA-44","kid":"{THUMBPRINT}","pub":"{X}"}}]}}"#
        );
        let keys = parse(url, &body).unwrap();
        assert_eq!(keys[0].kid.as_deref(), Some(THUMBPRINT));

        let invalid = body.replace(THUMBPRINT, "operator-label");
        assert_eq!(
            parse(url, &invalid)
                .expect_err("directory kid must match the key thumbprint")
                .kind,
            FetchErrorKind::InvalidResource
        );
    }
}
