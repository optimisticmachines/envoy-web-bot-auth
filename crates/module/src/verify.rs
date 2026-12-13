//! Resolver response validation and result construction.

use crate::{
    candidate::VerificationCandidate,
    policy::{InvalidKind, Reason, UnverifiedKind, VerificationResult, VerifiedIdentity},
};
use envoy_proxy_dynamic_modules_rust_sdk::EnvoyBuffer;
use web_bot_auth::keyring::{KeyRing, Thumbprintable};
use web_bot_auth_protocol::{MAX_RESOLVE_BODY_BYTES, PublicKey, ResolveResponse};

pub(super) fn response_status(headers: Option<&[(EnvoyBuffer, EnvoyBuffer)]>) -> Option<u32> {
    headers?.iter().find_map(|(name, value)| {
        (name.as_slice() == b":status")
            .then(|| std::str::from_utf8(value.as_slice()).ok()?.parse().ok())
            .flatten()
    })
}

pub(super) fn join_response_body(chunks: &[EnvoyBuffer]) -> Option<Vec<u8>> {
    let length = chunks.iter().try_fold(0usize, |length, chunk| {
        length.checked_add(chunk.as_slice().len())
    })?;
    if length > MAX_RESOLVE_BODY_BYTES {
        return None;
    }
    let mut body = Vec::with_capacity(length);
    for chunk in chunks {
        body.extend_from_slice(chunk.as_slice());
    }
    Some(body)
}

pub(super) fn verify_resolver_response(
    candidate: VerificationCandidate,
    response: Result<ResolveResponse, Reason>,
) -> VerificationResult {
    let response = match response {
        Ok(response) => response,
        Err(reason) => {
            return VerificationResult::Unverified {
                kind: UnverifiedKind::Unavailable,
                reason,
            };
        }
    };
    match response {
        ResolveResponse::KeyNotFound {
            normalized_identifier,
            ..
        } => {
            if normalized_identifier == candidate.normalized_identifier {
                VerificationResult::Unverified {
                    kind: UnverifiedKind::KeyNotFound,
                    reason: Reason::KeyNotFound,
                }
            } else {
                VerificationResult::Unverified {
                    kind: UnverifiedKind::Unavailable,
                    reason: Reason::ResolverIdentifier,
                }
            }
        }
        ResolveResponse::Resolved {
            normalized_identifier,
            jwk: wire_jwk,
            ..
        } => {
            if normalized_identifier != candidate.normalized_identifier {
                return VerificationResult::Unverified {
                    kind: UnverifiedKind::Unavailable,
                    reason: Reason::ResolverIdentifier,
                };
            }
            let jwk = match wire_jwk {
                PublicKey::MlDsa44 { public_key, .. } => Thumbprintable::AKP {
                    alg: "ML-DSA-44".into(),
                    pub_key: public_key,
                },
                PublicKey::Ed25519 { x, .. } => Thumbprintable::OKP {
                    crv: "Ed25519".into(),
                    x,
                },
            };
            if jwk.b64_thumbprint() != candidate.key_id {
                return VerificationResult::Unverified {
                    kind: UnverifiedKind::Unavailable,
                    reason: Reason::KeyThumbprint,
                };
            }
            let mut keyring = KeyRing::default();
            if keyring.try_import_jwk(&jwk).is_err() {
                return VerificationResult::Unverified {
                    kind: UnverifiedKind::Unavailable,
                    reason: Reason::KeyAlgorithm,
                };
            }
            // The candidate already passed our lifetime and clock skew checks.
            if let Err(error) = candidate.verifier.verify_ignore_expiry(&keyring, None) {
                if matches!(
                    error,
                    web_bot_auth::ImplementationError::UnsupportedAlgorithm(_)
                ) {
                    return crate::candidate::CandidateError::UnsupportedAlgorithm.result();
                }
                return VerificationResult::Invalid {
                    kind: InvalidKind::Rejected,
                    reason: Reason::SignatureVerification,
                };
            }
            VerificationResult::Verified(VerifiedIdentity {
                identifier: normalized_identifier,
                key_id: candidate.key_id,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RequestComponents;
    use serde::Deserialize;
    use web_bot_auth_protocol::PublicKey;

    #[derive(Deserialize)]
    struct Vector {
        public_jwk: PublicKey,
        request: VectorRequest,
        signature_agent: String,
        signature_input: String,
        signature: String,
    }

    #[derive(Deserialize)]
    struct VectorRequest {
        method: String,
        authority: String,
        path: String,
    }

    fn candidate() -> VerificationCandidate {
        let request = vector_request(include_str!("../../../tests/vectors/ml-dsa-44.json")).0;
        VerificationCandidate::parse(
            &request,
            crate::config::DEFAULT_ALGORITHMS,
            &[],
            1_735_690_000,
            u64::MAX,
            0,
        )
        .unwrap()
    }

    fn vector_request(json: &str) -> (RequestComponents, PublicKey) {
        let vector: Vector = serde_json::from_str(json).expect("the frozen vector is valid JSON");
        let request = RequestComponents {
            method: vector.request.method,
            authority: vector.request.authority,
            path: vector.request.path,
            signature: vec![vector.signature],
            signature_input: vec![vector.signature_input],
            signature_agent: vec![vector.signature_agent],
            ..RequestComponents::from_pseudo_headers("GET", "unused", "/unused")
        };
        (request, vector.public_jwk)
    }

    #[test]
    fn both_algorithms_verify_only_when_enabled() {
        use web_bot_auth::keyring::Algorithm::{Ed25519, MlDsa44};
        for (json, allowed, disabled) in [
            (
                include_str!("../../../tests/vectors/ed25519.json"),
                Ed25519,
                MlDsa44,
            ),
            (
                include_str!("../../../tests/vectors/ietf-ml-dsa-44.json"),
                MlDsa44,
                Ed25519,
            ),
        ] {
            let (request, jwk) = vector_request(json);
            let parse = |algorithms: &[_]| {
                VerificationCandidate::parse(&request, algorithms, &[], 1_735_690_000, u64::MAX, 0)
            };
            assert_eq!(
                parse(&[disabled]).unwrap_err(),
                crate::candidate::CandidateError::UnsupportedAlgorithm
            );
            for algorithms in [crate::config::DEFAULT_ALGORITHMS, &[allowed]] {
                let candidate = parse(algorithms).unwrap();
                let response = ResolveResponse::Resolved {
                    normalized_identifier: candidate.normalized_identifier.clone(),
                    jwk: jwk.clone(),
                };
                assert!(matches!(
                    verify_resolver_response(candidate, Ok(response)),
                    VerificationResult::Verified(_)
                ));
            }
        }
    }

    #[test]
    fn alternating_keys_at_one_url_have_independent_cached_answers() {
        use crate::cache::{ResolutionCache, ResolutionCacheKey};
        use crate::config::{DEFAULT_ALGORITHMS, ResolverCacheSettings};
        use std::time::{Duration, Instant};

        let cache = ResolutionCache::new(&ResolverCacheSettings::default());
        for warm in [false, true] {
            for json in [
                include_str!("../../../tests/vectors/editor-ed25519.json"),
                include_str!("../../../tests/vectors/ietf-ml-dsa-44.json"),
            ] {
                let (request, jwk) = vector_request(json);
                let candidate = VerificationCandidate::parse(
                    &request,
                    DEFAULT_ALGORITHMS,
                    &[],
                    1_735_690_000,
                    u64::MAX,
                    0,
                )
                .unwrap();
                let key = ResolutionCacheKey::from_candidate("resolver", &candidate).unwrap();
                let cached = cache.get(&key);
                assert_eq!(cached.is_some(), warm);
                let response =
                    cached
                        .as_deref()
                        .cloned()
                        .unwrap_or_else(|| ResolveResponse::Resolved {
                            normalized_identifier: candidate.normalized_identifier.clone(),
                            jwk,
                        });
                assert!(matches!(
                    verify_resolver_response(candidate, Ok(response.clone())),
                    VerificationResult::Verified(_)
                ));
                if !warm {
                    assert!(cache.insert(key, response, Instant::now(), Duration::from_secs(30)));
                }
            }
        }
    }

    #[test]
    fn cached_key_enforces_policy_and_signed_algorithm() {
        use crate::cache::{ResolutionCache, ResolutionCacheKey};
        use crate::config::{DEFAULT_ALGORITHMS, ResolverCacheSettings};
        use std::time::{Duration, Instant};
        use web_bot_auth::keyring::Algorithm::MlDsa44;

        let (mut request, jwk) =
            vector_request(include_str!("../../../tests/vectors/ed25519.json"));
        let parse = |request: &RequestComponents, algorithms: &[_]| {
            VerificationCandidate::parse(request, algorithms, &[], 1_735_690_000, u64::MAX, 0)
                .unwrap()
        };
        let candidate = parse(&request, DEFAULT_ALGORITHMS);
        let key = ResolutionCacheKey::from_candidate("resolver", &candidate).unwrap();
        let response = ResolveResponse::Resolved {
            normalized_identifier: candidate.normalized_identifier.clone(),
            jwk,
        };
        assert!(matches!(
            verify_resolver_response(candidate, Ok(response.clone())),
            VerificationResult::Verified(_)
        ));
        let cache = ResolutionCache::new(&ResolverCacheSettings::default());
        assert!(cache.insert(key, response, Instant::now(), Duration::from_secs(30)));
        let verify = |candidate: VerificationCandidate| {
            let key = ResolutionCacheKey::from_candidate("resolver", &candidate).unwrap();
            verify_resolver_response(candidate, Ok((*cache.get(&key).unwrap()).clone()))
        };

        // OpenSSL signatures over the draft vector with only the alg parameter changed.
        request.signature_input[0] = request.signature_input[0].replace(r#";alg="ed25519""#, "");
        request.signature[0] = "sig2=:V1KeOyl43iLMX/BspiGij7+po/w7kZsJyGJQNp+5QlXnRH6kBQYni6kmRpto6dL/RwAjKMYI0/aMB0OrtxN4Cg==:".into();
        assert!(matches!(
            verify(parse(&request, DEFAULT_ALGORITHMS)),
            VerificationResult::Verified(_)
        ));
        assert!(matches!(
            verify(parse(&request, &[MlDsa44])),
            VerificationResult::Unverified {
                reason: Reason::UnsupportedAlgorithm,
                ..
            }
        ));
        request.signature_input[0] =
            request.signature_input[0].replace(";expires", r#";alg="ml-dsa-44";expires"#);
        request.signature[0] = "sig2=:wtJzyIH3+jv43o7RnulIcGWge81h+tBHe13F1NkfIOQc0gDpmXl1nyBszxG35UHdekP9zvE83JjGhKNyaVf5CQ==:".into();
        assert!(matches!(
            verify(parse(&request, DEFAULT_ALGORITHMS)),
            VerificationResult::Invalid {
                reason: Reason::SignatureVerification,
                ..
            }
        ));
    }

    fn response(identifier: &str, x: String) -> ResolveResponse {
        ResolveResponse::Resolved {
            normalized_identifier: identifier.into(),
            jwk: PublicKey::ml_dsa_44(x),
        }
    }

    #[test]
    fn frozen_signature_and_resolved_public_key_establish_identity() {
        let candidate = candidate();
        let identifier = candidate.normalized_identifier.clone();
        let key_id = candidate.key_id.clone();
        let resolved = response(
            &identifier,
            include_str!("../../../tests/vectors/ml-dsa-44.pub").into(),
        );
        assert_eq!(
            verify_resolver_response(candidate, Ok(resolved)),
            VerificationResult::Verified(VerifiedIdentity { identifier, key_id })
        );
    }

    #[test]
    fn rejects_a_resolver_identifier_mismatch_as_unavailable() {
        let candidate = candidate();
        let result = verify_resolver_response(
            candidate,
            Ok(response(
                "https://other.example/keys",
                include_str!("../../../tests/vectors/ml-dsa-44.pub").into(),
            )),
        );

        assert_eq!(
            result,
            VerificationResult::Unverified {
                kind: UnverifiedKind::Unavailable,
                reason: Reason::ResolverIdentifier,
            }
        );
        assert!(result.identity().is_none());
    }

    #[test]
    fn rejects_a_resolver_thumbprint_mismatch_as_unavailable() {
        let candidate = candidate();
        let result = verify_resolver_response(
            candidate,
            Ok(response(
                "https://signature-agent.test/.well-known/http-message-signatures-directory",
                "ArQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs".into(),
            )),
        );

        assert_eq!(
            result,
            VerificationResult::Unverified {
                kind: UnverifiedKind::Unavailable,
                reason: Reason::KeyThumbprint,
            }
        );
        assert!(result.identity().is_none());
    }

    #[test]
    fn rejects_an_unusable_resolver_jwk_as_unavailable() {
        let mut candidate = candidate();
        let jwk = PublicKey::ml_dsa_44("not-a-base64-key".into());
        candidate.key_id = jwk.b64_thumbprint();
        let result = verify_resolver_response(
            candidate,
            Ok(ResolveResponse::Resolved {
                normalized_identifier:
                    "https://signature-agent.test/.well-known/http-message-signatures-directory"
                        .into(),
                jwk,
            }),
        );

        assert_eq!(
            result,
            VerificationResult::Unverified {
                kind: UnverifiedKind::Unavailable,
                reason: Reason::KeyAlgorithm,
            }
        );
        assert!(result.identity().is_none());
    }

    #[test]
    fn accepts_a_key_not_found_response_only_for_the_expected_identifier() {
        let candidate = candidate();
        let result = verify_resolver_response(
            candidate,
            Ok(ResolveResponse::KeyNotFound {
                normalized_identifier:
                    "https://signature-agent.test/.well-known/http-message-signatures-directory"
                        .into(),
            }),
        );

        assert_eq!(
            result,
            VerificationResult::Unverified {
                kind: UnverifiedKind::KeyNotFound,
                reason: Reason::KeyNotFound,
            }
        );
    }
}
