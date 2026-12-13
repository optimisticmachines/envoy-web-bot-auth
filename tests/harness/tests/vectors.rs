//! Cryptographic checks over immutable protocol vectors.

use serde::Deserialize;
use sfv::FieldType;
use web_bot_auth::{
    WebBotAuthVerifier,
    components::{CoveredComponent, DerivedComponent, HTTPField},
    keyring::{KeyRing, Thumbprintable},
    message_signatures::SignedMessage,
};

#[derive(Deserialize)]
struct Vector {
    public_jwk: Thumbprintable,
    thumbprint: String,
    request: Request,
    signature_agent: String,
    signature_input: String,
    signature: String,
}

#[derive(Deserialize)]
struct Request {
    authority: String,
}

struct SignedVector {
    authority: String,
    signature_agent: String,
    signature_input: String,
    signature: String,
}

impl SignedMessage for SignedVector {
    fn lookup_component(&self, component: &CoveredComponent) -> Vec<String> {
        match component {
            CoveredComponent::Derived(DerivedComponent::Authority { req: false }) => {
                vec![self.authority.clone()]
            }
            CoveredComponent::HTTP(field) if field.name == "signature-agent" => {
                match field.parameters.0.as_slice() {
                    [] => vec![self.signature_agent.clone()],
                    [web_bot_auth::components::HTTPFieldParameters::Key(key)] => {
                        let dictionary: sfv::Dictionary = sfv::Parser::new(&self.signature_agent)
                            .parse_dictionary()
                            .expect("the immutable vector has valid Signature-Agent syntax");
                        match dictionary.get(key.as_str()) {
                            Some(sfv::ListEntry::Item(item)) => vec![item.serialize()],
                            _ => Vec::new(),
                        }
                    }
                    _ => Vec::new(),
                }
            }
            CoveredComponent::HTTP(field) if field.name == "signature-input" => {
                vec![self.signature_input.clone()]
            }
            CoveredComponent::HTTP(field) if field.name == "signature" => {
                vec![self.signature.clone()]
            }
            CoveredComponent::HTTP(HTTPField { .. }) => Vec::new(),
            _ => Vec::new(),
        }
    }
}

#[test]
fn frozen_ed25519_vector_verifies() {
    verify_vector(include_str!("../../vectors/ed25519.json"));
}

#[test]
fn frozen_ml_dsa_44_vector_verifies() {
    verify_vector(include_str!("../../vectors/ml-dsa-44.json"));
}

#[test]
fn proposed_ietf_ml_dsa_44_vector_verifies() {
    verify_vector(include_str!("../../vectors/ietf-ml-dsa-44.json"));
}

fn verify_vector(json: &str) {
    let vector: Vector = serde_json::from_str(json).unwrap();
    assert_eq!(vector.public_jwk.b64_thumbprint(), vector.thumbprint);
    let verifier = WebBotAuthVerifier::parse(&SignedVector {
        authority: vector.request.authority,
        signature_agent: vector.signature_agent,
        signature_input: vector.signature_input,
        signature: vector.signature,
    })
    .expect("Frozen vector parses");
    let mut keyring = KeyRing::default();
    keyring.try_import_jwk(&vector.public_jwk).unwrap();
    verifier
        .verify(&keyring, None)
        .expect("Frozen signature verifies");
}
