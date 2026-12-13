//! Resolver Service topology check.

use super::{
    EG_NAMESPACE, Mode, gateway_pods, kubectl, scenario::RequestCase, signed_status_checked,
    start_forward, status, wait_until,
};
use std::time::Duration;

const PRIVATE_KEY: &str = "tests/harness/tests/kind/keys/agent-a.private.json";

#[tokio::test]
#[ignore = "requires a prepared kind cluster with the external resolver fixture overlay"]
async fn external_resolver_service_verifies_request() -> Result<(), String> {
    wait_until(
        Duration::from_secs(180),
        "external_resolver_still_runs_as_sidecar",
        || {
            for pod in gateway_pods()? {
                let containers = kubectl(&[
                    "get",
                    "pod",
                    "--namespace",
                    EG_NAMESPACE,
                    &pod,
                    "--output",
                    "jsonpath={.spec.containers[*].name}",
                ])?;
                if containers
                    .split_whitespace()
                    .any(|container| container == "web-bot-auth-resolver")
                {
                    return Ok(false);
                }
            }
            Ok(true)
        },
    )?;

    let forward = start_forward().await?;
    let port = forward.port();
    let unsigned = status(port, &[]).await?;
    let challenge = unsigned
        .headers()
        .get("accept-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if unsigned.status().as_u16() != 403 || !challenge.contains(r#"alg="ml-dsa-44""#) {
        return Err("missing_ml_dsa_challenge".into());
    }
    let legacy_input = concat!(
        r#"sig=("@authority" "signature-agent";key="sig");"#,
        r#"keyid="test";alg="ed25519";tag="web-bot-auth""#,
    );
    let legacy = status(
        port,
        &[
            ("signature", "sig=:AA==:"),
            ("signature-input", legacy_input),
            (
                "signature-agent",
                r#"sig="https://fixture.web-bot-auth.test/keys""#,
            ),
        ],
    )
    .await?;
    if legacy.status().as_u16() != 403 {
        return Err("unexpected_ed25519_status".into());
    }
    signed_status_checked(
        port,
        RequestCase::Verified.expected(Mode::Required),
        PRIVATE_KEY,
        &[],
    )
}
