//! Request binding and controller rejection checks with live xDS updates.

use super::{Mode, apply_mode, kubectl, reset_fixture, signed_status, start_forward, wait_until};
use std::time::Duration;

const PRIVATE_KEY: &str = "tests/harness/tests/kind/keys/agent-a.private.json";

struct PolicyCleanup;

impl Drop for PolicyCleanup {
    fn drop(&mut self) {
        let _ = apply_mode(Mode::Required);
    }
}

fn patch_policy(patch: &str) -> Result<(), String> {
    kubectl(&[
        "patch",
        "envoyextensionpolicy",
        "web-bot-auth",
        "--namespace",
        "default",
        "--type=json",
        "--patch",
        patch,
    ])?;
    Ok(())
}

fn wait_for_status(port: u16, expected: u16) -> Result<(), String> {
    wait_until(
        Duration::from_secs(60),
        "extension_backend_status_did_not_converge",
        || Ok(signed_status(port, expected, PRIVATE_KEY, &[]).is_ok()),
    )
}

#[tokio::test]
#[ignore = "requires a prepared kind cluster with the UDS fixture resolver"]
async fn extension_backend_bindings_follow_policy_updates() -> Result<(), String> {
    apply_mode(Mode::Required)?;
    let _cleanup = PolicyCleanup;
    reset_fixture("healthy-v1")?;
    let forward = start_forward().await?;
    let port = forward.port();
    signed_status(port, 200, PRIVATE_KEY, &[])?;

    // A valid declared dependency with a different alias leaves our configured
    // alias missing. The module must not fall back to a bootstrap cluster.
    patch_policy(r#"[{"op":"replace","path":"/spec/backends/0/name","value":"other"}]"#)?;
    wait_for_status(port, 503)?;
    patch_policy(r#"[{"op":"replace","path":"/spec/backends/0/name","value":"resolver"}]"#)?;
    wait_for_status(port, 200)?;

    // Invalid declared references are rejected by the controller before the
    // dynamic module runs, independently of the module's admission mode.
    patch_policy(
        r#"[{"op":"replace","path":"/spec/backends/0/backendRef/name","value":"missing-resolver"}]"#,
    )?;
    wait_for_status(port, 500)?;
    let document = kubectl(&[
        "get",
        "envoyextensionpolicy",
        "web-bot-auth",
        "--namespace",
        "default",
        "--output=json",
    ])?;
    let policy: serde_json::Value =
        serde_json::from_str(&document).map_err(|_| "policy_status_invalid")?;
    let rejected = policy["status"]["ancestors"]
        .as_array()
        .is_some_and(|ancestors| {
            ancestors.iter().any(|ancestor| {
                ancestor["conditions"].as_array().is_some_and(|conditions| {
                    conditions.iter().any(|condition| {
                        condition["type"] == "Accepted" && condition["status"] == "False"
                    })
                })
            })
        });
    if !rejected {
        return Err("invalid_backend_policy_was_not_rejected".into());
    }
    patch_policy(
        r#"[{"op":"replace","path":"/spec/backends/0/backendRef/name","value":"web-bot-auth-key-resolver"}]"#,
    )?;
    wait_for_status(port, 200)
}
