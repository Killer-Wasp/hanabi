use std::fs;
use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use hanabi_common::config::AgentConfig;
use hanabi_common::crypto::{generate_nonce, verify_handshake};
use hanabi_common::dto::{
    EnrollRequest, EnrollResponse, HandshakeRequest, HandshakeResponse, SourceType,
};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::cli::AgentCli;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentCredentials {
    pub agent_id: String,
    pub agent_secret: String,
    pub server_id: Uuid,
    pub server_pubkey: String,
}

#[derive(Debug, Error)]
pub enum AuthBootstrapError {
    #[error("authentication fatal error: {0}")]
    Fatal(String),
    #[error("transient error during auth bootstrap (timed out): {0}")]
    Timeout(String),
}

pub fn load_credentials(path: &Path) -> Option<AgentCredentials> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_credentials(path: &Path, creds: &AgentCredentials) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(err) = fs::create_dir_all(parent)
    {
        tracing::warn!(
            path = %path.display(),
            "unable to create state-file parent directory (keeping credentials in memory): {err}"
        );
        return;
    }

    let json = match serde_json::to_string_pretty(creds) {
        Ok(j) => j,
        Err(err) => {
            tracing::warn!("failed to serialize agent credentials: {err}");
            return;
        }
    };

    if let Err(err) = fs::write(path, json) {
        tracing::warn!(
            path = %path.display(),
            "unable to write state file (read-only filesystem? keeping credentials in memory): {err}"
        );
        return;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
            tracing::warn!(
                path = %path.display(),
                "failed to chmod 0600 on state file: {err}"
            );
        }
    }
}

pub async fn bootstrap_auth(
    client: &reqwest::Client,
    cli: &AgentCli,
    max_retry_secs: u64,
) -> Result<(AgentCredentials, String, AgentConfig), AuthBootstrapError> {
    let server_url = cli.server_url.trim_end_matches('/');
    let source_type = SourceType::from(cli.source);
    let binary_version = env!("CARGO_PKG_VERSION").to_string();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(max_retry_secs);
    let mut backoff = Duration::from_millis(250);

    if let Some(creds) = load_credentials(&cli.state_file) {
        if let Some(ref pinned) = cli.server_pubkey
            && pinned.trim() != creds.server_pubkey
        {
            return Err(AuthBootstrapError::Fatal(
                "--server-pubkey does not match saved credentials".to_string(),
            ));
        }

        loop {
            match try_handshake(client, server_url, &creds, source_type, &binary_version).await {
                Ok((cfg_ver, cfg)) => return Ok((creds, cfg_ver, cfg)),
                Err(AttemptErr::Fatal(msg)) => return Err(AuthBootstrapError::Fatal(msg)),
                Err(AttemptErr::Transient(msg)) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(AuthBootstrapError::Timeout(msg));
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                }
            }
        }
    }

    let enrollment_token = cli
        .enrollment_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AuthBootstrapError::Fatal(
                "no saved state file found and HANABI_ENROLLMENT_TOKEN / --enrollment-token is not set"
                    .to_string(),
            )
        })?;

    let agent_id = cli.resolved_agent_id();
    loop {
        match try_enroll(
            client,
            server_url,
            enrollment_token,
            &agent_id,
            source_type,
            &binary_version,
            cli.server_pubkey.as_deref(),
        )
        .await
        {
            Ok((creds, cfg_ver, cfg)) => {
                save_credentials(&cli.state_file, &creds);
                return Ok((creds, cfg_ver, cfg));
            }
            Err(AttemptErr::Fatal(msg)) => return Err(AuthBootstrapError::Fatal(msg)),
            Err(AttemptErr::Transient(msg)) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(AuthBootstrapError::Timeout(msg));
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        }
    }
}

enum AttemptErr {
    Fatal(String),
    Transient(String),
}

async fn try_enroll(
    client: &reqwest::Client,
    server_url: &str,
    enrollment_token: &str,
    agent_id: &str,
    source_type: SourceType,
    binary_version: &str,
    pinned_pubkey: Option<&str>,
) -> Result<(AgentCredentials, String, AgentConfig), AttemptErr> {
    let nonce = generate_nonce();
    let req = EnrollRequest {
        agent_id: agent_id.to_string(),
        source_type,
        binary_version: binary_version.to_string(),
        client_nonce: nonce.clone(),
    };

    let resp = client
        .post(format!("{server_url}/api/v1/agents/enroll"))
        .bearer_auth(enrollment_token)
        .json(&req)
        .send()
        .await
        .map_err(|e| AttemptErr::Transient(e.to_string()))?;

    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        let text = resp.text().await.unwrap_or_default();
        return Err(AttemptErr::Fatal(format!(
            "enrollment rejected ({status}): {text}"
        )));
    }
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(AttemptErr::Transient(format!(
            "enrollment failed ({status}): {text}"
        )));
    }

    let body: EnrollResponse = resp
        .json()
        .await
        .map_err(|e| AttemptErr::Fatal(format!("invalid enroll JSON: {e}")))?;

    if let Some(pinned) = pinned_pubkey
        && pinned.trim() != body.server_pubkey
    {
        return Err(AttemptErr::Fatal(
            "server_pubkey mismatch against pinned --server-pubkey".to_string(),
        ));
    }

    verify_handshake(
        &body.server_pubkey,
        &body.server_signature,
        body.server_id,
        agent_id,
        &nonce,
        body.timestamp_unix_secs,
        &body.config_version,
        Utc::now().timestamp(),
    )
    .map_err(|e| AttemptErr::Fatal(format!("server Ed25519 signature check failed: {e}")))?;

    let creds = AgentCredentials {
        agent_id: agent_id.to_string(),
        agent_secret: body.agent_secret,
        server_id: body.server_id,
        server_pubkey: body.server_pubkey,
    };

    Ok((creds, body.config_version, body.config))
}

async fn try_handshake(
    client: &reqwest::Client,
    server_url: &str,
    creds: &AgentCredentials,
    source_type: SourceType,
    binary_version: &str,
) -> Result<(String, AgentConfig), AttemptErr> {
    let nonce = generate_nonce();
    let req = HandshakeRequest {
        agent_id: creds.agent_id.clone(),
        source_type,
        binary_version: binary_version.to_string(),
        client_nonce: nonce.clone(),
    };

    let resp = client
        .post(format!("{server_url}/api/v1/agents/handshake"))
        .bearer_auth(&creds.agent_secret)
        .json(&req)
        .send()
        .await
        .map_err(|e| AttemptErr::Transient(e.to_string()))?;

    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        let text = resp.text().await.unwrap_or_default();
        return Err(AttemptErr::Fatal(format!(
            "handshake rejected ({status}): {text}"
        )));
    }
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(AttemptErr::Transient(format!(
            "handshake failed ({status}): {text}"
        )));
    }

    let body: HandshakeResponse = resp
        .json()
        .await
        .map_err(|e| AttemptErr::Fatal(format!("invalid handshake JSON: {e}")))?;

    if body.server_id != creds.server_id {
        return Err(AttemptErr::Fatal(
            "server_id mismatch against pinned credentials".to_string(),
        ));
    }

    verify_handshake(
        &creds.server_pubkey,
        &body.server_signature,
        creds.server_id,
        &creds.agent_id,
        &nonce,
        body.timestamp_unix_secs,
        &body.config_version,
        Utc::now().timestamp(),
    )
    .map_err(|e| AttemptErr::Fatal(format!("server Ed25519 signature check failed: {e}")))?;

    Ok((body.config_version, body.config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::TempDir;

    #[test]
    fn save_credentials_writes_0600_and_tolerates_unwritable_path() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("agent-creds.json");
        let creds = AgentCredentials {
            agent_id: "test-agent".into(),
            agent_secret: "hanabi_agent_secret".into(),
            server_id: Uuid::new_v4(),
            server_pubkey: "pubkey".into(),
        };

        save_credentials(&path, &creds);
        let loaded = load_credentials(&path).unwrap();
        assert_eq!(loaded, creds);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Unwritable path (e.g., regular file used as parent directory) must NOT panic.
        let bad_path: PathBuf = path.join("nested").join("creds.json");
        save_credentials(&bad_path, &creds);
    }
}
