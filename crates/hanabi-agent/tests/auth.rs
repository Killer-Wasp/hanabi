use std::fs;
use std::path::PathBuf;

use hanabi_agent::auth::{AgentCredentials, load_credentials, save_credentials};
use tempfile::TempDir;
use uuid::Uuid;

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
