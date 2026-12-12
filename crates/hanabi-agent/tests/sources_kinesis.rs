use hanabi_agent::sources::kinesis::{CheckpointState, load_checkpoint, save_checkpoint};
use tempfile::TempDir;

#[test]
fn checkpoint_round_trip() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ckpt.json");

    assert!(load_checkpoint(&path).shards.is_empty());

    let mut state = CheckpointState::default();
    state
        .shards
        .insert("shardId-000000000000".into(), "496420001".into());
    save_checkpoint(&path, &state);

    let loaded = load_checkpoint(&path);
    assert_eq!(loaded, state);
}
