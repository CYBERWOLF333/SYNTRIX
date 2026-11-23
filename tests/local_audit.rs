//! Authorization checks run before local posture collection.
use std::{fs, process::Command};

#[test]
fn audit_rejects_remote_targets_and_mismatched_local_authorization() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("scope.toml"),"[engagement]\nname='fixture'\nauthorized_by='test'\nreference='LOCAL-TEST'\n[targets]\nallow=['127.0.0.1']\n").unwrap();
    for (target, reference) in [("192.0.2.1", "LOCAL-TEST"), ("localhost", "OTHER")] {
        let result = Command::new(env!("CARGO_BIN_EXE_syntrix"))
            .current_dir(dir.path())
            .args([
                "--scope",
                "scope.toml",
                "--audit-log",
                "audit.log",
                "audit",
                target,
                "--authorize",
                reference,
                "-o",
                "posture.json",
            ])
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(!dir.path().join("posture.json").exists());
    }
}
