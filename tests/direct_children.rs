use std::process::Command;
#[cfg(unix)]
#[tokio::test]
async fn tool_environment() {
    use std::os::unix::fs::PermissionsExt;
    use wrr::decision::{jev_judge::JevJudge, DecisionJudge};
    use wrr::secrets::SecretStore;
    use wrr::sources::{github::GitHubAdapter, opencli::OpenCliAdapter, SourceAdapter};
    let dir = tempfile::tempdir().unwrap();
    if std::env::var_os("TEST_WRR_TOOLS_CHILD").is_none() {
        let status = Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .env("HOME", dir.path())
            .env("TEST_WRR_TOOLS_CHILD", "1")
            .env("WRR_DIRECT_HUB_KEY", "fake-sentinel")
            .env("WRR_DIRECT_PROTOCOL", "v1")
            .env("wrr_direct_mixed", "synthetic")
            .env("WRR_DIRECT_QWEN_SOURCE_URL", "fixture")
            .env("WRR_DIRECT_FUTURE", "fixture")
            .env("WRR_DIRECT_EMPTY", "")
            .args(["--exact", "tool_environment", "--nocapture"])
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    std::env::set_var("PATH", dir.path());
    std::env::set_var("CHECK_DIR", dir.path());
    for name in ["jev", "opencli", "gh"] {
        let path = dir.path().join(name);
        std::fs::write(
            &path,
            r#"#!/bin/sh
name=${0##*/}
if /usr/bin/env | /usr/bin/grep -qi '^WRR_DIRECT_'; then
  echo inherited > "$CHECK_DIR/$name.result"
else
  echo clean > "$CHECK_DIR/$name.result"
fi
case "$name" in
  jev) /bin/cat >/dev/null; echo '{}' ;;
  opencli) echo '{"ok":true}' ;;
  gh) echo '[]' ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let _ = JevJudge::new()
        .verify_claim_against_excerpt("fixture", "fixture")
        .await;
    assert_eq!(
        OpenCliAdapter::new()
            .run_opencli_json(&["fixture"])
            .await
            .unwrap()["ok"],
        true
    );
    let github = GitHubAdapter::new(SecretStore::with_profile_isolated(Default::default()));
    let _ = github.search("fixture", 1).await;
    for name in ["jev", "opencli", "gh"] {
        let observed = std::fs::read_to_string(dir.path().join(format!("{name}.result"))).unwrap();
        eprintln!("{name} dedicated variables: {}", observed.trim());
    }
    eprintln!(
        "parent key present: {}",
        std::env::var_os("WRR_DIRECT_HUB_KEY").is_some()
    );
    for name in ["jev", "opencli", "gh"] {
        assert_eq!(
            std::fs::read_to_string(dir.path().join(format!("{name}.result"))).unwrap(),
            "clean\n"
        );
    }
    assert!(std::env::var_os("WRR_DIRECT_HUB_KEY").is_some());
}
