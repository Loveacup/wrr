//! An explicit profile validated at startup stays pinned for the whole process: deleting or
//! corrupting the file afterwards must not degrade resolvers to `Default`.
//! Separate test binary: the pinned profile is process-global.

use wrr::profile::{
    install_explicit_profile, load_profile, resolved_disable_remote_fallback,
    resolved_disabled_sources, resolved_remote_serve_urls,
};

#[test]
fn test_explicit_profile_stays_pinned_after_file_is_deleted_or_corrupted() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("tenant-a.json");
    std::fs::write(
        &path,
        r#"{"disable_remote_fallback": true, "disabled_sources": ["linear"], "remote_serve_urls": []}"#,
    )
    .unwrap();
    std::env::set_var("WRR_PROFILE_PATH", &path);
    std::env::set_var("WRR_REMOTE_URL", "http://127.0.0.1:9");
    install_explicit_profile().unwrap();

    std::fs::remove_file(&path).unwrap();
    assert!(resolved_disable_remote_fallback());
    assert_eq!(resolved_disabled_sources(), vec!["linear".to_string()]);
    assert!(resolved_remote_serve_urls().is_empty());

    std::fs::write(&path, "{ not json").unwrap();
    assert!(load_profile().disable_remote_fallback);
}
