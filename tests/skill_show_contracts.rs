//! CLI contract tests for `wrr skill show` (read-only embedded docs viewer).

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use tempfile::tempdir;

fn run_wrr(args: &[&str]) -> Output {
    let home = tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wrr"));
    cmd.args(args)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env_remove("WRR_PROFILE_PATH")
        .env_remove("WRR_DIRECT_HUB_KEY");
    cmd.output().expect("spawn wrr")
}

fn run_wrr_in(home: &std::path::Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wrr"));
    cmd.args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("WRR_PROFILE_PATH")
        .env_remove("WRR_DIRECT_HUB_KEY");
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().expect("spawn wrr")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn skill_show_list_human_and_json_contain_all_four_topics() {
    let human = run_wrr(&["skill", "show", "--list"]);
    assert!(human.status.success(), "stderr={}", stderr(&human));
    let text = stdout(&human);
    for topic in [
        "overview",
        "groups-and-status",
        "channels-and-waterfall",
        "cli-and-json",
    ] {
        assert!(
            text.contains(topic),
            "missing {topic} in --list output: {text}"
        );
    }
    assert!(text.contains("installed=false"));
    assert!(text.contains("Use: wrr skill show <topic> [--json]"));

    let listed = run_wrr(&["skill", "show", "--list", "--json"]);
    assert!(listed.status.success(), "stderr={}", stderr(&listed));
    let value: Value = serde_json::from_str(&stdout(&listed)).expect("valid list JSON");
    assert_eq!(value["schema_version"], "wrr.skill.v1");
    assert_eq!(value["installed"], false);
    let topics = value["topics"].as_array().expect("topics array");
    let ids: Vec<&str> = topics.iter().map(|t| t["id"].as_str().unwrap()).collect();
    assert_eq!(
        ids,
        vec![
            "overview",
            "groups-and-status",
            "channels-and-waterfall",
            "cli-and-json"
        ]
    );
    for topic in topics {
        assert!(!topic["source_docs"].as_array().unwrap().is_empty());
        assert!(topic["content_bytes"].as_u64().unwrap() > 0);
    }
}

#[test]
fn skill_show_default_topic_is_overview_json() {
    let out = run_wrr(&["skill", "show", "--json"]);
    assert!(out.status.success(), "stderr={}", stderr(&out));
    let value: Value = serde_json::from_str(&stdout(&out)).expect("valid JSON");
    assert_eq!(value["schema_version"], "wrr.skill.v1");
    assert_eq!(value["topic"], "overview");
    assert_eq!(value["installed"], false);
    assert_eq!(value["source_docs"][0], "README.md");
    let content = value["content"].as_str().unwrap();
    assert!(content.contains("Architecture Highlights"));
    assert!(content.contains("channels.json"));
    assert_eq!(
        value["content_bytes"].as_u64().unwrap() as usize,
        content.len()
    );
}

#[test]
fn skill_show_each_topic_human_and_json_are_structured_and_source_marked() {
    let cases: &[(&str, &[&str])] = &[
        ("overview", &["WRR", "Architecture Highlights"]),
        (
            "groups-and-status",
            &["group/web", "wrr.status.v1", "configured_untested"],
        ),
        (
            "channels-and-waterfall",
            &[
                "exa",
                "Quota Group",
                "webxtract",
                "detect_verification_wall",
                "default_paid_locked",
            ],
        ),
        (
            "cli-and-json",
            &["wrr query", "wrr open", "--json", "wrr.status.v1", "ETag"],
        ),
    ];
    for (topic, markers) in cases {
        let human = run_wrr(&["skill", "show", topic]);
        assert!(
            human.status.success(),
            "topic={topic} stderr={}",
            stderr(&human)
        );
        let text = stdout(&human);
        assert!(text.contains(&format!("Topic: {topic}")));
        assert!(text.contains("embedded at build time"));
        assert!(text.contains("installed=false"));
        for marker in *markers {
            assert!(text.contains(marker), "topic={topic} missing {marker}");
        }

        let json_out = run_wrr(&["skill", "show", topic, "--json"]);
        assert!(
            json_out.status.success(),
            "topic={topic} stderr={}",
            stderr(&json_out)
        );
        let value: Value = serde_json::from_str(&stdout(&json_out)).expect("valid JSON");
        assert_eq!(value["schema_version"], "wrr.skill.v1");
        assert_eq!(value["topic"], *topic);
        assert_eq!(value["installed"], false);
        let content = value["content"].as_str().unwrap();
        for marker in *markers {
            assert!(
                content.contains(marker),
                "json topic={topic} missing {marker}"
            );
        }
        assert_eq!(
            value["content_bytes"].as_u64().unwrap() as usize,
            content.len()
        );
        assert!(!value["source_docs"].as_array().unwrap().is_empty());
    }
}

#[test]
fn skill_show_unknown_topic_exits_nonzero_with_available_topics() {
    let out = run_wrr(&["skill", "show", "not-a-topic"]);
    assert!(!out.status.success(), "unknown topic must exit non-zero");
    let err = stderr(&out);
    assert!(
        err.contains("unknown skill topic 'not-a-topic'"),
        "stderr={err}"
    );
    assert!(err.contains("groups-and-status"));
    assert!(err.contains("cli-and-json"));

    let json_out = run_wrr(&["skill", "show", "not-a-topic", "--json"]);
    assert!(!json_out.status.success());
    assert!(
        stdout(&json_out).trim().is_empty(),
        "no JSON on unknown topic"
    );
    assert!(stderr(&json_out).contains("unknown skill topic"));
}

#[test]
fn skill_show_list_rejects_topic_argument() {
    let out = run_wrr(&["skill", "show", "--list", "overview"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--list cannot be combined with a topic"));
}

#[test]
fn skill_md_preview_stub_is_small_and_declares_boundaries() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("SKILL.md");
    let raw = fs::read_to_string(&path).expect("SKILL.md preview stub must exist");
    assert!(
        raw.len() < 3000,
        "SKILL.md must stay under 3000 bytes, got {}",
        raw.len()
    );
    for needle in [
        "not installed",
        "wrr skill show --list",
        "overview",
        "groups-and-status",
        "channels-and-waterfall",
        "cli-and-json",
        "--json",
        "include_str!",
        "README.md",
        "docs/channel-matrix.md",
        "Read-only",
        "no network calls",
        "403/429",
    ] {
        assert!(raw.contains(needle), "SKILL.md missing {needle}");
    }
}

#[test]
fn active_docs_are_single_source_with_no_skill_copy_drift() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let readme = fs::read_to_string(root.join("README.md")).unwrap();
    let matrix = fs::read_to_string(root.join("docs/channel-matrix.md")).unwrap();

    let overview = run_wrr(&["skill", "show", "overview", "--json"]);
    assert!(overview.status.success());
    let overview_json: Value = serde_json::from_str(&stdout(&overview)).unwrap();
    assert_eq!(overview_json["content"].as_str().unwrap(), readme.trim());

    let channels = run_wrr(&["skill", "show", "channels-and-waterfall", "--json"]);
    assert!(channels.status.success());
    let channels_json: Value = serde_json::from_str(&stdout(&channels)).unwrap();
    let channels_text = channels_json["content"].as_str().unwrap();
    assert!(matrix.contains("## 2. Provider Registry & Quota Buckets"));
    assert!(channels_text.contains("## 2. Provider Registry & Quota Buckets"));
    assert!(readme.contains("Content Extraction & Verification-Wall"));
    assert!(channels_text.contains("Content Extraction & Verification-Wall"));
}

#[test]
fn skill_show_succeeds_with_broken_or_missing_profile_and_direct_key_env() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let good = dir.path().join("good.json");
    fs::write(&good, "{}").unwrap();
    let broken = dir.path().join("broken.json");
    fs::write(&broken, "{").unwrap();
    let blank = dir.path().join("blank.json");
    fs::write(&blank, "  \n").unwrap();
    let missing = dir.path().join("missing.json");
    let good = good.to_str().unwrap();
    let broken = broken.to_str().unwrap();
    let blank = blank.to_str().unwrap();
    let missing = missing.to_str().unwrap();

    let cases: Vec<(Vec<&str>, Vec<(&str, &str)>, &str)> = vec![
        (
            vec!["--profile", missing, "skill", "show", "--list", "--json"],
            vec![],
            "list",
        ),
        (
            vec!["--profile", broken, "skill", "show", "--json"],
            vec![],
            "overview",
        ),
        (
            vec!["--profile", blank, "skill", "show", "--json"],
            vec![],
            "overview",
        ),
        (
            vec!["--profile", good, "skill", "show", "cli-and-json", "--json"],
            vec![],
            "cli-and-json",
        ),
        (
            vec!["skill", "show", "--list", "--json"],
            vec![("WRR_PROFILE_PATH", missing)],
            "list",
        ),
        (
            vec!["skill", "show", "--json"],
            vec![("WRR_PROFILE_PATH", broken)],
            "overview",
        ),
        (
            vec!["skill", "show", "--json"],
            vec![("WRR_PROFILE_PATH", blank)],
            "overview",
        ),
        (
            vec!["skill", "show", "--json"],
            vec![("WRR_PROFILE_PATH", "")],
            "overview",
        ),
        (
            vec!["skill", "show", "--list", "--json"],
            vec![("WRR_DIRECT_HUB_KEY", "dummy-key")],
            "list",
        ),
        (
            vec!["skill", "show", "overview", "--json"],
            vec![("WRR_DIRECT_HUB_KEY", "dummy-key")],
            "overview",
        ),
    ];

    for (args, envs, expected) in cases {
        let out = run_wrr_in(&home, &args, &envs);
        assert!(
            out.status.success(),
            "args={args:?} envs={envs:?} stderr={}",
            stderr(&out)
        );
        let value: Value = serde_json::from_str(&stdout(&out)).expect("valid JSON");
        assert_eq!(value["schema_version"], "wrr.skill.v1");
        assert_eq!(value["installed"], false);
        if expected == "list" {
            let topics = value["topics"].as_array().expect("topics array");
            assert_eq!(topics.len(), 4);
            assert!(topics.iter().all(|topic| topic.get("content").is_none()));
        } else {
            assert_eq!(value["topic"], expected);
            let content = value["content"].as_str().expect("content string");
            assert_eq!(
                value["content_bytes"].as_u64().unwrap() as usize,
                content.len()
            );
            assert!(!content.is_empty());
            assert!(!value["source_docs"].as_array().unwrap().is_empty());
        }
    }
    assert_eq!(
        fs::read_dir(&home).unwrap().count(),
        0,
        "pure skill show must not write state under HOME"
    );
}

#[test]
fn data_commands_keep_profile_and_direct_key_permission_interception() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let broken = dir.path().join("broken.json");
    fs::write(&broken, "{").unwrap();
    let missing = dir.path().join("missing.json");
    let broken = broken.to_str().unwrap();
    let missing = missing.to_str().unwrap();

    for base_args in [
        vec!["query", "aurora", "--json"],
        vec!["open", "aurora", "--json"],
    ] {
        let out = run_wrr_in(&home, &base_args, &[("WRR_PROFILE_PATH", broken)]);
        assert!(
            !out.status.success(),
            "broken profile must block {base_args:?}"
        );
        assert!(
            stderr(&out).contains("not valid JSON"),
            "stderr={}",
            stderr(&out)
        );

        let out = run_wrr_in(&home, &base_args, &[("WRR_PROFILE_PATH", missing)]);
        assert!(
            !out.status.success(),
            "missing profile must block {base_args:?}"
        );
        assert!(
            stderr(&out).contains("not readable"),
            "stderr={}",
            stderr(&out)
        );

        let out = run_wrr_in(&home, &base_args, &[("WRR_DIRECT_HUB_KEY", "dummy-key")]);
        assert!(
            !out.status.success(),
            "direct key must block {base_args:?} without valid direct contract"
        );
        assert!(
            stderr(&out).contains("direct_access_denied"),
            "stderr={}",
            stderr(&out)
        );

        let mut flag_args = vec!["--profile", broken];
        flag_args.extend(base_args.iter().copied());
        let out = run_wrr_in(&home, &flag_args, &[]);
        assert!(!out.status.success(), "--profile must block {base_args:?}");
        assert!(
            stderr(&out).contains("not valid JSON"),
            "stderr={}",
            stderr(&out)
        );
    }

    // The same explicit broken profile is still bypassed for offline skill show.
    let out = run_wrr_in(
        &home,
        &["--profile", broken, "skill", "show", "--json"],
        &[],
    );
    assert!(out.status.success(), "stderr={}", stderr(&out));
}
