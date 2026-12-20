//! Fail-closed isolation profile contracts: multi-root vault confinement, query-all collections,
//! `disable_remote_fallback`, `disabled_sources`, and strict explicit-profile resolution.
#![cfg(unix)]

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wrr::decision::heuristic_judge::HeuristicJudge;
use wrr::decision::DecisionJudge;
use wrr::profile::{load_profile_from, validate_profile_file, ProfileConfig};
use wrr::remote::RemoteHubClient;
use wrr::secrets::SecretStore;
use wrr::sources::linear::LinearAdapter;
use wrr::sources::obsidian_qmd::ObsidianQmdAdapter;
use wrr::sources::{SourceAdapter, SourceRegistry};

/// Loopback HTTP server answering every request with `200 {}` and counting accepted connections.
async fn spawn_counting_server() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .await;
            });
        }
    });
    (url, hits)
}

fn write_executable(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Fake `qmd` that logs `<subcmd> <collection>` and prints `<out_dir>/<subcmd>-<collection>.json` (or `[]`).
fn fake_qmd(dir: &Path) -> (PathBuf, PathBuf) {
    let log = dir.join("qmd.log");
    let out = dir.join("qmd-out");
    std::fs::create_dir_all(&out).unwrap();
    let bin = dir.join("qmd");
    write_executable(
        &bin,
        &format!(
            "#!/bin/sh\necho \"$1 $4\" >> '{log}'\nf='{out}'/\"$1-$4.json\"\nif [ -f \"$f\" ]; then cat \"$f\"; else echo '[]'; fi\n",
            log = log.display(),
            out = out.display()
        ),
    );
    (bin, out)
}

fn write_md(path: &Path, title: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, format!("---\ntitle: {}\n---\n# {}\nisolation body\n", title, title)).unwrap();
}

fn hit(file: &Path) -> Value {
    json!({ "file": file.to_string_lossy(), "line": 1, "score": 0.8, "title": "t", "snippet": "s" })
}

fn read_log(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

struct Vaults {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    tenant_a: PathBuf,
    shared: PathBuf,
}

/// `<base>/{tenant-a,shared}` allowed roots plus out-of-scope `tenant-b`, sibling-prefix `shared-evil`,
/// and an outside directory.
fn build_vaults() -> Vaults {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let tenant_a = base.join("tenant-a");
    let shared = base.join("shared");
    write_md(&tenant_a.join("note-a.md"), "Tenant A Note");
    write_md(&tenant_a.join("sub").join("deep.md"), "Deep");
    write_md(&shared.join("shared-note.md"), "Shared Note");
    write_md(&base.join("tenant-b").join("secret-b.md"), "Tenant B Secret");
    write_md(&base.join("shared-evil").join("evil.md"), "Evil Sibling");
    write_md(&base.join("outside").join("private.md"), "Outside Private");
    Vaults {
        _tmp: tmp,
        base,
        tenant_a,
        shared,
    }
}

fn isolated_adapter(v: &Vaults) -> ObsidianQmdAdapter {
    ObsidianQmdAdapter::with_vault_root_and_remote(None, RemoteHubClient::disabled(SecretStore::new()))
        .with_isolated_vault_roots(vec![v.tenant_a.clone(), v.shared.clone()])
}

#[tokio::test]
async fn test_query_all_collections_multi_collection_hits_dedup_and_vsearch_coverage() {
    let v = build_vaults();
    let (qmd, out) = fake_qmd(&v.base);
    let log = v.base.join("qmd.log");
    let note_a = v.tenant_a.join("note-a.md");
    let shared_note = v.shared.join("shared-note.md");
    // tenant-a: own note; shared: own note + non-canonical duplicate of note-a + out-of-scope tenant-b hit.
    std::fs::write(out.join("search-tenant-a.json"), json!([hit(&note_a)]).to_string()).unwrap();
    std::fs::write(
        out.join("search-shared.json"),
        json!([
            hit(&shared_note),
            hit(&v.tenant_a.join("sub").join("..").join("note-a.md")),
            hit(&v.base.join("tenant-b").join("secret-b.md"))
        ])
        .to_string(),
    )
    .unwrap();

    let adapter = isolated_adapter(&v)
        .with_collections(vec!["tenant-a".into(), "shared".into()])
        .with_qmd_bin(Some(qmd.to_string_lossy().to_string()))
        .with_query_all_collections(true);
    let items = adapter.search("isolation", 6).await.unwrap();
    let families: Vec<&str> = items.iter().map(|i| i.source_family.as_str()).collect();
    assert_eq!(items.len(), 2, "dedup + out-of-root drop expected, got {:?}", families);
    assert!(families.contains(&"obsidian:note-a.md"));
    assert!(families.contains(&"obsidian:shared-note.md"));
    assert!(items.iter().all(|i| !i.locator.contains("tenant-b")));
    let mut log_lines = read_log(&log);
    log_lines.sort();
    assert_eq!(log_lines, vec!["search shared", "search tenant-a"]);

    // Default (query_all=false) keeps the legacy primary-only choice: the shared collection is never queried.
    std::fs::remove_file(&log).unwrap();
    let legacy = isolated_adapter(&v)
        .with_collections(vec!["tenant-a".into(), "shared".into()])
        .with_qmd_bin(Some(qmd.to_string_lossy().to_string()));
    let legacy_items = legacy.search("isolation", 6).await.unwrap();
    assert_eq!(
        read_log(&log),
        vec!["search tenant-a", "search tenant-a", "vsearch tenant-a"]
    );
    assert_eq!(legacy_items.len(), 1);

    // Sparse BM25: the vsearch fallback covers every collection when query_all=true.
    std::fs::remove_file(out.join("search-tenant-a.json")).unwrap();
    std::fs::remove_file(out.join("search-shared.json")).unwrap();
    std::fs::write(out.join("vsearch-tenant-a.json"), json!([hit(&note_a)]).to_string()).unwrap();
    std::fs::write(
        out.join("vsearch-shared.json"),
        json!([hit(&shared_note), hit(&note_a)]).to_string(),
    )
    .unwrap();
    std::fs::remove_file(&log).unwrap();
    let vitems = adapter.search("semantic only", 6).await.unwrap();
    let mut vlog = read_log(&log);
    vlog.sort();
    assert_eq!(
        vlog,
        vec![
            "search shared",
            "search shared",
            "search shared",
            "search tenant-a",
            "search tenant-a",
            "search tenant-a",
            "vsearch shared",
            "vsearch tenant-a",
        ]
    );
    assert_eq!(vitems.len(), 2);
}

#[tokio::test]
async fn test_isolated_read_and_open_reject_escapes_and_allow_both_roots() {
    let v = build_vaults();
    let outside = v.base.join("outside").join("private.md");
    let link = v.tenant_a.join("link-out.md");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let tmp_link_dir = tempfile::tempdir().unwrap();
    let tmp_link = tmp_link_dir.path().join("link.md");
    std::os::unix::fs::symlink(&outside, &tmp_link).unwrap();
    let adapter = isolated_adapter(&v);

    let ok_abs = adapter
        .read_note_window(&v.shared.join("shared-note.md"), None, false)
        .unwrap();
    assert_eq!(ok_abs.title, "Shared Note");
    // Relative paths resolve against every allowed root (second root here).
    let ok_rel = adapter.open("shared-note.md", None).await.unwrap();
    assert_eq!(ok_rel.metadata["vault_rel_path"], json!("shared-note.md"));
    let ok_a = adapter.open("sub/deep.md", None).await.unwrap();
    assert_eq!(ok_a.title, "Deep");

    let rejected: Vec<PathBuf> = vec![
        outside.clone(),
        v.base.join("tenant-b").join("secret-b.md"),
        v.base.join("shared-evil").join("evil.md"),
        PathBuf::from("../tenant-b/secret-b.md"),
        v.tenant_a.join("..").join("tenant-b").join("secret-b.md"),
        link.clone(),
        tmp_link.clone(),
        v.tenant_a.join("missing.md"),
    ];
    for p in &rejected {
        let err = adapter.read_note_window(p, None, false).unwrap_err().to_string();
        assert!(err.contains("isolation"), "{} not rejected: {}", p.display(), err);
        let open_err = adapter.open(&p.to_string_lossy(), None).await.unwrap_err();
        assert!(format!("{:#}", open_err).contains("isolation"), "{}", p.display());
    }

    // Registry-level `open` routes through the same confinement.
    let reg = SourceRegistry::with_custom_obsidian(
        SecretStore::from_in_memory(Default::default()),
        Default::default(),
        RemoteHubClient::disabled(SecretStore::new()),
        isolated_adapter(&v),
    )
    .with_disabled_sources(vec![]);
    assert!(reg.open_locator(&outside.to_string_lossy(), None).await.is_err());
    assert!(reg.open_locator("../shared-evil/evil.md", None).await.is_err());
    assert!(reg
        .open_locator(&v.tenant_a.join("note-a.md").to_string_lossy(), None)
        .await
        .is_ok());

    // No root exists on disk: fail closed for everything.
    let gone = ObsidianQmdAdapter::with_vault_root_and_remote(None, RemoteHubClient::disabled(SecretStore::new()))
        .with_isolated_vault_roots(vec![v.base.join("does-not-exist")]);
    assert!(gone.read_note_window(&v.tenant_a.join("note-a.md"), None, false).is_err());
    assert!(gone.search("isolation", 4).await.is_err());
}

#[tokio::test]
async fn test_disable_remote_fallback_never_contacts_remote_hub() {
    let (hub_url, hits) = spawn_counting_server().await;
    let hub = RemoteHubClient::with_urls(vec![hub_url.clone()], SecretStore::from_in_memory(Default::default()));
    let missing = tempfile::tempdir().unwrap().path().join("gone");

    let obs = ObsidianQmdAdapter::with_vault_root_and_remote(Some(missing.clone()), hub.clone())
        .with_disable_remote_fallback(true);
    let err = obs.search("anything", 4).await.unwrap_err().to_string();
    assert!(err.contains("fail-closed"), "{}", err);
    assert!(obs.open("note.md", None).await.is_err());

    let lin = LinearAdapter::with_remote_only(SecretStore::from_in_memory(Default::default()), hub.clone())
        .with_disable_remote_fallback(true);
    let lerr = format!("{:#}", lin.search("ENG-1 status", 4).await.unwrap_err());
    assert!(lerr.contains("fail-closed"), "{}", lerr);
    assert!(lin.open("ENG-1", None).await.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0, "remote hub must never be contacted");

    // Control: the same setup without the flag reaches the counting hub, so the counter is observable.
    let open_obs = ObsidianQmdAdapter::with_vault_root_and_remote(Some(missing), hub);
    let _ = open_obs.search("anything", 4).await;
    assert!(hits.load(Ordering::SeqCst) > 0);
}

#[tokio::test]
async fn test_disabled_sources_hidden_from_registry_and_default_routing() {
    let reg = SourceRegistry::with_custom_obsidian(
        SecretStore::from_in_memory(Default::default()),
        Default::default(),
        RemoteHubClient::disabled(SecretStore::new()),
        ObsidianQmdAdapter::with_vault_root_and_remote(None, RemoteHubClient::disabled(SecretStore::new())),
    )
    .with_disabled_sources(vec![" Linear ".into(), "hindsight".into(), "sag".into()]);
    for id in ["linear", "hindsight", "sag"] {
        assert!(reg.get(id).is_none());
    }
    let descs = reg.descriptors();
    assert!(descs.iter().all(|d| !["linear", "hindsight", "sag"].contains(&d.id.as_str())));
    assert!(descs.iter().any(|d| d.id == "obsidian_qmd"));
    let sel = HeuristicJudge::new()
        .select_sources("FIN-123 linear 工单进展", None, &descs)
        .await
        .unwrap();
    assert!(!sel.selected_sources.iter().any(|s| s == "linear"));
    for loc in ["FIN-123", "https://linear.app/acme/issue/FIN-123/x"] {
        let err = reg.open_locator(loc, None).await.unwrap_err().to_string();
        assert!(err.contains("disabled"), "{}: {}", loc, err);
    }
    assert!(reg.reject_disabled(&["linear".to_string()]).is_err());
    assert!(reg.reject_disabled(&["exa".to_string()]).is_ok());
}

#[test]
fn test_legacy_profile_json_deserializes_unchanged_and_strict_validation() {
    let tmp = tempfile::tempdir().unwrap();
    let legacy = json!({
        "obsidian_vault_path": "/vault",
        "obsidian_collections": ["vault-core"],
        "remote_serve_urls": ["http://hub.example:18991"],
        "hindsight_bank": "default",
        "cache_dir": "/cache"
    });
    let p = tmp.path().join("legacy.json");
    std::fs::write(&p, legacy.to_string()).unwrap();
    let cfg = load_profile_from(&p);
    let expected = ProfileConfig {
        obsidian_vault_path: Some("/vault".into()),
        obsidian_collections: vec!["vault-core".into()],
        remote_serve_urls: vec!["http://hub.example:18991".into()],
        hindsight_bank: Some("default".into()),
        cache_dir: Some("/cache".into()),
        ..Default::default()
    };
    assert_eq!(cfg, expected);
    assert!(cfg.obsidian_vault_roots.is_empty());
    assert!(!cfg.obsidian_query_all_collections);
    assert!(!cfg.disable_remote_fallback);
    assert!(cfg.disabled_sources.is_empty());
    assert!(cfg.grok_allow_opencli_fallback);
    assert_eq!(validate_profile_file(&p).unwrap(), expected);

    // A typo in an isolation field must not silently fail open.
    let typo = tmp.path().join("typo.json");
    std::fs::write(&typo, json!({ "disabled_source": ["linear"] }).to_string()).unwrap();
    assert!(validate_profile_file(&typo).unwrap_err().to_string().contains("disabled_source"));
    let bad_type = tmp.path().join("bad.json");
    std::fs::write(&bad_type, json!({ "disable_remote_fallback": "yes" }).to_string()).unwrap();
    assert!(validate_profile_file(&bad_type).is_err());
    assert!(validate_profile_file(&tmp.path().join("missing.json")).is_err());
}

// === CLI end-to-end (clean environment, fake local binaries, counting servers) ===

struct CliEnv {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    bin: PathBuf,
    cache: PathBuf,
    call_log: PathBuf,
}

/// Clean HOME/cache plus fake `linear`, `orca`, and `qmd` binaries that log every invocation and fail.
fn cli_env() -> CliEnv {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let home = root.join("home");
    let bin = root.join("bin");
    let cache = root.join("cache");
    for d in [&home, &bin, &cache] {
        std::fs::create_dir_all(d).unwrap();
    }
    let call_log = root.join("calls.log");
    for name in ["linear", "orca", "jev"] {
        write_executable(
            &bin.join(name),
            &format!("#!/bin/sh\necho \"{} $*\" >> '{}'\nexit 1\n", name, call_log.display()),
        );
    }
    write_executable(&bin.join("qmd"), "#!/bin/sh\necho '[]'\n");
    CliEnv {
        _tmp: tmp,
        home,
        bin,
        cache,
        call_log,
    }
}

async fn run_wrr(env: &CliEnv, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_wrr"));
    cmd.env_clear()
        .env("HOME", &env.home)
        .env("PATH", format!("{}:/usr/bin:/bin", env.bin.display()))
        .env("WRR_CACHE_DIR", &env.cache)
        .env("WRR_LOCAL_BASE_URL", "http://127.0.0.1:0")
        .env("ORCA_CLI_COMMAND", env.bin.join("orca"));
    // An empty value removes the variable (e.g. to exercise profile `cache_dir` resolution).
    for (k, v) in extra_env {
        if v.is_empty() {
            cmd.env_remove(k);
        } else {
            cmd.env(k, v);
        }
    }
    cmd.args(args).output().await.unwrap()
}

fn write_profile(dir: &Path, name: &str, body: Value) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, serde_json::to_string_pretty(&body).unwrap()).unwrap();
    p
}

#[tokio::test]
async fn test_cli_disabled_sources_block_default_routing_explicit_sources_open_and_doctor() {
    let env = cli_env();
    let (svc_url, hits) = spawn_counting_server().await;
    let profile = write_profile(
        &env.home,
        "tenant-a.json",
        json!({
            "disabled_sources": ["linear", "hindsight", "sag"],
            "hindsight_url": svc_url,
            "obsidian_collections": ["tenant-a"]
        }),
    );
    let pp = profile.to_str().unwrap();
    let extra = [
        ("WRR_PROFILE_PATH", pp),
        ("WRR_ENABLE_HINDSIGHT", "1"),
        ("WRR_SAG_URL", svc_url.as_str()),
        ("LINEAR_API_KEY", "test-not-a-real-key"),
    ];

    // 1. No --sources: disabled sources never routed even with Linear/Hindsight/SAG cues present.
    let q = run_wrr(
        &env,
        &extra,
        &["query", "FIN-123 linear 工单进展", "--mode", "fast", "--judge", "heuristic", "--json"],
    )
    .await;
    assert!(q.status.success(), "{}", String::from_utf8_lossy(&q.stderr));
    let resp: Value = serde_json::from_slice(&q.stdout).unwrap();
    let used: Vec<&str> = resp["sources_used"].as_array().unwrap().iter().filter_map(|s| s.as_str()).collect();
    assert!(used.iter().all(|s| !["linear", "hindsight", "sag"].contains(s)), "{:?}", used);

    // 2. Explicit --sources linear (and mixed lists) hard-fail before any call.
    for srcs in ["linear", "exa,sag", "HINDSIGHT"] {
        let out = run_wrr(&env, &extra, &["query", "status", "--sources", srcs, "--judge", "heuristic"]).await;
        assert!(!out.status.success(), "--sources {} must be refused", srcs);
        assert!(String::from_utf8_lossy(&out.stderr).contains("disabled"), "{}", srcs);
    }

    // 3. `open` identifier / URL auto-detection hard-fails.
    for loc in ["FIN-123", "https://linear.app/acme/issue/FIN-123/title"] {
        let out = run_wrr(&env, &extra, &["open", loc]).await;
        assert!(!out.status.success(), "open {} must be refused", loc);
        assert!(String::from_utf8_lossy(&out.stderr).contains("disabled"), "{}", loc);
    }

    // 4. doctor reports them as disabled.
    let doc = run_wrr(&env, &extra, &["doctor", "--json"]).await;
    assert!(doc.status.success(), "{}", String::from_utf8_lossy(&doc.stderr));
    let report: Value = serde_json::from_slice(&doc.stdout).unwrap();
    for id in ["linear", "hindsight", "sag"] {
        let ch = report["channels"].as_array().unwrap().iter().find(|c| c["id"] == json!(id)).unwrap();
        assert_eq!(ch["status"], json!("disabled"), "{}", id);
    }

    assert!(read_log(&env.call_log).is_empty(), "linear/orca invoked: {:?}", read_log(&env.call_log));
    assert_eq!(hits.load(Ordering::SeqCst), 0, "hindsight/sag endpoint contacted");
}

#[tokio::test]
async fn test_cli_disable_remote_fallback_zero_remote_hub_contact() {
    let env = cli_env();
    let (hub_url, hits) = spawn_counting_server().await;
    let missing_vault = env.home.join("no-such-vault");
    let body = |disable: bool| {
        json!({
            "obsidian_vault_path": missing_vault.to_string_lossy(),
            "obsidian_collections": ["tenant-a"],
            "remote_serve_urls": [hub_url],
            "disable_remote_fallback": disable
        })
    };
    let locked = write_profile(&env.home, "locked.json", body(true));
    let lp = locked.to_str().unwrap();
    // Environment hub overrides must not re-enable remote fallback either.
    let extra = [("WRR_PROFILE_PATH", lp), ("WRR_REMOTE_URL", hub_url.as_str())];

    let q = run_wrr(
        &env,
        &extra,
        &["query", "anything", "--sources", "obsidian_qmd,linear", "--mode", "fast", "--judge", "heuristic", "--json"],
    )
    .await;
    assert!(q.status.success(), "{}", String::from_utf8_lossy(&q.stderr));
    let o = run_wrr(&env, &extra, &["open", "note.md"]).await;
    assert!(!o.status.success());
    let lin = run_wrr(&env, &extra, &["open", "FIN-1"]).await;
    assert!(String::from_utf8_lossy(&lin.stderr).contains("fail-closed"));
    for args in [vec!["query", "x", "--remote"], vec!["open", "note.md", "--remote", hub_url.as_str()]] {
        let r = run_wrr(&env, &extra, &args).await;
        assert!(!r.status.success());
        assert!(String::from_utf8_lossy(&r.stderr).contains("disable_remote_fallback"));
    }
    let doc = run_wrr(&env, &extra, &["doctor", "--json"]).await;
    let report: Value = serde_json::from_slice(&doc.stdout).unwrap();
    let obs = report["channels"].as_array().unwrap().iter().find(|c| c["id"] == json!("obsidian_qmd")).unwrap();
    assert_ne!(obs["models"], json!(["remote_hub"]));
    assert_eq!(hits.load(Ordering::SeqCst), 0, "remote hub contacted under disable_remote_fallback");

    // Control: identical profile without the flag does reach the hub.
    let open_p = write_profile(&env.home, "open.json", body(false));
    let _ = run_wrr(&env, &[("WRR_PROFILE_PATH", open_p.to_str().unwrap())], &["open", "note.md"]).await;
    assert!(hits.load(Ordering::SeqCst) > 0);
}

#[tokio::test]
async fn test_cli_explicit_profile_never_falls_back_to_default_profile_and_locks_env_scope() {
    let env = cli_env();
    let v = build_vaults();
    let (hub_url, hits) = spawn_counting_server().await;
    let default_dir = env.home.join(".config").join("wrr");
    std::fs::create_dir_all(&default_dir).unwrap();
    let default_cache = env.home.join("default-profile-cache");
    write_profile(
        &default_dir,
        "profile.json",
        json!({
            "obsidian_vault_path": v.base.join("outside").to_string_lossy(),
            "remote_serve_urls": [hub_url],
            "hindsight_bank": "personal-bank",
            "cache_dir": default_cache.to_string_lossy()
        }),
    );
    let isolated = write_profile(
        &env.home,
        "tenant-a.json",
        json!({
            "obsidian_vault_roots": [v.tenant_a.to_string_lossy(), v.shared.to_string_lossy()],
            "obsidian_collections": ["tenant-a", "shared"],
            "obsidian_query_all_collections": true,
            "disable_remote_fallback": true,
            "remote_serve_urls": []
        }),
    );
    let ip = isolated.to_str().unwrap();
    let outside_note = v.base.join("outside").join("private.md");
    let outside_dir = v.base.join("outside");

    // `--profile` and WRR_PROFILE_PATH behave identically; the flag wins over the env var.
    let via_flag = ["--profile", ip];
    for (extra, prefix) in [
        (vec![("WRR_PROFILE_PATH", ip)], vec![]),
        (vec![("WRR_PROFILE_PATH", "/nonexistent/profile.json")], via_flag.to_vec()),
    ] {
        let mut extra = extra.clone();
        // Inherited env must not widen the locked Obsidian scope.
        extra.push(("WRR_OBSIDIAN_VAULT", outside_dir.to_str().unwrap()));
        extra.push(("WRR_OBSIDIAN_VAULT_ROOTS", outside_dir.to_str().unwrap()));
        let mut env_no_cache = extra.clone();
        env_no_cache.push(("WRR_CACHE_DIR", ""));

        let mut open_ok = prefix.clone();
        let shared_note = v.shared.join("shared-note.md");
        open_ok.extend(["open", shared_note.to_str().unwrap(), "--json"]);
        let ok = run_wrr(&env, &extra, &open_ok).await;
        assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));

        let mut open_bad = prefix.clone();
        open_bad.extend(["open", outside_note.to_str().unwrap()]);
        let bad = run_wrr(&env, &extra, &open_bad).await;
        assert!(!bad.status.success());
        assert!(String::from_utf8_lossy(&bad.stderr).contains("isolation"));

        let mut doctor = prefix.clone();
        doctor.extend(["doctor", "--json"]);
        let doc = run_wrr(&env, &env_no_cache, &doctor).await;
        let report: Value = serde_json::from_slice(&doc.stdout).unwrap();
        assert!(!report["cache_path"].as_str().unwrap().contains("default-profile-cache"));
    }
    assert!(!default_cache.exists(), "default profile cache_dir must never be used");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // A missing or malformed explicit profile is a hard error, never a silent default.
    let missing = run_wrr(&env, &[("WRR_PROFILE_PATH", "/nonexistent/profile.json")], &["doctor"]).await;
    assert!(!missing.status.success());
    let typo = write_profile(&env.home, "typo.json", json!({ "disabled_source": ["linear"] }));
    let t = run_wrr(&env, &[], &["--profile", typo.to_str().unwrap(), "doctor"]).await;
    assert!(String::from_utf8_lossy(&t.stderr).contains("unknown keys"));
}

#[tokio::test]
async fn test_cli_vault_roots_alone_never_forward_to_remote_hub() {
    let env = cli_env();
    let (hub_url, hits) = spawn_counting_server().await;
    // Roots configured (isolation) but disable_remote_fallback left false; roots do not exist.
    let profile = write_profile(
        &env.home,
        "roots-only.json",
        json!({
            "obsidian_vault_roots": [env.home.join("no-such-root").to_string_lossy()],
            "obsidian_collections": ["tenant-a"],
            "disabled_sources": ["github", "packages", "x_public", "bilibili_public", "opencli", "agent_reach", "hindsight", "sag", "academic", "model_search:*"],
            "remote_serve_urls": [hub_url]
        }),
    );
    let pp = profile.to_str().unwrap();
    // Hostile inherited hub overrides.
    let extra = [
        ("WRR_PROFILE_PATH", pp),
        ("WRR_REMOTE_URL", hub_url.as_str()),
        ("WRR_REMOTE_SERVE_URLS", hub_url.as_str()),
    ];
    let q = run_wrr(
        &env,
        &extra,
        &["query", "anything", "--sources", "obsidian_qmd", "--mode", "fast", "--judge", "heuristic", "--json"],
    )
    .await;
    assert!(q.status.success(), "{}", String::from_utf8_lossy(&q.stderr));
    let resp: Value = serde_json::from_slice(&q.stdout).unwrap();
    assert!(resp["evidence"].as_array().unwrap().is_empty());
    let o = run_wrr(&env, &extra, &["open", "notes/a.md"]).await;
    assert!(!o.status.success());
    let _ = run_wrr(&env, &extra, &["doctor", "--live", "--json"]).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0, "remote hub contacted in isolation mode");
}

#[tokio::test]
async fn test_cli_disabled_dynamic_families_make_zero_discovery_inspect_or_probe_calls() {
    let env = cli_env();
    let (composio_api, composio_hits) = spawn_counting_server().await;
    let (monid_api, monid_hits) = spawn_counting_server().await;
    // Keep the live doctor off unrelated public networks.
    let quiet = [
        "github", "packages", "x_public", "bilibili_public", "opencli", "agent_reach",
        "linear", "hindsight", "sag", "academic", "model_search:*",
    ];
    let keys = [
        ("COMPOSIO_API_KEY", "test-not-a-real-key"),
        ("MONID_API_KEY", "test-not-a-real-key"),
        ("WRR_COMPOSIO_API_BASE", composio_api.as_str()),
        ("MONID_API_BASE_URL", monid_api.as_str()),
    ];
    let run = |disabled: Vec<&'static str>, name: &'static str| {
        let mut list: Vec<&str> = quiet.to_vec();
        list.extend(disabled);
        write_profile(&env.home, name, json!({ "disabled_sources": list }))
    };

    // 1. One disabled Composio member: descriptor resolution never runs Composio discovery
    //    (explicit local source, so no enabled Composio member is legitimately executed).
    let member = run(vec!["composio:yousearch"], "composio-member.json");
    let mut extra = keys.to_vec();
    extra.push(("WRR_PROFILE_PATH", member.to_str().unwrap()));
    let q = run_wrr(&env, &extra, &["query", "reddit 讨论 最新", "--sources", "obsidian_qmd", "--mode", "fast", "--judge", "heuristic", "--json"]).await;
    assert!(q.status.success(), "{}", String::from_utf8_lossy(&q.stderr));
    assert_eq!(composio_hits.load(Ordering::SeqCst), 0, "composio discovery called");

    // 2. Provider prefix: `monid:x` blocks `monid:x:/endpoint` before `inspect`
    //    (counter reset: step 1 may legitimately call the still-enabled Monid family).
    monid_hits.store(0, Ordering::SeqCst);
    let provider = run(vec!["monid:x"], "monid-provider.json");
    let mut extra = keys.to_vec();
    extra.push(("WRR_PROFILE_PATH", provider.to_str().unwrap()));
    let r = run_wrr(&env, &extra, &["query", "x", "--sources", "MONID:X:/free/x/search", "--judge", "heuristic"]).await;
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("disabled"));
    assert_eq!(monid_hits.load(Ordering::SeqCst), 0, "monid inspect called");

    // 3. Whole families: doctor --live makes zero Composio/Monid calls and reports them disabled.
    let fams = run(vec!["composio:*", "monid:*"], "families.json");
    let mut extra = keys.to_vec();
    extra.push(("WRR_PROFILE_PATH", fams.to_str().unwrap()));
    let doc = run_wrr(&env, &extra, &["doctor", "--live", "--json"]).await;
    assert!(doc.status.success(), "{}", String::from_utf8_lossy(&doc.stderr));
    let report: Value = serde_json::from_slice(&doc.stdout).unwrap();
    let chans = report["channels"].as_array().unwrap();
    let dynamic: Vec<&Value> = chans
        .iter()
        .filter(|c| {
            let id = c["id"].as_str().unwrap();
            id.starts_with("composio:") || id.starts_with("monid:")
        })
        .collect();
    assert!(!dynamic.is_empty());
    assert!(dynamic.iter().all(|c| c["status"] == json!("disabled")), "{:?}", dynamic);
    assert_eq!(composio_hits.load(Ordering::SeqCst), 0, "composio contacted by doctor --live");
    assert_eq!(monid_hits.load(Ordering::SeqCst), 0, "monid contacted by doctor --live");
}

#[tokio::test]
async fn test_cli_blank_profile_and_malformed_disabled_sources_are_hard_errors() {
    let env = cli_env();
    // A valid default profile exists: blank explicit values must not silently select it.
    let default_dir = env.home.join(".config").join("wrr");
    std::fs::create_dir_all(&default_dir).unwrap();
    write_profile(&default_dir, "profile.json", json!({ "hindsight_bank": "personal-bank" }));

    // clap itself rejects an empty `--profile ""`; whitespace reaches our check.
    let empty = run_wrr(&env, &[], &["--profile", "", "doctor", "--json"]).await;
    assert!(!empty.status.success());
    let flag = run_wrr(&env, &[], &["--profile", "   ", "doctor", "--json"]).await;
    assert!(!flag.status.success());
    assert!(String::from_utf8_lossy(&flag.stderr).contains("empty or whitespace"));
    // `run_wrr` treats "" as "unset", so only the whitespace form is exercised for the env var.
    let env_blank = run_wrr(&env, &[("WRR_PROFILE_PATH", "  \t")], &["doctor", "--json"]).await;
    assert!(!env_blank.status.success());
    assert!(String::from_utf8_lossy(&env_blank.stderr).contains("empty or whitespace"));

    for bad in ["composio:", "monid :*", "composio*", "*", "monid:x:*:*"] {
        let p = write_profile(&env.home, "bad.json", json!({ "disabled_sources": [bad] }));
        let out = run_wrr(&env, &[], &["--profile", p.to_str().unwrap(), "doctor", "--json"]).await;
        assert!(!out.status.success(), "disabled_sources {:?} must be refused", bad);
        assert!(String::from_utf8_lossy(&out.stderr).contains("invalid disabled_sources entry"), "{}", bad);
    }
    let ok = write_profile(
        &env.home,
        "ok.json",
        json!({ "disabled_sources": [" Linear ", "composio:*", "monid:x", "monid:x:/free/x/search"] }),
    );
    let out = run_wrr(&env, &[], &["--profile", ok.to_str().unwrap(), "doctor", "--json"]).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[tokio::test]
async fn test_cli_roots_only_isolation_refuses_explicit_remote() {
    let env = cli_env();
    let (hub_url, hits) = spawn_counting_server().await;
    let v = build_vaults();
    let profile = write_profile(
        &env.home,
        "roots-only.json",
        json!({
            "obsidian_vault_roots": [v.tenant_a.to_string_lossy()],
            "obsidian_collections": ["tenant-a"],
            "remote_serve_urls": [hub_url]
        }),
    );
    let pp = profile.to_str().unwrap();
    for args in [
        vec!["--profile", pp, "query", "x", "--remote", hub_url.as_str()],
        vec!["--profile", pp, "query", "x", "--remote"],
        vec!["--profile", pp, "open", "note.md", "--remote", hub_url.as_str()],
    ] {
        let r = run_wrr(&env, &[], &args).await;
        assert!(!r.status.success(), "{:?}", args);
        assert!(String::from_utf8_lossy(&r.stderr).contains("isolation mode"), "{:?}", args);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "explicit --remote contacted hub in isolation mode");
}
