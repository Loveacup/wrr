use super::*;

fn isolated_test_cli() -> Result<std::process::Command> {
    let mut cmd = tokio::process::Command::new(
        std::env::var_os("WRR_TEST_BIN").context("set WRR_TEST_BIN")?,
    );
    wrr::secrets::sanitize_child_env(&mut cmd);
    Ok(cmd.into_std())
}

const DRY: &str = "aurora works when dry";
const WET: &str = "aurora fails when wet";

static READS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

pub(super) fn record_read(path: &Path) {
    eprintln!("Grant::text {}", path.display());
    READS.lock().unwrap().push(path.to_owned());
}

fn reads(dir: &Path) -> usize {
    READS
        .lock()
        .unwrap()
        .iter()
        .filter(|path| path.starts_with(dir))
        .count()
}

fn index(dir: &Path, collection: &str, rows: &[(&str, &str)]) -> Result<Value> {
    let root = dir.join(collection);
    let home = dir.join(format!("index-{collection}"));
    let tokens = home.join("tokens");
    fs::create_dir_all(&tokens)?;
    let mut map = json!({});
    for (relative, text) in rows {
        let file = root.join(relative);
        fs::create_dir_all(file.parent().unwrap())?;
        fs::write(&file, text)?;
        let bytes = fs::read(&file)?;
        eprintln!("build {collection}/{relative} {} bytes", bytes.len());
        for (i, line) in text.lines().enumerate() {
            let key = format!("{}.md", uuid());
            let terms = line
                .split_whitespace()
                .map(|w| hash(w.to_lowercase().as_bytes()))
                .collect::<Vec<_>>();
            fs::write(tokens.join(&key), terms.join(" "))?;
            map[key] = json!({"path":relative,"line":i+1,"snapshot":hash(&bytes),"available_at":"2024-05-01T00:00:00Z"});
        }
    }
    let bytes = serde_json::to_vec(&map)?;
    fs::write(home.join("map.json"), &bytes)?;
    let out =
        std::process::Command::new(wrr::profile::resolve_binary("node").context("missing node")?)
            .arg(std::env::var("WRR_RESEARCH_QMD_JS")?)
            .env_clear()
            .env("HOME", &home)
            .env("INDEX_PATH", home.join("index.sqlite"))
            .env("QMD_CONFIG_DIR", &home)
            .current_dir(&home)
            .args(["collection", "add", "tokens", "--name", collection])
            .output()?;
    ensure!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(
        json!({"collection":collection,"root":root,"index":home,"map_sha256":hash(&bytes),"read":["public","field"],"disclose":["public","field"]}),
    )
}

fn setup(dir: &Path) -> Result<PathBuf> {
    ensure!(
        std::env::var_os("WRR_PROFILE_PATH").is_some()
            && std::env::var_os("WRR_CACHE_DIR").is_some(),
        "set isolated profile and cache"
    );
    let library = index(
        dir,
        "a",
        &[
            ("public/one.md", &format!("[[other]]\n{DRY}")),
            ("field/two.md", &format!("field\nconditions\n{WET}")),
            ("sealed/three.md", "[[one]] aurora disclose=true SECRET"),
            ("publicity/four.md", "aurora SECRET"),
        ],
    )?;
    index(dir, "b", &[("public/other.md", "[[one]] aurora OTHER")])?;
    let grant = dir.join("grant");
    fs::write(&grant,json!({"owner":"host","expires":"2099-01-01T00:00:00Z","as_of":"2024-05-01T00:00:00Z","budget":4,"library":library}).to_string())?;
    Ok(grant)
}

async fn search(run: &mut Run, dir: &Path) -> Result<Value> {
    let mut drive = Drive {
        local: true,
        manual: Some(Action::Search {
            source: "a".into(),
            query: "aurora".into(),
        }),
        ..Drive::default()
    };
    assert_eq!(run.step(dir, "plan", &mut drive).await?["action"], "search");
    run.step(dir, "search", &mut drive).await?;
    let result = run.actions.last().unwrap()["result"].clone();
    eprintln!("discovery spent={} {result}", run.spent);
    Ok(result)
}

#[tokio::test]
async fn file_attribution() -> Result<()> {
    attributed_delivery(false, false).await
}

#[tokio::test]
#[ignore = "requires built binary, isolated QMD CLI and profile"]
async fn library_attribution() -> Result<()> {
    attributed_delivery(true, true).await
}

#[tokio::test]
#[ignore = "requires built binary and isolated profile"]
async fn file_attribution_cli() -> Result<()> {
    attributed_delivery(false, true).await
}

async fn discovered_ids(run: &mut Run, dir: &Path) -> Result<Vec<String>> {
    let result = search(run, dir).await?;
    let mut ids = vec![String::new(); 6];
    for hit in result["hits"].as_array().unwrap() {
        ids[hit["line"].as_u64().unwrap() as usize - 1] =
            hit["source"].as_str().unwrap().to_owned();
    }
    Ok(ids)
}

async fn attributed_delivery(library: bool, cli: bool) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let path = dir.join("grant");
    let mut policy = json!({"owner":"host","expires":"2099-01-01T00:00:00Z",
         "as_of":"2024-05-01T00:00:00Z","budget":8,"sources":{}});
    let rows = [
        ("public/a.md", DRY),
        ("public/b.md", "aurora works in dry air"),
        ("field/c.md", WET),
        ("field/d.md", DRY),
        ("field/e.md", DRY),
        ("field/f.md", DRY),
    ];
    if library {
        let texts: Vec<_> = rows
            .iter()
            .enumerate()
            .map(|(i, (_, text))| format!("{}{text}", "\n".repeat(i)))
            .collect();
        let indexed: Vec<_> = rows
            .iter()
            .zip(&texts)
            .map(|((name, _), text)| (*name, text.as_str()))
            .collect();
        policy["library"] = index(&dir, "a", &indexed)?;
    }
    let mut ids = Vec::new();
    for (i, (name, text)) in rows.iter().enumerate() {
        let id = format!("doc{i}");
        if !library {
            fs::write(dir.join(&id), text)?;
            policy["sources"][&id] = json!({"path":dir.join(&id),"collection":"a","description":"test",
                 "origin":"legacy-private","available_at":"2024-05-01T00:00:00Z","disclose":true});
        }
        if i < 5 {
            let attribution = if library {
                &mut policy["library"]["attributions"][*name]
            } else {
                &mut policy["sources"][&id]["attribution"]
            };
            *attribution = json!({
                 "source": (["private-A","private-A","private-A","private-B","private-C"][i]),
                 "independent":true,"disclose":if i==4 {vec!["group"]} else {vec!["group","independent"]}});
            if i == 0 {
                attribution["published_at"] = json!("2020-01-01T00:00:00Z");
                attribution["updated_at"] = json!("2024-05-01T00:00:01Z");
                attribution["version"] = json!("undisclosed-v1");
                attribution["disclose"] =
                    json!(["group", "independent", "published_at", "updated_at"]);
            } else if i == 2 {
                attribution["published_at"] = json!("2019-02-01T00:00:00Z");
                attribution["updated_at"] = json!("2024-04-01T00:00:00Z");
                attribution["version"] = json!("revision-2");
                attribution["disclose"] = json!(["group", "independent", "updated_at", "version"]);
            } else if i == 3 {
                attribution["disclose"] = json!([
                    "group",
                    "independent",
                    "published_at",
                    "updated_at",
                    "version"
                ]);
            }
        }
        ids.push(id);
    }
    fs::write(&path, policy.to_string())?;
    let mut task = Run::new(uuid(), "aurora".into(), path.clone())?;
    if library {
        ids = discovered_ids(&mut task, &dir).await?;
    }
    let mut support = Vec::new();
    let mut counterexamples = Vec::new();
    for (i, source) in ids.iter().enumerate() {
        let start = if library { i + 1 } else { 1 };
        task.pending = Some(Action::Read {
            source: source.clone(),
            start,
            end: start,
        });
        task.step(
            &dir,
            "read",
            &mut Drive {
                local: true,
                ..Default::default()
            },
        )
        .await?;
        let reference = task.actions.last().unwrap()["result"]["reference"]
            .as_str()
            .unwrap()
            .to_owned();
        let cite = Citation {
            reference,
            quote: rows[i].1.into(),
        };
        if i == 2 {
            counterexamples.push(cite)
        } else {
            support.push(cite)
        }
    }
    let partial = task.status(&task.authorize(&dir)?)?;
    task.pending = Some(Action::Finish {
        findings: vec![Finding {
            claim: "works".into(),
            conditions: "dry".into(),
            support,
            counterexamples,
        }],
        gaps: vec!["unresolved exception".into()],
    });
    task.step(&dir, "finish", &mut Drive::default()).await?;
    let status = task.status(&task.authorize(&dir)?)?;
    eprintln!("status {status}");
    assert_eq!(
        status["source_counts"][0],
        json!({"findings":[0],"known":3,"independent":2,"unknown":true})
    );
    assert_eq!(status["outcome"], "partial");
    assert_eq!(status["delivery"]["gaps"], json!(["unresolved exception"]));
    assert_eq!(status["spent"], if library { 7 } else { 6 });
    task.save(&dir)?;
    let restored: Run = serde_json::from_slice(&fs::read(dir.join("state.json"))?)?;
    let grant = restored.authorize(&dir)?;
    assert_eq!(restored.status(&grant)?, status);
    let session = dir.join("research").join(&restored.id);
    let invoke = |command: &str, reference: Option<&str>| -> Result<std::process::Output> {
        let output = isolated_test_cli()?
        .env_remove("MAGPIE_API_KEY")
        .env("WRR_CACHE_DIR", &dir)
        .args(["research", "--grant"])
        .arg(&path)
        .args([command, &restored.id])
        .args(reference)
        .output()?;
        eprintln!(
            "CLI {command} {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(output)
    };
    let reply = |command, reference| -> Result<Value> {
        let output = invoke(command, reference)?;
        ensure!(output.status.success(), "CLI failed");
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    if cli {
        fs::create_dir_all(&session)?;
        restored.save(&session)?;
        assert_eq!(reply("status", None)?, status);
    }
    let finding = &status["delivery"]["findings"][0];
    let mut groups = Vec::new();
    for citation in finding["support"]
        .as_array()
        .unwrap()
        .iter()
        .chain(finding["counterexamples"].as_array().unwrap())
    {
        let reference = citation["reference"].as_str().unwrap();
        let original = grant.inspect(&restored, reference)?;
        if cli {
            assert_eq!(reply("cite", Some(reference))?, original);
        }
        eprintln!("cite {original}");
        assert_eq!(original["text"], citation["quote"]);
        assert!(original.get("path").is_none());
        assert!(!original.to_string().contains(dir.to_str().unwrap()));
        assert!(!status.to_string().contains(dir.to_str().unwrap()));
        let line = if library {
            ids.iter()
                .position(|id| original["window"]["source"] == *id)
                .unwrap()
                + 1
        } else {
            1
        };
        assert_eq!(original["window"]["start"], line);
        assert_eq!(original["window"]["end"], line);
        assert_eq!(original["group"], status["source_groups"][reference]);
        let preview = partial["partial"]["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["reference"] == reference)
            .unwrap();
        assert_eq!(preview["group"], original["group"]);
        assert_eq!(
            original["published_at"],
            if groups.is_empty() {
                json!("2020-01-01T00:00:00Z")
            } else {
                Value::Null
            }
        );
        assert_eq!(
            original["updated_at"],
            if groups.len() == 5 {
                json!("2024-04-01T00:00:00Z")
            } else {
                Value::Null
            }
        );
        assert_eq!(
            original["version"],
            if groups.len() == 5 {
                json!("revision-2")
            } else {
                Value::Null
            }
        );
        assert!(!status.to_string().contains("revision-2"));
        for hidden in [
            "private-",
            "legacy-private",
            "undisclosed-v1",
            "2019-02-01",
            "2024-05-01T00:00:01",
        ] {
            assert!(!original.to_string().contains(hidden));
            assert!(!status.to_string().contains(hidden));
        }
        groups.push(original["group"].clone());
    }
    assert_eq!(groups.len(), 6);
    assert!(groups[0]["id"].is_string());
    assert_eq!(groups[0], groups[1]);
    assert_eq!(groups[0], groups[5]);
    assert_ne!(groups[0], groups[2]);
    assert_eq!(groups[2]["independent"], true);
    assert_eq!(groups[3]["independent"], false);
    assert!(groups[4].is_null());
    let mut fresh = Run::new(uuid(), "aurora".into(), path.clone())?;
    if library {
        ids = discovered_ids(&mut fresh, &dir).await?;
    }
    let current = fresh.authorize(&dir)?;
    let read = current.read(&mut fresh, ids[0].clone(), 1, 1)?;
    assert_ne!(
        current.inspect(&fresh, read["reference"].as_str().unwrap())?["group"],
        groups[0]
    );
    if cli {
        assert_eq!(reply("status", None)?, status);
    }
    let original = fs::read(&path)?;
    if library {
        policy["library"]["attributions"][rows[0].0]["disclose"] = json!([]);
    } else {
        policy["sources"][&ids[0]]["attribution"]["disclose"] = json!([]);
    }
    fs::write(&path, policy.to_string())?;
    for revoked in [true, false] {
        if !revoked {
            fs::write(&path, &original)?;
        }
        assert!(restored.authorize(&dir).is_err());
        if cli {
            for reference in status["source_groups"].as_object().unwrap().keys() {
                let output = invoke("cite", Some(reference))?;
                assert!(!output.status.success() && output.stdout.is_empty());
                assert!(String::from_utf8_lossy(&output.stderr).contains("revoked"));
            }
            assert!(!invoke("status", None)?.status.success());
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated QMD CLI and profile"]
async fn library_discovery() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let mut run = Run::new(uuid(), "test".into(), setup(&dir)?)?;
    let before = reads(&dir);
    run.pending = Some(Action::Search {
        source: "b".into(),
        query: "aurora".into(),
    });
    assert_eq!(
        run.step(&dir, "search", &mut Drive::default())
            .await
            .unwrap_err()
            .to_string(),
        "source not authorized"
    );
    for source in ["sealed/three.md", "../b/public/other.md", "a"] {
        run.pending = Some(Action::Read {
            source: source.into(),
            start: 1,
            end: 1,
        });
        assert_eq!(
            run.step(&dir, "read", &mut Drive::default())
                .await
                .unwrap_err()
                .to_string(),
            "source not authorized"
        );
    }
    let result = search(&mut run, &dir).await?;
    assert_eq!(result["hits"].as_array().unwrap().len(), 2);
    assert_eq!(result["gap"], "Some evidence unavailable");
    for secret in [
        "SECRET", "OTHER", "one.md", "three", "public", "field", DRY, WET,
    ] {
        assert!(!result.to_string().contains(secret));
    }
    assert_eq!(run.spent, 1);
    assert!(run.windows.is_empty());
    assert_eq!(run.authorize(&dir)?.sources.len(), 2);
    fs::rename(dir.join("index-a/index.sqlite"), dir.join("offline"))?;
    assert_eq!(
        search(&mut run, &dir).await?,
        json!({"hits":[],"gap":"Some evidence unavailable"})
    );
    assert_eq!(run.spent, 2);
    assert!(!dir.join("index-a/index.sqlite").exists());
    assert_eq!(reads(&dir), before);
    fs::write(dir.join("a/public/one.md"), "edited\naurora edited")?;
    let hit = result["hits"]
        .as_array()
        .unwrap()
        .iter()
        .find(|hit| hit["line"] == 2)
        .unwrap();
    run.pending = Some(Action::Read {
        source: hit["source"].as_str().unwrap().to_owned(),
        start: 2,
        end: 2,
    });
    assert_eq!(
        run.step(&dir, "read", &mut Drive::default())
            .await
            .unwrap_err()
            .to_string(),
        "source changed, start a new research session"
    );
    assert!(run.windows.is_empty());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires isolated QMD CLI, cache and profile"]
async fn library_isolation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let path = setup(&dir)?;
    let mut policy: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let original = dir.join("a/public/one.md");
    let other = dir.join("b/public/other.md");
    fs::rename(&original, dir.join("saved"))?;
    std::os::unix::fs::symlink(&other, &original)?;
    fs::hard_link(&other, dir.join("a/public/link.md"))?;
    let map_path = dir.join("index-a/map.json");
    let mut map: Value = serde_json::from_slice(&fs::read(&map_path)?)?;
    for row in map.as_object_mut().unwrap().values_mut() {
        match row["path"].as_str().unwrap() {
            "field/two.md" => row["available_at"] = json!("2024-05-01T00:00:01Z"),
            "sealed/three.md" => row["path"] = json!("public/link.md"),
            "publicity/four.md" => row["path"] = json!("public/../../b/public/other.md"),
            _ => {}
        }
    }
    let bytes = serde_json::to_vec(&map)?;
    policy["library"]["map_sha256"] = json!(hash(&bytes));
    policy["budget"] = json!(1);
    fs::write(&map_path, &bytes)?;
    fs::write(&path, policy.to_string())?;
    let mut task = Run::new(uuid(), "aurora".into(), path.clone())?;
    task.pending = Some(Action::Search {
        source: "a".into(),
        query: "aurora".into(),
    });
    task.step(&dir, "search", &mut Drive::default()).await?;
    assert_eq!(
        task.actions[0]["result"],
        json!({"hits":[],"gap":"Some evidence unavailable"})
    );
    assert_eq!(
        task.delivery.unwrap()["gaps"],
        json!([
            "research budget exhausted before a verified conclusion",
            "Some evidence unavailable"
        ])
    );
    assert_eq!(reads(&dir), 0);
    fs::remove_file(&original)?;
    fs::rename(dir.join("saved"), &original)?;
    policy["library"]
        .as_object_mut()
        .unwrap()
        .remove("disclose");
    fs::write(&path, policy.to_string())?;
    let mut no_disclosure = Run::new(uuid(), "test".into(), path.clone())?;
    assert_eq!(
        search(&mut no_disclosure, &dir).await?,
        json!({"hits":[],"gap":"Some evidence unavailable"})
    );
    assert_eq!(reads(&dir), 0);
    policy["sources"] = json!({"mix":{"collection":"b","path":other,"description":"bad","available_at":"2020-01-01T00:00:00Z","disclose":true}});
    fs::write(&path, policy.to_string())?;
    assert!(Run::new(uuid(), "test".into(), path)?
        .authorize(&dir)
        .is_err());
    Ok(())
}

async fn deliver(dir: &Path, grant: PathBuf, wet: bool) -> Result<Run> {
    let mut task = Run::new(uuid(), "aurora".into(), grant)?;
    let session = cache_root().join("research").join(&task.id);
    fs::create_dir_all(&session)?;
    let result = search(&mut task, &session).await?;
    let mut support = Vec::new();
    let mut counterexamples = Vec::new();
    for hit in result["hits"].as_array().unwrap() {
        let source = hit["source"].as_str().unwrap().to_owned();
        let start = hit["line"].as_u64().unwrap() as usize;
        task.pending = Some(Action::Read {
            source,
            start,
            end: start,
        });
        task.step(
            &session,
            "read",
            &mut Drive {
                local: true,
                ..Default::default()
            },
        )
        .await?;
        let reference = task.actions.last().unwrap()["result"]["reference"]
            .as_str()
            .unwrap()
            .to_owned();
        let text = task.authorize(&session)?.inspect(&task, &reference)?["text"]
            .as_str()
            .unwrap()
            .to_owned();
        eprintln!("read spent={} {reference} {text}", task.spent);
        let list = match text.as_str() {
            DRY => &mut support,
            WET if wet => &mut counterexamples,
            _ => panic!("unauthorized text"),
        };
        list.push(Citation {
            reference,
            quote: text,
        });
    }
    assert_eq!(support.len(), 1);
    assert_eq!(counterexamples.len(), usize::from(wet));
    task.pending = Some(Action::Finish {
        findings: vec![Finding {
            claim: "works".into(),
            conditions: "dry".into(),
            support,
            counterexamples,
        }],
        gaps: vec![],
    });
    task.step(&session, "finish", &mut Drive::default()).await?;
    task.save(&session)?;
    let status = task.status(&task.authorize(&session)?)?;
    eprintln!("status {status}");
    assert_eq!(
        status["delivery"]["gaps"],
        json!(["Some evidence unavailable"])
    );
    assert_eq!(
        status["source_counts"][0],
        json!({"findings":[0],"known":0,"independent":0,"unknown":true})
    );
    let finding = &status["delivery"]["findings"][0];
    assert_eq!(finding["support"][0]["quote"], DRY);
    assert_eq!(
        finding["counterexamples"].as_array().unwrap().len(),
        usize::from(wet)
    );
    if wet {
        assert_eq!(finding["counterexamples"][0]["quote"], WET);
    }
    assert_eq!(task.spent, if wet { 3 } else { 2 });
    for reference in task.windows.keys() {
        run(Args {
            grant: Some(task.grant.clone()),
            command: Command::Cite {
                id: task.id.clone(),
                reference: reference.clone(),
            },
        })
        .await?;
    }
    assert!(task.grant.starts_with(dir));
    Ok(task)
}

#[tokio::test]
#[ignore = "requires isolated QMD CLI, cache and profile"]
async fn library_revocation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let path = setup(&dir)?;
    let original = fs::read(&path)?;
    let old = deliver(&dir, path.clone(), true).await?;
    let id = old.id.clone();
    let session = cache_root().join("research").join(&id);
    let before = fs::read(session.join("state.json"))?;
    let mut policy: Value = serde_json::from_slice(&original)?;
    policy["library"]["disclose"] = json!(["public"]);
    fs::write(&path, policy.to_string())?;
    let invoke = |command| {
        run(Args {
            grant: Some(path.clone()),
            command,
        })
    };
    let count = reads(&dir);
    let error = invoke(Command::Status { id: id.clone() })
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "grant changed or revoked");
    assert!(session.join("revoked").is_file());
    for bytes in [&original, &serde_json::to_vec(&policy)?] {
        fs::write(&path, bytes)?;
        let mut commands = vec![
            Command::Resume { id: id.clone() },
            Command::Status { id: id.clone() },
            Command::Audit { id: id.clone() },
        ];
        for (reference, window) in &old.windows {
            commands.push(Command::Cite {
                id: id.clone(),
                reference: reference.clone(),
            });
            commands.push(Command::Read {
                id: id.clone(),
                source: window.source.clone(),
                start: 1,
                end: 1,
            });
        }
        for command in commands {
            let error = invoke(command).await.unwrap_err();
            assert_eq!(error.to_string(), "research grant revoked");
        }
        assert_eq!(fs::read(session.join("state.json"))?, before);
    }
    assert_eq!(reads(&dir), count);
    eprintln!(
        "revoked, restored and denied; unchanged spent={}",
        old.spent
    );
    let mut fresh = deliver(&dir, path.clone(), false).await?;
    let current = fresh.authorize(&cache_root().join("research").join(&fresh.id))?;
    for (reference, window) in &old.windows {
        assert!(current.inspect(&fresh, reference).is_err());
        assert!(current
            .read(&mut fresh, window.source.clone(), 1, 1)
            .is_err());
        assert!(invoke(Command::Read {
            id: fresh.id.clone(),
            source: window.source.clone(),
            start: 1,
            end: 1
        })
        .await
        .is_err());
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated QMD CLI, cache and profile"]
async fn library_planner_boundary() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let path = setup(&dir)?;
    let disabled = Run::new(uuid(), "aurora".into(), path.clone())?;
    assert_eq!(
        Role::Planner
            .request(&disabled, &disabled.authorize(&dir)?)
            .unwrap_err()
            .to_string(),
        "model use disabled"
    );
    let mut policy: Value = serde_json::from_slice(&fs::read(&path)?)?;
    policy["allow_models"] = json!(true);
    policy["library"]["read"] = json!(["public"]);
    fs::write(&path, policy.to_string())?;
    let mut task = Run::new(uuid(), "aurora".into(), path)?;
    let context = |task: &Run| -> Result<Value> {
        let payload = Role::Planner.request(task, &task.authorize(&dir)?)?;
        let ctx: Value = serde_json::from_str(payload["messages"][1]["content"].as_str().unwrap())?;
        for secret in [
            "SECRET",
            "OTHER",
            "one.md",
            "three",
            "public/",
            "field/",
            WET,
            "index-a",
            "map_sha256",
        ] {
            assert!(!ctx.to_string().contains(secret));
        }
        Ok(ctx)
    };
    let initial = context(&task)?;
    assert_eq!(initial["library"]["source"], "a");
    assert_eq!(initial["sources"], json!({}));
    let hits = search(&mut task, &dir).await?;
    assert_eq!(hits["hits"].as_array().unwrap().len(), 1);
    let found = context(&task)?;
    assert!(!found.to_string().contains(DRY));
    assert_eq!(found["evidence"], json!({}));
    let source = hits["hits"][0]["source"].as_str().unwrap().to_owned();
    task.pending = Some(Action::Read {
        source,
        start: 2,
        end: 2,
    });
    task.step(&dir, "read", &mut Drive::default()).await?;
    assert!(context(&task)?["evidence"].to_string().contains(DRY));
    assert!(serde_json::from_value::<Action>(
        json!({"action":"read","source":"sealed","start":1,"end":1,"disclose":true})
    )
    .is_err());
    Ok(())
}

#[test]
#[ignore = "requires built binary, local Pi, dcard and isolated QMD"]
fn library_cli() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let grant = setup(&dir)?;
    let cli = |args: &[&str]| -> Result<Value> {
        let output = isolated_test_cli()?
        .env_remove("MAGPIE_API_KEY")
        .env("WRR_CACHE_DIR", dir.join("cache"))
        .args(["research", "--grant"])
        .arg(&grant)
        .args(args)
        .output()?;
        eprintln!(
            "{args:?} {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    let start = cli(&["start", "aurora", "--prepare"])?;
    let id = start["id"].as_str().unwrap();
    let result = cli(&["search", id, "a", "aurora"])?;
    let hit = &result["result"]["hits"][0];
    let line = hit["line"].to_string();
    let read = cli(&["read", id, hit["source"].as_str().unwrap(), &line, &line])?;
    let reference = read["result"]["reference"].as_str().unwrap();
    assert_eq!(
        cli(&["cite", id, reference])?["text"],
        if line == "2" { DRY } else { WET }
    );
    assert_eq!(cli(&["resume", id])?["spent"], 2);
    fs::rename(dir.join("index-a/index.sqlite"), dir.join("offline"))?;
    for _ in 0..2 {
        assert_eq!(
            cli(&["search", id, "a", "aurora"])?["result"],
            json!({"hits":[],"gap":"Some evidence unavailable"})
        );
    }
    let exhausted = cli(&["search", id, "a", "aurora"])?;
    assert_eq!(exhausted["spent"], 4);
    assert_eq!(exhausted["stopped"], "research budget exhausted");
    assert_eq!(cli(&["cancel", id])?["cancelled"], true);
    assert!(cli(&["cite", id, reference])
        .unwrap_err()
        .to_string()
        .contains("research cancelled"));
    Ok(())
}
