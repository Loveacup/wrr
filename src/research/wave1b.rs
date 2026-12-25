use super::*;

#[tokio::test]
async fn w1b_02_narrow_fence() -> Result<()> {
    let bare = json!({"findings":[finding()],"gaps":[]});
    for text in [bare.to_string(), format!("  ```json\n{bare}\n``` ")] {
        assert_eq!(Box::pin(closing(&text)).await?["outcome"], "delivered");
    }
    let mut bad = bare.clone();
    bad["extra"] = json!(true);
    let mut forged = bare.clone();
    forged["findings"][0]["support"][0]["quote"] = json!("invented");
    for text in [
        bad.to_string(),
        forged.to_string(),
        format!("answer {bare}"),
    ] {
        assert_eq!(
            Box::pin(closing(&text)).await?["delivery"]["findings"],
            json!([])
        );
    }
    Ok(())
}

#[tokio::test]
async fn w1b_03_salvage_and_delivery_limit() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, grant) = fixture_with_policy(&dir, None, 6, Some("required"))?;
    grant.read(&mut run, "doc".into(), 1, 1)?;
    let judge = json!({"action":"judge","claim":"。Line  one.","question":"supported?","cite":finding()["support"][0],"context_refs":null});
    let mut bad = finding();
    bad["claim"] = json!("unreviewed-marker");
    let mut wrong = finding();
    wrong["support"][0]["quote"] = json!("public");
    let reply = json!({"findings":[finding(),bad,wrong,{"claim":"invalid-marker"}]});
    let (mut drive, _) = scripted(vec![
        planner_body(&judge.to_string()),
        planner_body(&reply.to_string()),
    ])
    .await?;
    for phase in ["plan", "judge"] {
        Box::pin(run.step(&dir, phase, &mut drive)).await?;
    }
    run.spent = 6;
    Box::pin(run.step(&dir, "plan", &mut drive)).await?;
    let status = run.status(&grant)?;
    assert_eq!(status["judgments"][0]["adopted_findings"], json!([0]));
    assert_eq!(status["delivery"]["findings"].as_array().unwrap().len(), 1);
    assert_eq!(status["outcome"], "partial");
    assert!(!status.to_string().contains("-marker"));
    let mut large = finding();
    large["claim"] = json!("x".repeat(12500));
    let status = Box::pin(closing(&json!({"findings":[finding(),large]}).to_string())).await?;
    assert_eq!(status["delivery"]["omitted"], true);
    assert_eq!(status["delivery"]["findings"][0]["claim"], "Line one");
    assert!(
        status["delivery"].to_string().len() <= 12288
            && status["delivery"]["gaps"][0]
                .as_str()
                .unwrap()
                .contains("12288")
    );
    Ok(())
}

#[tokio::test]
async fn w1b_04_clean_gaps_and_repair() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, grant) = fixture(&dir, None, 3)?;
    grant.read(&mut run, "doc".into(), 1, 1)?;
    let reply = json!({"action":"finish","findings":[finding()],"gaps":["scope unresolved","v1.23","doc@1-1","doc said","“claim”","public line one"]});
    let (mut drive, log) = scripted(vec![
        planner_body(r#"{"findings":[],"gaps":[]}"#),
        planner_body(&reply.to_string()),
    ])
    .await?;
    for phase in ["plan", "finish"] {
        Box::pin(run.step(&dir, phase, &mut drive)).await?;
    }
    let log = log.lock().unwrap();
    let context: Value =
        serde_json::from_str(log[1].body["messages"][1]["content"].as_str().unwrap())?;
    assert!(context["history"][0]["gap"]
        .as_str()
        .unwrap()
        .contains(r#""action":"finish""#));
    assert!(context["budget_rule"]
        .as_str()
        .unwrap()
        .contains("free finish-only"));
    let status = run.status(&grant)?;
    let gaps = status["delivery"]["gaps"].as_array().unwrap();
    assert_eq!(gaps[0], "scope unresolved");
    assert_eq!(gaps.len(), 6);
    assert!(gaps[1..].iter().all(|g| g == GAP_ATTRIBUTION_OMITTED));
    Ok(())
}

#[tokio::test]
async fn w1b_05_three_malformed() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    grant.read(&mut run, "doc".into(), 1, 1)?;
    let mut replies = vec![planner_body("invalid"); 3];
    replies.push(planner_body(&json!({"findings":[finding()]}).to_string()));
    let (mut drive, log) = scripted(replies).await?;
    Box::pin(run.step(&dir, "plan", &mut drive)).await?;
    run.save(&dir)?;
    let mut run: Run = serde_json::from_slice(&fs::read(dir.join("state.json"))?)?;
    Box::pin(run.step(&dir, "plan", &mut drive)).await?;
    let status = run.status(&grant)?;
    assert_eq!(status["spent"], 3);
    assert_eq!(status["stop_reason"], "no_progress_malformed_plan");
    assert_eq!(status["delivery"]["findings"][0]["claim"], "Line one");
    assert_eq!(log.lock().unwrap().len(), 4);
    Ok(())
}

#[tokio::test]
async fn w1b_06_progress_guards() -> Result<()> {
    let search = |q: &str| json!({"action":"search","source":"doc","query":q});
    let read = json!({"action":"read","source":"doc","start":1,"end":1});
    let reject = json!({"action":"finish","findings":[],"gaps":[]});
    for (plans, reason, spent) in [
        (vec![read.clone(); 3], "no_progress_duplicate_action", 4),
        (
            vec![search("One"), search(" one "), search("ONE")],
            "no_progress_duplicate_action",
            4,
        ),
        (
            vec![search("absent"), search("nothing"), search("missing")],
            "no_progress_zero_evidence_gain",
            6,
        ),
        (vec![reject; 3], "no_progress_repeated_rejection", 3),
    ] {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let (_, mut run, grant) = fixture(&dir, None, 12)?;
        grant.read(&mut run, "doc".into(), 2, 2)?;
        let mut replies: Vec<_> = plans.iter().map(|v| planner_body(&v.to_string())).collect();
        replies.push(planner_body("invalid"));
        let (mut drive, log) = scripted(replies).await?;
        for _ in 0..3 {
            let event = Box::pin(run.step(&dir, "plan", &mut drive)).await?;
            if run.pending.is_some() {
                Box::pin(run.step(&dir, event["action"].as_str().unwrap(), &mut drive)).await?;
            }
            run = serde_json::from_value(serde_json::to_value(run)?)?;
        }
        let status = run.status(&grant)?;
        assert_eq!(status["stop_reason"], reason);
        assert_eq!(run.spent, spent);
        assert_eq!(status["outcome"], "partial");
        assert!(status["partial"]["evidence"].is_array());
        assert_eq!(log.lock().unwrap().len(), 4);
    }
    Ok(())
}

#[tokio::test]
async fn w1b_07_wall_and_history() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (path, _, _) = fixture(&dir, None, 12)?;
    let mut policy: Value = serde_json::from_slice(&fs::read(&path)?)?;
    policy["max_wall_secs"] = json!(5);
    fs::write(&path, policy.to_string())?;
    let mut run = Run::new(uuid(), "scope".into(), path)?;
    let grant = run.authorize(&dir)?;
    grant.read(&mut run, "doc".into(), 1, 1)?;
    for i in 0..8 {
        run.reject_proposal("plan", &format!("{i}{}", "z".repeat(20000)));
    }
    let (drive, log) = scripted(vec![planner_body(
        &json!({"findings":[finding()]}).to_string(),
    )])
    .await?;
    let limit = progress::wall_limit(&grant);
    assert_eq!(limit.as_secs(), 5);
    let mut manual = Run::new(uuid(), "manual".into(), run.grant.clone())?;
    let (mut local, local_log) = scripted(vec![]).await?;
    local.local = true;
    Box::pin(wall_timeout(&dir, &mut manual, &local)).await?;
    assert_eq!(manual.status(&grant)?["stop_reason"], "wall_timeout");
    assert!(local_log.lock().unwrap().is_empty());
    let elapsed = tokio::time::timeout(limit, std::future::pending::<Result<()>>()).await;
    Box::pin(settle_drive(&dir, &mut run, &drive, elapsed)).await?;
    assert_eq!(run.status(&grant)?["stop_reason"], "wall_timeout");
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 1);
    assert!(log[0].body.to_string().len() <= 131072);
    let ctx: Value = serde_json::from_str(log[0].body["messages"][1]["content"].as_str().unwrap())?;
    assert_eq!(ctx["evidence"]["doc@1-1"], "public line one");
    assert!(ctx["history"].as_array().unwrap().last().unwrap()["gap"]
        .as_str()
        .unwrap()
        .starts_with('7'));
    Ok(())
}

fn settings(url: String) -> notify::Settings {
    notify::Settings {
        url: Some(url),
        token: Some("fixture-signing-key".into()),
        events: None,
        profile: ProfileConfig::default(),
    }
}

#[tokio::test]
async fn w1b_08_signed_handoff_and_finish() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?.join("run");
    fs::create_dir(&dir)?;
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    let (url, log) = spawn(|_| (200, vec![], String::new())).await;
    let mut config = settings(url);
    let events = temp.path().join("events.ndjson");
    config.events = Some(events.clone());
    run.handoff = Some(Handoff {
        ticket: uuid(),
        role: Role::Planner,
        accepted: false,
    });
    for (i, status) in ["waiting_for_host", "completed"].into_iter().enumerate() {
        if i == 1 {
            run.handoff = None;
            grant.read(&mut run, "doc".into(), 1, 1)?;
            run.finish(&grant, vec![serde_json::from_value(finding())?], vec![])?;
        }
        run.save(&dir)?;
        for _ in 0..2 {
            Box::pin(notify::emit(&dir, &mut run, 12, &config)).await;
            run = serde_json::from_slice(&fs::read(dir.join("state.json"))?)?;
            run.status(&grant)?;
        }
        let log = log.lock().unwrap();
        assert_eq!(log.len(), i + 1);
        let req = &log[i];
        let body = &req.body;
        assert_eq!(body.as_object().unwrap().len(), 13);
        let outcome = if i == 0 {
            "waiting_for_host"
        } else {
            "delivered"
        };
        assert_eq!(body["outcome"], outcome);
        assert_eq!(body["stop_reason"], outcome);
        assert_eq!(body["budget_spent"], 0);
        assert_eq!(body["open_gaps_count"], 0);
        assert_eq!(body["judgments_count"], 0);
        assert_eq!(
            body["artifact_ref"],
            format!("research/{}/state.json", run.id)
        );
        DateTime::parse_from_rfc3339(body["finished_at"].as_str().unwrap())?;
        assert_eq!(body["status"], status);
        assert_eq!(body["schema_version"], 1);
        assert_eq!(body["run_id"], run.id);
        assert_eq!(body["budget_limit"], 12);
        assert_eq!(body["findings_count"], i);
        assert_eq!(
            body["event"],
            if i == 0 {
                "research.handoff"
            } else {
                "research.finished"
            }
        );
        assert!(req.headers.contains(&format!(
            "idempotency-key: wrr-research-{}-{status}",
            run.id
        )));
        assert!(req
            .headers
            .contains("authorization: bearer fixture-signing-key"));
        let bytes = fs::read(dir.join("terminal.json"))?;
        let tag = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"fixture-signing-key"),
            &bytes,
        );
        let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert!(req
            .headers
            .contains(&format!("x-wrr-signature-256: sha256={hex}")));
        assert_eq!(serde_json::from_slice::<Value>(&bytes)?, *body);
        for needle in [
            &run.goal[..],
            "public line one",
            "fixture-signing-key",
            dir.to_str().unwrap(),
        ] {
            assert!(!body.to_string().contains(needle));
        }
    }
    assert_eq!(fs::read_to_string(events)?.lines().count(), 2);
    Ok(())
}

async fn failed_event(config: notify::Settings, attempts: u8, class: &str) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    run.finish(&grant, vec![], vec!["unresolved".into()])?;
    run.save(&dir)?;
    Box::pin(notify::emit(&dir, &mut run, 12, &config)).await;
    let saved: Run = serde_json::from_slice(&fs::read(dir.join("state.json"))?)?;
    assert_eq!(saved.delivery, run.delivery);
    assert_eq!(saved.status(&grant)?["outcome"], "unresolved");
    let receipt = saved.receipts.last().unwrap();
    assert_eq!(receipt["attempts"], attempts);
    assert_eq!(receipt["error_class"], class);
    for marker in [
        "127.0.0.1",
        "http:",
        "fixture-signing-key",
        "response-marker",
    ] {
        assert!(!receipt.to_string().contains(marker));
    }
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(dir.join("terminal.json"))?)?["status"],
        "unresolved"
    );
    Ok(())
}

#[tokio::test]
async fn w1b_09_fail_open_and_ssrf() -> Result<()> {
    for raw in [
        "http://example.invalid",
        "https://169.254.169.254",
        "http://user@localhost",
        "https://198.18.0.1",
    ] {
        Box::pin(failed_event(settings(raw.into()), 0, "blocked")).await?;
    }
    let (sink, requests) = spawn(|_| (200, vec![], String::new())).await;
    for (code, count, class) in [
        (500, 2, "http_5xx"),
        (403, 1, "http_4xx"),
        (302, 1, "redirect"),
    ] {
        let target = sink.clone();
        let (url, log) = spawn(move |_| {
            (
                code,
                vec![("Location".into(), target.clone())],
                "response-marker".into(),
            )
        })
        .await;
        Box::pin(failed_event(settings(url), count, class)).await?;
        assert_eq!(log.lock().unwrap().len(), count as usize);
    }
    assert!(requests.lock().unwrap().is_empty());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    Box::pin(failed_event(settings(url.clone()), 2, "timeout")).await?;
    drop(listener);
    Box::pin(failed_event(settings(url), 2, "network")).await?;
    Ok(())
}

#[tokio::test]
async fn w1b_10_local_only() -> Result<()> {
    let mut config = settings("https://example.invalid".into());
    config.profile.disable_remote_fallback = true;
    Box::pin(failed_event(config, 0, "blocked")).await
}

#[test]
fn w1b_11_readonly_health() -> Result<()> {
    use wrr::provider::{BreakerState, ProviderRuntime};
    use wrr::sources::build_dynamic_channel_catalog as catalog;
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let path = dir.join("provider_runtime.json");
    let mut r = ProviderRuntime::default();
    r.state = BreakerState::Open;
    r.opened_at_ms = Some(10);
    r.accounting.last_fault = "quota_exhausted".into();
    let mut slow = ProviderRuntime::default();
    slow.accounting.attempts = 3;
    slow.accounting.recent_latencies_ms = vec![9000, 9100];
    slow.accounting.last_attempted_ms = Some(100);
    let bytes =
        serde_json::to_vec(&json!({"tavily":r,"brave":slow,"exa":ProviderRuntime::default()}))?;
    fs::write(&path, &bytes)?;
    let mtime = path.metadata()?.modified()?;
    fs::write(dir.join("health.json"),json!({"generated_at":"now","live_probed":false,"cache_path":"hidden","channels":[{"id":"exa","category":"web","status":"ok","models":[],"detail":"hidden"}]}).to_string())?;
    let profile = ProfileConfig::default();
    let entries = catalog(&profile, dir, None, false, 40000);
    assert_eq!(entries.len(), 2);
    assert!(entries[0].slow_demoted);
    assert_eq!(entries[0].p90_latency_ms, 9100);
    assert!(entries[1].exploration_candidate);
    assert!(catalog(&profile, dir, None, false, 21_600_010)[2].half_open_probe_due);
    assert_eq!(path.metadata()?.modified()?, mtime);
    assert_eq!(fs::read(&path)?, bytes);
    assert_eq!(fs::read_dir(dir)?.count(), 2);
    assert_eq!(entries[1].health, Some(wrr::types::HealthStatus::Ok));
    assert!(!serde_json::to_string(&entries)?.contains("hidden"));
    fs::remove_file(dir.join("health.json"))?;
    fs::write(path, "invalid")?;
    assert!(catalog(&profile, dir, None, false, 1).is_empty());
    Ok(())
}

#[test]
fn w1b_12_catalog_permissions() -> Result<()> {
    use wrr::sources::build_dynamic_channel_catalog as catalog;
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let r = wrr::provider::ProviderRuntime::default();
    fs::write(
        dir.join("provider_runtime.json"),
        json!({"obsidian_qmd":r,"monid:paid":r,"composio:search":r,"exa":r}).to_string(),
    )?;
    let mut p = ProfileConfig {
        disabled_sources: vec!["composio:*".into()],
        ..Default::default()
    };
    let entries = catalog(&p, dir, None, false, 0);
    assert_eq!(
        entries.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
        ["exa", "obsidian_qmd"]
    );
    let ids = ["monid:paid".into()];
    assert!(catalog(&p, dir, Some(&ids), false, 0).is_empty());
    assert_eq!(catalog(&p, dir, Some(&ids), true, 0).len(), 1);
    p.disable_remote_fallback = true;
    let entries = catalog(&p, dir, None, true, 0);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, "obsidian_qmd");
    Ok(())
}

#[tokio::test]
async fn w1b_13_denials_and_tombstones() -> Result<()> {
    for code in [401, 403, 200] {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let (_, mut run, _) = fixture(&dir, None, 12)?;
        let (url, log) = spawn(move |_| {
            (
                code,
                vec![],
                json!({"choices":[{"message":{"refusal":"denied"}}]}).to_string(),
            )
        })
        .await;
        let config = profile(&format!("{url}/v1"))?;
        let mut drive = gateway_drive(&config, &secrets(config.clone()));
        for _ in 0..2 {
            assert!(Box::pin(run.step(&dir, "plan", &mut drive)).await.is_err());
            run = serde_json::from_value(serde_json::to_value(run)?)?;
        }
        assert!(!run.closing_attempted);
        assert_eq!(log.lock().unwrap().len(), 1);
    }
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (path, mut run, grant) = fixture(&dir, None, 12)?;
    let bytes = fs::read(&path)?;
    let (drive, log) = scripted(vec![]).await?;
    fs::write(&path, "{}")?;
    assert!(Box::pin(run.converge(&dir, &grant, &drive)).await.is_err());
    fs::write(&path, &bytes)?;
    assert!(run.authorize(&dir).is_err());
    assert!(log.lock().unwrap().is_empty());
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (path, mut run, grant) = fixture(&dir, None, 12)?;
    fs::write(dir.join("cancelled"), "cancelled")?;
    assert!(Box::pin(run.converge(&dir, &grant, &drive)).await.is_err());
    assert!(log.lock().unwrap().is_empty());
    let mut policy: Value = serde_json::from_slice(&bytes)?;
    policy["as_of"] = json!("2010-01-01T00:00:00Z");
    fs::write(&path, policy.to_string())?;
    let run = Run::new(uuid(), "scope".into(), path.clone())?;
    assert!(Grant::load(&path, &run)
        .err()
        .unwrap()
        .to_string()
        .contains("outside time window"));
    fs::write(
        &path,
        r#"{"research_events_path":"events","research_webhook_url":null}"#,
    )?;
    wrr::profile::validate_profile_file(&path)?;
    fs::write(&path, r#"{"research_webhook_token":"invalid"}"#)?;
    assert!(wrr::profile::validate_profile_file(&path).is_err());
    Ok(())
}

#[tokio::test]
async fn w1b_14_relative_ref_and_gaps() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, grant) = fixture(&dir, None, 12)?;
    for v in [
        json!({"action":"finish","findings":[]}),
        json!({"action":"finish","findings":[],"gaps":null}),
    ] {
        assert!(matches!(
            roles::decode_planner(&planner_body(&v.to_string()), &grant, false, true)?,
            roles::PlanOutcome::Rejected(_)
        ));
    }
    let result = Box::pin(closing(
        &json!({"findings":[finding()],"gaps":null}).to_string(),
    ))
    .await?;
    assert_eq!(result["delivery"]["gaps"], json!([]));
    run.stopped = Some("sensitive-marker".into());
    let mut config = settings(String::new());
    config.url = None;
    Box::pin(notify::emit(&dir, &mut run, 12, &config)).await;
    let payload: Value = serde_json::from_slice(&fs::read(dir.join("terminal.json"))?)?;
    assert_eq!(
        payload["artifact_ref"],
        format!("research/{}/state.json", run.id)
    );
    assert!(!payload.to_string().contains("sensitive-marker"));
    Ok(())
}

fn finding() -> Value {
    json!({"claim":"Line one","conditions":"manual","support":[{"reference":"doc@1-1","quote":"public line one"}]})
}

async fn scripted(replies: Vec<Value>) -> Result<(Drive, Arc<Mutex<Vec<Captured>>>)> {
    let (url, log) = scripted_gateway(replies).await;
    let config = profile(&format!("{url}/v1"))?;
    Ok((gateway_drive(&config, &secrets(config.clone())), log))
}

async fn closing(content: &str) -> Result<Value> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let (_, mut run, grant) = fixture(&dir, None, 2)?;
    grant.read(&mut run, "doc".into(), 1, 1)?;
    run.spent = 2;
    let (mut drive, log) = scripted(vec![planner_body(content)]).await?;
    Box::pin(run.step(&dir, "plan", &mut drive)).await?;
    assert_eq!(log.lock().unwrap().len(), 1);
    assert_eq!(run.spent, 2);
    run.status(&grant)
}

#[tokio::test]
async fn w1b_01_optional_citations() -> Result<()> {
    for nullable in [false, true] {
        let mut item = finding();
        if nullable {
            item["counterexamples"] = Value::Null;
        }
        let content = json!({"action":"finish","findings":[item],"gaps":[]}).to_string();
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let (_, mut run, grant) = fixture(&dir, None, 6)?;
        grant.read(&mut run, "doc".into(), 1, 1)?;
        let (mut drive, log) = scripted(vec![planner_body(&content)]).await?;
        Box::pin(run.step(&dir, "plan", &mut drive)).await?;
        Box::pin(run.step(&dir, "finish", &mut drive)).await?;
        assert_eq!(run.spent, 1);
        assert_eq!(log.lock().unwrap().len(), 1);
        for status in [run.status(&grant)?, Box::pin(closing(&content)).await?] {
            assert_eq!(
                status["delivery"]["findings"][0]["counterexamples"],
                json!([])
            );
        }
    }
    Ok(())
}
