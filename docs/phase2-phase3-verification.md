# WRR Historical Phase 2 + Phase 3 Verification Report

> **Historical Archive Notice (`WRR v0.4.0`)**: This document records the original Phase 2 + Phase 3 milestone checks prior to the v0.4.0 gateway refactor. For the current **`WRR v0.4.0` Pure Information & Permission Gateway** architecture, 7 core CLI commands, `channels.json`, `webxtract@0.0.7`, `caller-keys.json`, and `wrr.status.v1` contract, see [`../README.md`](../README.md) and [`channel-matrix.md`](channel-matrix.md).

- **Date**: 2026-12-08
- **Repository**: `https://github.com/Loveacup/wrr`
- **Historical milestone**: Initial M2/M3/M4 verification snapshot (superseded by `WRR v0.4.0`)

---

## 1. Build & Contract Test Results

- **Command**: `cargo test`
- **Result**: All unit & contract tests pass with **`0` compiler/test warnings**.
- **Release Build**: `cargo build --release` -> **`0` warnings**.
- **Direct Binary Execution**: `~/.local/bin/wrr --version` -> `wrr 0.2.0` (exit 0, no `DYLD_*` needed; links only system frameworks & libraries).

### Contract Coverage Matrix (`tests/core_contracts.rs`)
1. Phase 1 invariants preserved (11 tests): URL business param preservation vs tracking strip, 3-state timestamp separation, `google-decision-1` `true_description`/`false_description` schema & HTTP mock, `local` OpenAI JSON judge & decoupled `QueryPlanner`, `jev` rerank/search + echo-chamber guard, 0ms exact identifier routing, `ScoutLead` 0-vote echo-chamber defense, marginal-gain circuit breaker, 3 `HostCheckpoint` gates, Obsidian YAML frontmatter / v3 zones / wikilinks / backlinks.
2. Phase 2 (`M2`) contracts (6 tests):
   - `test_linear_key_url_recognition_dedup_and_routing`: Linear issue key (`ENG-123`) & `linear.app` URL parsing, `linear:ENG-123` `source_family` deduplication, equal-footing `linear` + `obsidian_qmd` routing.
   - `test_academic_bidirectional_citations_and_retraction_penalty`: OpenAlex `W\d{6,}` / DOI / arXiv detection, backward `referenced_works` + forward `cites:` citation edges, `[RETRACTED]` flag & citation down-weighting.
   - `test_academic_retracted_downweighting_in_heuristic_rerank`: verified retracted works are cleanly penalized in rerank scoring.
   - `test_sag_and_obsidian_qmd_share_identical_canonical_source_family`: dual hits on the same Obsidian note from `obsidian_qmd` and `sag` map to identical `obsidian:<relative_path>` and collapse to `1` independent primary family.
   - `test_optional_unconfigured_sources_skipped_by_default_routing`: `OptionalUnconfigured` channels (`sag`, `hindsight`) are never auto-selected.
   - `test_packages_locator_source_family_and_github_trending_detector` & `test_opencli_json_parsing_and_expired_session_classification`: package registry locators (`crate:`/`pypi:`/`npm:`), `pkg:<eco>:<name>`, GitHub trending query cues, noisy CLI JSON extraction, HTTP 429 (`UpstreamDegraded`) & bridge/session (`ExpiredAuthOrSession`) classification.
3. Phase 3 (`M3` + `M4`) contracts (7 tests):
   - `test_staged_ndjson_event_sequence_and_delivery_modes`: `plan_ready` -> `scout_leads` (`preliminary_unverified: true`) -> `hop_complete` -> `final_report` (`preliminary_unverified: false`).
   - `test_fast_mode_caps_single_hop_and_records_delivery_mode`: `--mode fast` short-circuits to 1 hop and skips scouts.
   - `test_concurrent_session_read_modify_write_8_parallel_tasks_zero_corruption`: 8 parallel `SessionLedger::update_locked_at` tasks with cross-platform exclusive file locking + atomic temp-file `sync_all` + `rename` complete with 0 corruption and 8/8 preserved queries/evidence items.
   - `test_serve_fail_closed_non_loopback_and_loopback_http_roundtrip`: non-loopback `0.0.0.0` bind refused without `WRR_SERVE_TOKEN`, loopback server enforces Bearer `401 Unauthorized` vs `200 OK` on `GET /v1/health` (`0.2.0`) and `POST /v1/open`.
   - `test_constant_time_bearer_auth_checks`: constant-time Bearer token validation.
   - `test_feedback_desensitization_scrubber_and_dedup_aggregation`: verifies planted API keys, Bearer headers, 1Password secret references, Unix/Windows home paths, mount volume paths, private LAN IPs, and `.md` vault filenames are completely scrubbed from both `operations.jsonl` and local feedback Markdown drafts.
4. Cross-platform & profile externalization contracts (2 tests):
   - `test_profile_config_loading_and_op_secret_ref_parsing`: validates `~/.config/wrr/profile.json` deserialization and 1Password secret reference parsing.
   - `test_cross_platform_binary_resolution_and_windows_obsidian_path_canonicalization`: validates `resolve_binary_in_dirs` and Windows/Unix Obsidian path canonicalization.

---

## 2. Secret-Leak Security Gate (`gitleaks --redact`)

All repository directories and Git history scanned with `gitleaks` -> **`0` leaks across all targets**:
- `gitleaks dir <WORKSPACE> --redact`: **0 leaks**
- `gitleaks git <WORKSPACE> --redact`: **0 leaks**

---

## 3. Real Live Network E2E Verifications (`wrr`)

### Live Check 1: `wrr doctor --live --json` & `wrr setup --json`
- **Channels Probed**: **26** total (`21 ok`, `2 optional_unconfigured`, `2 degraded/upstream_error`, `1 missing_config`):
  - **Decision Backends**: `judge:local` (`58ms`, ok), `judge:jev` (`935ms`, ok), `judge:google-decision-1` (`1245ms`, ok), `judge:heuristic` (`0ms`, ok); `gateway:magpie_nas` (`44ms`, `upstream_error` HTTP 502 when configured, bypassed).
  - **Model Scouts**: `model_search:gemini` (`2454ms`, ok), `model_search:gpt` (`2950ms`, ok); `model_search:deepseek` (`771ms`, `degraded` — lacks native web citations); `model_search:grok` (`missing_config` — no `XAI_API_KEY`).
  - **Primary & Vertical Sources**: `obsidian_qmd` (`420ms`, ok), `linear` (`557ms`, GraphQL live auth ok), `github` (`668ms`, ok), `academic` (`1194ms`, OpenAlex + arXiv ok), `packages` (`888ms`, crates.io + PyPI + npm ok), `opencli` (`3390ms`, public-first HN ok), `agent_reach` (`393ms`, `--backend public-web` ok), plus `exa`, `context7`, and all 6 `tikhub-*` channels (`ok`).
  - **Optional Pluggable Slots**: `sag` (`optional_unconfigured`), `hindsight` (`optional_unconfigured`).

### Live E2E 2: Internal + Live Work Cross-Check (`linear` + `obsidian_qmd`)
- `wrr open <ISSUE_KEY> --json`: resolved via `linear_graphql` returning live workflow state, priority, project, description, and comments.
- `wrr query '<ISSUE_KEY> WRR Next ADR-R08 架构重构进展' --json`: Hop 1 routed `['linear', 'obsidian_qmd']` on equal footing, delivering cross-verified citations across internal Obsidian notes and live Linear state (`13` independent primary families across 3 hops, judge=`jev`).

### Live E2E 3: 4D Academic Bidirectional Citation Trail & Official Packages
- `wrr open https://arxiv.org/abs/1706.03762 --json`: resolved *"Attention Is All You Need"* (`2017-06-12`, venue `neural information processing systems`, `cited_by_count=130611`, `is_retracted=false`), populated **8 backward references (`referenced_works`)** AND **5 forward citing works (`cites:` -> BERT / AlphaFold / Swin Transformer, etc.)**, exporting **13 bidirectional citation leads**.
- `wrr open crate:tokio --json`: resolved `crate tokio v1.54.1` (`license=MIT`) and extracted upstream repo lead `https://github.com/tokio-rs/tokio`.

### Live E2E 4: Progressive `staged` NDJSON Stream & Desensitized `wrr feedback`
- `wrr query 'Tokio work stealing scheduler Rust async runtime' --mode staged --max-hops 1`: streamed 4 flushed NDJSON events in causal order:
  1. `plan_ready` (`sources=['github', 'academic', 'exa', 'model_search:gemini']`)
  2. `scout_leads` (`preliminary_unverified: true`, `scouts=1`, `leads=6`, warning present)
  3. `hop_complete`
  4. `final_report` (`preliminary_unverified: false`, `7` independent primary families, `7` verified citations)
- `wrr feedback --json`: aggregated fault fingerprints into deduplicated local Markdown drafts under `<CACHE_DIR>/feedback/` with `auto_submitted: false` and all private LAN IPs scrubbed (`<LAN_IP>`).

---

## 4. Honest Reporting of Remaining Environment / Optional Degradations

1. **`model_search:deepseek` (`degraded`)**: Direct API is reachable (`771ms`), but lacks native live web search citation chunks; kept strictly as a non-citation `ScoutLead` (`0` evidence votes).
2. **`model_search:grok` (`missing_config`)**: No direct `XAI_API_KEY` configured in local env/SOPS; third-party relay timed out >25s.
3. **`gateway:magpie_nas` (`optional_unconfigured` / `upstream_error`)**: Optional fallback gateway configured only via `magpie_url` in `~/.config/wrr/profile.json`; automatically bypassed via direct LAN/API channels when unreachable.
4. **`sag` & `hindsight` (`optional_unconfigured`)**: Intentionally non-blocking optional slots until `WRR_SAG_URL` / `WRR_ENABLE_HINDSIGHT=1` are configured.
