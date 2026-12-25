# WRR Historical Phase 0 + Phase 1 Verification Report

> **Historical Archive Notice (`WRR v0.4.0`)**: This document records the original Phase 0 + Phase 1 milestone checks. For the current **`WRR v0.4.0` Pure Information & Permission Gateway** architecture, 7 core CLI commands, `channels.json`, `webxtract@0.0.7`, `caller-keys.json`, and `wrr.status.v1` contract, see [`../README.md`](../README.md) and [`channel-matrix.md`](channel-matrix.md).

> **Date**: 2026-12-08  
> **Repository**: `https://github.com/Loveacup/wrr`（实施目录 `<WORKSPACE>`）  
> **Security check**: 0 plaintext secrets or private topology entries found in `src/`, `tests/`, or `docs/`.

---

## 1. 交付产物与源码结构

- **Step 0 通道实测矩阵**：`docs/channel-matrix.md`
- **Rust 微内核 Crate (`wrr`)**：
  - `Cargo.toml` / `Cargo.lock`
  - `src/lib.rs`、`src/main.rs`（`wrr query` / `wrr open` / `wrr doctor`）
  - `src/profile.rs`（跨平台 `~/.config/wrr/profile.json` 配置加载与 `$PATH` 可执行文件解析）
  - `src/types.rs`（`EvidenceItem`、URL 业务参数保真 `canonicalize_locator`、三态时间分离 `normalize_partial_timestamp`、`EvidenceTier`、`ReadDepth`、`VaultZone`、`VaultStatus`、`HostCheckpoint`、`QueryResponse`、`OpenResponse`、`DoctorReport`）
  - `src/secrets.rs`（进程环境 → 可选 `.env` → SOPS+age 内存缓存 → 免交互 1Password SA `OP_BIOMETRIC_UNLOCK_ENABLED=false`；子进程剥离 `OP_*`/`SOPS_AGE_*` + 兜底红黑脱敏）
  - `src/decision/`: `mod.rs`（`DecisionJudge` / `QueryPlanner` / `DecisionRouter`）、`local_judge.rs`（OpenAI 兼容本地/LAN 判别器 + 可热切独立 `WRR_PLANNER_*` 小模型槽位）、`jev_judge.rs`（`jev rerank/search/ask`）、`google_decision.rs`（`gemini-decision-1` `type: "noul"` + `true_description`/`false_description`）、`heuristic_judge.rs`（`0ms` 精确标识符与离线兜底）
  - `src/sources/`: `mod.rs`（`SourceAdapter` / `SourceRegistry` / HTTP+Exa 一手回读）、`obsidian_qmd.rs`（只读 `qmd search`/`vsearch` + 直接只读打开 `.md` 行窗、YAML `status`、v3 九区、双链/反链）、`github.rs`（`gh` 仓库/Issue/Commit SHA 原文定位）、`academic.rs`（OpenAlex + arXiv REST）、`mcporter.rs`（`exa`、`context7`、`tikhub-xiaohongshu/bilibili/zhihu/reddit/twitter/youtube`）、`model_search.rs`（`Gemini Grounding` / `GPT Responses web_search` / `DeepSeek` 降级 / `Grok`，强制 `ScoutLead` `0` 证据票防线）
  - `src/session.rs`（有状态研究账本 `<CACHE_DIR>/sessions/<session_id>.json`）
  - `src/verify.rs`（四重验真、自主多跳升降档、边际增益早停熔断器、三类 `HostCheckpoint`、`[1..N]` 一手逐字出处账本）
  - `src/doctor.rs`（三分类故障归因 + `<CACHE_DIR>/health.json` 热路径 `0ms` 缓存）
  - `tests/core_contracts.rs`（11 项核心契约测试，Phase 2/3 进一步扩充）

---

## 2. `cargo test` 验收结果（11/11 全绿，0 警告）

执行命令：
```bash
cargo test
```
结果：`11 passed; 0 failed; 0 ignored`（0.02s），覆盖：
- `test_google_decision_1_request_schema_uses_true_false_description` & `test_google_decision_1_http_mock_verify_claim`
- `test_local_openai_json_mock_judge_and_planner`
- `test_jev_rerank_and_search_parsing_with_echo_chamber_guard`
- `test_heuristic_exact_identifier_zero_ms_routing`
- `test_url_business_params_preserved_and_tracking_stripped`
- `test_three_state_timestamp_separation_never_fabricates_month_or_day`
- `test_echo_chamber_defense_scout_leads_get_zero_evidence_votes`
- `test_marginal_gain_early_stop_circuit_breaker`
- `test_three_host_checkpoints_trigger_correctly`
- `test_obsidian_frontmatter_zones_wikilinks_and_backlinks`

---

## 3. `wrr doctor --live --json` 实测摘要

执行命令：`wrr doctor --live --json`（输出并写入 `<CACHE_DIR>/health.json`，零密钥）：
- **决策后端**：`judge:jev` `ok` (1031ms)、`judge:google-decision-1` `ok` (760ms)、`judge:local` `ok` (59ms, `<LAN_JUDGE_ENDPOINT>` `Qwen3.5-27B` 等 6 模型)、`judge:heuristic` `ok` (0ms)、`gateway:magpie_nas` `upstream_error` (222ms, HTTP 502，已自动旁路直连)。
- **模型搜索探路层**：`model_search:gemini` `ok` (2031ms, `gemini-3.5-flash-lite`, `groundingChunks=1`)、`model_search:gpt` `ok` (5215ms, `oaipro gpt-5.4-mini`, `url_citations=1`)、`model_search:deepseek` `degraded` (831ms, 无原生联网引用)、`model_search:grok` `missing_config` (无 `XAI_API_KEY`，中继代理 25s 超时)。
- **内外垂直一手源**：`obsidian_qmd` `ok` (432ms)、`github` `ok` (745ms)、`academic` `ok` (1467ms, OpenAlex+arXiv)、`exa` `ok` (2362ms)、`context7` `ok` (4150ms)、`tikhub-{xiaohongshu,bilibili,zhihu,reddit,twitter,youtube}` 全部 `ok` (2429~2911ms)。

---

## 4. 两道真实端到端实测与三后端切换实测

### 实测 A：内外跨源单跳快查（不传 `--sources`）
命令：
```bash
wrr query \
  "Obsidian 笔记中 WRR 项目总览的核心定位是什么，以及 Rust tokio 官方 GitHub 仓库主页地址是什么？" \
  --judge auto --max-hops 3 --json
```
真实 JSON 摘录：
```json
{
  "session_id": "wrr_7e862137",
  "hops_executed": 1,
  "max_hops": 3,
  "judgment": {
    "backend_used": "jev",
    "planner_used": "local-planner",
    "screening": "jev+local",
    "answerable": 0.98,
    "sufficient": true,
    "sufficiency": 0.53,
    "dropped_injection_ids": [],
    "independent_primary_families": 5,
    "scout_lead_count": 0
  },
  "hop_trace": [
    {
      "hop": 1,
      "selected_sources": ["obsidian_qmd", "github"],
      "dialect_queries": {
        "github": ["tokio-rs/tokio"],
        "obsidian_qmd": ["WRR 项目总览 核心定位"]
      },
      "raw_candidates": 8,
      "primary_fetches": 4,
      "new_primary_families": 5,
      "decision": "stop_sufficient",
      "latency_ms": 10987
    }
  ]
}
```
- 同时实测 `wrr open "<HOME>/Documents/Obsidian/<VAULT_NAME>/20-Areas/20_技术项目/web-research-router（WRR）/00_总览与导航.md" --lines 1:30 --json`：直接只读返回 `vault_zone="areas"`, `vault_status="evergreen"`, `line_range=[1,30]/87`, `published_at="2026-06-17 00:00"`, `updated_at="2026-12-08 01:31"`, 88 个 `wikilinks` 与 12 条 `backlinks`。

### 实测 B：复杂技术题自主多跳深研与验真（不传 `--sources` 且不人工指定深研）
命令：
```bash
wrr query \
  "Compare Rust Tokio vs monoio io_uring async runtime architecture tradeoffs, benchmarks, and production limitations in 2026" \
  --judge auto --max-hops 3 --json
```
真实 JSON 摘录：
```json
{
  "session_id": "wrr_fa925449",
  "hops_executed": 3,
  "max_hops": 3,
  "counter_evidence_checked": true,
  "judgment": {
    "backend_used": "jev",
    "planner_used": "local-planner",
    "screening": "jev+local",
    "answerable": 0.91,
    "sufficient": true,
    "independent_primary_families": 12,
    "scout_lead_count": 2
  },
  "hop_trace": [
    {
      "hop": 1,
      "selected_sources": ["github", "academic", "exa", "model_search:gemini", "model_search:gpt"],
      "raw_candidates": 10,
      "scout_leads_extracted": 14,
      "primary_fetches": 3,
      "new_primary_families": 8,
      "decision": "escalate_next_hop",
      "latency_ms": 24859
    },
    {
      "hop": 2,
      "selected_sources": ["exa", "github", "academic"],
      "dialect_queries": {
        "academic": ["monoio vs tokio io_uring latency tail benchmarks 2025 2026"],
        "exa": ["monoio vs tokio io_uring latency tail benchmarks 2025 2026"],
        "github": ["monoio vs tokio io_uring latency tail benchmarks 2025 2026"]
      },
      "new_primary_families": 2,
      "total_primary_families": 10,
      "decision": "escalate_next_hop",
      "latency_ms": 10316
    },
    {
      "hop": 3,
      "selected_sources": ["exa", "github", "academic"],
      "dialect_queries": {
        "academic": ["monoio vs tokio io_uring production readiness issues 2025 2026"],
        "exa": ["monoio vs tokio io_uring production readiness issues 2025 2026"],
        "github": ["monoio vs tokio io_uring production readiness issues 2025 2026"]
      },
      "new_primary_families": 2,
      "total_primary_families": 12,
      "decision": "stop_sufficient",
      "latency_ms": 10674
    }
  ]
}
```
- **回音室防线实证**：`model_search:gemini`（抽取 10 条真实重定向落地 URL）与 `model_search:gpt`（抽取 4 条 `url_citation`）均被严格锁定为 `tier="scout_lead"`、`citation_index=null`（`0` 证据票），系统自动抓取其中 3 篇一手原文（`http-arena.com`、`iggy.apache.org`、`matterai.so`）升级为 `tier="primary"`；最终交付 10 条高相关 `[1..10]` 一手出处（含 `bytedance/monoio/docs/en/benchmark.md`、`tokio-rs/tokio-uring/issues/336`、`tokio-rs/tokio/discussions/7684` 等）。

### 三类决策后端实测切换对照
同题（`"What are the main production limitations of Rust io_uring runtimes like monoio compared to Tokio?"`，`--max-hops 2`）分别切换 `--judge jev` / `--judge google-decision-1` / `--judge local`：

| `--judge` | 实际生效后端 | Screening | Hops | Primary Families | Citations |
|---|---|---|---|---|---|
| `jev` | `jev` | `jev+local` | 2 (escalate → stop) | 7 | 9 |
| `google-decision-1` | `google-decision-1` | `google-decision-1+local` | 2 (escalate → stop) | 9 | 10 |
| `local` | `local:Qwen3.5-27B` | `local-llm+pattern` | 2 (escalate → stop) | 9 | 10 |

---

## 5. 已知局限与后续建议

1. **宿主机 Homebrew `cargo` 动态库问题**：若宿主机 Homebrew `llhttp` 升级后 `libgit2` 出现版本偏移，构建时可通过 `DYLD_FALLBACK_LIBRARY_PATH` 临时兜底；编出的 `wrr` 二进制仅链接系统原生 dylib，可直接运行。
2. **可选回退网关当前不可达**：`<LAN_GATEWAY_ENDPOINT>` 与 `<TAILSCALE_GATEWAY>` 不可达时，已自动通过直连 `<LAN_JUDGE_ENDPOINT>`、原生 Google API 与 `oaipro` 绕行。
3. **Grok 与 DeepSeek 实时联网缺口**：当前无直连 `XAI_API_KEY`；DeepSeek 官方 API 无原生联网引用字段，已诚实标为 `missing_config` 与 `degraded`。
