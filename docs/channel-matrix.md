# WRR v0.4.0 Channel & Semantic Group Matrix

> **Baseline**: `WRR v0.4.0` Pure Information & Permission Gateway (`channels.json` + `wrr.status.v1`)  
> **Security boundary**: Zero plaintext credentials, zero private topology, zero local user paths. All state files under `WRR_STATE_DIR` use mode `0o600` and store no queries, URLs, titles, or secrets.

---

## 1. Declarative Semantic Routing Groups (`channels.json`)

Default groups synthesized in memory when no `channels.json` is configured (starter template: [`tools/channels.example.json`](../tools/channels.example.json)). `default_paid_locked` defaults to `true`.

| Group ID | Routing | Ordered / Parallel Members | Notes |
|---|---|---|---|
| `group/web` | `order` | `exa` (10) → `brave` (20) → `composio:yousearch` (30) → `bridge:wiki_zh` (40) → `bridge:wiki_en` (50) → `tavily` (60) | `exa` leads when configured and permitted; falls back through free web/encyclopedia channels. |
| `group/x` | `order` | `composio:twitter` (10) → `tikhub-twitter` (20) → `monid:x` (30) | Primary X/Twitter search failover chain. |
| `group/cn-social` | `order` | `bridge:bilibili_search` (10) → `tikhub-zhihu` (20) → `opencli` (30) → `tikhub-xiaohongshu` (40, `disabled`) | `tikhub-xiaohongshu` is quarantined by default (`disabled: true`, `disabled_reason: "0%_success_41_calls_quarantined"`). |
| `group/tech-code` | `parallel` | `github` (10), `bridge:hn_algolia` (20), `packages` (30) | Parallel fan-out across GitHub repos/code/issues, Hacker News, and crates.io/PyPI/npm. |
| `group/academic` | `parallel` | `openalex` (10), `arxiv` (20) | Physically isolated cooldown buckets (`quota_group: "openalex"` vs `"arxiv"`); OpenAlex `429` never blocks arXiv. Legacy `--sources academic` splits into both buckets before filtering. |
| `group/extract` | `order` | `x_public` (1) → `bilibili_public` (2) → `raw_md` (3) → `webxtract` (10) → `defuddle` (20) → `html_parser` (30) → `monid:tinyfish_fetch` (40) → `exa` (50) → `composio:firecrawl` (60) | Hard pre-gate `detect_verification_wall` ALWAYS runs first (`captcha_required`, exit `2` / HTTP `422`, `0` `webxtract` calls, zero bypass, zero silent paid fallback). |
| `group/vault` | `parallel` | `obsidian_qmd` (10), `linear` (20), `hindsight` (30) | Internal read-only sources on equal footing with external sources; isolated profiles ignore host `WRR_OBSIDIAN_VAULT`. |

Optional operator overlays may add extra groups (for example, a dedicated Reddit order group placing `tikhub-reddit` ahead of `composio:reddit` and `monid:reddit`) or `preset: "remote-wrr"` cascading hub entries.

---

## 2. Provider Registry & Quota Buckets

| Provider ID | Kind | Billing | Quota Group | Role & Contract |
|---|---|---|---|---|
| `exa` | `search` | `paid` | `exa` | Web search primary & Stage 2 `/contents` extractor (explicitly gated). |
| `brave` | `search` | `free` | `brave` | General web search (`BRAVE_API_KEY` / `BRAVE_SEARCH_API_KEY`). |
| `tavily` | `search` | `free` | `tavily` | General web search (`TAVILY_API_KEY`). |
| `composio:yousearch` | `search` | `free` | `composio` | Web search via Composio v3 (`COMPOSIO_API_KEY`). |
| `composio:twitter` | `social` | `free` | `composio` | Primary X/Twitter search via Composio v3. |
| `composio:reddit` | `social` | `free` | `composio` | Reddit search (`restrict_sr: false`, `429` retry) and post/comment open. |
| `composio:firecrawl` | `open_extractor` | `paid` | `composio` | Stage 3 fallback scraper (only when caller `allow_paid` is `true` and earlier stages fail). |
| `tikhub-twitter` | `social` | `paid` | `tikhub` | X/Twitter timeline search fallback (`mcporter`). |
| `tikhub-zhihu` | `social` | `paid` | `tikhub` | Zhihu search and article detail (`mcporter`). |
| `tikhub-reddit` | `social` | `paid` | `tikhub` | Reddit search (`sort: "RELEVANCE"`) and `t3_<id>` post/comment open; gated on `caller_allow_paid` and disabled flags. |
| `tikhub-xiaohongshu` | `social` | `paid` | `tikhub` | **Default disabled/quarantined** (`0%_success_41_calls_quarantined`). |
| `monid:x` | `social` | `free` | `monid_sft` | X/Twitter `$0` fallback via Monid. |
| `monid:reddit` | `social` | `free` | `monid_sft` | Reddit `$0` fallback via Monid. |
| `monid:tinyfish_fetch` | `open_extractor` | `free` | `monid_tinyfish` | Stage 1.5 `$0` fetch fallback before paid extraction. |
| `github` | `code` | `free` | `github` | Authenticated REST (`GITHUB_TOKEN` / `GH_TOKEN`) or `gh` CLI; supports `raw.githubusercontent.com`. |
| `packages` | `code` | `free` | `packages` | Zero-key REST for `crates.io`, `PyPI`, and `npm`. |
| `openalex` | `academic` | `free` | `openalex` | Bidirectional citation graph & retraction check (`is_retracted`), isolated 60s `429` cooldown. |
| `arxiv` | `academic` | `free` | `arxiv` | arXiv Atom API search and abstract open, isolated from `openalex`. |
| `bridge:bilibili_search` | `fetch_bridge` | `free` | `bilibili_anon` | Free loopback fetch bridge source (`free_capped`). |
| `bridge:hn_algolia` | `fetch_bridge` | `free` | `hn_algolia` | Free loopback fetch bridge source (`free_capped`). |
| `bridge:wiki_zh` | `fetch_bridge` | `free` | `wikimedia` | Chinese Wikipedia REST search via loopback fetch bridge. |
| `bridge:wiki_en` | `fetch_bridge` | `free` | `wikimedia` | English Wikipedia REST search via loopback fetch bridge. |
| `bridge:youtube_search` | `fetch_bridge` | `free` | `youtube_web` | Free loopback fetch bridge YouTube search (`free_capped`). |
| `opencli` | `social` | `free` | `opencli` | Public-first CLI adapters with optional SSH fallback. |
| `x_public` | `open_extractor` | `free` | `x_public` | `$0` public X post/article extractor. |
| `bilibili_public` | `open_extractor` | `free` | `bilibili_public` | `$0` public Bilibili metadata extractor. |
| `raw_md` | `open_extractor` | `free` | `local_extract` | Direct plain-text / Markdown preservation (`http(s)://.../*.md`). |
| `webxtract` | `open_extractor` | `free` | `local_extract` | First HTML extractor (**`taehnkim/webxtract@0.0.7`**, MIT; transitive notices in [`tools/vendor/webxtract/THIRD_PARTY_LICENSES.txt`](../tools/vendor/webxtract/THIRD_PARTY_LICENSES.txt)). Runs via `tools/webxtract_extract.mjs` (`Node >= 20`, zero network, `<= 10 MiB` stdin, `8s` timeout). |
| `defuddle` | `open_extractor` | `free` | `local_extract` | Second HTML extractor fallback (`WRR_DISABLE_DEFUDDLE=1` disables). |
| `html_parser` | `open_extractor` | `free` | `local_extract` | Built-in Rust HTML parser fallback (`WRR_DISABLE_HTML_PARSER=1` disables). |
| `obsidian_qmd` | `vault` | `self_hosted` | `obsidian_qmd` | Read-only QMD + direct `.md` line-window readback; isolated profiles confine reads to `obsidian_vault_roots` and ignore `WRR_OBSIDIAN_VAULT`. |
| `linear` | `vault` | `free` | `linear` | GraphQL / `linear` CLI / `orca linear` read-only lookup (`linear:<ISSUE_KEY>`). |
| `hindsight` | `vault` | `self_hosted` | `hindsight` | Opt in with `WRR_ENABLE_HINDSIGHT=1` and host policy. Search and open are read-only. Only `remember` can submit an independently confirmed write. |

---

## 3. Decision Backends & Model Scouts

| Backend / Scout ID | Role | Notes |
|---|---|---|
| `heuristic` | `DecisionJudge` & `QueryPlanner` | `0ms` deterministic exact-identifier router and default fast-path backend. |
| `local` | `DecisionJudge` & `QueryPlanner` | OpenAI-compatible JSON endpoint (`WRR_LOCAL_*` / `WRR_PLANNER_*`). |
| `jev` | `DecisionJudge` | CLI (`jev rerank/search/ask/doctor`) with prompt-injection screening. |
| `google-decision-1` | `DecisionJudge` | REST `gemini-decision-1` (`type: "noul"`, `true_description`/`false_description`). |
| `model_search:{gemini,gpt,deepseek,grok}` | `ScoutLead` (`0` votes) | Harvests outbound URLs only; never counts as independent primary evidence until fetched as primary originals. |

---

## 4. Health & Status Contract (`wrr.status.v1`)

Default status reads cached state without network probes. Use `--refresh-quotas` only for an explicitly authorized refresh. The quota cache preserves active probes, cooldowns and real balances. An unknown balance provides no authority to spend. Treat `configured_untested` as configuration evidence only.

The read-only `usage_summary` and `cost_summary` read `usage-ledger.jsonl` from the selected state directory. Malformed lines are counted and skipped. Optional `usage_summary.brief_counts` aggregates only version, profile class, command and raw mode. No prompts, URLs, note contents or pointers belong in counters. Use `wrr gc --dry-run --days 14` to preview retention before a separately authorized `--apply`. A cleanup run does not revoke authority or confirm remote erasure.

`GET /v1/status?view=summary|full[&group=<id>]` and `wrr status` report:
- **6 runtime states**: `active_verified`, `configured_untested` (`attempts == 0`, `ok_rate: null`), `degraded` (`attempts > 0 && ok_count == 0`), `cooldown_429`, `quota_exhausted` (strictly dominates shorter `cooldown_429`), `empty_shell` (`bridge-freshness.json` `empty_shell_200` / `stale`).
- **2 configuration states**: `disabled`, `missing_config`.
- **Quota reporting**: Buckets without an upstream balance API explicitly report `remaining: "unknown"`.
- **Config revision & ETag**: Monotonic `rev-<seq>-<sha256_12>` returned in both JSON (`config_revision`) and HTTP `ETag`.
