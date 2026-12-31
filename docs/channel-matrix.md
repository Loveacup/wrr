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

### Channels v2 and migration from the fetch bridge

Use `wrr ask "Earth" --sources public:wiki_en` with an approved channels v2 manifest. The sample also includes `public:wiki_zh` and `public:hn`. Only verified free definitions run. A verification wall stops the selection immediately (CLI 2 or HTTP 422). Never retry with another key or a paid source. Use `wrr skill show channels-and-waterfall` for migration and weekly controls.

Set `WRR_CHANNELS_FILE` to a private copy of `tools/channels.v2.example.json`, or keep the v1 provider overlays and groups in their original order, set `schema_version` to 2 and add the example's `connectors` array. No migration is required to run v1. A server pins one snapshot per selection. Replacing the file hot-loads a valid revision. A bad replacement preserves the previous revision and reports `X-WRR-Reload: retained` on connector requests. A fresh process has no previous revision.

| Legacy search source | Declarative selection | Behavior |
| --- | --- | --- |
| `bridge:hn_algolia` | `public:hn` | HN stories with discussion links and titles |
| `bridge:wiki_en` | `public:wiki_en` | English page excerpts |
| `bridge:wiki_zh` | `public:wiki_zh` | Chinese page excerpts |

These searches go directly to the official HTTPS JSON service. The bridge on port 18992 provides search and health. Keep the existing `fetch_bridge` configuration for legacy clients, cookie-dependent Bilibili and HTML-based YouTube. Plain public URL reads still use `ask` with the strict public transport. Never copy private manifests, authentication material or browser state into a shared repository.

For HTTP use `POST /v1/connectors/search` with query scope and a body such as `{"sources":["public:hn"],"question":"Rust"}`. Only these two fields are accepted. The HTTP response contains items and the revision. CLI evidence goes through the usual subject store. No redirects are followed. A successful empty result is independent of control health.

#### Operator approval

The bundled approval list contains only the sample definitions. To approve a new service, independently review its official endpoint, free access, stable control and output schema. Set `WRR_CONNECTOR_POLICY` to a separate operator-controlled file containing only `schema_version` and approved `connectors`. Each definition must match in full. This list replaces the bundled approvals. Remove an entry here to stop its use immediately, including during an invalid channels reload. Missing or unreadable configured approval fails closed. Never derive approval from an untrusted manifest.

* `rest-json` uses GET, a fixed HTTPS endpoint without query, a string query parameter and integer limit parameter. Optional `fixed` pairs are static. Output requires static `rows`, `title` and `key` pointers, an optional required `text` pointer and a fixed link prefix ending in a slash or `?id=`. Limits are eight pointer segments, 20 rows, 8 KiB per field and 512 KiB per response.
* `streamable-mcp` uses a fixed `endpoint` and `tool`, protocol 2025-06-18, a fresh subject-bound session, and exactly `{query: string, limit: integer}`. Results use `structuredContent`. No discovery or server-initiated methods are allowed. Each frame is capped at 64 KiB and each response at 16 events. The entire operation has 2.1 seconds.
* `opencli-json` requires an absolute `program` named opencli or opencli.exe, its `sha256`, a fixed `site` and `command` set to search. Approve only audited self-contained offline implementations. The process receives a clean environment, a temporary working directory and `--site-session ephemeral`. macOS also denies network access via sandbox-exec. Windows uses a kill-on-close Job Object for process cleanup and relies on the pinned offline executable for network policy.

Schedule `wrr ask control --sources public:hn --weekly-probe` once a week per source. This substitutes the approved positive control and never grants paid authority. A second independent weekly empty control isolates the source as `empty_shell`. The next due control alone may probe it and a nonempty result restores service. Transport errors and challenges do not prove an empty shell. All attempts share the task budget. Caps round down and cost ceilings round up to microdollars. Only unsent reservations may be released.

### Shared-home CLI receivers

An operator can install a protected `wrr-seats.json` beside the trusted executable. It contains a loopback `broker`, an Ed25519 `verification_key` byte array and a `seats` map. Each entry supplies absolute `home`, `profile`, and `policy` paths and complete `parent` and `ceiling` limits. Use a separate receiver and policy per seat. Keep the registry and its directory, executable, broker, profiles and policies under host control. A compromised account with write access to these files is outside this boundary.

The CLI sends one line of compact JSON, `["wrr-seat-v1",pid,nonce]`. The host must verify the live OS peer, process instance and launch assignment independently of the supplied PID and command line. It returns `receiver` and `signature` and closes the connection. Sign compact JSON `[request,receiver]`. An explicit signed null means a confirmed ordinary invocation. Unknown assignments must fail. Without a registry the ordinary CLI is unchanged. Once a registry exists, a failed lookup, invalid signature or missing policy denies access. Deployment requires this external broker and OS integration.

For a receiver such as `seat-one`, calculate the existing subject digest over compact JSON containing the receiver, profile path, sorted roots and resolved tenant labels in that order. The parent and receiver limits further restrict host, delegated ticket, policy, profile and requested action. Managed commands ignore inherited configuration, reject profile switches and local grant files, and allow only read access with zero paid budget and no public egress. A required signed delegation must still be presented.

For read-only memory use `slot` equal to `READ` and a dedicated `read_store` with absolute `program`, `bundle`, `identity_file`, the executable `sha256` and a `field` such as `read_one`. Provision a single-field encrypted SOPS bundle with a server-enforced read-only credential. No plaintext is cached. Only ordinary policies may explicitly set `allow_environment` to true for a process override. A managed receiver always uses the approved bundle. Missing or invalid material closes that route. Never include the bundle or its contents in a shared project.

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
