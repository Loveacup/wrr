# WRR Next (`wrr` v0.2.4)

**Multi-backend, decision-driven web & local research router microkernel** written in Rust.

WRR orchestrates equal-footing internal knowledge sources (Obsidian + QMD, Linear, optional SAG / Hindsight) alongside external primary vertical & web search sources (Tavily, Brave Search, optional Bocha, GitHub, OpenAlex/arXiv 4D academic citation graphs, crates.io/PyPI/npm, Exa, Context7, OpenCLI, Agent-Reach, TikHub) and live model-search scouts—enforcing strict primary-source verification and anti-echo-chamber guarantees.

---

## Architecture Highlights

- **Pluggable `DecisionJudge` + Decoupled `QueryPlanner`**:
  - Four judge backends selectable via `--judge auto|local|jev|google-decision-1|heuristic`:
    - `local`: OpenAI-compatible structured JSON judge + hot-swappable `QueryPlanner` slot (`WRR_LOCAL_*` / `WRR_PLANNER_*`).
    - `jev`: TypeSafe JEV CLI (`rerank`, `search`, `ask`) with prompt-injection screening.
    - `google-decision-1`: Google Generative Language Decisions REST (`gemini-decision-1`, `noul` with `true_description`/`false_description`).
    - `heuristic`: `0ms` deterministic exact-identifier router (DOI, arXiv, OpenAlex `W`-ID, Linear keys, package locators, GitHub URLs, Obsidian notes) and offline fallback.
- **Equal-Footing Internal + External Primary Sources**:
  - `obsidian_qmd` (read-only QMD + direct `.md` line-window readback, YAML frontmatter, wikilinks, backlinks, and pre-truncation outbound URL/GitHub repo extraction), `linear` (GraphQL / `linear` CLI / `orca linear` + pre-truncation outbound link extraction), `tavily` (`POST /search`, `TAVILY_API_KEY`), `brave` (`GET /res/v1/web/search`, `BRAVE_API_KEY` / `BRAVE_SEARCH_API_KEY`), optional `bocha` (`POST /v1/web-search`, `BOCHA_API_KEY`, reported as `optional_unconfigured` when unset), `github` (direct authenticated REST via `GITHUB_TOKEN`/`GH_TOKEN` or `gh` CLI for repos, code, issues, and trending discovery), `academic` (OpenAlex + arXiv + Crossref/Semantic Scholar + bidirectional citation trails + retraction down-weighting), `packages` (`crates.io` / `PyPI` / `npm`), `opencli` (public-first + optional SSH fallback), `agent_reach` (verified CLI flags + structured JSON error extraction), `exa`, `context7`, `tikhub-*`, plus optional read-only `sag` and `hindsight` slots.
- **0-Vote `ScoutLead` Echo-Chamber Defense & Upgraded Model Scouts**:
  - Model-search channels (`model_search:gemini`, `model_search:gpt`, `model_search:deepseek`, `model_search:grok`) are unconditionally pinned to `tier = "scout_lead"` (`0` independent evidence votes) and never receive `[1..N]` primary citations. Their extracted URLs are fetched as primary originals before counting as evidence.
  - `model_search:deepseek` uses DeepSeek's official Anthropic-compatible Messages endpoint (`POST https://api.deepseek.com/anthropic/v1/messages`) with the native `deepseek_web_search` server tool (`web_search_tool_result` -> `web_search_result` URL/title extraction + inline URL dedup).
  - `model_search:grok` supports 3-tier adaptive routing: (1) official xAI Responses API (`XAI_API_KEY`, `web_search` + `x_search`), (2) OpenAI-compatible relay failover (`GROK_RELAY_API_KEY` + `grok_relay_urls` in `profile.json` or `GROK_RELAY_BASE_URL`, extracting links from both `reasoning_content` and `content`), and (3) local `opencli grok` (configurable via `grok_prefer_opencli` / `grok_allow_opencli_fallback`).
- **Primary Locator & Social Reliability Upgrades (v0.2.4)**:
  - **Remote `.md` Guard & `raw.githubusercontent.com` Support**: `wrr open` never hijacks `http(s)://.../*.md` URLs into Obsidian vault lookup; `github` directly parses `raw.githubusercontent.com/<owner>/<repo>/(refs/(heads|tags)/)?<ref>/<path>` (returning `metadata.kind = "raw_file"`).
  - **Plain-Text / Markdown Preservation**: Direct HTTP Stage 1 preserves plain-text and Markdown responses untouched (`<tag>` placeholders, indentation, blank lines, `# ` title extraction) and returns immediately whenever non-empty (even under 180 chars).
  - **Reddit Thread Open & Search Resilience**: `open_locator` cascades `composio:reddit` -> `tikhub-reddit` -> HTTP/Exa/Firecrawl while surfacing upstream errors; Composio Reddit parses `post_listing` (`t3` + `created_utc` -> `published_at`) and `comments_listing` (`t1`, skipping `more`), passes `restrict_sr: false`, and applies a `900ms` HTTP `429` retry without invalidating discovery cache.
  - **TikHub Schema & Strict MCP Error Interception**: `tikhub-reddit` uses uppercase `"RELEVANCE"` and adds `open()` (`t3_<id>` details + comments), `tikhub-youtube` switches to non-time-locked `youtube_web_v2_get_general_search_v2`, MCP validation rejects `isError`, `"error"`, Pydantic `"detail"`, and `"code" >= 400`, and empty searches never fabricate `?q=` primary items.
  - **Backward-Compatible JSON Ergonomics**: `EvidenceItem.url` mirrors `http(s)://` locators (`None` otherwise), and `QueryResponse` exposes `status` (`"ok"` | `"checkpoint"`) and ordered deduplicated `sources_used`.
- **Verification Precision & Anti-Noise Guarantees (v0.2.2)**:
  - **Corroboration Noise Filter**: Primary items with `relevance_score < 0.25` are excluded from `corroborating_primary_families` counts.
  - **Judge Sufficiency Fidelity**: `judgment.sufficient` faithfully reflects the active judge (`local`, `jev`, `google-decision-1`) without outer `|| primary_families >= 1` overrides; heuristic sufficiency fallback applies only when `heuristic` is active.
  - **Comparative `PremiseContradicted` Guard**: Comparative, trade-off, and multi-entity prompts (`vs`, `versus`, `compare`, `trade-off`, `对比`, `比较`, `区别`, `权衡`, etc.) require `hop >= 2` and explicit refutation from at least 2 independent primary families before pausing on `PremiseContradicted`.
  - **Pre-Truncation Outbound Link Discovery**: `obsidian_qmd` and `linear` scan full raw note/issue text before `PartialWindow` truncation so linked `https://github.com/<owner>/<repo>` and external `https://...` URLs past line 80 feed follow-up hops.
- **Marginal-Gain Early-Stop Circuit Breaker**:
  - Starting at hop 2, if a hop yields `0` new independent primary `source_family` entries and resolves `0` open gaps, the loop halts immediately.
- **Three `HostCheckpoint` Gates**:
  - `ScopeFork`, `PremiseContradicted`, and `HeavyActionGate` (`max_hops > 6` or `planned_fetches > 15` without `--steering`).
- **Concurrency-Safe Session Ledger, Fail-Closed HTTP Server & Transparent Remote Hub Bridge**:
  - Exclusive file locks (`flock` on Unix; `create_new` lockfile with backoff & stale-lock recovery on Windows) + atomic sibling temp-file replacement.
  - `wrr serve` resolves `WRR_SERVE_TOKEN` directly via `SecretStore` (env -> `.env` -> SOPS+age -> 1P SA, zero plaintext token needed in service plists) and enforces a fail-closed constant-time Bearer auth gate whenever binding a non-loopback address.
  - Satellite devices without a local Obsidian vault or Linear credentials can configure ordered failover `remote_serve_urls` (e.g. LAN first, mesh VPN second) for transparent `obsidian_qmd` / `linear` fallback (`1.5s` connect timeout so offline devices never hang), or pass `--remote [URL]` on `wrr query` / `wrr open` to forward requests explicitly.

---

## CLI Reference

| Subcommand | Description |
|---|---|
| `wrr query <QUESTION>` | Run multi-source verified research (`--mode auto\|fast\|batch\|staged`, `--judge auto\|local\|jev\|google-decision-1\|heuristic`, `--sources`, `--session`, `--context`, `--steering`, `--max-hops`, `--remote [URL]`, `--json`). |
| `wrr open <LOCATOR>` | Directly inspect a primary locator (Obsidian `.md`, Linear `ENG-123`, `crate:`/`pypi:`/`npm:`, DOI/arXiv/OpenAlex `W`-ID, GitHub URL, or HTTP URL) with optional `--lines start:end`, `--remote [URL]`, and `--json`. |
| `wrr doctor` | Inspect readiness of all decision backends, model scouts, and sources (`--live` for active probes, `--json`). Validates `GITHUB_TOKEN`/`GH_TOKEN` REST auth and remote hub reachability (`mode=remote_hub`), caching `health.json` for `0ms` hot-path routing. |
| `wrr serve` | Start lightweight HTTP JSON server (`GET /v1/health`, `GET /v1/doctor`, `POST /v1/open`, `POST /v1/query`). Defaults to `--bind 127.0.0.1:18991`; resolves `WRR_SERVE_TOKEN` via `SecretStore` and fails closed on non-loopback binds without a token. |
| `wrr setup` | Print zero-plaintext setup and recovery guidance grouped by fault class (`--channel`, `--json`). |
| `wrr feedback` | Aggregate desensitized telemetry from `operations.jsonl` into local Markdown issue drafts (never auto-submitted; `--limit`, `--out`, `--json`). |

### Quick queries and optional fetch bridge

`--mode fast`, automatic single-source lookups and vault lookups use one heuristic hop. `--deep`, explicit `--max-hops` above one or `--judge jev` requests full planning. A failed planner has a three-second deadline and a 30-second cooldown. `doctor --json` reports offline configuration and the saved breaker, last fault and quota status separately. Use `--live` to probe the hub. The server logs only timestamp, canonical route, loopback/remote origin, HTTP status and elapsed milliseconds for each response.

An optional `fetch_bridge` profile object pins a loopback `port`, absolute `manifest` path and `grants` array. Each manifest entry must match a preapproved grant exactly. For example, a manifest can contain

```json
[{"id":"bridge:papers","cost":"free_capped","quota_group":"library","capabilities":["search"],"tags":["paper"]}]
```

Start the trusted service separately. WRR reloads the data array on each query. The service accepts `POST /v1/search` with `id`, `query`, `limit`, returns the same `id` and `items` containing `url` (HTTPS), `title` and `excerpt`. HTTP 429 backs off for 30 seconds and 432 for 300 seconds across the quota group. Other failures affect just that source. The next eligible request probes after cooldown. Only `free_capped` and `self_hosted` can run. `paid_explicit` stays locked even with Monid authorization. Isolation profiles disable this bridge.

`--tags paper,search` requires both tags. `--exclude-sources bridge:papers` excludes that ID on every hop. `--sources` restricts dispatch to the listed IDs. Without explicit IDs, matching topics rotate across ready sources. Only bridge entries and `obsidian_qmd` (`local`, `notes`, `search`) currently advertise tags. The HTTP query fields are `deep`, `tags` and `exclude_sources` (arrays for the latter two).

### Explicit local research

`wrr research` runs one foreground Pi Durable task per research ID. Rust `query` and `open` work independently of Node and Pi. WRR neither installs nor discovers a runtime.

The optional private [Pi project](pi-runtime/package.json) pins `@earendil-works/{pi-durable,chord,pi-schema,pi-ai}` at 1.10.0. Its [npm lock](pi-runtime/package-lock.json) includes two required production dependencies of Pi Durable, `@earendil-works/pi-images@0.1.1` and `@silvia-odwyer/photon@0.3.3`. Keep both intact. WRR research accepts text only.

From the repository root, restore a fresh project outside the checkout with Node 22.19+ including SQLite and npm. Use a trusted PATH and an isolated location with no ancestor `node_modules`. The following POSIX shell commands use only the public npm registry and a new cache.

```sh
runtime=$(mktemp -d) || exit 1
cp pi-runtime/package.json pi-runtime/package-lock.json "$runtime/" || exit 1
(
  cd "$runtime" || exit 1
  env -i PATH="$PATH" HOME="$runtime" npm ci --registry=https://registry.npmjs.org/ \
    --globalconfig="$runtime/global.npmrc" --userconfig="$runtime/user.npmrc" \
    --cache="$runtime/cache" --ignore-scripts --omit=dev --omit=optional --no-audit --no-fund
) || exit 1
```

Before handoff, verify archive integrity against the lock and confirm all four packages resolve inside this project's `node_modules` at the pinned versions. Stop and report any missing prerequisite, external resolution, integrity failure or need for install scripts. Resolution alone does not verify research functionality.

For each authorized WRR process, the caller must explicitly pass `WRR_PI_RUNTIME="$runtime"` (the absolute project root containing `package.json`), ensure `dcard` is on PATH and supply a separate private `WRR_CACHE_DIR` for the owner and the current grant. Keep the same cache for that session. `WRR_CACHE_DIR/research` holds Pi checkpoints and the local execution ledger. Do not rely on a previous worker's environment, cache or grant.

Supply an operator-owned UTF-8 JSON grant with `--grant`. Each entry names one canonical absolute text file of at most 4 MiB in an authorized collection. Use public documentation or separately captured local observations. Only list material cleared for the caller and any enabled model. `available_at` records when this snapshot became available. An optional RFC 3339 `as_of` excludes newer snapshots. A false `disclose`, revoked or expired grant, or disabled source stops access. A grant revision requires a new research ID.

```json
{
  "owner": "local-researcher",
  "expires": "2027-01-01T00:00:00Z",
  "budget": 20,
  "allow_models": false,
  "decision_policy": "optional",
  "planner": "h200/qwen",
  "sources": {
    "manual": {"collection":"published","path":"/data/manual.md","description":"Release manual","available_at":"2026-12-01T00:00:00Z","disclose":true},
    "observation": {"collection":"lab","path":"/data/imports.txt","description":"Isolated import log","available_at":"2026-12-02T00:00:00Z","disclose":true}
  }
}
```

```sh
wrr research --grant grant.json start 'Which documented features work in this environment?' --prepare
wrr research --grant grant.json status "$id"
wrr research --grant grant.json search "$id" manual "$term"
wrr research --grant grant.json read "$id" observation 1 12
wrr research --grant grant.json cite "$id" "$reference"
wrr research --grant grant.json audit "$id"
wrr research cancel "$id"
```

Use the returned `id` and `reference` values. `--prepare` selects cards locally with telemetry off and parks the real task. `search` and `read` attach caller observations without invoking a model. Local card selection, including `fail_open_local`, never establishes a fact. Inspect `audit` only in the authorized workspace.

For **one library**, the owner can replace `sources` with a single `library` object. Keep the same owner, expiry, budget, optional cutoff and model controls. Do not combine this with `reply_review` or individual sources. The owner prepares the following inputs outside research and protects the grant, originals, private cache, index and mapping from changes by the researcher or documents.

- Set `library.collection` to a single QMD collection name (lowercase ASCII letters, digits or underscores). Use separate canonical absolute directories for `library.root` (original snapshots) and `library.index` (private QMD home). Set `WRR_RESEARCH_QMD_JS` to the absolute path of a trusted local QMD JavaScript CLI. Node runs it with the private home as `HOME` and `QMD_CONFIG_DIR`, and `index.sqlite` there as `INDEX_PATH`.
- Build that dedicated collection from one randomly named `.md` file per original line. Store only space-separated lowercase hexadecimal SHA-256 digests of the line's lowercased whitespace tokens. Use unique filenames directly under the token directory. Keep originals out of QMD. Hashes are vulnerable to guessing. The whole index must be cleared for discovery.
- In `library.index/map.json` map each token filename to a JSON object with `path` (relative original), `line` (one-based), `snapshot` (whole-file SHA-256) and `available_at` (RFC 3339). Set `library.map_sha256` to the lowercase hexadecimal SHA-256 of the exact map bytes. Use `library.read` and `library.disclose` arrays of exact relative parent directories, e.g. `["public","field"]`. Both permissions must cover the entire file. Subdirectories require separate entries. A locked profile must also allow the root and collection.

Use the same `start` command. For local inspection run `wrr research --grant grant.json search "$id" a aurora` for collection `a`. One search costs one action and looks up one lowercased token, with at most 24 hits. Use the returned `source` handle and `line` in `read`. A session can hold up to 64 authorized files. Discovery opens no original text, follows no links and never scans the library on failure. A missing index or excluded hit leaves `Some evidence unavailable`. Reads verify the whole snapshot. Revoking even one disclosure invalidates the whole session on the next grant check. Restoring the grant cannot revive that session. Only an explicit new `start` creates a new budget and new handles. Previously exported text and local receipts are not erased.

For autonomous research, set `allow_models` to `true` only with authorization to disclose the goal and sources to the gateway. Configure the trusted Magpie API base in `magpie_url` (HTTPS, or HTTP only on loopback) and an operator-authorized 1Password reference at `op_secret_refs.MAGPIE_API_KEY` with one explicit field segment, for example `op://<1P_VAULT>/<1P_ITEM>/password` (the daily configuration conventionally binds the approved item's `password` field), then run one command. Research resolves only that configured field through the existing non-interactive 1Password Service Account path: exactly one matching item field must exist with a non-empty value; missing fields, extra path segments, zero or multiple matches and empty values fail without falling back to `credential`, default field lists or the first CONCEALED field. It does not read `MAGPIE_API_KEY` from the caller environment or fall back to plaintext configuration. Missing, invalid or unavailable configuration stops the session before any action is charged.

```sh
wrr research --grant grant.json start 'Which documented features work in this environment?'
```

The foreground task chooses its own actions until it delivers findings and gaps, stops or requests help. No manual `search` or `read` is needed. The only model endpoint is the trusted `magpie_url` gateway; proxies and redirects are disabled. Planning uses `h200/qwen` by default, and an explicit grant `planner` still takes priority. The dedicated daily research profile instead requires explicit `group/lllm` for inference and honors both leaf and group disables. The optional grant field `decision_policy` accepts `optional` (default; omitted grants keep prior behavior) or `required`. Under `required`, a finding cannot be delivered as supported until a completed `group/decision` judgment matches its exact claim and one of its support citations. Even with `optional`, a finish finding with `counterexamples` must be judged before delivery while `allow_models` is true; offline manual grants without model use keep their prior cited-delivery behavior. Simple direct lookups with neither condition make no decision call. The strengthened planner prompt requires `judge` for explicit policy requirements, conflicting evidence, and version/scope/counterexample claims that cannot be settled from the read text; no question-keyword matching is used. Judgments use `group/decision` via SystemOne with the cited original and optional `context_refs`. Completed results return to planner-visible context under `judgments` (and history) as well as `status.judgments`. A judgment is adopted only when `relevant >= 0.5`, `supports >= 0.5`, `contradicts < 0.5` and `insufficient < 0.5`; `contradicted`, `insufficient`, `irrelevant` or `unsupported` results cannot be delivered as supported findings, so keep the cited originals and gaps or continue within budget. Missing or rejected judgments cause `finish` rejection with feedback; malformed responses, 401/403 and provider errors stop, and temporary outages or timeouts park as `waiting_for_host`. Local card selection, including `fail_open_local`, never substitutes for a judgment, and no model is swapped or retried automatically. The planner receives the results and any rejected citation checks; a malformed planning reply is rejected with a sanitized diagnostic, consumes its existing budget unit, and can be corrected on the next planning turn within the same budget. Use `cite ID REFERENCE` with the same grant to expand a finding. Each search, read or model attempt consumes one unit. If the budget runs out before a verified delivery, the result records the gap. No paid source adapters or automatic transport retries run. Missing credentials, refusals, permission errors and malformed responses stop the task. Use `resume ID` for an interrupted session or to continue from `--prepare` with an existing model grant.

Local search terms can contain up to 256 UTF-8 bytes. A longer term costs one search attempt and returns a gap with the byte count. The source stays unsearched for that attempt. Within the remaining budget, the planner can choose another term or finish with the gap.

Planner replies require a top-level `action`. Only the single free closing turn can infer `finish` from a bare findings and gaps object. Claims tolerate whitespace and outer sentence stops. Citation references and quotes remain exact. Closing keeps individually verified findings and reports omissions as gaps. Keep gaps free of source names, versions, quotations and excerpts. WRR replaces detected attributions with a generic gap.

Check `status.stop_reason` for budget exhaustion, repeated malformed plans, rejected proposals, duplicate actions, lack of new evidence or a wall timeout. The drive limit defaults to 600 seconds. Lower it with grant `max_wall_secs` or `WRR_RESEARCH_MAX_WALL_SECS` (minimum 5 seconds). A closing request can take additional time. Grant `channel_catalog: true` includes a read-only channel health summary, optionally restricted by `allowed_channels`. This grants no network search access.

A handoff or terminal transition writes `terminal.json` beside the session state. Set `WRR_RESEARCH_EVENTS_FILE` or profile `research_events_path` to append NDJSON outside the session directory. Set `WRR_RESEARCH_WEBHOOK_URL` or `research_webhook_url` for best-effort JSON notifications over public HTTPS or loopback HTTP. Local-only profiles permit loopback only. Configure a bearer token via `WRR_RESEARCH_WEBHOOK_TOKEN` or the managed field `op_secret_refs.RESEARCH_WEBHOOK_TOKEN`. Verify `X-WRR-Signature-256` as `sha256=` followed by lowercase hex HMAC-SHA256 over the original body using that token. Deduplicate by `Idempotency-Key`. The payload carries counts and a relative artifact reference. Read the authorized session for content.

A temporary role outage returns `waiting_for_host`. Use `accept ID TICKET` to receive just that role's request, then supply its native JSON response to `answer ID TICKET` on stdin. Use the same grant for both commands. Planner responses include `model` and a stopped chat choice with a JSON action. Decision responses include the served `model` and a numeric `noul` for each requested key in `answers`. Without an answer the task stays parked. `reconciliation_required` means an interrupted attempt has unknown outcome. WRR will not replay it. Cancellation fences late receipts even if Pi is unavailable. No process wakes the task in the background.

Read `status ID` with the original grant after an interruption. A successful process exit only confirms that the command completed. Use the JSON `outcome` to assess the research. `delivered` means cited findings without gaps. For `partial`, report `delivery.gaps` alongside findings or use the excerpts below when there is no conclusion. For `unresolved`, `unresolved_goal` identifies the open question even when there is no `delivery`. Report any `delivery.gaps` too. Check `stopped`, `waiting_for_host`, `reconciliation_required` and `ready` separately before taking action. A gap-only `delivery` is never success. When any judgment completed, `status.judgments` shows each request (`ticket`, `claim`, `question`, `cite`, `context_refs`), `result` scores, `verdict`, `accepted`, deterministic `rule` and `adopted_findings`; this section stays within 12,288 bytes and sets `judgments_omitted` when some records are omitted. `audit` retains the full action ledger.

When a delivery exceeds 12,288 bytes, `delivery.omitted` signals that some inline quotes were replaced by `quote_bytes`. Run `cite ID REFERENCE` for the corresponding support or counterexample and take the UTF-8 byte range `[start, end)` of its decoded `text`. Claims, conditions and gaps stay intact. If this still exceeds the limit, the planner must reduce the proposal. For an oversized reply review, check `reply_review.original_delivery` alongside `changes` and `items` before relying on the original findings.

**Migration for research callers.** Both grant modes now omit `cite.path`. Callers that opened that absolute host path must instead use the delivered `reference` with `research --grant GRANT cite ID REFERENCE` and read `text`, `window.start`, `window.end` and `window.snapshot`. This rechecks access without charging an action. `window.source` remains the approved alias or session handle. Keep aliases safe for disclosure. Original text is returned verbatim and can itself contain paths. Ordinary `query` and `open` are unchanged.

With an explicit grant cutoff, the result, `status` and `cite` include top-level `as_of` and the original session `clock`. Source snapshots must be available by the earlier of the two. `cite.available_at` describes snapshot availability only. Check the original text for event and publication dates. A recent reprint can describe an old event. If the relevant date is unknown, leave it unknown.

**Optional source attribution.** Only the grant owner can declare a common original or independent observation. Put the following object under `sources.ALIAS.attribution` for a file, or in `library.attributions` keyed by the exact relative snapshot path from the approved map, such as `public/report.md`. Both library permissions still apply. Use a single attribution only when it covers the whole snapshot. Leave ambiguous or mixed material unattributed.

```json
{
  "source": "owner-private-observation-key",
  "independent": true,
  "published_at": "2022-01-03T00:00:00Z",
  "updated_at": "2024-04-30T00:00:00Z",
  "version": "2.1",
  "disclose": ["group", "independent", "published_at", "updated_at", "version"]
}
```

Reuse the same nonblank `source` across copies, revisions and corrections. Assign distinct keys to genuinely separate observations. `group` permits a session-local opaque ID only. The raw key stays private. Include `independent` in `disclose` and set it to `true` only for owner-confirmed independent evidence. A false output flag means independence is unconfirmed. Omitted permissions default to none. `cite` returns each listed date or business version only when supplied. Dates use RFC 3339 and must fall on or before snapshot availability. An absent field means unknown. Keep version labels safe for disclosure. No attribution fields are added to model requests. Changing the grant requires a new session.

For delivered findings, match `status.source_groups[reference]` to `cite.group`. A partial preview can also show `group`. A null or missing group carries no vote, including for old grants with `origin`. `status.source_counts` lists zero-based `findings` indices sharing an exact claim and conditions. `known` counts distinct approved groups across support and counterexamples together. `independent` counts the subset with at least one explicit attestation in those citations. `unknown` flags any ungrouped citation. These numbers measure sources across both sides of a question. Read the individual quotes and counterexamples before drawing a conclusion. Counts never clear gaps or determine the outcome.

Without findings, `partial.evidence` contains exact previews of authorized reads with collection and availability dates. Search hits alone do not qualify. `partial.assessments` preserves completed judgments with their original questions and scores. Neither establishes a conclusion. `partial.unresolved_goal` keeps the open question. Use `cite ID REFERENCE` to expand a preview or counterexample and `audit ID` to find additional references when `omitted` is true. Status and citation reads recheck access without spending actions or resuming the task.

#### Reviewing existing replies

`status` includes `reply_warning` when submitted reply data is malformed, invalid or over the size limit. Valid items in a parseable array are reviewed independently. Missing files and empty arrays need no warning. After delivery, `read` allows 15 seconds for the original and authorization checks. A timeout exits with `research read timed out` and leaves the saved delivery and budget unchanged.

Optionally add `"reply_review":{"collection":"lab","version":"release-A","path":"/data/cleared.json"}` to the original grant. Use a separate canonical operator-owned file, never a respondent-writable file or a catalog source. The operator clears each reply, copies exact excerpts, assigns stable observation names and checks semantic scope before marking a contradiction. Change the question version for a new investigation. Keep the approved history in this file (JSON array, 8192 bytes maximum). An example for the goal above follows.

```json
[{
  "owner":"local-researcher", "goal":"Which documented features work in this environment?",
  "version":"release-A", "disclose":true, "available_at":"2026-12-03T00:00:00Z",
  "items":[
    {"excerpt":"Imports fail offline", "at":"2026-12-02T00:00:00Z", "conditions":"offline lab",
     "kind":{"fact":{"source":"observation","start":1,"end":1,"quote":"offline import failed",
       "counter_to":{"claim":"Imports work","conditions":"offline lab"}}}},
    {"excerpt":"I saw one failure", "at":"2026-12-02T00:00:00Z", "conditions":"one lab run", "kind":{"experience":{"observation":"lab-run-A"}}},
    {"excerpt":"Seems risky", "at":"2026-12-02T00:00:00Z", "conditions":"offline lab", "kind":"opinion"},
    {"excerpt":"I can retest", "at":"2026-12-02T00:00:00Z", "conditions":"next week", "kind":"commitment"}
  ]
}]
```

`status` rechecks this file without waiting, contacting anyone or resuming models. Remove an entry or set `disclose` to false to withdraw it. Missing, mismatched, future, out-of-cutoff and inaccessible replies are skipped. Untargeted fact leads can flag a catalog source. The planner can use `read` directly on `unread_originals.windows` within its existing budget. Each unverified location contains only the authorized source ID and line range. Repeated locations appear once and provide no evidence. If `read` returns a gap, the exact source and range drop out of these suggestions. The planner can still see the failed attempt in `history`, retry it or follow a corrected location. Once the exact quote matches a read window, the planner gets its reference in `known_originals`, grouped by origin and flagged for possible counterexamples. It can reuse the citation, check exceptions or revisit the original. Neither model receives reply text. Set the same optional `origin` on catalog copies sharing one original. Identical snapshots otherwise share an origin.

Read `reply_review.items` separately from findings. Experiences remain limited to their time and conditions. Opinions and promises carry no evidence weight. For a fact, omit `counter_to` for a lead or match the original claim and conditions exactly. Use `read ID SOURCE START END` for an unread original, even after delivery, within the original budget. Then check `status` and `cite`. WRR checks the quote against the authorized window. A new verified counterexample marks only its target `disputed` and adds a gap. `reply_review.changes`, `base` and `revision` identify the basis and delivery versions. Withdrawal recalculates the view from the saved delivery. Original sources keep their own access rules.

### Delivery Modes (`--mode`)

Query traces use honest terminal labels. The possible labels are `checkpoint_pause`, `escalate_next_hop`, `fast_mode_single_hop`, `stop_sufficient`, `stop_empty`, `stop_max_hops`, and `stop_insufficient`. `stop_sufficient` requires a judge decision of `sufficient=true` and at least one independent primary family. Empty evidence is reported as `stop_empty`.

Obsidian QMD uses deterministic relaxed queries when the initial BM25 search returns fewer than two hits. If QMD returns no usable hit, the local read-only fallback performs a path-only scan of up to 4,000 Markdown files, then reads at most 500 note bodies when more candidates are needed. Every local path is confined to the configured vault roots, and prompt-injection screening runs on every evidence item before delivery.

- `auto`: Balanced multi-hop verification.
- `fast`: Single-hop low-latency lookup (skips model-search scouts unless explicitly requested).
- `batch`: Full multi-hop verification returning a single final JSON report.
- `staged`: Progressive NDJSON streaming (`plan_ready` -> `scout_leads` with `preliminary_unverified: true` -> `hop_complete` / `checkpoint` -> `final_report` with `preliminary_unverified: false`).

---

## Configuration (`~/.config/wrr/profile.json`) & Secret Management

WRR keeps all user- and machine-specific paths outside the repository. Configuration precedence is:

1. **Explicit environment variables** (`WRR_*`, `GOOGLE_API_KEY`, `LINEAR_API_KEY`, etc.)
2. **User profile JSON** (`WRR_PROFILE_PATH`, defaulting to `$HOME/.config/wrr/profile.json` on Unix or `%USERPROFILE%\.config\wrr\profile.json` on Windows — keep permissions `0600`)
3. **Generic public-safe defaults** (`local_judge_url = "http://127.0.0.1:8088/v1"`, `obsidian_vault_path = null`)

### Example `profile.json` Schema

```json
{
  "obsidian_vault_path": "/path/to/your/obsidian-vault",
  "obsidian_collections": ["vault-core", "vault-streams", "vault-self", "vault-archive"],
  "local_judge_url": "http://127.0.0.1:8088/v1",
  "local_judge_model": "Qwen3.5-27B",
  "local_judge_api_key_envs": ["WRR_LOCAL_API_KEY"],
  "planner_url": "http://127.0.0.1:8088/v1",
  "planner_model": "Qwen3.5-27B",
  "magpie_url": "https://<TRUSTED_GATEWAY>/v1",
  "sops_bundle_path": "~/.config/wrr/secrets.sops.json",
  "env_file_path": "~/.config/wrr/.env",
  "op_env_path": "~/.config/wrr/op-service-account.env",
  "op_secret_refs": {
    "GEMINI_API_KEY": "<1P_VAULT>/<1P_ITEM>/credential",
    "MAGPIE_API_KEY": "<1P_VAULT>/<1P_ITEM>/password"
  },
  "opencli_remote_ssh": null,
  "hindsight_url": "http://127.0.0.1:18888",
  "hindsight_bank": "default",
  "mcporter_catalog_path": "~/.mcporter/catalog.json",
  "cache_dir": null,
  "remote_serve_url": null,
  "remote_serve_urls": [
    "http://hub.lan.example:18991",
    "http://hub.vpn.example:18991"
  ],
  "deepseek_anthropic_url": null,
  "grok_relay_urls": [
    "https://relay-primary.example/v1",
    "https://relay-backup.example/v1"
  ],
  "grok_relay_model": "grok-4.2",
  "grok_prefer_opencli": false,
  "grok_allow_opencli_fallback": true
}
```

### Remote Hub Bridge (`remote_serve_urls` & `--remote`)

- **Ordered Failover**: Configure `remote_serve_url` and/or `remote_serve_urls` in `~/.config/wrr/profile.json` (or override via `WRR_REMOTE_URL` / `WRR_REMOTE_SERVE_URLS`). WRR probes `GET /v1/health` with a `1.5s` connect timeout and `Authorization: Bearer <WRR_SERVE_TOKEN>` (resolved via `SecretStore`) and caches the first reachable hub for the run.
- Both commands accept --remote-mode auto (the default), prefer-remote, local-only and remote-only. Auto uses remote_preferred_sources, an empty list by default. Set WRR_REMOTE_PREFERRED_SOURCES to a comma-separated list such as opencli,agent_reach,monid:* to override it. The same matching rules apply as for disabled_sources.
- Use --remote [URL] for remote preference on all sources. It conflicts with local-only. Remote-only disallows local retries. For connection failures, timeouts and server errors, remote_fallback_to_local defaults to true and WRR_REMOTE_FALLBACK_TO_LOCAL overrides it. Authentication failures never trigger a local retry. A successful empty response retains its route in source_metadata.
- Setting disable_remote_fallback or listing obsidian_vault_roots locks both commands and doctor to local access. The server never forwards requests to another hub. Doctor reports masked endpoints and per-source fallback readiness. If QMD fails, configured vaults support bounded read-only Markdown search.
- **Transparent Fallback**: When local `obsidian_vault_path` is unset/missing or local Linear credentials/CLIs are absent, `obsidian_qmd` and `linear` transparently forward to the hub while preserving canonical `obsidian:<relative_path>` and `linear:<key>` `source_family` identifiers. When offline/unreachable, probes degrade cleanly without breaking local queries.

### Fail-Closed Isolation Profiles

Run WRR against a scoped profile with `wrr --profile <path> <command>` (equivalent to `WRR_PROFILE_PATH=<path>`; the flag wins). An explicitly selected profile must exist, parse, and contain only known keys; a missing file or unknown key (e.g. a typo such as `disabled_source`) is a hard error. Fields left out of an explicit profile use the generic defaults and are never read from the default `~/.config/wrr/profile.json`.

All isolation fields default to off, so existing profiles behave exactly as before:

```json
{
  "obsidian_vault_path": null,
  "obsidian_vault_roots": ["/data/vaults/tenant-a", "/data/vaults/shared"],
  "obsidian_collections": ["tenant-a", "shared"],
  "obsidian_query_all_collections": true,
  "disable_remote_fallback": true,
  "remote_serve_urls": [],
  "disabled_sources": ["linear", "hindsight", "sag"]
}
```

- `obsidian_vault_roots`: allowed vault roots, merged after `obsidian_vault_path` and deduplicated. Setting it enables **isolation mode**: every note read (`open`, search hit readback, local scan, backlinks) is resolved with `canonicalize` and must sit inside an allowed root, compared by path component (`/data/vaults/shared-evil` never matches `/data/vaults/shared`). Absolute paths outside the roots, `../` traversal, symlinks that resolve outside the roots, and paths that do not exist are refused. Relative paths are tried against each root in order. Without the profile field, `WRR_OBSIDIAN_VAULT_ROOTS` supplies the roots, separated by the OS path-list separator like `PATH` (`:` on Unix, `;` on Windows).
- `obsidian_query_all_collections`: query every collection in `obsidian_collections` (BM25 and the sparse-hit `vsearch` fallback), interleave the results, and deduplicate across collections by canonical path.
- `disable_remote_fallback`: `obsidian_qmd` and `linear` return a "local unreachable ... fail-closed" error instead of contacting `remote_serve_urls`; `WRR_REMOTE_URL` / `WRR_REMOTE_SERVE_URLS` cannot re-enable the hub and `--remote` is refused. It also enables isolation mode.
- `disabled_sources`: source IDs that are removed from default routing, refused when passed to `--sources` (the whole query fails before any call), refused by `open` identifier/URL detection (e.g. `ENG-123`, `linear.app/...` URLs), and reported by `doctor` with status `disabled` without being probed. Matching ignores case and surrounding whitespace. An entry matches its exact ID and every ID nested below it with `:` (`monid:x` also blocks `monid:x:/free/x/search`; `monid:x` does not block `monid:xy`). A trailing `:*` disables a whole family (`composio:*`, `monid:*`). When the whole family or any member of `composio` / `monid` is disabled, the shared family calls are skipped before any request: query-time Composio discovery, the Monid `inspect` pre-flight for a disabled endpoint, and the `doctor --live` Composio/Monid probes (which then report offline status). Explicitly executing a family member that remains enabled still performs the discovery that member needs; disable the family to rule that out.
- When a profile sets `disable_remote_fallback` or `obsidian_vault_roots`, it is authoritative: `WRR_OBSIDIAN_VAULT`, `WRR_OBSIDIAN_VAULT_ROOTS`, `WRR_OBSIDIAN_COLLECTIONS`, `WRR_REMOTE_URL`, and `WRR_REMOTE_SERVE_URLS` are ignored, so an inherited environment cannot widen the scope. Isolation mode never forwards Obsidian queries or opens to a remote hub and refuses explicit `--remote`, even when `disable_remote_fallback` is false.
- `--profile` / `WRR_PROFILE_PATH` values are used verbatim (only a leading `~/` is expanded); an empty or whitespace-only value is an error. `disabled_sources` entries must not contain whitespace or end with `:`, and `*` is only valid as a trailing `:*`.
- The explicit profile is validated once at startup and pinned for the whole process; deleting or editing the file mid-run does not change the active configuration.
- Threat model: confinement protects against paths and symlinks that point outside the roots. It does not defend against a writer inside an allowed vault (hard links to outside files, or swapping a path component between the check and the read).

### Zero-Plaintext Secret Resolution

`SecretStore` resolves credentials strictly in memory without writing decrypted secrets to disk:
1. Process environment variables (`TAVILY_API_KEY`, `BRAVE_API_KEY`, `BRAVE_SEARCH_API_KEY`, `BOCHA_API_KEY`, `GOOGLE_API_KEY`, `GEMINI_API_KEY`, `OAIPRO_API_KEY`, `DEEPSEEK_API_KEY`, `XAI_API_KEY`, `GROK_RELAY_API_KEY`, `LINEAR_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, `WRR_LOCAL_API_KEY`, `WRR_SERVE_TOKEN`)
2. Optional local `.env` file (`WRR_ENV_FILE` or `env_file_path` in `profile.json`)
3. Optional SOPS + age encrypted JSON bundle (`WRR_SOPS_BUNDLE` or `sops_bundle_path`, decrypted in memory via `sops --decrypt`)
4. Optional non-interactive 1Password Service Account (`OP_SERVICE_ACCOUNT_TOKEN` from env or `op_env_path`, with `OP_BIOMETRIC_UNLOCK_ENABLED=false` and `op_secret_refs` entries). `wrr research` requires `op_secret_refs.MAGPIE_API_KEY` with one explicit field segment; it resolves only that configured field when exactly one matching item field has a non-empty value (no field fallback) and never falls back to steps 1–3 for that credential.

When `GITHUB_TOKEN` or `GH_TOKEN` is resolved via `SecretStore`, `github` executes queries and `wrr open https://github.com/<owner>/<repo>[/...]` directly over authenticated GitHub REST without requiring the `gh` CLI.

All child subprocesses have `OP_*`, `SOPS_AGE_*`, `WRR_SERVE_TOKEN`, and `WRR_SAG_TOKEN` stripped from their environment before launch.

---

## Cross-Platform Build & Verification

WRR compiles natively on **macOS**, **Linux**, and **Windows (`x86_64-pc-windows-msvc`)** with zero runtime Homebrew or OpenSSL dependencies (`reqwest` uses `rustls-tls`).

### macOS / Linux

```bash
cargo test
cargo build --release
./target/release/wrr --version
./target/release/wrr doctor --json
```

### Windows (PowerShell / MSVC)

```powershell
cargo test
cargo build --release
.\target\release\wrr.exe --version
.\target\release\wrr.exe doctor --json
```

---

## License

[MIT](LICENSE)
