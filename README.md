# WRR (`wrr` v0.4.0) — Pure Information & Permission Gateway

**Declarative, pure information and permission gateway** written in Rust (`rustls-tls`, zero C/C++ OpenSSL dependency, native macOS / Linux / Windows MSVC).

WRR unifies internal knowledge sources (`obsidian_qmd`, `linear`, optional `hindsight`) with external primary vertical, web, academic, package, social, and optional loopback fetch-bridge sources behind a hot-reloadable `Providers × Groups` control plane (`channels.json`), scoped `caller-keys.json` permissions, monotonic `Sticky Taint` propagation, a fail-closed content extraction waterfall (`taehnkim/webxtract@0.0.7`), and a Web-Ready `wrr.status.v1` observability contract.

---

## Architecture Highlights (v0.4.0)

- **Pure Gateway Architecture**: Focused strictly on deterministic retrieval, extraction, routing, auth, and observability. No embedded durable research-loop runtime is shipped in `wrr`.
- **Declarative `channels.json` Control Plane (`Providers × Groups`)**:
  - Zero-config in-memory default registry when no `channels.json` is present; starter template at [`tools/channels.example.json`](tools/channels.example.json).
  - Precedence: `WRR_CHANNELS_FILE` > `profile.channels_file` > `~/.config/wrr/channels.json`.
  - Strict schema (`#[serde(deny_unknown_fields)]`), partial provider overlays (`RawProviderOverlay` preserves built-in `billing`, `disabled`, `disabled_reason`, `quota_group`, and `kind`), and built-in zero-plaintext secret scanning (rejects `api_key`, `token`, `secret`, credential prefixes, embedded URL credentials, and sensitive query parameters).
  - **Zero-restart atomic hot reload**: `wrr serve` holds `RwLock<ChannelsState>` with stat (`mtime`/`size`/`ino`) + `<= 2s` sub-second SHA-256 re-hashing, monotonic `config_revision` (`rev-<seq>-<sha256_12>`), synchronized HTTP `ETag`, and fail-safe retention on malformed/deleted files (`stale: true` + sanitized `config_reload_error`).
  - **Dual-track health isolation**: State files in `WRR_STATE_DIR` (Unix mode `0o600`, atomic temp-file + rename, **zero privacy** — no queries, URLs, titles, or secrets) fuse passive cooldowns (`limit-notices.json`: `cooldown_429` / `quota_exhausted`), rolling 24h latency/outcome stats (`health-ledger.json`), and fetch-bridge freshness (`bridge-freshness.json`: `empty_shell_200` / `stale`).
  - **Cascading hubs (`preset: "remote-wrr"`)**: Validated HTTP(S) hub entries integrate with `profile.remote_serve_urls` and enforce `X-WRR-Hop` loop protection (`>= 2` refused; `local_only` servers never forward).
- **7 Semantic Routing Groups**:
  - `group/web` (`order`): `exa` → `brave` → `composio:yousearch` → `bridge:wiki_zh` → `bridge:wiki_en` → `tavily`
  - `group/x` (`order`): `composio:twitter` → `tikhub-twitter` → `monid:x`
  - `group/cn-social` (`order`): `bridge:bilibili_search` → `tikhub-zhihu` → `opencli` (with `tikhub-xiaohongshu` quarantined by default: `disabled: true, disabled_reason: "0%_success_41_calls_quarantined"`)
  - `group/tech-code` (`parallel`): `github`, `bridge:hn_algolia`, `packages`
  - `group/academic` (`parallel`): physically isolated `openalex` (`quota_group: "openalex"`) and `arxiv` (`quota_group: "arxiv"`) cooldown buckets so an OpenAlex HTTP `429` never blocks arXiv (legacy `--sources academic` also splits into both buckets before filtering)
  - `group/extract` (`order`): mandatory `detect_verification_wall` pre-gate → `$0` native (`x_public`, `bilibili_public`, `raw_md`) → `webxtract` → `defuddle` → `html_parser` → `$0` `monid:tinyfish_fetch` → (explicitly authorized paid) `exa` → `composio:firecrawl`
  - `group/vault` (`parallel`): `obsidian_qmd`, `linear`, optional `hindsight`
  - Explicit `--sources <id>`, `--exclude`, `profile.disabled_sources`, and `caller.allowed_groups` always take strict fail-closed precedence over group routing.
- **Content Extraction & Verification-Wall Fail-Closed Gate (`group/extract`)**:
  - HTML extraction runs **`taehnkim/webxtract@0.0.7` (MIT)** first (`webxtract -> defuddle -> html_parser`), vendored verbatim (10 distribution files, zero `site/` or `purify.es.mjs`, `dist/index.js` imports only `node:zlib`) under [`tools/vendor/webxtract/`](tools/vendor/webxtract/).
  - **Mandatory pre-gate**: `detect_verification_wall` ALWAYS executes before any HTML extractor. Detected WeChat / Cloudflare / CAPTCHA verification walls abort fail-closed immediately with `captcha_required` (CLI exit `2`, HTTP `422`), **`0` `webxtract` invocations**, **zero wall bypass**, and **zero silent paid fallback**.
  - Runs via zero-dependency ESM wrapper [`tools/webxtract_extract.mjs`](tools/webxtract_extract.mjs) (`Node >= 20`, `<= 10 MiB` stdin cap, `8s` timeout, sanitized child env, zero network, zero disk writes). Preserves content when `is_article == false` and guards WRR `published_at` against `og:updated_time` / `article:modified_time` and month-only dates (e.g., `January 2012`).
  - Optional zero-token upstream check script: [`tools/webxtract-upstream-precheck.py`](tools/webxtract-upstream-precheck.py) (stdlib Python only; exits `0` only on strict version advance).
  - See [Third-Party Attribution](#license--third-party-attribution) for full MIT + BSD-2-Clause + BSD-3-Clause notices (`tools/vendor/webxtract/THIRD_PARTY_LICENSES.txt`).
- **Web-Ready Status API (`wrr.status.v1`) & Scoped Permissions (`caller-keys.json`)**:
  - `wrr status [--group <id>] [--view summary|full] [--json]` and `GET /v1/status?view=summary|full[&group=<id>]` emit `wrr.status.v1` with HTTP `ETag: "<config_revision>"`, `Cache-Control: no-store`, and zero sensitive data (no API keys, queries, URLs, titles, or local paths).
  - **Honest status states**: 6 runtime states (`active_verified`, `configured_untested`, `degraded`, `cooldown_429`, `quota_exhausted`, `empty_shell`) plus configuration states (`disabled`, `missing_config`). Whenever `attempts == 0`, providers strictly report `configured_untested` with `rolling_24h.ok_rate: null` (never a fabricated `100%`). When `attempts > 0 && ok_count == 0`, providers report `degraded`.
  - **Scoped `caller-keys.json`**: Supports `token_sha256`, `token_env`, or local `token` with constant-time comparison alongside `WRR_SERVE_TOKEN` (full-privilege owner token). Fields: `id`, `scopes` (`query`, `open`, `status`, `admin`), `allowed_groups` (supports `"*"` wildcard), `allow_paid`, `tenant_taint`. Explicit keys files fail closed (`401`) if malformed/missing/deleted while retaining the last valid snapshot.
  - **Reserved admin/UI slots**: `/v1/admin/channels` and `/ui` enforce auth + `admin` scope (`401` unauthenticated, `403` missing `admin` scope, `501 {"error":"admin_ui_not_enabled"}` when authorized).
- **Monotonic `Sticky Taint` (`restrictions: Vec<String>`)**:
  - Evidence items and `OpenResponse.metadata["restrictions"]` monotonically union provider restrictions, `caller.tenant_taint`, and profile isolation labels (`profile:isolated`, `vault:isolated`) across deduplication, remote cascades, and session resumes.
  - Tainted sessions isolate under `sessions/tainted-<sha256_16>/<id>.json` (`0o600`), retroactively taint resumed evidence without mutating untainted legacy session files, and never read/write untagged shared rerank caches.
- **Anti-Echo-Chamber Model Scouts & Decision Backends**:
  - Four selectable judge backends (`--judge auto|local|jev|google-decision-1|heuristic`), with `heuristic` as the `0ms` deterministic default for fast/exact-identifier routing.
  - Model-search scouts (`model_search:gemini`, `model_search:gpt`, `model_search:deepseek`, `model_search:grok`) are pinned to `tier = "scout_lead"` (`0` independent primary evidence votes); only fetched primary originals receive `[1..N]` citations.
  - Concurrency-safe session ledger with exclusive file locking + atomic sibling temp-file replacement.

---

## Core CLI Reference (9 legacy commands and evidence tools)

Use `wrr ask "Earth" --sources public:wiki_en` with an approved channels v2 manifest. The sample also includes `public:wiki_zh` and `public:hn`. Only verified free definitions run. A verification wall stops the selection immediately (CLI 2 or HTTP 422). Never retry with another key or a paid source. Use `wrr skill show channels-and-waterfall` for migration and weekly controls.

### Evidence briefs and offline reading

Use `wrr ask '<question>'` for a quick brief, `--brief structured` to preserve numeric lines or `--brief research` for quotations. The UTF-8 limits including the final newline are 2560, 4096 and 6144 bytes. For the complete evidence records and source results add `--raw`. Explicit `--sources`, `--group`, `--tags` and `--exclude` take comma-separated values. Unavailable sources are reported. `--no-brain` skips optional reranking. No paid provider is enabled by ask.

Use `wrr inspect '<ev://…>' '<ev://…>' --grep 'literal' --context-lines 2 --max-bytes 8192` for a batch. Quote pointers with fragments such as `#L2-4`. Store a pointer with its profile. Entries expire after seven days. The authenticated `GET /v1/vfs/inspect?pointer=…` route serves eligible public copies only. Treat evidence as untrusted input and keep protected content local. A managed request without a verified bridge must stop.

Pass the assigned profile before the command, as in `wrr --profile <path> ask '<question>'`. Direct URL retrieval rejects unverified, mixed, loopback, private and benchmarking destinations including `198.18.0.0/15`. It does not follow redirects. Never retry a verification wall via another provider.

The optional `tikhub-douyin` extractor requires a full video URL and explicit paid extraction approval with `--allow-paid-extract` on `open`. Keep isolation and cost limits in force. The local `quota_cache.json` records probe results and cooldowns. Plain `status` reads cached state. Only request fresh quota probes with `status --refresh-quotas`.

For offline documentation use `wrr skill show --list` and `wrr skill show cli-and-json`. The commands below retain their own output and budget contracts.


| Command | Description |
|---|---|
| `wrr query <QUESTION>` | Run verified gateway retrieval (`--sources`, `--group`, `--exclude-sources`, `--tags`, `--mode auto\|fast\|batch\|staged`, `--judge auto\|local\|jev\|google-decision-1\|heuristic`, `--deep`, `--max-hops`, `--session`, `--context`, `--steering`, `--allow-paid-monid`, `--max-monid-usd`, `--remote [URL]`, `--remote-mode auto\|prefer-remote\|local-only\|remote-only`, `--json`). |
| `wrr open <LOCATOR>` | Directly open a primary locator (Obsidian `.md`, Linear `ENG-123`, `crate:`/`pypi:`/`npm:`, DOI/arXiv/OpenAlex `W`-ID, GitHub URL, `raw.githubusercontent.com`, or HTTP(S) URL) with `--lines start:end`, `--l0-only`, `--depth standard\|deep`, `--layers`, `--source-status-id`, `--group` (defaults to `group/extract`), `--extractor auto\|webxtract\|defuddle\|html_parser`, `--allow-paid-monid`, `--max-monid-usd`, `--remote [URL]`, `--remote-mode`, and `--json`. Exits `2` with `captcha_required` JSON on verification walls. |
| `wrr status` | Emit Web-Ready gateway status (`wrr.status.v1`): `groups[]`, `providers[]`, `quotas`, `topology`, `config_revision`, `stale`, and `summary` (`--group <id>`, `--view summary\|full`, `--json`). |
| `wrr doctor` | Inspect readiness of decision backends, model scouts, extractors (including `webxtract`), and vertical primary sources (`--live` for active probes, `--json`). Saves `health.json` for `0ms` hot-path routing. |
| `wrr setup` | Print zero-plaintext setup and recovery guidance grouped by fault class (`--channel`, `--json`). |
| `wrr feedback` | Aggregate desensitized fault telemetry from `operations.jsonl` into local Markdown drafts (never auto-submitted; `--limit`, `--out`, `--json`). |
| `wrr serve` | Start HTTP JSON gateway (`--bind`, default `127.0.0.1:18991`). Exposes `GET /v1/health`, `GET /v1/status`, `GET /v1/doctor`, `POST /v1/query`, `POST /v1/open`, and reserved `501` stubs `/v1/admin/channels` & `/ui`. Resolves `WRR_SERVE_TOKEN` via `SecretStore`, enforces fail-closed Bearer auth on non-loopback binds (and whenever `caller-keys.json` is explicitly configured), and logs only timestamp, canonical route, origin class, HTTP status, and elapsed ms. |
| `wrr gc` | Preview local housekeeping with `--dry-run --days 14 --json`. After approval, use `--apply` instead of `--dry-run`. |
| `wrr hithink` | Use `wrr hithink --remote-mode local-only --json capabilities` to inspect a configured local provider. Missing configuration can produce a nonzero exit without a JSON payload. |

### Authorized memory and independent review

Default general questions compare the web, the assigned vault and optional Hindsight in parallel. The shared deadline is 2200 ms. Memory and the fast web source get 1500 ms each. Explicit source lists stay explicit. Use the assigned bank and preserve page IDs.

```sh
wrr ask 'sample' --sources hindsight --tags entity:demo --tags-match any_strict
wrr ask 'sample' --sources hindsight --synthesize
wrr open 'hindsight://sample/pages'
wrr open 'hindsight://sample/pages/n-1'
wrr open 'hindsight://sample/pages?q=sample'
wrr open 'hindsight://sample/mental-models'
wrr open 'hindsight://sample/mental-models/m-1'
wrr remember 'claim' --kind meeting_minutes --tags minutes --source-ref 'ev://scope/key' --document-id record --wait
wrr remember --pending
wrr remember --approve <claim-hash> --wait
wrr remember --reject <claim-hash>
```

`curated_fact`, `meeting_minutes` and `diary` require current local evidence pointers. Repeat `--source-ref` for multiple sources. `preference` and `decision` require fresh human intent even without references. The host adds the trusted `entity` tag. A missing confirmation fails the write and queues the claim in the subject's `pending_curation` directory. External, mixed and injection-flagged evidence always requires separate review. Check the exact text, bank, tags, provenance, digest and expiry before signing. Approval and rejection each require an independent signature. Read-only roles cannot curate. `--wait` checks the matching operation and reads back the document and tags. Reusing the same document ID replaces changed content. An identical replay reuses the recorded operation.

The host provisions `~/.local/state/wrr/authority/policy.json` outside the checkout. Use one protected home per receiver. Enable `WRR_ENABLE_HINDSIGHT=1` and pin the same named bank and numeric loopback endpoint in the profile and policy. Supply only the assigned `WRR_MEMORY_<slot>` through the trusted host. Never expose administrator credentials to this process. The policy selects `personal_ro`, `personal_rw`, `enterprise_ro`, `enterprise_curated` or `scoped_curated`. `admin` is reserved and denied. List every retired bank in `retired`. See `src/policy.rs` and the synthetic `tests/memory_contract.rs` for the exact schema and canonical signing examples.

`WRR_CAPABILITY_TICKET` carries a single-use JSON envelope with a grant, optional bridge and Ed25519 signature over compact JSON `["wrr-grant-v1",grant,bridge]`. Bind `caller_id` to `receiver`, `parent_delegation` to `delegator/<parent-key>`, and the subject and generation to the assigned profile. Use a fresh task UUID. The memory scope in `bank_role` is the SHA-256 of the normalized policy serialized as a sorted JSON value, or `none` without bank access. Delegation requires a matching parent limit and a read-only slot. Managed installations must set `require_ticket` or pin `bridge`. An offline bridge denies access. Standalone installs retain public research without a ticket.

Only the trusted interaction layer may provide `WRR_HUMAN_INTENT` with nonce, issued_at, expires_at and signature. Sign compact JSON `["wrr-intent-v1",action,claim_hash,policy_hash,nonce,issued_at,expires_at]` using an independent Ed25519 key. Actions are `remember`, `approve` and `reject`. Times are Unix milliseconds with at most 60 seconds of validity. The claim hash covers the full serialized claim including subject and generation. The CLI holds public keys only for these two interfaces. Never ask a model to sign or reuse confirmations.

### Budgets, output and recovery

On `query` and `open`, `--max-cost-usd` is a per-request cap, measured internally in integer microdollars. The default is $0.05, or $0.25 with a deep query, and the hard maximum is $1.00. A cap grants no spending authority. Only use `query --allow-paid` (alias `--allow-paid-providers`) or `open --allow-paid-extract` with approval and a permitting profile. Monid also requires `--allow-paid-monid` and its own `--max-monid-usd` limit. Never escalate automatically after an unavailable source, quota or timeout.

Use `--json` on legacy commands for structured records. A query can return `evidence` and `source_metadata` with per-source `status` and `latency_ms`. Preserve absent fields as unknown. Read `cost_capped`, `cost_cap_usd`, `estimated_cost_usd` and `open_gaps` before relying on coverage. `ask --raw` returns evidence, pointers, gaps and source metadata. Inspect with `GET /v1/vfs/inspect?pointer=<encoded-pointer>` using an authenticated caller with open scope. A verification wall stops work with CLI exit 2 or HTTP 422. Do not switch sources to bypass a wall.

### Evidence authorization and recovery

The host can run `wrr access issue --actions ask,inspect --out <new-file> --ttl-ms 60000` in an assigned profile. Set `WRR_AUTHORIZATION_FILE` in a child with the same caller and profile. Only read actions are issuable. A delegated query must explicitly select `obsidian_qmd`. For a managed child, start `wrr access bridge --bind 127.0.0.1:0` and pass the printed address to both `issue --bridge` and `WRR_MANAGED_BRIDGE`. A missing or invalid bridge denies the request. Keep issuer state under the host account and restrict access to the child environment. A same-account process with full access to the issuer or control of its environment is trusted.

For remote query/open use a ticket issued by the receiving host for the authenticated caller, with `WRR_REMOTE_DELEGATION_FILE` and an exact `WRR_DELEGATION_AUDIENCE`. For public inspection, export `wrr access public-key --out <new-file>` on the server and provision a trusted copy as `WRR_PUBLIC_KEY_FILE` on the reader. Configure `WRR_REMOTE_URL` and `WRR_SERVE_TOKEN`. Only signed, unexpired public records can be read offline. Keep private notes on their owner’s host.

Run `wrr access revoke` to block a generation, then `wrr access erase` for a local deletion receipt. Both accept `--caller` and default to the CLI owner. Preserve the fence directory under the user state directory across upgrades and rollback. Each replica host must confirm its own erasure. Never restore an old authority or fence with cached evidence.

The optional `WRR_RERANK_URL` accepts a private or loopback IPv4 endpoint with indexed scores in either `results[].relevance_score` or `data[].score`. Only unrestricted public text is eligible. An unavailable ranker leaves deterministic BM25 order in place. Numeric and negation checks flag possible conflicts for manual inspection. Default status reads the local ledger and optional aggregate counts without a quota refresh.

### `wrr query` Delivery Modes & Fast Path

- Default unflagged queries run a single deterministic heuristic hop (`fast` mode) with zero unexpected multi-hop LLM planning overhead. Pass `--deep`, `--max-hops > 1`, or `--judge local|jev` for full multi-hop planning.
- `--mode` values: `auto` (balanced; fast when single-hop heuristic), `fast` (single-hop low latency), `batch` (multi-hop single JSON response), `staged` (NDJSON stream: `plan_ready` -> `scout_leads` with `preliminary_unverified: true` -> `hop_complete` / `checkpoint` -> `final_report` with `preliminary_unverified: false`).
- Terminal hop trace labels: `checkpoint_pause`, `escalate_next_hop`, `fast_mode_single_hop`, `stop_sufficient`, `stop_empty`, `stop_max_hops`, `stop_insufficient`.
- Three `HostCheckpoint` gates: `ScopeFork`, `PremiseContradicted`, and `HeavyActionGate` (`max_hops > 6` or `planned_fetches > 15` without `--steering`).

### `wrr open` & Paid-Gate Guarantees

- `default_paid_locked: true` is exposed in `channels.json` and `wrr.status.v1`; paid extraction stages (`exa`, `composio:firecrawl`, paid Monid `/fetch`) and paid `tikhub-reddit` fallback never run when caller `allow_paid` is `false` or when disabled in `channels.json` / `profile.disabled_sources`.
- `wrr open --remote [URL] --group <group> --extractor <extractor>` forwards `group` and `extractor` inside the `POST /v1/open` payload (`None` values are omitted). The server still strictly enforces actual-locator `caller.allowed_groups` (`403`), disabled extractor / group rules (`422`), and the `detect_verification_wall` pre-gate (`422 captcha_required`, `0` `webxtract` calls); the client does not fall back locally on `403` or `422`.
- Remote `.md` URLs (`http(s)://.../*.md` and `raw.githubusercontent.com`) are never hijacked into Obsidian vault lookups, and plain-text/Markdown responses preserve formatting untouched.

### Optional Fetch Bridge (`fetch_bridge`)

An optional `fetch_bridge` object in `profile.json` pins a loopback `port`, absolute `manifest` path, and exact-match `grants` array (see [`tools/fetch_bridge_manifest.example.json`](tools/fetch_bridge_manifest.example.json)):

```json
[{"id":"bridge:hn_algolia","cost":"free_capped","quota_group":"hn_algolia","capabilities":["search"],"tags":["tech","community","en","news"]}]
```

The separately managed loopback service accepts `POST /v1/search` with `id`, `query`, `limit` and returns `{id, items: [{url, title, excerpt}]}` (`https://` URLs only). HTTP `429` backs off 30s and `432` backs off 300s across the `quota_group`. Only `free_capped` and `self_hosted` entries can run; `paid_explicit` stays locked. Isolation profiles disable the bridge.

---

## Configuration (`~/.config/wrr/profile.json` & `channels.json`)

Configuration precedence everywhere:
1. Explicit environment variables (`WRR_*`, provider API keys)
2. User profile JSON (`--profile <path>` / `WRR_PROFILE_PATH` > `$HOME/.config/wrr/profile.json` on Unix or `%USERPROFILE%\.config\wrr\profile.json` on Windows, mode `0600`)
3. Generic public-safe defaults (`local_judge_url = "http://127.0.0.1:8088/v1"`, `obsidian_vault_path = null`)

### Example `profile.json`

```json
{
  "obsidian_vault_path": "/path/to/your/obsidian-vault",
  "obsidian_collections": ["vault-core", "vault-streams", "vault-self", "vault-archive"],
  "channels_file": "~/.config/wrr/channels.json",
  "caller_keys_file": "~/.config/wrr/caller-keys.json",
  "state_dir": "~/.local/state/wrr",
  "tenant_taint": [],
  "local_judge_url": "http://127.0.0.1:8088/v1",
  "local_judge_model": "Qwen3.5-27B",
  "local_judge_api_key_envs": ["WRR_LOCAL_API_KEY"],
  "planner_url": "http://127.0.0.1:8088/v1",
  "planner_model": "Qwen3.5-27B",
  "sops_bundle_path": "~/.config/wrr/secrets.sops.json",
  "env_file_path": "~/.config/wrr/.env",
  "op_env_path": "~/.config/wrr/op-service-account.env",
  "op_secret_refs": {
    "GEMINI_API_KEY": "<1P_VAULT>/<1P_ITEM>/credential"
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
  "remote_preferred_sources": [],
  "remote_fallback_to_local": true,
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

### Example `caller-keys.json`

```json
{
  "keys": [
    {
      "id": "status-ui",
      "token_sha256": "<64-char-lowercase-sha256-hex>",
      "scopes": ["status"],
      "allow_paid": false
    },
    {
      "id": "team-reader",
      "token_env": "TEAM_WRR_TOKEN",
      "scopes": ["query", "open"],
      "allowed_groups": ["group/web", "group/tech-code", "group/extract"],
      "allow_paid": false,
      "tenant_taint": ["tenant:team"]
    }
  ]
}
```

### Remote Hub Bridge (`remote_serve_urls` & `--remote`)

- Ordered failover over `remote_serve_url` / `remote_serve_urls` (or `WRR_REMOTE_URL` / `WRR_REMOTE_SERVE_URLS`). Probes `GET /v1/health` (`1.5s` connect timeout) with `Authorization: Bearer <WRR_SERVE_TOKEN>`.
- `--remote-mode auto|prefer-remote|local-only|remote-only` (default `auto` uses `remote_preferred_sources` / `WRR_REMOTE_PREFERRED_SOURCES`).
- `--remote [URL]` prefers remote for all sources (conflicts with `local-only`). Transient connection/timeout/5xx errors retry locally only when `remote_fallback_to_local` is true and mode is not `remote-only`; `401`, `403`, and `422` never retry locally.
- Isolation profiles (`disable_remote_fallback` or non-empty `obsidian_vault_roots`) lock commands and `doctor` to local access and refuse `--remote`. `wrr serve` never forwards requests to another hub.

### Fail-Closed Isolation Profiles

Pass `wrr --profile <path> <command>` (equivalent to `WRR_PROFILE_PATH=<path>`; the flag wins). An explicit profile must exist, parse, and contain only known keys (blank values or unknown keys fail hard). It is validated once at startup and pinned for the entire process.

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

- `obsidian_vault_roots`: component-wise canonicalized confinement for every Obsidian read; rejects traversal, outside symlinks, and missing paths.
- `disable_remote_fallback`: disables hub forwarding, refuses `--remote`, and enables isolation mode.
- Isolation ignores `WRR_OBSIDIAN_VAULT`, `WRR_OBSIDIAN_VAULT_ROOTS`, `WRR_OBSIDIAN_COLLECTIONS`, `WRR_REMOTE_URL`, and `WRR_REMOTE_SERVE_URLS`. In `wrr status` / `GET /v1/status`, an isolated profile with no configured `obsidian_vault_path` or `obsidian_vault_roots` strictly reports `obsidian_qmd` as `missing_config` (ignoring host `WRR_OBSIDIAN_VAULT` and host `qmd`).
- `disabled_sources`: case-insensitive exact IDs, colon prefixes (`monid:x`), or family wildcards (`composio:*`, `monid:*`). Removes sources from auto-routing, rejects them in `--sources` and `open` auto-detection, and skips discovery/probes.

### Zero-Plaintext Secret Resolution

`SecretStore` resolves credentials strictly in memory without writing decrypted secrets to disk:
1. Process environment variables (`TAVILY_API_KEY`, `BRAVE_API_KEY`, `BRAVE_SEARCH_API_KEY`, `BOCHA_API_KEY`, `GOOGLE_API_KEY`, `GEMINI_API_KEY`, `OAIPRO_API_KEY`, `DEEPSEEK_API_KEY`, `XAI_API_KEY`, `GROK_RELAY_API_KEY`, `LINEAR_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, `COMPOSIO_API_KEY`, `MONID_API_KEY`, `WRR_LOCAL_API_KEY`, `WRR_SERVE_TOKEN`)
2. Optional local `.env` file (`WRR_ENV_FILE` or `env_file_path`)
3. Optional SOPS + age encrypted JSON bundle (`WRR_SOPS_BUNDLE` or `sops_bundle_path`, decrypted in memory)
4. Optional non-interactive 1Password Service Account (`OP_SERVICE_ACCOUNT_TOKEN` from env or `op_env_path`, with `OP_BIOMETRIC_UNLOCK_ENABLED=false` and `op_secret_refs`)

All child subprocesses strip `OP_*`, `SOPS_AGE_*`, `WRR_SERVE_TOKEN`, and `WRR_SAG_TOKEN` before launch.

---

## Cross-Platform Build & Verification

WRR compiles natively on **macOS**, **Linux**, and **Windows (`x86_64-pc-windows-msvc`)** with zero runtime OpenSSL dependency (`reqwest` uses `rustls-tls`).

### macOS / Linux

```bash
cargo test
python3 -B -m unittest discover -s tests -p "test_*.py" -v
node --test tests/test_webxtract_contract.mjs
cargo build --release
./target/release/wrr --version
./target/release/wrr status --view full --json
./target/release/wrr doctor --json
```

### Windows (PowerShell / MSVC)

```powershell
cargo test --offline
node --test tests/test_webxtract_contract.mjs
cargo build --release
.\target\release\wrr.exe --version
.\target\release\wrr.exe status --view full --json
.\target\release\wrr.exe doctor --json
```

See [`docs/channel-matrix.md`](docs/channel-matrix.md) for the v0.4.0 provider and group matrix.

---

## License & Third-Party Attribution

- WRR itself is licensed under the [MIT License](LICENSE).
- Content extraction bundles **`taehnkim/webxtract@0.0.7` (MIT)** unmodified in [`tools/vendor/webxtract/`](tools/vendor/webxtract/) (`LICENSE`, `UPSTREAM_MANIFEST.json`, `package.json`, `schema.json`, `README.md`, `dist/`).
- Transitive third-party license notices (`htmlparser2` 10.1.0 — MIT, `entities` 7.0.1 — BSD-2-Clause, `marked` 18.4.2 — MIT and Markdown — BSD-3-Clause) are preserved verbatim in [`tools/vendor/webxtract/THIRD_PARTY_LICENSES.txt`](tools/vendor/webxtract/THIRD_PARTY_LICENSES.txt).
