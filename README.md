# WRR Next (`wrr` v0.2.0)

**Multi-backend, decision-driven web & local research router microkernel** written in Rust.

WRR orchestrates equal-footing internal knowledge sources (Obsidian + QMD, Linear, optional SAG / Hindsight) alongside external primary vertical sources (GitHub, OpenAlex/arXiv 4D academic citation graphs, crates.io/PyPI/npm, Exa, Context7, OpenCLI, Agent-Reach, TikHub) and model-search scouts—enforcing strict primary-source verification and anti-echo-chamber guarantees.

---

## Architecture Highlights

- **Pluggable `DecisionJudge` + Decoupled `QueryPlanner`**:
  - Four judge backends selectable via `--judge auto|local|jev|google-decision-1|heuristic`:
    - `local`: OpenAI-compatible structured JSON judge + hot-swappable `QueryPlanner` slot (`WRR_LOCAL_*` / `WRR_PLANNER_*`).
    - `jev`: TypeSafe JEV CLI (`rerank`, `search`, `ask`) with prompt-injection screening.
    - `google-decision-1`: Google Generative Language Decisions REST (`gemini-decision-1`, `noul` with `true_description`/`false_description`).
    - `heuristic`: `0ms` deterministic exact-identifier router (DOI, arXiv, OpenAlex `W`-ID, Linear keys, package locators, GitHub URLs, Obsidian notes) and offline fallback.
- **Equal-Footing Internal + External Primary Sources**:
  - `obsidian_qmd` (read-only QMD + direct `.md` line-window readback, YAML frontmatter, wikilinks & backlinks), `linear` (GraphQL / `linear` CLI / `orca linear`), `github` (repos, code, issues, trending discovery), `academic` (OpenAlex + arXiv + Crossref/Semantic Scholar + bidirectional citation trails + retraction down-weighting), `packages` (`crates.io` / `PyPI` / `npm`), `opencli` (public-first + optional SSH fallback), `agent_reach` (`--backend public-web`), `exa`, `context7`, `tikhub-*`, plus optional read-only `sag` and `hindsight` slots.
- **0-Vote `ScoutLead` Echo-Chamber Defense**:
  - Model-search channels (`model_search:gemini`, `model_search:gpt`, `model_search:deepseek`, `model_search:grok`) are unconditionally pinned to `tier = "scout_lead"` (`0` independent evidence votes) and never receive `[1..N]` primary citations. Their extracted URLs are fetched as primary originals before counting as evidence.
- **Marginal-Gain Early-Stop Circuit Breaker**:
  - Starting at hop 2, if a hop yields `0` new independent primary `source_family` entries and resolves `0` open gaps, the loop halts immediately.
- **Three `HostCheckpoint` Gates**:
  - `ScopeFork`, `PremiseContradicted`, and `HeavyActionGate` (`max_hops > 6` or `planned_fetches > 15` without `--steering`).
- **Concurrency-Safe Session Ledger & Fail-Closed HTTP Server**:
  - Exclusive file locks (`flock` on Unix; `create_new` lockfile with backoff & stale-lock recovery on Windows) + atomic sibling temp-file replacement.
  - `wrr serve` enforces a fail-closed Bearer auth gate (`WRR_SERVE_TOKEN`) whenever binding a non-loopback address.

---

## CLI Reference

| Subcommand | Description |
|---|---|
| `wrr query <QUESTION>` | Run multi-source verified research (`--mode auto\|fast\|batch\|staged`, `--judge auto\|local\|jev\|google-decision-1\|heuristic`, `--sources`, `--session`, `--context`, `--steering`, `--max-hops`, `--json`). |
| `wrr open <LOCATOR>` | Directly inspect a primary locator (Obsidian `.md`, Linear `ENG-123`, `crate:`/`pypi:`/`npm:`, DOI/arXiv/OpenAlex `W`-ID, GitHub URL, or HTTP URL) with optional `--lines start:end` and `--json`. |
| `wrr doctor` | Inspect readiness of all decision backends, model scouts, and sources (`--live` for active probes, `--json`). Caches `health.json` for `0ms` hot-path routing. |
| `wrr serve` | Start lightweight HTTP JSON server (`GET /v1/health`, `GET /v1/doctor`, `POST /v1/open`, `POST /v1/query`). Defaults to `--bind 127.0.0.1:18991`; non-loopback requires `WRR_SERVE_TOKEN`. |
| `wrr setup` | Print zero-plaintext setup and recovery guidance grouped by fault class (`--channel`, `--json`). |
| `wrr feedback` | Aggregate desensitized telemetry from `operations.jsonl` into local Markdown issue drafts (never auto-submitted; `--limit`, `--out`, `--json`). |

### Delivery Modes (`--mode`)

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
  "magpie_url": null,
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
  "cache_dir": null
}
```

### Zero-Plaintext Secret Resolution

`SecretStore` resolves credentials strictly in memory without writing decrypted secrets to disk:
1. Process environment variables (`GOOGLE_API_KEY`, `GEMINI_API_KEY`, `OAIPRO_API_KEY`, `DEEPSEEK_API_KEY`, `XAI_API_KEY`, `LINEAR_API_KEY`, `WRR_LOCAL_API_KEY`, `WRR_SERVE_TOKEN`)
2. Optional local `.env` file (`WRR_ENV_FILE` or `env_file_path` in `profile.json`)
3. Optional SOPS + age encrypted JSON bundle (`WRR_SOPS_BUNDLE` or `sops_bundle_path`, decrypted in memory via `sops --decrypt`)
4. Optional non-interactive 1Password Service Account (`OP_SERVICE_ACCOUNT_TOKEN` from env or `op_env_path`, with `OP_BIOMETRIC_UNLOCK_ENABLED=false` and `op_secret_refs` entries)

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
