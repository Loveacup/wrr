# WRR Next 现役通道实测矩阵（Channel Matrix）

> **盘点日期**：2026-12-08（本机实测，只读探针，`wrr v0.2.4` 全量通道更新）  
> **安全边界**：本文档严守零明文凭据与零私有拓扑原则，仅记录抽象端点槽位、模型 ID、凭据引用方式、实测延迟、返回引用字段结构及故障分类（`missing_config` / `local_or_auth_fault` / `upstream_error` / `optional_unconfigured`）。

---

## 1. 多决策模型后端（DecisionJudge & QueryPlanner）

| 后端 ID | 类型 / 协议 | 实际端点 / CLI | 凭据槽位（内存解析） | 可用模型 | 实测状态 | 实测延迟 | 返回核心字段与说明 |
|---|---|---|---|---|---|---|---|
| `jev` | TypeSafe JEV CLI (`v0.25.1`) | `jev` (`~/.local/bin/jev`, `rerank` / `search` / `ask` / `doctor`) | OS Secret Store / 1P `<1P_VAULT>` (`<1P_ITEM>`) / `TYPESAFE_API_KEY` | TypeSafe hosted JEV | **ok** | `doctor`: 323ms<br>`rerank`: 489ms (API 318ms)<br>`search`: 706ms (API 303ms) | `rerank`: `screening` (`jev+local`/`local-only`), `selected_ids`, `dropped_injection_ids`, `scores.<id>.{relevance,injection}`, `answerable`。<br>`search`（入参须为 `question` + `results`）: 额外返回 `decision`, `sufficient`, `sufficiency`, `evidence_thin`, `next_query`。 |
| `google-decision-1` | Google Generative Language Decisions REST | `POST https://generativelanguage.googleapis.com/v1beta/decisions` | `GOOGLE_API_KEY` / `GEMINI_API_KEY` / 1P `<1P_VAULT>` (`<1P_ITEM>`, header `x-goog-api-key`) | `gemini-decision-1` | **ok** | 949ms | `questions.<id>` 传 `type: "noul"` + `criteria: {"true_description": "...", "false_description": "..."}`（旧字段 `true`/`false` 会触发 400）；返回 `answers.<id>.{type, noul, confidence}` 及 `usage`。 |
| `local` (LAN Judge) | OpenAI Chat Completions 兼容（局域网直连，绕过代理） | `<LAN_JUDGE_ENDPOINT>`（通过 `~/.config/wrr/profile.json` 或 `WRR_LOCAL_BASE_URL` 配置） | `WRR_LOCAL_API_KEY`（及 `profile.json` `local_judge_api_key_envs`） | `Qwen3.5-27B`（推荐默认）及同节点本地模型 | **ok** | `/models`: 25ms<br>`Qwen3.5-27B` JSON: **196ms** | 原生支持 `response_format: {"type": "json_object"}`，干净返回 JSON（无 reasoning 污染），同时作为 `QueryPlanner` 默认实现并支持通过环境变量/`profile.json` 热切至任意本机 3B~9B OpenAI 兼容小模型。 |
| `local` (localhost) | 本机推理端口 (`127.0.0.1:{8088,11434,8080,8000,1234}`) | `http://127.0.0.1:8088/v1`（公开默认） | 无 | 按本机常驻服务 | **missing_config**（未启动时） | <1ms | 若本机启动 Ollama / MLX / LM Studio / llama.cpp，可通过 `WRR_LOCAL_BASE_URL` / `WRR_PLANNER_BASE_URL` 即时接入。 |
| `local` (NAS LiteLLM) | 可选内部 LiteLLM 网关 | `<LAN_GATEWAY_ENDPOINT>` | 1P `<1P_VAULT>` (`<1P_ITEM>`) / `NAS_GATEWAY_API_KEY` | （当前不可达） | **upstream_error** | >5000ms (TCP/HTTP timeout) | 直连局域网端点（已绕过 HTTP_PROXY）连接超时，可选回退网关未响应时自动旁路。 |
| `local` (Magpie 网关) | 可选远程反向代理入口 | `<TAILSCALE_GATEWAY>`（`profile.json` `magpie_url`，未配置时为 `optional_unconfigured`） | 1P `<1P_VAULT>` (`<1P_ITEM>`) | （上游 502） | **upstream_error** | 30ms (HTTP 502) | 代理入口可达但后端不可达时返回 `HTTP 502`，自动走直连通道。 |
| `heuristic` | 内置确定性规则引擎 | 进程内 | 无 | N/A | **ok** | **0ms** | 精确标识符（DOI / arXiv ID / GitHub `owner/repo` / Obsidian 路径与双链 / URL）零延迟直达路由与离线降级兜底。 |

---

## 2. 四大模型搜索通道（Scout 探路层 — 硬编码 `ScoutLead` / `0` 独立证据票）

> **回音室防线原则**：模型搜索合成文本一律标记 `tier = ScoutLead`（`0` 独立证据票），仅用于提取底层原始引用链接汇入一手抓取候选池，绝不充当已验真证据。

| 模型家族 | 实测可用路径 | 端点与模型 ID | 凭据槽位 | 实测状态 | 实测延迟 | 是否真实联网并返回原始 Citations/Chunks URL | 备注与故障归因 |
|---|---|---|---|---|---|---|---|
| **Gemini Grounding** | Google 原生 REST | `POST https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent` + `tools: [{"google_search": {}}]` | `GOOGLE_API_KEY` / `GEMINI_API_KEY` / 1P `<1P_VAULT>` (`<1P_ITEM>`) | **ok** | **1950ms** | **是** — 返回 `candidates[0].groundingMetadata.groundingChunks[].web.{uri, title}`（Google grounding redirect URI 与来源标题） | `gemini-2.5-flash` / `gemini-2.0-flash` 已返回 404 下线；当前可用最新轻量模型为 `gemini-3.5-flash-lite` / `gemini-3.5-flash`。 |
| **GPT Web Search** | `oaipro` Responses API | `POST https://api.oaipro.com/v1/responses` + `model: "gpt-5.4-mini"` + `tools: [{"type": "web_search"}]` | `OAIPRO_API_KEY` / `OPENAI_API_KEY` | **ok** | **3404ms** | **是** — 返回 `output` 含 `web_search_call` 及 `message.content[].annotations[]` (`type: "url_citation"`, 含原始 `url` 与 `title`) | OpenAI 官方直连旧凭据实测 HTTP 401 (`local_or_auth_fault`)；`gpt-4o-search-preview` 返回 404 已废弃；`oaipro` Responses `gpt-5.4-mini` 实测返回真实实时引用。 |
| **DeepSeek** | DeepSeek 官方直连 API | `POST https://api.deepseek.com/v1/chat/completions` (`deepseek-flash` / `deepseek-v4-pro`) | `DEEPSEEK_API_KEY` / 1P `<1P_VAULT>` (`<1P_ITEM>`) | **degraded**（无原生联网引用） | `/models`: 800ms<br>chat: 2324ms | **否** — 官方 API 无原生联网 `citations` 字段（仅返回 `role` / `content` / `reasoning_content`） | 接口本身可用，但因不返回实时网页引用链接，仅作为知识线索/术语扩展辅助（`ScoutLead`，`0` 票），不伪装为实时联网搜索源。 |
| **Grok (xAI)** | 无直连密钥；第三方代理超时 | 直连：`missing_config`；中继代理 (`grok-3-deepsearch` / `grok-4`) | `XAI_API_KEY` | **missing_config**（直连）/<br>**upstream_error**（代理 25s 超时） | >25000ms (timeout) | **否**（未连通） | 待配置直连 `XAI_API_KEY` 后启用。 |

### 通道去重映射表（Direct vs 聚合网关）

| 逻辑能力 | 首选直连规范通道（Canonical Direct） | 可选网关聚合透传路径 | 去重规则 |
|---|---|---|---|
| 本地/LAN 判别模型 | `<LAN_JUDGE_ENDPOINT>` (`Qwen3.5-27B`) | `<TAILSCALE_GATEWAY>` -> `<LAN_GATEWAY_ENDPOINT>` -> `Qwen3.5-27B` | 归属同一后端家族，严禁同时并发请求直连与代理；代理异常时自动走直连。 |
| TypeSafe JEV | 本机 CLI `jev` (`~/.local/bin/jev`) | 网关透传 (`typesafe/jev-latest`) | 归属同一后端家族 `typesafe-jev`，优先本机 CLI（含本地 pattern injection 预筛）。 |
| Gemini Grounding | Google 原生 `generativelanguage.googleapis.com` (`gemini-3.5-flash-lite`) | 第三方中继 | 归属同一搜索家族 `google-search-grounding`，仅走原生直连以保留 `groundingMetadata.groundingChunks`。 |
| GPT Web Search | `oaipro` Responses API (`gpt-5.4-mini` + `web_search`) | OpenAI Direct / 网关 | 归属同一搜索家族 `openai-web-search`，仅走健康通道，避免重复计费与回音室自证。 |
| DeepSeek | `api.deepseek.com/v1` | 第三方中继 | 归属同一模型家族 `deepseek`，当前仅作非联网辅助线索，不重复发包。 |

---

## 3. 内部与外部垂直一手源（Primary Evidence Sources）

| 源 ID | 驱动方式 / 端点 | 实测状态 | 实测延迟 | 核心能力、引用字段与只读边界 |
|---|---|---|---|---|
| `obsidian_qmd` | `qmd` (`search` / `vsearch`) + 直接只读打开 `<HOME>/Documents/Obsidian/<VAULT_NAME>/**/*.md` | **ok** | `status`: 420ms<br>`search` (BM25): **125ms**<br>`vsearch` (语义): **2359ms** | 集合名由 `~/.config/wrr/profile.json`（`obsidian_collections`）或 `WRR_OBSIDIAN_COLLECTIONS` 动态配置（如 `<vault>-core` / `<vault>-streams` / `<vault>-self` / `<vault>-archive`）。规范 `source_family` 为 `obsidian:<relative_path>`（与 `sag` 共享去重）。<br>**只读边界**：仅调用 `qmd search`/`vsearch` 只读查询，正文回读与 `[[双链]]`/反链、YAML `status`、九区识别均直接只读 `.md` 源文件。 |
| `linear` | 降级链：① Linear GraphQL (`https://api.linear.app/graphql`) -> ② `linear` CLI -> ③ `${ORCA_CLI_COMMAND:-orca} linear`（只读） | **ok** | GraphQL live: **557ms** | 支持工单键（`[A-Z]{2,10}-\d+` 如 `ENG-123`）与 `https://linear.app/...` URL 解析及 `wrr open ENG-123`；返回标题、工作流状态、优先级、项目、指派人、描述与评论节选；`source_family = "linear:<ISSUE_KEY>"`；与 `obsidian_qmd` 同权并查实现实时状态交叉核验。 |
| `github` | 认证 REST (`GITHUB_TOKEN`/`GH_TOKEN`) 或 `gh` CLI (`search`, `api`) + `raw.githubusercontent.com` 原文直读 | **ok** | auth/search: **668ms** | 支持代码/Issue/PR/指定 Commit SHA 原文定位、`raw.githubusercontent.com`（含 `/refs/heads/`、`/refs/tags/` 及直连 `<ref>`，`metadata.kind="raw_file"`）原文保真读取，以及 **Hot/Trending 新热仓库发现模式**（`--created >YYYY-MM-DD` / `--updated` + `--sort stars`）。 |
| `academic` (4D + 双向引文图) | `https://api.openalex.org/works`<br>`https://export.arxiv.org/api/query`<br>回退：`api.crossref.org` / `api.semanticscholar.org` | **ok** | live probe: **1194ms** | 完整 4D 能力：① 精确 ID 直达（`arXiv:`、`doi:`、`10.xxxx/...`、OpenAlex `W\d{6,}`）；② 主题检索；③ 期刊/年份/被引数与**撤稿检测 `is_retracted`**（标 `[RETRACTED]` 并降权）；④ **双向引文图**——后向参考文献 `referenced_works` + 前向施引文献 `filter=cites:<W_ID>&sort=cited_by_count:desc`，支持 `wrr open` 直接展开抽象与双向引文边，HTTP 429 归类为 `upstream_degraded`。 |
| `packages` | 官方零密钥 REST API：`crates.io/api/v1/crates`、`pypi.org/pypi/<name>/json`、`registry.npmjs.org` | **ok** | live probe: **888ms** | 支持 `wrr open` 解析 `crate:<name>`、`pypi:<name>`、`npm:<name>` 及对应注册表 URL；`source_family = "pkg:<eco>:<name>"`；自动提取上游 `repository`（如 GitHub URL）汇入 `extracted_leads` 供跳数验证追踪源码仓。 |
| `opencli` | `opencli`（公开只读优先 + `WRR_OPENCLI_REMOTE_SSH` / `profile.json` 跨端 SSH 登录态回退） | **ok** | `hackernews top`: **3390ms** | 优先非交互式公开站点适配（如 `hackernews top`、`v2ex hot`），忽略更新提示尾行安全解析 JSON；若登录态/浏览器桥缺失，优先走 `WRR_OPENCLI_REMOTE_SSH`（`ssh -o BatchMode=yes`），否则 cleanly 归类 `expired_auth_or_session`。 |
| `agent_reach` | `agent-reach`（硬编码强制 `--backend public-web`） | **ok** | `channels`: **393ms** | 支持 `youtube`、`bilibili`、`v2ex`、`web` 公开只读检索与 `read <url>`；严禁拉起交互浏览器登录窗或绕过 CAPTCHA。 |
| `sag` (`Zleap-AI/SAG`) | 可选只读槽位（环境变量 `WRR_SAG_URL` + 可选 `WRR_SAG_TOKEN` / `WRR_SAG_MODE=dify|search`） | **optional_unconfigured** | N/A | 未配置时 `doctor` 报 `optional_unconfigured`（健康非阻塞）且默认检索静默跳过；配置后自动将命中 Obsidian 笔记映射至与 `obsidian_qmd` 完全一致的规范 `source_family`（`obsidian:<relative_path>`），防止双库重复计票。 |
| `hindsight` | 可选 opt-in 只读槽位（`WRR_ENABLE_HINDSIGHT=1`，默认 `http://127.0.0.1:18888`） | **optional_unconfigured** | N/A | 默认关闭（避免原生已挂载 Hindsight MCP 的宿主重复召回）；外部 CLI 显式开启后只读召回并标记 `source_family = "internal:hindsight"`。 |
| `exa` (`mcporter`) | `mcporter --config ~/.mcporter/catalog.json call exa.{web_search_exa,web_search_advanced_exa,web_fetch_exa}` | **ok** | `list`: 2072ms<br>live search: **2120ms** | 通过离线 SOPS+age 注入；支持网页语义检索及 `web_fetch_exa` 一手正文抓取（支撑模型搜索引用的回读验真）。 |
| `context7` (`mcporter`) | `mcporter --config ~/.mcporter/catalog.json call context7.{resolve-library-id,query-docs}` | **ok** | `list`: 3713ms | 通过 SOPS+age 注入；提供权威开源库版本化文档直查。 |
| `tikhub-xiaohongshu` (`mcporter`) | `tikhub-xiaohongshu.xiaohongshu_app_v2_search_notes` / `xiaohongshu_web_v3_fetch_note_detail` | **ok** | `list`: 2371ms | 45 个工具可用（SOPS+age 注入），覆盖小红书图文/视频笔记检索与详情回读。 |
| `tikhub-bilibili` (`mcporter`) | `tikhub-bilibili.bilibili_web_fetch_general_search` / `bilibili_web_fetch_one_video` | **ok** | `list`: 2109ms | 100 个工具可用，覆盖 B 站综合检索与视频详情。 |
| `tikhub-zhihu` (`mcporter`) | `tikhub-zhihu.zhihu_web_fetch_article_search_v3` / `zhihu_web_fetch_column_article_detail` | **ok** | `list`: 2064ms | 41 个工具可用，覆盖知乎文章/专栏检索与详情。 |
| `tikhub-reddit` (`mcporter`) | `tikhub-reddit.reddit_app_fetch_dynamic_search` (`sort: "RELEVANCE"`) / `reddit_app_fetch_post_details` + `reddit_app_fetch_post_comments` (`t3_<id>`) | **ok** | `list`: 2073ms | 28 个工具可用，覆盖 Reddit 动态检索（自动补全 `https://www.reddit.com/r/...` 链接与 `postTitle`）及 `wrr open` 帖子/评论回退读取（位于 `composio:reddit` 之后）；严格拦截 MCP/Pydantic 校验错误，零结果绝不伪造 `?q=` 一手证据。 |
| `tikhub-twitter` (`mcporter`) | `tikhub-twitter.twitter_web_fetch_search_timeline` / `twitter_web_fetch_tweet_detail` | **ok** | `list`: 1994ms | 29 个工具可用，覆盖 X/Twitter 时间线搜索与推文详情。 |
| `tikhub-youtube` (`mcporter`) | `tikhub-youtube.youtube_web_v2_get_general_search_v2` (`{"keyword": query}`) | **ok** | `list`: 2065ms | 34 个工具可用，覆盖无默认时间窗锁定的 YouTube 视频与频道综合检索。 |
| `composio:reddit` | Composio v3 (`REDDIT_SEARCH_ACROSS_SUBREDDITS` `restrict_sr: false` / `REDDIT_RETRIEVE_POST_COMMENTS`) | **ok** | live/retry | 支持全站 Reddit 检索（HTTP 429 900ms 退避重试且不失效 discovery 缓存）与 `wrr open` 帖子/评论读取（兼容 `post_listing`/`comments_listing`、`t3`/`t1`、跳过 `more` 占位并解析 `created_utc` -> `published_at`）。 |

---

## 4. 实测结论对 WRR Next 架构的直接输入

1. **三类在线决策后端全部实测贯通**：`local`（LAN `Qwen3.5-27B`，196ms 结构化 JSON）、`jev`（TypeSafe CLI，303~318ms API 延迟 + 本地注入预筛）、`google-decision-1`（Google REST，949ms，`true_description`/`false_description`），外加 `0ms` `heuristic` 兜底。
2. **模型搜索破冰层以两条已验真联网通道为主**：`Gemini Grounding (gemini-3.5-flash-lite)` 与 `GPT Web Search (oaipro gpt-5.4-mini Responses)` 均可稳定返回真实 `groundingChunks` / `url_citation` 链接；`DeepSeek` 标记为非联网线索降级态；`Grok` 诚实上报 `missing_config` / `upstream_error` 不伪造。
3. **内外垂直一手源全线就绪**：`Obsidian+QMD`、`Linear`、`GitHub`、`OpenAlex+arXiv`、`Packages`、`OpenCLI`、`Agent-Reach`、`Exa`、`Context7`、`TikHub(6 大社媒视频平台)` 全部连通；当模型搜索吐出引用 URL 时，可通过直接 HTTP 抓取或 `exa.web_fetch_exa` 完成一手原件回读验真。
