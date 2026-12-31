use crate::profile::{
    expand_tilde, load_profile, parse_op_secret_ref, resolve_binary, resolve_binary_or_name,
    resolved_env_file_path, resolved_local_judge_api_key_envs, resolved_op_env_path,
    resolved_sops_bundle_path, user_home_dir, ProfileConfig,
};
use anyhow::{anyhow, Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::process::Command;
use tokio::sync::RwLock;

const SENSITIVE_CONTROL_VARS: &[&str] = &[
    "OP_SERVICE_ACCOUNT_TOKEN",
    "OP_CONNECT_TOKEN",
    "OP_CONNECT_HOST",
    "OP_ACCOUNT",
    "OP_BIOMETRIC_UNLOCK_ENABLED",
    "SOPS_AGE_KEY",
    "SOPS_AGE_KEY_FILE",
    "SOPS_AGE_KEY_CMD",
    "SOPS_AGE_RECIPIENTS",
    "WRR_SERVE_TOKEN",
    "WRR_SAG_TOKEN",
    "HITHINK_FINANCE_API_KEY",
    "OPENALEX_API_KEY",
    "LINKUP_API_KEY",
    "BOCHA_API_KEY",
    "SERPER_API_KEY",
    "VALYU_API_KEY_WORK",
    "VALYU_API_KEY_PERSONAL",
    "VALYU_API_KEY",
];

/// Keep dedicated credentials and routing controls out of tool environments.
pub fn sanitize_child_env(cmd: &mut Command) {
    for var in SENSITIVE_CONTROL_VARS {
        cmd.env_remove(var);
    }
    for (k, _) in std::env::vars_os() {
        let name = k.as_encoded_bytes();
        if name.starts_with(b"OP_SESSION_")
            || name.get(..b"WRR_DIRECT_".len()).is_some_and(|p| p.eq_ignore_ascii_case(b"WRR_DIRECT_"))
        {
            cmd.env_remove(k);
        }
    }
}

/// Keep dedicated credentials and routing controls out of `std::process::Command` tool environments.
pub fn sanitize_std_child_env(cmd: &mut std::process::Command) {
    for var in SENSITIVE_CONTROL_VARS {
        cmd.env_remove(var);
    }
    for (k, _) in std::env::vars_os() {
        let name = k.as_encoded_bytes();
        if name.starts_with(b"OP_SESSION_")
            || name.get(..b"WRR_DIRECT_".len()).is_some_and(|p| p.eq_ignore_ascii_case(b"WRR_DIRECT_"))
        {
            cmd.env_remove(k);
        }
    }
}

/// Zero-disk in-memory secret resolver:
///   1. Process environment variables
///   2. Optional `.env` file configured via `WRR_ENV_FILE` or `profile.json` (`env_file_path`)
///   3. Optional SOPS+age JSON bundle (`WRR_SOPS_BUNDLE` or `profile.json` `sops_bundle_path`, in-memory `sops -d` cache)
///   4. Optional non-interactive 1Password Service Account (`OP_BIOMETRIC_UNLOCK_ENABLED=false` + `op_env_path` + `op_secret_refs`)
#[derive(Clone, Default)]
pub struct SecretStore {
    inner: Arc<SecretStoreInner>,
}

#[derive(Default)]
struct SecretStoreInner {
    profile_override: Option<ProfileConfig>,
    ignore_process_env: bool,
    offline: bool,
    cache: RwLock<HashMap<String, String>>,
    env_file_loaded: RwLock<bool>,
    env_file_map: RwLock<HashMap<String, String>>,
    sops_loaded: RwLock<bool>,
    sops_map: RwLock<HashMap<String, String>>,
    sops_key_names_loaded: RwLock<bool>,
    sops_key_names: RwLock<HashSet<String>>,
    /// Test-only seam: one synthetic 1Password item's `fields` array replacing the real CLI.
    op_item_override: Option<(String, String, Vec<serde_json::Value>)>,
}

/// Strict 1Password reference parser used ONLY by `SecretStore::get_managed_ref`
/// (the research managed-credential entry). Other credentials continue to use
/// `parse_op_secret_ref` and `get_op_ref_for_names` unchanged.
///
/// Accepts `<vault>/<item>/<field>` or `op://<vault>/<item>/<field>` with exactly one
/// explicit field segment. The configured field name is kept verbatim; nothing here
/// hardcodes `password` or supplies a default/fallback field.
fn parse_strict_managed_ref(raw: &str) -> Option<(String, String, String)> {
    let trimmed = raw.trim();
    let body = trimmed.strip_prefix("op://").unwrap_or(trimmed);
    let mut parts = body.split('/');
    let vault = parts.next()?.trim();
    let item = parts.next()?.trim();
    let field = parts.next()?.trim();
    if parts.next().is_some() || vault.is_empty() || item.is_empty() || field.is_empty() {
        return None;
    }
    Some((vault.to_string(), item.to_string(), field.to_string()))
}

/// Match exactly one configured field in a 1Password item and return its non-empty value.
/// Used ONLY by `SecretStore::get_managed_ref` (research entry); other credentials keep
/// the legacy preference/fallback chain in `get_op_item_field`.
///
/// Case policy matches the existing id/label rule: `id` matches the configured field
/// exactly (case-sensitive), while `label` matches ASCII case-insensitively. Zero
/// matches, multiple matches (ambiguity), or a missing/empty value all fail; there is
/// no fallback to `credential`, default field lists, or the first CONCEALED field.
fn strict_managed_field_value(
    fields: &[serde_json::Value],
    field_name: &str,
) -> Result<String> {
    let mut matches = fields.iter().filter(|field| {
        let id = field.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let label = field.get("label").and_then(|v| v.as_str()).unwrap_or("");
        id == field_name || label.eq_ignore_ascii_case(field_name)
    });
    let Some(field) = matches.next() else {
        return Err(anyhow!("no matching managed field in 1Password item"));
    };
    if matches.next().is_some() {
        return Err(anyhow!("ambiguous managed field in 1Password item"));
    }
    field
        .get("value")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("empty managed field in 1Password item"))
}

impl SecretStore {
    /// A pinned read-only bundle has no fallback to the general secret cache,
    /// a process-selected executable, a dotenv file or a password manager.
    pub(crate) async fn memory_read(store: &crate::policy::ReadStore) -> Result<String> {
        use anyhow::ensure;
        use std::process::Stdio;
        use tokio::io::AsyncReadExt;
        let missing = || anyhow!("missing_role_slot");
        let field = store.field.strip_prefix("read_").ok_or_else(missing)?;
        ensure!(
            !field.is_empty()
                && field.len() <= 64
                && field
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
                && !["admin", "write", "owner", "root", "rw"]
                    .iter()
                    .any(|s| field.contains(s)),
            "role_denied"
        );
        for path in [&store.program, &store.identity_file, &store.bundle] {
            ensure!(
                path.is_absolute() && !path.is_symlink() && path.is_file(),
                "missing_role_slot"
            );
        }
        ensure!(
            crate::channels::sha256_hex(&std::fs::read(&store.program).map_err(|_| missing())?)
                == store.sha256,
            "missing_role_slot"
        );
        #[cfg(windows)]
        ensure!(
            store
                .program
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("exe")),
            "missing_role_slot"
        );
        let mut child = Command::new(&store.program)
            .env_clear()
            .current_dir(store.program.parent().ok_or_else(missing)?)
            .env("SOPS_AGE_KEY_FILE", &store.identity_file)
            .args(["--decrypt", "--output-type", "json"])
            .arg(&store.bundle)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| missing())?;
        let read = async {
            let mut bytes = Vec::new();
            child
                .stdout
                .take()
                .ok_or_else(missing)?
                .take(65537)
                .read_to_end(&mut bytes)
                .await
                .map_err(|_| missing())?;
            ensure!(
                bytes.len() <= 65536 && child.wait().await.map_err(|_| missing())?.success(),
                "missing_role_slot"
            );
            let mut map: HashMap<String, String> =
                serde_json::from_slice(&bytes).map_err(|_| missing())?;
            ensure!(map.len() == 1, "missing_role_slot");
            map.remove(&store.field).ok_or_else(missing)
        };
        tokio::time::timeout(std::time::Duration::from_millis(950), read)
            .await
            .map_err(|_| missing())?
    }

    pub(crate) fn offline() -> Self {
        Self { inner: Arc::new(SecretStoreInner {
            offline: true, sops_loaded: RwLock::new(false), ..Default::default()
        }) }
    }
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct an isolated offline `SecretStore` bound strictly to `profile` (no process env,
    /// zero 1Password CLI/SA calls, local age-only SOPS decryption permitted when prerequisites exist).
    pub fn with_profile_isolated_offline(profile: ProfileConfig) -> Self {
        Self {
            inner: Arc::new(SecretStoreInner {
                profile_override: Some(profile),
                ignore_process_env: true,
                offline: true,
                sops_loaded: RwLock::new(false),
                ..Default::default()
            }),
        }
    }

    /// Construct a `SecretStore` bound to an explicit `ProfileConfig` (falling back to process env first).
    pub fn with_profile(profile: ProfileConfig) -> Self {
        Self {
            inner: Arc::new(SecretStoreInner {
                profile_override: Some(profile),
                ..Default::default()
            }),
        }
    }

    /// Construct a `SecretStore` bound strictly to an explicit `ProfileConfig` without reading process env.
    /// Useful for isolated unit tests verifying profile/env-file/SOPS secret resolution.
    pub fn with_profile_isolated(profile: ProfileConfig) -> Self {
        Self {
            inner: Arc::new(SecretStoreInner {
                profile_override: Some(profile),
                ignore_process_env: true,
                ..Default::default()
            }),
        }
    }

    /// Construct a `SecretStore` pre-populated with in-memory test secrets (never reads process env or disk).
    pub fn from_in_memory(secrets: HashMap<String, String>) -> Self {
        Self {
            inner: Arc::new(SecretStoreInner {
                profile_override: Some(ProfileConfig::default()),
                ignore_process_env: true,
                cache: RwLock::new(secrets),
                env_file_loaded: RwLock::new(true),
                sops_loaded: RwLock::new(true),
                sops_key_names_loaded: RwLock::new(true),
                ..Default::default()
            }),
        }
    }

    /// Construct an isolated `SecretStore` bound to `profile` that resolves one synthetic
    /// 1Password item (`vault`/`item_id` with the given `fields`) instead of invoking the
    /// real `op` CLI. Any other item lookup fails without touching the CLI. Process env is
    /// ignored. For isolated tests only.
    pub fn with_profile_and_synthetic_op_item(
        profile: ProfileConfig,
        vault: &str,
        item_id: &str,
        fields: Vec<serde_json::Value>,
    ) -> Self {
        Self {
            inner: Arc::new(SecretStoreInner {
                profile_override: Some(profile),
                ignore_process_env: true,
                op_item_override: Some((vault.to_string(), item_id.to_string(), fields)),
                ..Default::default()
            }),
        }
    }

    fn effective_profile(&self) -> ProfileConfig {
        self.inner
            .profile_override
            .clone()
            .unwrap_or_else(load_profile)
    }

    pub fn profile_override(&self) -> Option<ProfileConfig> {
        self.inner.profile_override.clone()
    }

    fn effective_env_file_path(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.inner.profile_override {
            return p
                .env_file_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(expand_tilde);
        }
        resolved_env_file_path()
    }

    fn effective_sops_bundle_path(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.inner.profile_override {
            return p
                .sops_bundle_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(expand_tilde);
        }
        resolved_sops_bundle_path()
    }

    fn effective_op_env_path(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.inner.profile_override {
            return p
                .op_env_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(expand_tilde);
        }
        resolved_op_env_path()
    }

    fn parse_env_file(path: &Path) -> HashMap<String, String> {
        let mut map = HashMap::new();
        let Ok(content) = std::fs::read_to_string(path) else {
            return map;
        };
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let mut val = v.trim().to_string();
                if val.len() >= 2
                    && ((val.starts_with('"') && val.ends_with('"'))
                        || (val.starts_with('\'') && val.ends_with('\'')))
                {
                    val = val[1..val.len() - 1].to_string();
                }
                if !key.is_empty() && !val.is_empty() {
                    map.insert(key.to_string(), val);
                }
            }
        }
        map
    }

    async fn ensure_env_file(&self) {
        if *self.inner.env_file_loaded.read().await {
            return;
        }
        let parsed = match self.effective_env_file_path() {
            Some(path) if path.is_file() => Self::parse_env_file(&path),
            _ => HashMap::new(),
        };
        *self.inner.env_file_map.write().await = parsed;
        *self.inner.env_file_loaded.write().await = true;
    }

    fn bundles(&self) -> impl Iterator<Item = PathBuf> {
        self.effective_sops_bundle_path().into_iter().chain(
            self.effective_profile().extra_sops_bundle_paths.into_iter()
                .filter(|p| !p.trim().is_empty()).map(|p| expand_tilde(p.trim())),
        )
    }

    fn bundle_allows_offline_age_decrypt(bundle: &Path) -> bool {
        let Ok(raw) = std::fs::read_to_string(bundle) else {
            return false;
        };
        let Ok(serde_json::Value::Object(root)) = serde_json::from_str::<serde_json::Value>(&raw)
        else {
            return false;
        };
        let Some(serde_json::Value::Object(sops)) = root.get("sops") else {
            return false;
        };
        let has_age = sops
            .get("age")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| !arr.is_empty());
        if !has_age {
            return false;
        }
        for remote_key in ["kms", "gcp_kms", "azure_kv", "hc_vault", "pgp", "key_groups"] {
            match sops.get(remote_key) {
                None | Some(serde_json::Value::Null) => {}
                Some(serde_json::Value::Array(arr)) if arr.is_empty() => {}
                _ => return false,
            }
        }
        if let Some(st) = sops.get("shamir_threshold") {
            match st {
                serde_json::Value::Null => {}
                serde_json::Value::Number(n) if n.as_u64().is_some_and(|v| v <= 1) => {}
                _ => return false,
            }
        }
        true
    }

    async fn ensure_sops(&self) -> Result<()> {
        let mut loaded = self.inner.sops_loaded.write().await;
        if !*loaded {
            for bundle in self.bundles().filter(|p| p.is_file()) {
                let _ = self.load_bundle(bundle).await;
            }
            *loaded = true;
        }
        Ok(())
    }

    async fn load_bundle(&self, bundle: PathBuf) -> Result<()> {
        let default_age = user_home_dir().map(|h| {
            h.join(".config")
                .join("sops")
                .join("age")
                .join("keys.txt")
        });
        let env_age_key = std::env::var("SOPS_AGE_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let env_age_key_file = std::env::var("SOPS_AGE_KEY_FILE")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let sops_bin = if self.inner.offline {
            let Some(bin) = resolve_binary("sops") else {
                return Ok(());
            };
            let has_local_age_key = env_age_key.is_some()
                || env_age_key_file.as_deref().is_some_and(|p| {
                    Path::new(p).is_file() || expand_tilde(p).is_file()
                })
                || (env_age_key_file.is_none()
                    && default_age.as_ref().is_some_and(|p| p.is_file()));
            if !has_local_age_key || !Self::bundle_allows_offline_age_decrypt(&bundle) {
                return Ok(());
            }
            bin.to_string_lossy().to_string()
        } else {
            resolve_binary_or_name("sops")
        };

        let mut cmd = Command::new(&sops_bin);
        cmd.kill_on_drop(true);
        sanitize_child_env(&mut cmd);
        for proxy_var in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            cmd.env_remove(proxy_var);
        }
        if let Some(v) = env_age_key {
            cmd.env("SOPS_AGE_KEY", v);
        }
        if let Some(v) = env_age_key_file {
            cmd.env("SOPS_AGE_KEY_FILE", expand_tilde(v.trim()));
        } else if let Some(ref p) = default_age {
            if p.is_file() {
                cmd.env("SOPS_AGE_KEY_FILE", p);
            }
        }
        cmd.args(["--decrypt", "--output-type", "json"])
            .arg(&bundle);

        let output = tokio::time::timeout(std::time::Duration::from_secs(5), cmd.output())
            .await
            .map_err(|_| anyhow!("sops decrypt timed out"))?
            .context("failed to execute sops")?;
        if output.status.success() {
            if let Ok(serde_json::Value::Object(obj)) = serde_json::from_slice(&output.stdout) {
                let mut map = self.inner.sops_map.write().await;
                for (k, v) in obj {
                    if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                        map.entry(k).or_insert_with(|| s.to_owned());
                    }
                }
            }
        }
        Ok(())
    }

    /// Resolve a secret by trying environment -> configured `.env` file -> SOPS bundle.
    pub async fn get_env_or_sops(&self, names: &[&str]) -> Option<String> {
        for name in names {
            if let Some(v) = self.inner.cache.read().await.get(*name).cloned() {
                if !v.trim().is_empty() {
                    return Some(v);
                }
            }
            if !self.inner.ignore_process_env {
                if let Ok(v) = std::env::var(name) {
                    if !v.trim().is_empty() {
                        self.inner
                            .cache
                            .write()
                            .await
                            .insert((*name).to_string(), v.clone());
                        return Some(v);
                    }
                }
            }
        }
        self.ensure_env_file().await;
        {
            let emap = self.inner.env_file_map.read().await;
            for name in names {
                if let Some(v) = emap.get(*name) {
                    if !v.trim().is_empty() {
                        self.inner
                            .cache
                            .write()
                            .await
                            .insert((*name).to_string(), v.clone());
                        return Some(v.clone());
                    }
                }
            }
        }
        let _ = self.ensure_sops().await;
        {
            let smap = self.inner.sops_map.read().await;
            for name in names {
                if let Some(v) = smap.get(*name) {
                    if !v.trim().is_empty() {
                        self.inner
                            .cache
                            .write()
                            .await
                            .insert((*name).to_string(), v.clone());
                        return Some(v.clone());
                    }
                }
            }
        }
        None
    }

    /// Resolve a single secret by name across env -> `.env` -> SOPS+age bundle -> `op_secret_refs`.
    pub async fn get(&self, name: &str) -> Option<String> {
        if let Some(v) = self.get_env_or_sops(&[name]).await {
            let trimmed = v.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        self.get_op_ref_for_names(&[name])
            .await
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    /// Resolve a credential strictly from the operator-managed 1Password reference in
    /// `profile.op_secret_refs`. Never falls back to process environment, `.env`, or SOPS.
    ///
    /// The configured reference must explicitly name exactly one field; only that field
    /// is matched in the 1Password item (exactly once, non-empty), with no fallback to
    /// other fields. Used by the research entry only; other credentials keep the legacy
    /// `get_op_ref_for_names` path.
    pub async fn get_managed_ref(&self, name: &str) -> Result<String> {
        let profile = self.effective_profile();
        let raw = profile
            .op_secret_refs
            .get(name)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("missing managed credential reference op_secret_refs.{name}"))?;
        let (vault, item_id, field) = parse_strict_managed_ref(raw)
            .ok_or_else(|| anyhow!("invalid managed credential reference op_secret_refs.{name}"))?;
        let unavailable = || {
            anyhow!(
                "managed credential reference op_secret_refs.{name} unavailable via 1Password Service Account"
            )
        };
        self.get_strict_op_field(&vault, &item_id, &field)
            .await
            .map_err(|_| unavailable())
    }

    /// Strict configured-field lookup for `get_managed_ref` only. Uses a field-scoped
    /// cache so values resolved by other credential paths or other fields are never reused.
    async fn get_strict_op_field(
        &self,
        vault: &str,
        item_id: &str,
        field: &str,
    ) -> Result<String> {
        let cache_key = format!("1p-strict:{vault}/{item_id}/{field}");
        if let Some(value) = self.inner.cache.read().await.get(&cache_key).cloned() {
            return Ok(value);
        }
        let fields = self.fetch_op_item_fields(vault, item_id).await?;
        let value = strict_managed_field_value(&fields, field)?;
        self.inner.cache.write().await.insert(cache_key, value.clone());
        Ok(value)
    }

    /// Fetch a 1Password item's `fields` array via the existing non-interactive Service
    /// Account path (or the isolated synthetic test item when configured).
    async fn fetch_op_item_fields(
        &self,
        vault: &str,
        item_id: &str,
    ) -> Result<Vec<serde_json::Value>> {
        anyhow::ensure!(!self.inner.offline, "offline configuration only");
        if let Some((vault_override, item_override, fields)) = self.inner.op_item_override.clone()
        {
            if vault_override == vault && item_override == item_id {
                return Ok(fields);
            }
            return Err(anyhow!("synthetic 1Password item unavailable"));
        }

        let op_vars = match self.effective_op_env_path() {
            Some(path) if path.is_file() => Self::parse_env_file(&path),
            _ => HashMap::new(),
        };
        let sa_token = (!self.inner.ignore_process_env)
            .then(|| std::env::var("OP_SERVICE_ACCOUNT_TOKEN").ok())
            .flatten()
            .filter(|s| !s.is_empty())
            .or_else(|| op_vars.get("OP_SERVICE_ACCOUNT_TOKEN").cloned())
            .ok_or_else(|| {
                anyhow!("missing OP_SERVICE_ACCOUNT_TOKEN (env or profile.json op_env_path)")
            })?;

        let op_bin = resolve_binary_or_name("op");
        let mut cmd = Command::new(&op_bin);
        cmd.kill_on_drop(true);
        sanitize_child_env(&mut cmd);
        cmd.env("OP_BIOMETRIC_UNLOCK_ENABLED", "false");
        cmd.env("OP_SERVICE_ACCOUNT_TOKEN", &sa_token);
        cmd.args(["item", "get", item_id, "--vault", vault, "--format", "json"]);

        let output = tokio::time::timeout(std::time::Duration::from_secs(20), cmd.output())
            .await
            .map_err(|_| anyhow!("1Password CLI timed out"))?
            .context("failed to execute 1Password CLI")?;

        if !output.status.success() {
            return Err(anyhow!(
                "1Password CLI failed for vault={} item={} (exit={:?})",
                vault,
                item_id,
                output.status.code()
            ));
        }

        let parsed: serde_json::Value =
            serde_json::from_slice(&output.stdout).context("invalid JSON from op CLI")?;
        let fields = parsed
            .get("fields")
            .and_then(|v| v.as_array())
            .ok_or_else(|| anyhow!("no fields array in 1Password item"))?;
        Ok(fields.clone())
    }

    /// Resolve a secret using `op_secret_refs` configured in `~/.config/wrr/profile.json`.
    pub async fn get_op_ref_for_names(&self, names: &[&str]) -> Result<String> {
        anyhow::ensure!(!self.inner.offline, "offline configuration only");
        let profile = self.effective_profile();
        for name in names {
            if let Some(raw_ref) = profile.op_secret_refs.get(*name) {
                if let Some((vault, item_id, field)) = parse_op_secret_ref(raw_ref) {
                    let prefs: Vec<&str> = match field.as_deref() {
                        Some(f) => vec![f, "credential", "password"],
                        None => vec!["credential", "password"],
                    };
                    if let Ok(val) = self.get_op_item_field(&vault, &item_id, &prefs).await {
                        self.inner
                            .cache
                            .write()
                            .await
                            .insert((*name).to_string(), val.clone());
                        return Ok(val);
                    }
                }
            }
        }
        Err(anyhow!(
            "no matching secret found in env, SOPS bundle, or profile op_secret_refs for {:?}",
            names
        ))
    }

    /// Resolve a field from a 1Password item strictly non-interactively via Service Account.
    /// NEVER triggers 1Password desktop GUI unlock (`OP_BIOMETRIC_UNLOCK_ENABLED=false`).
    pub async fn get_op_item_field(
        &self,
        vault: &str,
        item_id: &str,
        preferred_field_ids: &[&str],
    ) -> Result<String> {
        let cache_key = format!("1p:{}/{}", vault, item_id);
        if let Some(v) = self.inner.cache.read().await.get(&cache_key).cloned() {
            return Ok(v);
        }

        let fields = self.fetch_op_item_fields(vault, item_id).await?;

        for pref in preferred_field_ids {
            for f in &fields {
                let fid = f.get("id").and_then(|v| v.as_str()).unwrap_or("");
                let flabel = f.get("label").and_then(|v| v.as_str()).unwrap_or("");
                if fid == *pref || flabel.eq_ignore_ascii_case(pref) {
                    if let Some(val) = f.get("value").and_then(|v| v.as_str()) {
                        if !val.trim().is_empty() {
                            let s = val.trim().to_string();
                            self.inner.cache.write().await.insert(cache_key, s.clone());
                            return Ok(s);
                        }
                    }
                }
            }
        }

        // Fallback to first CONCEALED field with value
        for f in &fields {
            if f.get("type").and_then(|v| v.as_str()) == Some("CONCEALED") {
                if let Some(val) = f.get("value").and_then(|v| v.as_str()) {
                    if !val.trim().is_empty() {
                        let s = val.trim().to_string();
                        self.inner.cache.write().await.insert(cache_key, s.clone());
                        return Ok(s);
                    }
                }
            }
        }

        Err(anyhow!(
            "no matching secret field found in 1Password item {}",
            item_id
        ))
    }

    pub async fn get_google_api_key(&self) -> Result<String> {
        let names = ["GOOGLE_API_KEY", "GEMINI_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            return Ok(k);
        }
        self.get_op_ref_for_names(&names).await
    }

    pub async fn get_local_judge_api_key(&self) -> Option<String> {
        let env_names = resolved_local_judge_api_key_envs();
        let refs: Vec<&str> = env_names.iter().map(String::as_str).collect();
        if let Some(k) = self.get_env_or_sops(&refs).await {
            return Some(k);
        }
        self.get_op_ref_for_names(&refs).await.ok()
    }

    pub async fn get_oaipro_api_key(&self) -> Option<String> {
        let names = ["OAIPRO_API_KEY", "CUSTOM_PROVIDER_OAIPRO_KEY", "OPENAI_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            return Some(k);
        }
        self.get_op_ref_for_names(&names).await.ok()
    }

    pub async fn get_deepseek_api_key(&self) -> Option<String> {
        let names = ["DEEPSEEK_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            return Some(k);
        }
        self.get_op_ref_for_names(&names).await.ok()
    }

    pub async fn get_linear_api_key(&self) -> Option<String> {
        let names = ["LINEAR_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            return Some(k);
        }
        self.get_op_ref_for_names(&names).await.ok()
    }

    pub async fn get_serve_token(&self) -> Option<String> {
        self.get("WRR_SERVE_TOKEN").await
    }

    pub async fn get_github_token(&self) -> Option<String> {
        let profile = self.effective_profile();
        if profile.effective_github_public_only()
            || (self.inner.profile_override.is_none()
                && crate::profile::resolved_obsidian_isolation_enabled())
        {
            return None;
        }
        let names = ["GITHUB_TOKEN", "GH_TOKEN"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            let trimmed = k.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        self.get_op_ref_for_names(&names)
            .await
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    pub async fn get_sag_url(&self) -> Option<String> {
        self.get_env_or_sops(&["WRR_SAG_URL"]).await
    }

    pub async fn get_sag_token(&self) -> Option<String> {
        self.get_env_or_sops(&["WRR_SAG_TOKEN", "SAG_API_KEY"]).await
    }

    pub async fn get_exa_api_key(&self) -> Option<String> {
        let names = ["EXA_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            return Some(k);
        }
        self.get_op_ref_for_names(&names).await.ok()
    }

    pub async fn get_composio_api_key(&self) -> Option<String> {
        let names = ["COMPOSIO_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            return Some(k);
        }
        self.get_op_ref_for_names(&names).await.ok()
    }

    /// Optional TikHub API key used only for the $0 account balance probe.
    pub async fn get_tikhub_api_key(&self) -> Option<String> {
        let names = ["TIKHUB_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            let trimmed = k.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        self.get_op_ref_for_names(&names)
            .await
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    pub async fn get_tavily_api_key(&self) -> Option<String> {
        let names = ["TAVILY_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            return Some(k);
        }
        self.get_op_ref_for_names(&names).await.ok()
    }

    pub async fn get_brave_api_key(&self) -> Option<String> {
        let names = ["BRAVE_API_KEY", "BRAVE_SEARCH_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            return Some(k);
        }
        self.get_op_ref_for_names(&names).await.ok()
    }

    pub async fn get_bocha_api_key(&self) -> Option<String> {
        let names = ["BOCHA_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            return Some(k);
        }
        self.get_op_ref_for_names(&names).await.ok()
    }

    /// Optional OpenAlex API key (legacy unauthenticated polite-pool behavior when absent).
    pub async fn get_openalex_api_key(&self) -> Option<String> {
        let names = ["OPENALEX_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            let t = k.trim().to_string();
            if !t.is_empty() {
                return Some(t);
            }
        }
        self.get_op_ref_for_names(&names)
            .await
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    pub async fn get_linkup_api_key(&self) -> Option<String> {
        let names = ["LINKUP_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            let t = k.trim().to_string();
            if !t.is_empty() {
                return Some(t);
            }
        }
        self.get_op_ref_for_names(&names)
            .await
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    pub async fn get_serper_api_key(&self) -> Option<String> {
        let names = ["SERPER_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            let t = k.trim().to_string();
            if !t.is_empty() {
                return Some(t);
            }
        }
        self.get_op_ref_for_names(&names)
            .await
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    /// Valyu key pool in failover order: work, personal, then legacy single-key fallback.
    pub async fn get_valyu_api_keys(&self) -> Vec<String> {
        let mut keys = Vec::new();
        for names in [
            &["VALYU_API_KEY_WORK"][..],
            &["VALYU_API_KEY_PERSONAL"][..],
            &["VALYU_API_KEY"][..],
        ] {
            let mut found = self.get_env_or_sops(names).await;
            if found.as_deref().map(str::trim).unwrap_or("").is_empty() {
                found = self.get_op_ref_for_names(names).await.ok();
            }
            if let Some(k) = found {
                let t = k.trim().to_string();
                if !t.is_empty() && !keys.contains(&t) {
                    keys.push(t);
                }
            }
        }
        keys
    }

    pub async fn get_valyu_api_key(&self) -> Option<String> {
        self.get_valyu_api_keys().await.into_iter().next()
    }

    pub async fn get_xai_api_key(&self) -> Option<String> {
        let names = ["XAI_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            return Some(k);
        }
        self.get_op_ref_for_names(&names).await.ok()
    }

    pub async fn get_grok_relay_api_key(&self) -> Option<String> {
        let names = ["GROK_RELAY_API_KEY", "AI_GPT_01A_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            return Some(k);
        }
        self.get_op_ref_for_names(&names).await.ok()
    }

    pub async fn get_monid_api_key(&self) -> Option<String> {
        let names = ["MONID_API_KEY"];
        if let Some(k) = self.get_env_or_sops(&names).await {
            let trimmed = k.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        self.get_op_ref_for_names(&names)
            .await
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    fn read_sops_top_level_keys(path: &Path) -> HashSet<String> {
        let mut keys = HashSet::new();
        let Ok(raw) = std::fs::read_to_string(path) else {
            return keys;
        };
        let Ok(serde_json::Value::Object(obj)) = serde_json::from_str::<serde_json::Value>(&raw)
        else {
            return keys;
        };
        for (k, v) in obj {
            if k == "sops" {
                continue;
            }
            let non_empty = match v {
                serde_json::Value::String(s) => !s.trim().is_empty(),
                serde_json::Value::Null => false,
                _ => true,
            };
            if non_empty {
                keys.insert(k);
            }
        }
        keys
    }

    /// Synchronous best-effort presence check across in-memory cache, process env, `.env` file,
    /// and unencrypted top-level keys of any configured SOPS JSON bundle.
    /// Does not spawn `sops` or `op`; use async getters when full SOPS/1P decryption is needed.
    pub fn has_fast(&self, names: &[&str]) -> bool {
        if let Ok(cache) = self.inner.cache.try_read() {
            for name in names {
                if cache
                    .get(*name)
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false)
                {
                    return true;
                }
            }
        }
        if !self.inner.ignore_process_env {
            for name in names {
                if std::env::var(name)
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .is_some()
                {
                    return true;
                }
            }
        }
        let env_loaded = self
            .inner
            .env_file_loaded
            .try_read()
            .map(|g| *g)
            .unwrap_or(false);
        if !env_loaded {
            if let Some(path) = self.effective_env_file_path() {
                if path.is_file() {
                    let parsed = Self::parse_env_file(&path);
                    let found = names.iter().any(|name| {
                        parsed
                            .get(*name)
                            .map(|v| !v.trim().is_empty())
                            .unwrap_or(false)
                    });
                    if let (Ok(mut emap), Ok(mut loaded)) = (
                        self.inner.env_file_map.try_write(),
                        self.inner.env_file_loaded.try_write(),
                    ) {
                        *emap = parsed;
                        *loaded = true;
                    }
                    if found {
                        return true;
                    }
                }
            }
        } else if let Ok(emap) = self.inner.env_file_map.try_read() {
            for name in names {
                if emap
                    .get(*name)
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false)
                {
                    return true;
                }
            }
        }
        if let Ok(smap) = self.inner.sops_map.try_read() {
            for name in names {
                if smap
                    .get(*name)
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false)
                {
                    return true;
                }
            }
        }
        let sops_keys_loaded = self
            .inner
            .sops_key_names_loaded
            .try_read()
            .map(|g| *g)
            .unwrap_or(false);
        if !sops_keys_loaded {
            let keys: HashSet<_> = self.bundles().filter(|p| p.is_file())
                .flat_map(|p| Self::read_sops_top_level_keys(&p)).collect();
            let found = names.iter().any(|name| keys.contains(*name));
            if let (Ok(mut kset), Ok(mut loaded)) = (
                self.inner.sops_key_names.try_write(), self.inner.sops_key_names_loaded.try_write(),
            ) {
                *kset = keys;
                *loaded = true;
            }
            return found;
        } else if let Ok(kset) = self.inner.sops_key_names.try_read() {
            for name in names {
                if kset.contains(*name) {
                    return true;
                }
            }
        }
        false
    }

    /// Defense-in-depth redaction so no cached or SOPS-decrypted secret ever leaks into errors or JSON output.
    /// Secrets are deduplicated and replaced longest-first so shorter prefixes leave no trailing fragments.
    pub async fn redact(&self, input: &str) -> String {
        self.ensure_env_file().await;
        let mut out = input.to_string();
        let mut unique: HashSet<String> = HashSet::new();
        {
            let cache = self.inner.cache.read().await;
            for val in cache.values() {
                if val.len() >= 8 {
                    unique.insert(val.clone());
                }
            }
        }
        {
            let emap = self.inner.env_file_map.read().await;
            for val in emap.values() {
                if val.len() >= 8 {
                    unique.insert(val.clone());
                }
            }
        }
        {
            let smap = self.inner.sops_map.read().await;
            for val in smap.values() {
                if val.len() >= 8 {
                    unique.insert(val.clone());
                }
            }
        }
        let mut secrets: Vec<String> = unique.into_iter().collect();
        secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        for val in secrets {
            if out.contains(val.as_str()) {
                out = out.replace(val.as_str(), "<REDACTED>");
            }
        }
        out
    }
}
