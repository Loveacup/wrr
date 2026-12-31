//! Host-provisioned policy. Neither request arguments nor tickets select the trust store.
use crate::vfs::{digest, AuthorizationContext};
use anyhow::{anyhow, ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    pub subject_id: String,
    pub receiver: String,
    pub ticket_key: Vec<u8>,
    pub intent_key: Vec<u8>,
    pub require_ticket: bool,
    pub bridge: Option<std::net::SocketAddr>,
    pub limits: Limits,
    pub parents: BTreeMap<String, Limits>,
    pub memory: Option<Memory>,
    pub retired: BTreeSet<String>,
    pub finance: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Limits {
    actions: BTreeSet<String>,
    roots: BTreeSet<PathBuf>,
    collections: BTreeSet<String>,
    excluded_zones: BTreeSet<String>,
    tags: BTreeSet<String>,
    egress: BTreeSet<String>,
    max_cost_micro_usd: u64,
    read_bank: Option<String>,
}
impl Limits {
    fn narrow(&self, a: &mut AuthorizationContext) {
        a.allowed_actions.retain(|s| self.actions.contains(s));
        a.allowed_roots.retain(|s| self.roots.contains(s));
        a.allowed_collections
            .retain(|s| self.collections.contains(s));
        a.excluded_zones.extend(self.excluded_zones.clone());
        a.allowed_tags = self.tags.clone();
        a.egress_policy.retain(|s| self.egress.contains(s));
        a.max_cost_micro_usd = a.max_cost_micro_usd.min(self.max_cost_micro_usd);
    }
}
#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Role {
    Admin,
    PersonalRw,
    PersonalRo,
    EnterpriseCurated,
    EnterpriseRo,
    ScopedCurated,
}
impl Role {
    pub fn writable(self) -> bool {
        matches!(
            self,
            Self::PersonalRw | Self::EnterpriseCurated | Self::ScopedCurated
        )
    }
    pub(crate) fn read_only(self) -> bool {
        matches!(self, Self::PersonalRo | Self::EnterpriseRo)
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Memory {
    pub bank: String,
    pub role: Role,
    pub slot: String,
    pub entity: String,
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_store: Option<ReadStore>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadStore {
    pub program: PathBuf,
    pub sha256: String,
    pub bundle: PathBuf,
    pub identity_file: PathBuf,
    pub field: String,
    #[serde(default)]
    pub allow_environment: bool,
}
pub(crate) fn load() -> Result<Option<Policy>> {
    if let Some(p) = crate::seat::policy()? {
        return Ok(Some(p));
    }
    let file = crate::access::authority()?.join("policy.json");
    ensure!(!file.is_symlink(), "invalid_policy");
    if !file.try_exists()? {
        return Ok(None);
    }
    let p: Policy =
        serde_json::from_slice(&fs::read(file)?).map_err(|_| anyhow!("invalid_policy"))?;
    Ok(Some(p))
}
impl Policy {
    pub fn scope(&self) -> Result<String> {
        Ok(digest(&serde_json::to_vec(&serde_json::to_value(self)?)?))
    }
    pub fn apply(&self, layers: &mut [AuthorizationContext; 6], delegated: bool) -> Result<()> {
        ensure!(
            self.subject_id == layers[0].subject_id && self.receiver == layers[0].caller_id,
            "policy_subject_denied"
        );
        self.limits.narrow(&mut layers[3]);
        if !self.finance {
            layers[3].allowed_actions.remove("hithink");
        }
        let parent = if delegated {
            let id = layers[1]
                .parent_delegation
                .strip_prefix("delegator/")
                .ok_or_else(|| anyhow!("unknown_delegator"))?;
            let ceiling = self
                .parents
                .get(id)
                .ok_or_else(|| anyhow!("unknown_delegator"))?;
            ceiling.narrow(&mut layers[2]);
            Some(ceiling)
        } else {
            None
        };
        if let Some(parent) = crate::seat::parent() {
            // Use a distinct host layer so a parent tag constraint cannot
            // overwrite an already narrowed signed delegation.
            parent.narrow(&mut layers[4]);
        }
        let receiver = crate::seat::ceiling();
        if let Some(limit) = receiver {
            limit.narrow(&mut layers[0]);
            layers[0].max_cost_micro_usd = 0;
            layers[0].egress_policy.clear();
        }
        let enabled = self.memory.as_ref().is_some_and(|m| {
            crate::seat::parent().is_none_or(|r| r.read_bank.as_ref() == Some(&m.bank))
                && receiver.is_none_or(|r| r.read_bank.as_ref() == Some(&m.bank))
                && m.role != Role::Admin
                && self.limits.read_bank.as_ref() == Some(&m.bank)
                && parent
                    .is_none_or(|c| m.role.read_only() && c.read_bank.as_ref() == Some(&m.bank))
        });
        let role = if enabled {
            self.scope()?
        } else {
            "none".into()
        };
        for (i, a) in layers.iter_mut().enumerate() {
            if delegated && i == 1 {
                ensure!(a.bank_role == role, "role_denied");
            } else {
                a.bank_role = role.clone();
            }
        }
        Ok(())
    }
}
pub(crate) fn finance() -> Result<()> {
    if let Some(p) = load()? {
        ensure!(
            p.finance
                && p.limits.actions.contains("hithink")
                && crate::access::current().is_some_and(|r| r.auth.subject_id == p.subject_id
                    && r.auth.caller_id == p.receiver
                    && r.auth.parent_delegation == "local"),
            "finance_denied"
        );
    }
    ensure!(!crate::access::restricted(), "finance_denied");
    Ok(())
}
