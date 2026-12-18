//! Operator-cleared excerpts are a revocable view over the original delivery.
//! Never copy reply text into checkpoints, history, citations or model requests.
use super::*;
use std::collections::BTreeSet;
use std::io::Read;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    pub collection: String,
    path: PathBuf,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    owner: String,
    goal: String,
    version: String,
    disclose: bool,
    available_at: DateTime<FixedOffset>,
    items: Vec<Value>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Item {
    excerpt: String,
    at: DateTime<FixedOffset>,
    conditions: String,
    kind: Kind,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Kind {
    Fact {
        source: String,
        start: usize,
        end: usize,
        quote: String,
        counter_to: Option<Target>,
    },
    Experience {
        observation: String,
    },
    Opinion,
    Commitment,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Target {
    claim: String,
    conditions: String,
}

impl Target {
    fn applies(&self, run: &Run) -> bool {
        run.delivery.as_ref().is_some_and(|d| {
            d["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| self.matches(f))
        })
    }

    fn matches(&self, finding: &Value) -> bool {
        finding["claim"] == self.claim && finding["conditions"] == self.conditions
    }
}

#[derive(Default, PartialEq)]
pub(super) struct Material {
    version: String,
    items: Vec<Item>,
    rejected: bool,
}

impl Policy {
    pub fn load(&self, run: &Run, grant: &Grant) -> Material {
        // An absent, expired or unreadable optional answer must never park research.
        let mut result = Material::default();
        if self.collection.trim().is_empty()
            || self.version.trim().is_empty()
            || self.path.canonicalize().ok().as_ref() != Some(&self.path)
            || !self.path.is_file()
            || grant.sources.values().any(|s| s.path == self.path)
        {
            return result;
        }
        let Ok(file) = fs::File::open(&self.path) else {
            return result;
        };
        let mut bytes = Vec::new();
        if file.take(8193).read_to_end(&mut bytes).is_err() || bytes.len() > 8192 {
            result.rejected = true;
            return result;
        }
        let Ok(records) = serde_json::from_slice::<Vec<Value>>(&bytes) else {
            result.rejected = true;
            return result;
        };
        let now = Local::now().fixed_offset();
        for value in records {
            let Ok(reply) = serde_json::from_value::<Reply>(value) else {
                result.rejected = true;
                continue;
            };
            if !reply.disclose
                || reply.owner != grant.owner
                || reply.goal != run.goal
                || reply.version != self.version
                || reply.available_at > now
                || grant.as_of.is_some_and(|limit| reply.available_at > limit)
            {
                continue;
            }
            result.rejected |= reply.items.is_empty();
            for value in reply.items {
                let Ok(item) = serde_json::from_value::<Item>(value) else {
                    result.rejected = true;
                    continue;
                };
                if item.at > reply.available_at
                    || item.excerpt.trim().is_empty()
                    || item.conditions.trim().is_empty()
                    || item.excerpt.len() > 800
                {
                    result.rejected = true;
                    continue;
                }
                match &item.kind {
                    Kind::Fact {
                        source,
                        start,
                        end,
                        quote,
                        counter_to,
                    } => {
                        if !grant.sources.contains_key(source) {
                            continue;
                        }
                        if *start == 0
                            || start > end
                            || end - start >= 80
                            || quote.trim().is_empty()
                            || quote.len() > 800
                            || counter_to.as_ref().is_some_and(|target| {
                                target.claim.trim().is_empty()
                                    || target.conditions.trim().is_empty()
                            })
                        {
                            result.rejected = true;
                            continue;
                        }
                    }
                    Kind::Experience { observation } if observation.trim().is_empty() => {
                        result.rejected = true;
                        continue;
                    }
                    _ => {}
                }
                result.items.push(item);
            }
        }
        if !result.items.is_empty() {
            result.version.clone_from(&self.version);
        }
        result
    }
}

impl Material {
    // A suggested window is not evidence. Leave the read decision to the planner.
    pub fn guide_planner(&self, run: &Run, grant: &Grant, context: &mut Value) {
        let mut originals = BTreeMap::new();
        let mut unread = BTreeSet::new();
        for item in &self.items {
            let Kind::Fact {
                source,
                start,
                end,
                quote,
                counter_to,
            } = &item.kind
            else {
                continue;
            };
            let reference = format!("{source}@{start}-{end}");
            let Some(text) = context["evidence"][&reference].as_str() else {
                unread.insert((source, start, end));
                continue;
            };
            if !text.contains(quote) {
                continue;
            }
            let origin = grant.origin(&run.windows[&reference]);
            let refs = originals.entry(origin).or_insert_with(BTreeMap::new);
            let counter = refs.entry(reference).or_insert(false);
            *counter |= counter_to.is_some();
        }
        // History keeps the gap and its reason. Only suppress the exact first-read hint.
        unread.retain(|&(source, start, end)| {
            !run.actions.iter().any(|entry| {
                let action = &entry["action"];
                entry["result"]["gap"].is_string()
                    && action["action"] == "read"
                    && action["source"] == source.as_str()
                    && action["start"] == *start
                    && action["end"] == *end
            })
        });
        if !unread.is_empty() {
            context["unread_originals"] = json!({
                "windows": unread.into_iter().map(|(source, start, end)| {
                    json!({"source":source,"start":start,"end":end})
                }).collect::<Vec<_>>(),
                "guidance": "Unverified locations only. Use read directly if needed and budget permits. Do not cite or infer support or contradiction from a location."
            });
        }
        if !originals.is_empty() {
            context["known_originals"] = json!({
                "by_origin": originals.into_values().collect::<Vec<_>>(),
                "guidance": "These are lookup groups only. Never infer independence from them. Keys point to verified evidence windows. True flags a possible counterexample. Check the claim and conditions against the text. Reuse citations, investigate remaining gaps and exceptions, and recheck when needed."
            });
        }
    }

    pub fn suggests(&self, id: &str) -> bool {
        self.items
            .iter()
            .any(|i| matches!(&i.kind, Kind::Fact {source, counter_to: None, ..} if source == id))
    }

    pub fn needs(&self, run: &Run, action: &Action) -> bool {
        let Action::Read { source, start, end } = action else {
            return false;
        };
        !run.actions.iter().any(|entry| entry["action"] == json!(action)) && self.items.iter().any(|i| {
            matches!(&i.kind, Kind::Fact {source: s, start: a, end: b, counter_to, ..} if s == source && a == start && b == end && counter_to.as_ref().is_none_or(|t| t.applies(run)))
        })
    }

    pub fn review(&self, run: &Run, grant: &Grant, out: &mut Value) -> Result<()> {
        if run.stopped.is_some() {
            return Ok(());
        }
        if self.rejected {
            out["reply_warning"] =
                json!("Some reply data was invalid or exceeded the limit and was not used.");
        }
        if self.items.is_empty() {
            return Ok(());
        }
        let mut observations = BTreeSet::new();
        let mut originals = BTreeSet::new();
        let mut notes = Vec::new();
        let mut changes = Vec::new();
        let mut delivery = out.get_mut("delivery");
        for item in &self.items {
            let mut note = json!(item);
            match &item.kind {
                Kind::Experience { observation } => {
                    if !observations.insert(observation) {
                        continue;
                    }
                }
                Kind::Opinion | Kind::Commitment => {}
                Kind::Fact {
                    source,
                    start,
                    end,
                    quote,
                    counter_to,
                } => {
                    if counter_to.as_ref().is_some_and(|t| !t.applies(run)) {
                        continue;
                    }
                    let reference = format!("{source}@{start}-{end}");
                    let cite = Citation {
                        reference,
                        quote: quote.clone(),
                    };
                    let verified = grant.verify(run, &cite)?;
                    note["original_verified"] = json!(verified);
                    if !verified {
                        notes.push(note);
                        if let (Some(target), Some(d)) = (counter_to, delivery.as_deref_mut()) {
                            add_gap(
                                d,
                                format!(
                                    "Unverified counterexample for {} ({}) at {}",
                                    target.claim, target.conditions, cite.reference
                                ),
                            );
                        }
                        continue;
                    }
                    let window = &run.windows[&cite.reference];
                    if !originals.insert((
                        grant.reply_key(window),
                        quote,
                        json!(counter_to).to_string(),
                    )) {
                        continue;
                    }
                    note["reference"] = json!(cite.reference);
                    if let (Some(target), Some(d)) = (counter_to, delivery.as_deref_mut()) {
                        for finding in d["findings"]
                            .as_array_mut()
                            .unwrap()
                            .iter_mut()
                            .filter(|f| target.matches(f))
                        {
                            let cited = |key: &str| -> Result<bool> {
                                for c in finding[key].as_array().unwrap() {
                                    let original = &run.windows[c["reference"].as_str().unwrap()];
                                    if grant.reply_key(original) != grant.reply_key(window) {
                                        continue;
                                    }
                                    if c["quote"] == *quote {
                                        return Ok(true);
                                    }
                                    if let Some(range) = c.get("quote_bytes") {
                                        let [start, end]: [usize; 2] =
                                            serde_json::from_value(range.clone())?;
                                        if grant.excerpt(original)?.get(start..end)
                                            == Some(quote.as_str())
                                        {
                                            return Ok(true);
                                        }
                                    }
                                }
                                Ok(false)
                            };
                            if !cited("counterexamples")? {
                                if cited("support")? {
                                    continue;
                                }
                                finding["counterexamples"]
                                    .as_array_mut()
                                    .unwrap()
                                    .push(json!(cite));
                            }
                            finding["status"] = json!("disputed");
                            changes.push(json!({"target":target,"basis":cite,"at":item.at,"conditions":item.conditions}));
                        }
                        if d["findings"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|f| target.matches(f) && f["status"] == "disputed")
                        {
                            add_gap(
                                d,
                                format!(
                                    "Resolve conflicting evidence for {} ({})",
                                    target.claim, target.conditions
                                ),
                            );
                        }
                    }
                }
            }
            notes.push(note);
        }
        if notes.is_empty() {
            return Ok(());
        }
        let mut review = json!({"question_version":self.version,"items":notes});
        if let Some(d) = delivery {
            if !fits_delivery(run, grant, d)? {
                *d = json!({"findings":[],"gaps":["Reply review exceeds delivery limit. Review originals before relying on affected findings."]});
                review["original_delivery"] = run.delivery.clone().unwrap();
            }
            review["base"] = json!(hash(&serde_json::to_vec(&run.delivery)?));
            review["revision"] = json!(hash(&serde_json::to_vec(d)?));
            review["changes"] = json!(changes);
        }
        out["reply_review"] = review;
        Ok(())
    }
}

fn add_gap(delivery: &mut Value, gap: String) {
    let gaps = delivery["gaps"].as_array_mut().unwrap();
    if !gaps.iter().any(|g| g == &gap) {
        gaps.push(json!(gap));
    }
}
