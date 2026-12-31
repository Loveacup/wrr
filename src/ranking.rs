//! Deterministic retrieval and paired evidence checks. No generator is involved.
use crate::vfs::Document;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

fn tokens(text: &str) -> Vec<String> {
    let mut result = Vec::new();
    for word in text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        if word.is_ascii() {
            result.push(word.to_ascii_lowercase());
            continue;
        }
        let chars = word.chars().collect::<Vec<_>>();
        if chars.len() == 1 {
            result.push(word.to_lowercase())
        } else {
            result.extend(
                chars
                    .windows(2)
                    .map(|pair| pair.iter().collect::<String>().to_lowercase()),
            )
        }
    }
    result
}
pub fn arm_a(q: &str) -> String {
    let mut seen = BTreeSet::new();
    q.split_whitespace()
        .map(|s| s.trim_matches(['?', '？', '，', ',', '。']))
        .filter(|s| !s.is_empty() && seen.insert(s.to_lowercase()))
        .take(12)
        .collect::<Vec<_>>()
        .join(" ")
}
/// Robertson BM25 with positive IDF, k1=1.2, b=.75, ties stable by locator.
pub fn rank(q: &str, docs: &mut [Document]) {
    if docs.is_empty() {
        return;
    }
    let terms: BTreeSet<_> = tokens(q).into_iter().collect();
    let mut df = BTreeMap::<String, usize>::new();
    let mut total = 0;
    let lengths = docs
        .iter()
        .map(|doc| {
            let words = tokens(&doc.text);
            let len = words.len();
            total += len;
            let mut counts = BTreeMap::<String, usize>::new();
            for word in words {
                if terms.contains(&word) {
                    *counts.entry(word).or_default() += 1;
                }
            }
            for term in counts.keys() {
                *df.entry(term.clone()).or_default() += 1;
            }
            (len, counts)
        })
        .collect::<Vec<_>>();
    let n = docs.len() as f64;
    let avg = total.max(1) as f64 / n;
    let scores = lengths
        .into_iter()
        .map(|(len, counts)| {
            counts
                .iter()
                .map(|(term, f)| {
                    let freq = *f as f64;
                    let hits = df[term] as f64;
                    ((n + 1.) / (hits + 0.5)).ln() * freq * 2.2
                        / (freq + 1.2 * (0.25 + 0.75 * len as f64 / avg))
                })
                .sum::<f64>()
        })
        .collect::<Vec<_>>();
    let mut order = (0..docs.len()).collect::<Vec<_>>();
    order.sort_by(|&a, &b| {
        scores[b]
            .total_cmp(&scores[a])
            .then_with(|| docs[a].source.cmp(&docs[b].source))
            .then_with(|| docs[a].text.cmp(&docs[b].text))
    });
    let mut entries = docs.iter_mut().map(std::mem::take).collect::<Vec<_>>();
    for (dest, i) in docs.iter_mut().zip(order) {
        *dest = std::mem::take(&mut entries[i]);
    }
}
static NEG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(no|not|never|false|denied|without|except|cannot)\b|不|未|否|反例|例外|除非")
        .unwrap()
});
static VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[-+]?\d+(?:[.,]\d+)*\s*(?:%|[a-zA-Z]+|万|亿|元|年|月|日)?").unwrap()
});
pub fn counter(s: &str) -> bool {
    NEG.is_match(s)
}
pub fn numeric(s: &str) -> bool {
    VALUE.is_match(s)
}
fn facts(text: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut map = BTreeMap::<String, BTreeSet<String>>::new();
    for value in VALUE.find_iter(text) {
        let raw = value.as_str();
        let unit = raw.trim_start_matches(|c: char| c.is_ascii_digit() || ".,+- ".contains(c));
        map.entry(unit.into())
            .or_default()
            .insert(raw.trim().into());
    }
    map
}
pub fn judge3(left: &Document, right: &Document) -> &'static str {
    if left.taint.injection || right.taint.injection {
        return "untrusted evidence";
    }
    let pos = |s: &str| NEG.find_iter(s).any(|m| m.as_str() != "反例");
    let a = facts(&left.text);
    let b = facts(&right.text);
    if pos(&left.text) != pos(&right.text)
        || a.iter()
            .any(|(unit, vals)| b.get(unit).is_some_and(|other| vals.is_disjoint(other)))
    {
        return "possible conflict";
    }
    let lhs: BTreeSet<_> = tokens(&left.text).into_iter().collect();
    if tokens(&right.text).iter().any(|t| lhs.contains(t)) {
        "no conflict detected"
    } else {
        "insufficient overlap"
    }
}
/// Keep the original string slices, including punctuation, numbers and units.
pub fn claims(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        if line.contains('|') || line.starts_with("```") {
            out.push(line);
            continue;
        }
        let mut start = 0;
        let mut quoted = false;
        for (i, c) in line.char_indices() {
            match c {
                '“' | '「' | '『' => quoted = true,
                '”' | '」' | '』' => quoted = false,
                '"' => quoted = !quoted,
                _ => {}
            }
            let end = i + c.len_utf8();
            if !quoted
                && (matches!(c, '。' | '！' | '？' | '!' | '?')
                    || (c == '.' && line[end..].starts_with(char::is_whitespace)))
            {
                let part = &line[start..end];
                if !part.trim().is_empty() {
                    out.push(part)
                }
                start = end;
            }
        }
        if !line[start..].trim().is_empty() {
            out.push(&line[start..]);
        }
    }
    out
}
