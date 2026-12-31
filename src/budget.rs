//! One ledger per logical task. A cancelled send has no implicit refund.
use anyhow::{anyhow, ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// Parse USD without passing through a binary floating point representation.
pub fn micros(usd: &str, round_up: bool) -> Result<u64> {
    let (whole, frac) = usd.split_once('.').unwrap_or((usd, ""));
    ensure!(
        !whole.is_empty()
            && whole
                .bytes()
                .chain(frac.bytes())
                .all(|b| b.is_ascii_digit())
            && !usd.ends_with('.'),
        "invalid_price"
    );
    let mut n = whole.parse::<u64>()?;
    for digit in frac.bytes().chain(std::iter::repeat(b'0')).take(6) {
        n = n
            .checked_mul(10)
            .and_then(|v| v.checked_add((digit - b'0').into()))
            .ok_or_else(|| anyhow!("price_overflow"))?;
    }
    n.checked_add(u64::from(
        round_up && frac.bytes().skip(6).any(|d| d != b'0'),
    ))
    .ok_or_else(|| anyhow!("price_overflow"))
}
#[derive(Clone, Copy, Debug)]
pub enum Price {
    Unknown,
    VerifiedFree,
    UpperBound(u64),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Stage {
    Local,
    Outstanding,
    Used,
    Released,
}
#[derive(Default, Serialize, Deserialize)]
struct Book {
    cap: u64,
    attempts: BTreeMap<String, (u64, Stage)>,
}
impl Book {
    fn amounts(&self) -> Result<[u64; 3]> {
        let mut totals = [0u64; 3];
        let mut left = self.cap;
        for &(cost, s) in self.attempts.values() {
            let index = match s {
                Stage::Used => 0,
                Stage::Local => 1,
                Stage::Outstanding => 2,
                Stage::Released => continue,
            };
            left = left
                .checked_sub(cost)
                .ok_or_else(|| anyhow!("budget_exceeded"))?;
            totals[index] += cost;
        }
        Ok(totals)
    }
}
#[derive(Clone)]
pub struct Root {
    book: Arc<Mutex<Book>>,
    path: Option<PathBuf>,
    automatic: bool,
}
impl Root {
    pub fn new(cap: u64) -> Self {
        Self {
            book: Arc::new(Mutex::new(Book {
                cap,
                ..Default::default()
            })),
            path: None,
            automatic: false,
        }
    }
    /// Reopening a task cannot raise its limit. Use the same trusted task path on recovery.
    pub fn open(path: &Path, cap: u64) -> Result<Self> {
        let mut root = Self::new(cap);
        root.path = Some(path.into());
        root.update(|_| Ok(()))?;
        Ok(root)
    }
    pub(crate) async fn free<T>(
        &self,
        work: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        let id = uuid::Uuid::new_v4().to_string();
        ensure!(
            self.reserve(&id, Price::VerifiedFree)? && self.dispatch(&id)?,
            "attempt_replay"
        );
        let value = work.await?;
        self.settle(&id)?;
        Ok(value)
    }
    pub fn automatic(&self) -> Self {
        Self {
            automatic: true,
            ..self.clone()
        }
    }
    fn update<T>(&self, f: impl FnOnce(&mut Book) -> Result<T>) -> Result<T> {
        let mut b = self.book.lock().map_err(|_| anyhow!("budget_lock"))?;
        if let Some(path) = &self.path {
            return transaction(path, |old: Option<Book>| {
                let mut book = old.unwrap_or_else(|| Book {
                    cap: b.cap,
                    ..Default::default()
                });
                ensure!(book.cap == b.cap, "budget_scope_changed");
                book.amounts()?;
                let out = f(&mut book)?;
                Ok((book, out))
            });
        }
        f(&mut b)
    }
    pub fn amounts(&self) -> Result<[u64; 3]> {
        self.update(|b| b.amounts())
    }
    /// False means replay. Only the winner may advance this physical attempt.
    pub fn reserve(&self, id: &str, price: Price) -> Result<bool> {
        let cost = match price {
            Price::VerifiedFree => 0,
            Price::UpperBound(n) if n > 0 && !self.automatic => n,
            _ => anyhow::bail!("price_denied"),
        };
        ensure!(!id.is_empty() && id.len() <= 128, "attempt_id");
        self.update(|b| {
            if let Some(&(old, _)) = b.attempts.get(id) {
                ensure!(cost == old, "attempt_conflict");
                return Ok(false);
            }
            let used: u64 = b.amounts()?.into_iter().sum();
            ensure!(cost <= b.cap - used, "budget_exceeded");
            b.attempts.insert(id.into(), (cost, Stage::Local));
            Ok(true)
        })
    }
    fn advance(&self, id: &str, from: Stage, to: Stage) -> Result<bool> {
        self.update(|b| {
            let (cost, stage) = b
                .attempts
                .get_mut(id)
                .ok_or_else(|| anyhow!("unknown_attempt"))?;
            if *stage == to || (*stage == Stage::Used && to == Stage::Outstanding) {
                return Ok(false);
            }
            ensure!(
                *stage == from && !(self.automatic && *cost > 0 && to == Stage::Outstanding),
                "invalid_transition"
            );
            *stage = to;
            Ok(true)
        })
    }
    pub fn release(&self, id: &str) -> Result<bool> {
        self.advance(id, Stage::Local, Stage::Released)
    }
    pub fn dispatch(&self, id: &str) -> Result<bool> {
        self.advance(id, Stage::Local, Stage::Outstanding)
    }
    pub fn settle(&self, id: &str) -> Result<bool> {
        self.advance(id, Stage::Outstanding, Stage::Used)
    }
}

// Keep a stable lock inode across atomic replacement. Corruption is fail-closed.
pub(crate) fn transaction<B: Serialize + serde::de::DeserializeOwned, T>(
    path: &Path,
    f: impl FnOnce(Option<B>) -> Result<(B, T)>,
) -> Result<T> {
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.with_added_extension("lock"))?;
    lock.lock()?;
    let old = if path.try_exists()? {
        Some(serde_json::from_slice(&fs::read(path)?)?)
    } else {
        None
    };
    let (book, out) = f(old)?;
    let tmp = path.with_added_extension(uuid::Uuid::new_v4().to_string());
    let file = File::create_new(&tmp)?;
    serde_json::to_writer(&file, &book)?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, path)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn race_cancel_resume_and_replay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("task");
        let cap = micros("0.0000059", false).unwrap();
        assert_eq!(cap, 5);
        let cost = micros("0.0000021", true).unwrap();
        assert_eq!(cost, 3);
        let root = Root::open(&path, cap).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let jobs = ["one", "two"].map(|id| {
            let r = root.clone();
            let gate = barrier.clone();
            std::thread::spawn(move || {
                gate.wait();
                (r.reserve(id, Price::UpperBound(cost)).unwrap_or(false) && r.dispatch(id).unwrap())
                    .then_some(id)
            })
        });
        let sent = jobs
            .into_iter()
            .filter_map(|j| j.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(sent.len(), 1);
        let id = sent[0];
        drop(root);
        let r = Root::open(&path, 5).unwrap();
        assert!(Root::open(&path, 6).is_err());
        assert!(!r.reserve(id, Price::UpperBound(3)).unwrap());
        assert!(!r.dispatch(id).unwrap());
        assert!(r.release(id).is_err());
        assert_eq!(r.amounts().unwrap(), [0, 0, 3]);
        assert!(r.reserve("retry", Price::UpperBound(3)).is_err());
        assert!(r.settle(id).unwrap());
        assert!(!r.settle(id).unwrap());
        assert_eq!(r.amounts().unwrap(), [3, 0, 0]);
    }
    #[test]
    fn no_implicit_paid_authority() {
        let r = Root::new(5);
        for p in [Price::Unknown, Price::UpperBound(0), Price::UpperBound(1)] {
            assert!(r.automatic().reserve("fallback", p).is_err());
        }
        assert!(r.reserve("x", Price::Unknown).is_err());
        r.reserve("y", Price::UpperBound(5)).unwrap();
        assert!(r.automatic().dispatch("y").is_err());
        r.release("y").unwrap();
        assert_eq!(r.amounts().unwrap(), [0; 3]);
        assert!(r.automatic().reserve("probe", Price::VerifiedFree).unwrap());
    }
}
