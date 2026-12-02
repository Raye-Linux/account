//! In-memory rate limits. Enough for one server process; several
//! processes behind a balancer would need these counters in a shared store.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::time::Instant as EmailInstant;

#[derive(Clone, Copy)]
pub struct Rule {
    pub burst: f64,
    pub per_minute: f64,
}

/// Sign-in and sign-up attempts per address.
pub const SIGN_IN_IP: Rule = Rule { burst: 10.0, per_minute: 10.0 };
/// Wrong passwords per account, whatever the address: 5, then one every 3 minutes.
pub const SIGN_IN_ACCOUNT: Rule = Rule { burst: 5.0, per_minute: 1.0 / 3.0 };
pub const SIGN_UP_IP: Rule = Rule { burst: 5.0, per_minute: 5.0 / 60.0 };
pub const TOKEN_IP: Rule = Rule { burst: 30.0, per_minute: 30.0 };
pub const API_DEVICE: Rule = Rule { burst: 120.0, per_minute: 240.0 };
/// Letters per account (confirm an address, reset a password): 3, then one
/// an hour. Nobody needs more, and an unbounded "send it again" button is a
/// way to use this server to flood someone else's inbox.
pub const MAIL_PER_ACCOUNT: Rule = Rule { burst: 3.0, per_minute: 1.0 / 60.0 };
/// Reset requests per address: 5, then one every 6 minutes.
pub const RESET_IP: Rule = Rule { burst: 5.0, per_minute: 1.0 / 6.0 };
/// Codes tried per account. Six digits is a million, so this is the whole
/// strength of the second factor against guessing: 5, then one a minute.
/// 20 tries an hour against 10^6 is a 1 in 50 000 chance over a year.
pub const TOTP_ACCOUNT: Rule = Rule { burst: 5.0, per_minute: 1.0 };

const EMAIL_CODE_SEND: Duration = Duration::from_secs(60);
const EMAIL_CODE_DAY: Duration = Duration::from_secs(24 * 60 * 60);
const EMAIL_CODE_DAILY_CAP: usize = 10;

#[derive(Clone, Copy)]
pub enum EmailCodeWait {
    Cooldown(u64),
    Daily(u64),
}

const PRUNE_ABOVE: usize = 50_000;

struct Bucket {
    tokens: f64,
    at: Instant,
}

#[derive(Default)]
pub struct Limits {
    email_codes: Mutex<HashMap<uuid::Uuid, VecDeque<EmailInstant>>>,
    buckets: Mutex<HashMap<(&'static str, String), Bucket>>,
}

impl Limits {
    /// Forgets every bucket, as a restart does.
    pub fn clear(&self) {
        self.buckets.lock().unwrap().clear();
        self.email_codes.lock().unwrap().clear();
    }

    pub fn email_code_wait(&self, account: uuid::Uuid, reserve: bool) -> Option<EmailCodeWait> {
        let mut codes = self.email_codes.lock().unwrap();
        let now = EmailInstant::now();
        if reserve && codes.len() > PRUNE_ABOVE {
            codes.retain(|_, sent| sent.back().is_some_and(|at| now - *at < EMAIL_CODE_DAY));
        }
        let sent = if reserve {
            codes.entry(account).or_default()
        } else {
            codes.get_mut(&account)?
        };
        while sent.front().is_some_and(|at| now - *at >= EMAIL_CODE_DAY) {
            sent.pop_front();
        }
        let cooldown = sent.back().map_or(Duration::ZERO, |at| EMAIL_CODE_SEND.saturating_sub(now - *at));
        let seconds = |wait: Duration| wait.as_nanos().div_ceil(1_000_000_000) as u64;
        if sent.len() == EMAIL_CODE_DAILY_CAP {
            let daily = EMAIL_CODE_DAY - (now - sent[0]);
            return Some(EmailCodeWait::Daily(seconds(daily.max(cooldown))));
        }
        if !cooldown.is_zero() {
            return Some(EmailCodeWait::Cooldown(seconds(cooldown)));
        }
        if reserve {
            sent.push_back(now);
        }
        None
    }

    /// Takes one token; false when the bucket is empty.
    pub fn take(&self, name: &'static str, key: &str, rule: Rule) -> bool {
        self.take_at(name, key, rule, Instant::now())
    }

    /// Looks without taking: used to refuse a sign-in before checking the
    /// password, while only wrong passwords spend tokens.
    pub fn has(&self, name: &'static str, key: &str, rule: Rule) -> bool {
        let now = Instant::now();
        let map = self.buckets.lock().unwrap();
        match map.get(&(name, key.to_owned())) {
            None => true,
            Some(b) => refill(b, rule, now) >= 1.0,
        }
    }

    fn take_at(&self, name: &'static str, key: &str, rule: Rule, now: Instant) -> bool {
        let mut map = self.buckets.lock().unwrap();
        if map.len() > PRUNE_ABOVE {
            // A bucket that has refilled says nothing more than a missing one.
            map.retain(|_, b| refill(b, rule, now) < rule.burst);
        }
        let b = map
            .entry((name, key.to_owned()))
            .or_insert(Bucket { tokens: rule.burst, at: now });
        b.tokens = refill(b, rule, now);
        b.at = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn refill(b: &Bucket, rule: Rule, now: Instant) -> f64 {
    let minutes = now.duration_since(b.at).as_secs_f64() / 60.0;
    (b.tokens + minutes * rule.per_minute).min(rule.burst)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn empties_then_refills() {
        let l = Limits::default();
        let rule = Rule { burst: 3.0, per_minute: 1.0 };
        let t0 = Instant::now();
        assert!((0..3).all(|_| l.take_at("t", "a", rule, t0)));
        assert!(!l.take_at("t", "a", rule, t0));
        assert!(l.take_at("t", "b", rule, t0), "keys are separate");
        assert!(l.take_at("t", "a", rule, t0 + Duration::from_secs(61)));
        assert!(!l.take_at("t", "a", rule, t0 + Duration::from_secs(62)));
    }
}
