// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! A token bucket per source address. It counts by who sends, never by
//! what a request claims, so a claim made in another node's name does
//! not use up that node's budget.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

/// The addresses tracked at once. Beyond it the service forgets the
/// half of the buckets used longest ago, and their addresses start
/// again from a full burst.
const SOURCES_MAX: usize = 65536;

struct Bucket {
    tokens: f64,
    at: Instant,
}

pub struct RateLimiter {
    burst: f64,
    per_second: f64,
    cap: usize,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

/// Checks a policy's per-IP budget: a burst and a rate per minute of
/// at least 1 each.
pub fn check_budget(burst: u32, per_minute: u32) -> Result<(), String> {
    if burst == 0 || per_minute == 0 {
        return Err("limits.per_ip_burst and limits.per_ip_per_minute are at least 1".into());
    }
    Ok(())
}

/// One IPv6 host holds a /64, so the prefix is the source.
fn source_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut octets = v6.octets();
                octets[8..].fill(0);
                IpAddr::from(octets)
            }
        },
    }
}

impl RateLimiter {
    /// `burst` requests at once, regained at `per_minute` a minute.
    pub fn new(burst: u32, per_minute: u32) -> RateLimiter {
        RateLimiter::with_cap(burst, per_minute, SOURCES_MAX)
    }

    fn with_cap(burst: u32, per_minute: u32, cap: usize) -> RateLimiter {
        RateLimiter {
            burst: f64::from(burst),
            per_second: f64::from(per_minute) / 60.0,
            cap,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn level(&self, bucket: &Bucket, now: Instant) -> f64 {
        let gained = now.saturating_duration_since(bucket.at).as_secs_f64() * self.per_second;
        (bucket.tokens + gained).min(self.burst)
    }

    /// Takes one request from the address's budget. False when it has
    /// none left.
    pub fn allow(&self, ip: IpAddr, now: Instant) -> bool {
        let ip = source_of(ip);
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if !buckets.contains_key(&ip) && buckets.len() >= self.cap {
            // A full bucket says nothing a new one would not.
            buckets.retain(|_, bucket| self.level(bucket, now) < self.burst);
            if buckets.len() >= self.cap {
                forget_oldest(&mut buckets);
            }
        }
        let bucket = buckets.entry(ip).or_insert(Bucket {
            tokens: self.burst,
            at: now,
        });
        let level = self.level(bucket, now);
        bucket.at = now;
        if level < 1.0 {
            bucket.tokens = level;
            return false;
        }
        bucket.tokens = level - 1.0;
        true
    }
}

/// Forgets the half of the buckets used longest ago. Refusing each new
/// address instead let one sender lock out every other: a /48 holds
/// 65536 IPv6 /64s, and a request from each now and then keeps all of
/// their buckets below full. Half at a time, so that the scan runs once
/// in `cap / 2` new addresses, not on each of them.
fn forget_oldest(buckets: &mut HashMap<IpAddr, Bucket>) {
    let mut ages: Vec<(Instant, IpAddr)> = buckets.iter().map(|(ip, b)| (b.at, *ip)).collect();
    let half = ages.len().div_ceil(2);
    if half == 0 {
        return;
    }
    ages.select_nth_unstable_by_key(half - 1, |&(at, _)| at);
    for (_, ip) in &ages[..half] {
        buckets.remove(ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_burst_then_a_refusal_then_a_refill() {
        let limiter = RateLimiter::new(3, 6);
        let start = Instant::now();
        let a = ip("10.0.0.1");
        assert!((0..3).all(|_| limiter.allow(a, start)));
        assert!(!limiter.allow(a, start));
        // 6 a minute is one every 10 seconds.
        assert!(!limiter.allow(a, start + Duration::from_secs(9)));
        assert!(limiter.allow(a, start + Duration::from_secs(10)));
        assert!(!limiter.allow(a, start + Duration::from_secs(10)));
        // A long rest refills to the burst, not beyond.
        let later = start + Duration::from_secs(3600);
        assert!((0..3).all(|_| limiter.allow(a, later)));
        assert!(!limiter.allow(a, later));
    }

    #[test]
    fn each_source_has_its_own_budget() {
        let limiter = RateLimiter::new(1, 1);
        let now = Instant::now();
        assert!(limiter.allow(ip("10.0.0.1"), now));
        assert!(!limiter.allow(ip("10.0.0.1"), now));
        assert!(limiter.allow(ip("10.0.0.2"), now));
    }

    #[test]
    fn an_ipv6_prefix_is_one_source() {
        let limiter = RateLimiter::new(1, 1);
        let now = Instant::now();
        assert!(limiter.allow(ip("2001:db8:1:2::1"), now));
        assert!(!limiter.allow(ip("2001:db8:1:2:ffff::9"), now));
        assert!(limiter.allow(ip("2001:db8:1:3::1"), now));
        // A mapped address is the IPv4 host it stands for.
        assert!(limiter.allow(ip("10.0.0.7"), now));
        assert!(!limiter.allow(ip("::ffff:10.0.0.7"), now));
    }

    #[test]
    fn the_table_is_bounded() {
        let limiter = RateLimiter::with_cap(1, 1, 4);
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        for n in 1..=4 {
            assert!(limiter.allow(ip(&format!("10.0.0.{n}")), at(n)));
        }
        // Full of spent buckets: a new address is let in, and the two
        // used longest ago are forgotten.
        assert!(limiter.allow(ip("10.0.0.5"), at(5)));
        assert_eq!(limiter.buckets.lock().unwrap().len(), 3);
        assert!(limiter.allow(ip("10.0.0.1"), at(5)));
        assert!(!limiter.allow(ip("10.0.0.3"), at(5)));
        assert!(!limiter.allow(ip("10.0.0.4"), at(5)));
    }
}
