'use strict';

// Per-key token bucket. Memory stays bounded: idle buckets are dropped by prune().

class TokenBucket {
  constructor({ capacity = 6, refillPerSec = 0.1, now = Date.now, maxKeys = 10000 } = {}) {
    this.capacity = capacity;
    this.refillPerSec = refillPerSec;
    this.now = now;
    this.maxKeys = maxKeys;
    this.buckets = new Map();
  }

  // Returns { ok, retryAfterSec, remaining }.
  take(key, cost = 1) {
    const t = this.now();
    let b = this.buckets.get(key);
    if (!b) {
      if (this.buckets.size >= this.maxKeys) this.prune(true);
      b = { tokens: this.capacity, at: t };
      this.buckets.set(key, b);
    }
    b.tokens = Math.min(this.capacity, b.tokens + ((t - b.at) / 1000) * this.refillPerSec);
    b.at = t;
    if (b.tokens >= cost) {
      b.tokens -= cost;
      return { ok: true, retryAfterSec: 0, remaining: Math.floor(b.tokens) };
    }
    const need = cost - b.tokens;
    return { ok: false, retryAfterSec: Math.max(1, Math.ceil(need / this.refillPerSec)), remaining: 0 };
  }

  // Drop buckets that have refilled completely (or everything when force is set and the map is full).
  prune(force = false) {
    const t = this.now();
    for (const [k, b] of this.buckets) {
      const tokens = Math.min(this.capacity, b.tokens + ((t - b.at) / 1000) * this.refillPerSec);
      if (tokens >= this.capacity) this.buckets.delete(k);
    }
    if (force && this.buckets.size >= this.maxKeys) this.buckets.clear();
  }
}

// A rolling count per hour, used to cap how many model runs a public demo can spend.
class HourlyCap {
  constructor(limit, now = Date.now) {
    this.limit = limit;
    this.now = now;
    this.hour = Math.floor(now() / 3600000);
    this.used = 0;
  }

  take() {
    const h = Math.floor(this.now() / 3600000);
    if (h !== this.hour) {
      this.hour = h;
      this.used = 0;
    }
    if (this.used >= this.limit) return false;
    this.used++;
    return true;
  }
}

module.exports = { TokenBucket, HourlyCap };
