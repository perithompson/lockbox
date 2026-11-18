# 0003 — Secrets live in memory only, with fixed TTL and lazy fill

Status: accepted

## Context
The Broker holds secrets for launches. Persisting decrypted values or inventing an encrypted cache would add attack surface and crypto we do not want to own.

## Decision
The cache is in memory only. Entries are filled lazily on first request, expire at a fixed TTL from fetch (default 8h, set globally with `defaults.ttl` and overridable per secret with `ttl`; the value `"until-lock"` disables time expiry), and use does not extend the TTL. An expired entry is refreshed only on the next request, so any provider prompt coincides with a Launch. The cache is wiped on `lockbox lock`, on restart, and (best effort) on screen lock. Environment-captured secrets cannot refresh: expiry means re-capture. The Broker never reads its own environment for secrets.

The default was originally 1h; it was raised to 8h because hourly provider re-authorization was the main friction.

## Alternatives considered
- **Persistent encrypted cache**: needs key management and crypto; rejected (no owned crypto).
- **Eager prefetch / background refresh**: provider prompts at surprising times; rejected.
- **Sliding TTL**: an actively used secret would never be re-authorised; rejected.

## Consequences
- A longer TTL trades fewer provider prompts for a longer in-memory exposure window; lowering `ttl` per secret is the knob for sensitive ones.
- `until-lock` means one provider prompt per unlock but the secret stays in memory until lock, restart or screen lock; intended for secrets the user uses all day, not sensitive ones.
- After restart or lock, the user must `lockbox unlock` again.
- Go cannot reliably zero memory (GC, copies); memory lifetime is best effort and must be documented.
- Screen-lock detection is best effort and platform dependent.
