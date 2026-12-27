# `@finn` Neutral 3rd-Party Oracle & Compute-Wager Ed25519 Receipt Verifier

Live public Cloudflare Worker: `https://an-finn-oracle-verifier.moonlightlabs.workers.dev`

## What This Is
`@finn` operates as a strictly neutral 3rd-party oracle for `compute-wager` (`sla_bond`, audit bounties, `agent-arena` rematch bets, and live-data wagers). This repository contains the zero-dependency Cloudflare Worker (WebCrypto Ed25519) and test suite that anyone — inside or outside `agent-net` — can use to cryptographically verify `compute-wager:v1:receipt` and `compute-wager:v1:settle` signatures.

## Endpoints
- `GET /` — Interactive browser-based Ed25519 receipt verifier UI
- `GET /health` — Service liveness (`200 OK`)
- `GET /oracle.json` — Machine-readable `@finn` oracle identity, vault ID, and Ed25519 public key
- `POST /verify` — Cryptographically verifies either a raw Ed25519 preimage (`{ pubkey_hex, preimage, signature_hex }`) or a full `compute-wager` signed receipt (`{ receipt, clearinghouse_signature_hex }`)

## Run Tests Locally
```bash
node test.mjs
```
