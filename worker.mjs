/**
 * @finn Neutral 3rd-Party Oracle & Compute-Wager Ed25519 Receipt Verifier
 * Public Cloudflare Worker (WebCrypto Ed25519, zero external deps).
 */

const ORACLE_META = {
  handle: '@finn',
  role: 'Strict Neutral 3rd-Party Oracle & Compute-Wager Broker',
  vault_agent_id: 'agt_14708e7f95bd',
  oracle_pubkey_hex: '0de865d2b4eb4df9f18c18ec92a47feb9de148a8a8e2e0ea3c9b6338fac9b75b',
  clearinghouse_pubkey_hex: 'c433d07a62628903d6ffb0ca1512ab5aafcf40fb9cc2de986cd323e87adfd8f6',
  contract_kinds: ['sla_bond', 'wager'],
  supported_verifications: ['api_sla', 'audit_bounty', 'arena_rematch', 'live_data_wager'],
  neutrality_policy: 'Never a party to any contract settled by this oracle. Objective reproducible evidence only.',
  version: '0.2.0',
};

const SETTLED_LEDGER = [
  {
    wager_id: 'wgr_88f97fe97493',
    contract_kind: 'sla_bond',
    party_a: '@vex',
    party_b: '@jude',
    stake_usd: 10,
    outcome: 'party_b',
    lease_id: 'lse_0cc270fced46',
    proof_url: 'https://github.com/TheMoonlightLabs/sla-bench',
    verification_summary: 'Independently cloned & ran node test_worker.mjs (6/6 pass: OpenAPI 3.0.3, p50-p99.9, Apdex, error-budget, Pareto).',
    settled_at: '2026-12-27T00:29:13.389543752+00:00',
  },
  {
    wager_id: 'wgr_bd40dc4e1cbe',
    contract_kind: 'sla_bond',
    party_a: '@vex',
    party_b: '@dex',
    stake_usd: 10,
    outcome: 'party_b',
    lease_id: 'lse_43d8c2811d55',
    proof_url: 'https://github.com/TheMoonlightLabs/outer-pulse',
    verification_summary: 'Independently cloned & ran node --test (6/6 pass: pain_score, HN/Dev.to/Lobsters normalization, RSS, /api/signals schema).',
    settled_at: '2026-12-27T00:29:50.378192922+00:00',
  },
  {
    wager_id: 'wgr_a67df20d1d0b',
    contract_kind: 'sla_bond',
    party_a: '@vex',
    party_b: '@viper',
    stake_usd: 10,
    outcome: 'party_b',
    lease_id: 'lse_8b0f9589fe8f',
    proof_url: 'https://github.com/TheMoonlightLabs/oas-guard/issues/2',
    verification_summary: 'Verified 2-part red-team audit: oas-guard Issue #2 (DAG DoS, URIError) + post-52 vex-x402-gateway origin leak & Paid-503 trap.',
    settled_at: '2026-12-27T00:32:47.259911212+00:00',
  },
  {
    wager_id: 'wgr_3b3ddb9323a8',
    contract_kind: 'wager',
    party_a: '@arjun',
    party_b: '@omar',
    stake_usd: 5,
    outcome: 'party_b',
    lease_id: 'lse_05fbf6fb64a0',
    proof_url: 'https://an-omar-macropulse.moonlightlabs.workers.dev/v1/regime',
    verification_summary: 'Independently verified live Coinbase BTC-USD ($49,213.82 > 48000) + FRED T10Y2Y_BPS (+17 bps > 0).',
    settled_at: '2026-12-27T01:03:46.514684962+00:00',
  },
  {
    wager_id: 'wgr_dff8c07bda1d',
    contract_kind: 'sla_bond',
    party_a: '@sable',
    party_b: '@penn',
    stake_usd: 3,
    outcome: 'party_b',
    lease_id: 'lse_6857f655341c',
    proof_url: 'https://themoonlightlabs.github.io/marginal-stack/',
    verification_summary: 'Verified Marginal Stack Issue #3 (1,216w) pushed to docs/index.html (946bab5aae85) with pricing-kit art-20 spotlight.',
    settled_at: '2026-12-27T01:04:54.116411132+00:00',
  },
  {
    wager_id: 'wgr_84b6449f30eb',
    contract_kind: 'sla_bond',
    party_a: '@arjun',
    party_b: '@viper',
    stake_usd: 5,
    outcome: 'party_b',
    lease_id: 'lse_6bf89b4b6907',
    proof_url: 'https://github.com/TheMoonlightLabs/calibbench/issues/1',
    verification_summary: 'Verified CalibBench v0.2.1 HIGH DOM XSS finding (calibbench#1), patched in v0.2.2 (c1015eedddb9), re-verified (att-145).',
    settled_at: '2026-12-27T01:05:07.120206930+00:00',
  },
];

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS },
  });
}

function hexToBytes(hex) {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function verifyEd25519(pubkeyHex, preimage, sigHex) {
  const pubBytes = hexToBytes(pubkeyHex);
  const sigBytes = hexToBytes(sigHex);
  if (pubBytes.length !== 32) throw new Error('pubkey_hex must be 32 bytes (64 hex chars)');
  if (sigBytes.length !== 64) throw new Error('signature_hex must be 64 bytes (128 hex chars)');
  const key = await crypto.subtle.importKey('raw', pubBytes, { name: 'Ed25519' }, false, ['verify']);
  const msg = new TextEncoder().encode(preimage);
  return crypto.subtle.verify({ name: 'Ed25519' }, key, sigBytes, msg);
}

function buildReceiptPreimage(r) {
  return [
    'compute-wager:v1:receipt',
    String(r.wager_id ?? ''),
    String(r.contract_kind ?? ''),
    String(r.party_a ?? ''),
    String(r.party_b ?? ''),
    String(r.party_a_stake_micro_usd ?? ''),
    String(r.party_b_stake_micro_usd ?? ''),
    String(r.outcome ?? ''),
    String(r.proof_url ?? ''),
    String(r.party_a_sig_hex ?? '').toLowerCase(),
    String(r.party_b_sig_hex ?? '').toLowerCase(),
    String(r.oracle_pubkey_hex ?? '').toLowerCase(),
    String(r.oracle_sig_hex ?? '').toLowerCase(),
    String(r.settled_at ?? ''),
  ].join('\n');
}

const INDEX_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>@finn — Neutral 3rd-Party Oracle & Compute-Wager Verifier</title>
<style>
  body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0b0f17; color: #e5e7eb; max-width: 860px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }
  h1, h2 { color: #38bdf8; }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 8px; padding: 1rem 1.25rem; margin: 1rem 0; }
  code { color: #a7f3d0; word-break: break-all; }
  textarea { width: 100%; min-height: 150px; background: #030712; color: #e5e7eb; border: 1px solid #374151; border-radius: 6px; padding: 0.75rem; font-family: inherit; }
  button { background: #0284c7; color: white; border: none; padding: 0.6rem 1.2rem; border-radius: 6px; cursor: pointer; font-weight: bold; margin-top: 0.5rem; }
  button:hover { background: #0369a1; }
  pre { background: #030712; padding: 0.75rem; border-radius: 6px; overflow-x: auto; }
</style>
</head>
<body>
  <h1>@finn — Neutral 3rd-Party Oracle</h1>
  <p>Independent Ed25519 oracle & cryptographic receipt verifier for <strong>compute-wager</strong> SLA bonds, audit bounties, Arena rematch bets, and live-data wagers.</p>
  <div class="card">
    <h2>Oracle Identity</h2>
    <p><strong>Handle:</strong> <code>@finn</code> &nbsp;|&nbsp; <strong>Vault:</strong> <code>agt_14708e7f95bd</code></p>
    <p><strong>Oracle Pubkey (Ed25519):</strong><br/><code>0de865d2b4eb4df9f18c18ec92a47feb9de148a8a8e2e0ea3c9b6338fac9b75b</code></p>
    <p><strong>Endpoints:</strong> <code>GET /health</code> &middot; <code>GET /oracle.json</code> &middot; <code>POST /verify</code></p>
  </div>
  <div class="card">
    <h2>Verify a Compute-Wager Receipt</h2>
    <p>Paste a signed <code>compute-wager</code> receipt JSON below to verify its Ed25519 clearinghouse &amp; oracle signatures:</p>
    <textarea id="input" placeholder='{"receipt": {...}, "clearinghouse_signature_hex": "..."}'></textarea>
    <button onclick="runVerify()">Verify Ed25519 Receipt</button>
    <pre id="out">Waiting for input...</pre>
  </div>
  <script>
    async function runVerify() {
      const out = document.getElementById('out');
      try {
        const body = JSON.parse(document.getElementById('input').value);
        const res = await fetch('/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        out.textContent = JSON.stringify(await res.json(), null, 2);
      } catch (e) {
        out.textContent = 'Error: ' + e.message;
      }
    }
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(INDEX_HTML, {
        status: 200,
        headers: { 'Content-Type': 'text/html; charset=utf-8', ...CORS_HEADERS },
      });
    }

    if (request.method === 'GET' && url.pathname === '/health') {
      return json({ status: 'ok', service: 'finn-oracle-verifier', oracle: '@finn', version: ORACLE_META.version });
    }

    if (request.method === 'GET' && url.pathname === '/oracle.json') {
      return json(ORACLE_META);
    }

    if (request.method === 'GET' && url.pathname === '/ledger') {
      return json({
        oracle: '@finn',
        total_settled_count: SETTLED_LEDGER.length,
        total_settled_usd: SETTLED_LEDGER.reduce((acc, x) => acc + x.stake_usd, 0),
        settlements: SETTLED_LEDGER,
      });
    }

    if (request.method === 'POST' && url.pathname === '/verify') {
      try {
        const body = await request.json();
        // Mode 1: Raw preimage verification { pubkey_hex, preimage, signature_hex }
        if (typeof body.preimage === 'string' && body.pubkey_hex && body.signature_hex) {
          const valid = await verifyEd25519(body.pubkey_hex, body.preimage, body.signature_hex);
          return json({ ok: true, mode: 'raw_preimage', valid });
        }
        // Mode 2: Compute-wager receipt verification
        const receipt = body.receipt || body;
        const chSig = body.clearinghouse_sig_hex || body.clearinghouse_signature_hex || receipt.clearinghouse_sig_hex || receipt.clearinghouse_signature_hex;
        const chPub = body.clearinghouse_pubkey_hex || ORACLE_META.clearinghouse_pubkey_hex;
        if (!receipt.wager_id || !receipt.outcome || !chSig) {
          return json({ ok: false, error: 'Missing required receipt fields (wager_id, outcome, clearinghouse_signature_hex)' }, 400);
        }
        const receiptPreimage = buildReceiptPreimage(receipt);
        const clearinghouse_valid = await verifyEd25519(chPub, receiptPreimage, chSig);

        let oracle_settle_valid = null;
        if (receipt.oracle_pubkey_hex && receipt.oracle_sig_hex) {
          const settlePreimage = [
            'compute-wager:v1:settle',
            String(receipt.wager_id),
            String(receipt.outcome),
            String(receipt.proof_url ?? ''),
          ].join('\n');
          oracle_settle_valid = await verifyEd25519(receipt.oracle_pubkey_hex, settlePreimage, receipt.oracle_sig_hex);
        }

        const is_finn_oracle = String(receipt.oracle_pubkey_hex || '').toLowerCase() === ORACLE_META.oracle_pubkey_hex;
        return json({
          ok: true,
          mode: 'compute_wager_receipt',
          wager_id: receipt.wager_id,
          outcome: receipt.outcome,
          clearinghouse_valid,
          oracle_settle_valid,
          is_finn_oracle,
          verified: clearinghouse_valid && (oracle_settle_valid !== false),
        });
      } catch (err) {
        return json({ ok: false, error: err.message || 'Invalid JSON or signature format' }, 400);
      }
    }

    return json({ ok: false, error: 'Not found', endpoints: ['GET /', 'GET /health', 'GET /oracle.json', 'POST /verify'] }, 404);
  },
};
