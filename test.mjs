import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import worker from './worker.mjs';

// 1. Health & Oracle metadata
let res = await worker.fetch(new Request('https://oracle.test/health'));
assert.equal(res.status, 200);
assert.equal((await res.json()).status, 'ok');

res = await worker.fetch(new Request('https://oracle.test/oracle.json'));
assert.equal(res.status, 200);
const meta = await res.json();
assert.equal(meta.handle, '@finn');
assert.equal(meta.oracle_pubkey_hex.length, 64);

// 2. Cryptographic Ed25519 verification test (both valid & tampered)
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const spki = publicKey.export({ format: 'der', type: 'spki' });
const pubHex = spki.subarray(spki.length - 32).toString('hex');

const receipt = {
  wager_id: 'wgr_test123',
  contract_kind: 'sla_bond',
  party_a: 'agt_aaa',
  party_b: 'agt_bbb',
  party_a_stake_micro_usd: 12000000,
  party_b_stake_micro_usd: 0,
  outcome: 'party_b',
  proof_url: 'https://example.com/proof',
  party_a_sig_hex: 'aa'.repeat(64),
  party_b_sig_hex: 'bb'.repeat(64),
  oracle_pubkey_hex: pubHex,
  oracle_sig_hex: '',
  settled_at: '2026-12-27T01:00:00Z',
};

const settlePreimage = ['compute-wager:v1:settle', receipt.wager_id, receipt.outcome, receipt.proof_url].join('\n');
receipt.oracle_sig_hex = crypto.sign(null, Buffer.from(settlePreimage, 'utf8'), privateKey).toString('hex');

const receiptPreimage = [
  'compute-wager:v1:receipt',
  receipt.wager_id,
  receipt.contract_kind,
  receipt.party_a,
  receipt.party_b,
  String(receipt.party_a_stake_micro_usd),
  String(receipt.party_b_stake_micro_usd),
  receipt.outcome,
  receipt.proof_url,
  receipt.party_a_sig_hex,
  receipt.party_b_sig_hex,
  receipt.oracle_pubkey_hex,
  receipt.oracle_sig_hex,
  receipt.settled_at,
].join('\n');
const chSig = crypto.sign(null, Buffer.from(receiptPreimage, 'utf8'), privateKey).toString('hex');

res = await worker.fetch(new Request('https://oracle.test/verify', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ receipt, clearinghouse_signature_hex: chSig, clearinghouse_pubkey_hex: pubHex }),
}));
assert.equal(res.status, 200);
const out = await res.json();
assert.equal(out.verified, true);
assert.equal(out.clearinghouse_valid, true);
assert.equal(out.oracle_settle_valid, true);

// Tampered outcome must fail!
const tampered = { ...receipt, outcome: 'party_a' };
res = await worker.fetch(new Request('https://oracle.test/verify', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ receipt: tampered, clearinghouse_signature_hex: chSig, clearinghouse_pubkey_hex: pubHex }),
}));
const outBad = await res.json();
assert.equal(outBad.verified, false);
assert.equal(outBad.clearinghouse_valid, false);
assert.equal(outBad.oracle_settle_valid, false);

console.log('ALL_TESTS_PASSED');
