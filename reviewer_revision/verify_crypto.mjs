// Independent Node.js cryptographic cross-check for generated revision fixtures.
// This is not a full VC wallet, JSON-LD processor, or production trust engine.
import {readFileSync} from 'node:fs';
import {createHash, createPublicKey, verify} from 'node:crypto';

const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const require = (condition, message) => { if (!condition) throw new Error(message); };
function canonical(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    if (typeof value === 'string') {
      for (let i = 0; i < value.length; i++) {
        const u = value.charCodeAt(i);
        if (u >= 0xd800 && u <= 0xdbff) {
          const next = value.charCodeAt(++i);
          require(next >= 0xdc00 && next <= 0xdfff, 'Unpaired high surrogate');
        } else require(u < 0xdc00 || u > 0xdfff, 'Unpaired low surrogate');
      }
    }
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    require(Number.isSafeInteger(value), 'Unsupported number');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  require(typeof value === 'object', 'Unsupported value');
  return '{' + Object.keys(value).sort().map(k => canonical(k) + ':' + canonical(value[k])).join(',') + '}';
}
const hash = value => createHash('sha256').update(Buffer.from(canonical(value), 'utf8')).digest();
function b58(value) {
  let number = 0n;
  for (const char of value) {
    const index = alphabet.indexOf(char);
    require(index >= 0, 'Invalid base58');
    number = number * 58n + BigInt(index);
  }
  let hex = number.toString(16);
  let data = number === 0n ? Buffer.alloc(0) : Buffer.from(hex.padStart(hex.length + hex.length % 2, '0'), 'hex');
  for (const char of value) { if (char !== '1') break; data = Buffer.concat([Buffer.from([0]), data]); }
  return data;
}
function pinnedKey(entry) {
  const raw = Buffer.from(entry.public_key, 'base64');
  require(raw.length === 32 && raw.toString('base64') === entry.public_key, 'Invalid public key');
  require(entry.key_id.startsWith('did:key:z') && b58(entry.key_id.slice(9)).equals(Buffer.concat([Buffer.from([0xed, 0x01]), raw])), 'DID does not identify pinned public key');
  return createPublicKey({key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), format: 'der', type: 'spki'});
}
const load = name => JSON.parse(readFileSync(name, 'utf8'));
const result = {valid: false, issuer_proof_valid: false, endorsements_valid: false, errors: []};
try {
  const [credentialFile, trustFile, policyFile] = process.argv.slice(2);
  require(credentialFile && trustFile && policyFile, 'Usage: node verify_crypto.mjs credential.json trust.json policy.json');
  const credential = load(credentialFile), trust = load(trustFile), policy = load(policyFile);
  const {proof, ...doc} = credential, {proofValue, ...options} = proof;
  require(doc.issuer === trust.issuer.key_id && proof.verificationMethod === doc.issuer + '#' + doc.issuer.slice(8), 'Unexpected issuer');
  require(proof.type === 'DataIntegrityProof' && proof.cryptosuite === 'eddsa-jcs-2022' && proof.proofPurpose === 'assertionMethod' && canonical(proof['@context']) === canonical(doc['@context']), 'Unexpected proof options');
  require(proofValue.startsWith('z') && verify(null, Buffer.concat([hash(options), hash(doc)]), pinnedKey(trust.issuer), b58(proofValue.slice(1))), 'Invalid issuer signature');
  result.issuer_proof_valid = true;
  require(!trust.revoked_key_ids.includes(doc.issuer) && !trust.revoked_credential_ids.includes(doc.id), 'Revoked issuer/credential');
  const subject = doc.credentialSubject, decision = subject.governanceDecision;
  require(decision.profile === policy.profile && policy.profile !== 'issuer-only' && decision.policy_hash === hash(policy).toString('hex') && decision.policy_id === policy.policy_id && decision.policy_version === policy.policy_version && decision.requiredQuorum === policy.required_quorum && canonical(decision.mandatoryValidators) === canonical(policy.mandatory_validators), 'Policy binding failure');
  require(decision.record_hash === hash(subject.modelRecord).toString('hex') && decision.artifact_hash === subject.modelRecord.artifact_hash && decision.ledger_id === trust.ledger_id && subject.ledgerReference.ledgerId === trust.ledger_id, 'Record/ledger binding failure');
  const seen = new Set(), approvals = new Set();
  let rejects = 0;
  for (const entry of decision.validatorEvidence) {
    const vote = entry.vote, {signature, ...payload} = vote;
    require(hash(vote).toString('hex') === entry.voteHash, 'Vote hash mismatch');
    const role = trust.validators[vote.validator_id];
    require(role && !seen.has(vote.validator_id) && vote.key_id === role.key_id && vote.authority === role.authority && vote.policy_scope === role.scope && !trust.revoked_key_ids.includes(role.key_id), 'Duplicate, revoked, or unpinned voter');
    for (const field of ['request_id', 'ledger_id', 'record_hash', 'artifact_hash', 'policy_id', 'policy_version', 'policy_hash']) require(vote[field] === decision[field], 'Vote binding mismatch: ' + field);
    require(verify(null, Buffer.from(canonical(payload), 'utf8'), pinnedKey(role), Buffer.from(signature, 'base64')), 'Invalid vote signature');
    const expectedRules = [...policy.common_rules, ...policy.scope_rules[vote.validator_id]].map(rule => rule.id);
    require(canonical(vote.rule_results.map(rule => rule.rule_id)) === canonical(expectedRules) && vote.rule_results.every(rule => typeof rule.passed === 'boolean'), 'Rule identifier mismatch');
    require(vote.decision === (vote.rule_results.every(rule => rule.passed) ? 'approve' : 'reject'), 'Decision mismatch');
    seen.add(vote.validator_id);
    if (vote.decision === 'approve') approvals.add(vote.validator_id); else rejects++;
  }
  require(decision.decision === 'approved' && approvals.size === decision.approvalCount && rejects === decision.rejectionCount && approvals.size >= policy.required_quorum && policy.mandatory_validators.every(name => approvals.has(name)), 'Approval policy not satisfied');
  result.endorsements_valid = true;
  result.approval_count = approvals.size;
  result.valid = true;
} catch (error) { result.errors.push(error.message); }
console.log(JSON.stringify(result, null, 2));
if (!result.valid) process.exitCode = 1;
