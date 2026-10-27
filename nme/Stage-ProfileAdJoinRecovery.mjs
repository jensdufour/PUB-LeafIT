/*
 * Caller must independently verify raw original archives, native terminal allocation failure,
 * current absence of the exact failed helper and same-region SKU eligibility before passing a frame.
 * Retain the failed task and original evidence; persist fresh approval/private intent bound to this
 * source, draft, recovery frame and baseline/preview first. Frame hashes/booleans are not independent
 * proof, and eligibility is not live capacity. The original submit helper retains its one-page gate;
 * this module never resets it, performs cleanup or retries, or proves completion.
 */
import { submitReviewedAdJoin, validateAdJoinPlanApproval, validateAdJoinDraft } from './Stage-ProfileAdJoin.mjs';
export { submitReviewedAdJoin, validateAdJoinPlanApproval };

export function validateAdJoinRecoveryDraft(draft, expected, recovery) {
  const digests = ['accountNameSha256', 'shareNameSha256', 'originSha256', 'profileSha256', 'networkSha256', 'resourceGroupSha256', 'helperNameSha256'];
  const fixed = { schemaVersion: 1, path: '/storage/azure-files', visibleDialogs: 1, joinEnabled: true, computerJoined: true, vmSize: 'D2s_v5', osDisk: 'E10', image: 'WindowsServer2019', stagedImage: false, infrastructureWarning: false, defaultSharePermission: 'None', ntfsAssignment: false, autoscale: false };
  const proofHashes = ['originalFailureSha256', 'originalSubmittedSourceSha256', 'cleanupVerificationSha256'];
  const frame = { schemaVersion: 1, scope: 'OneFreshSameRegionAdJoinAfterProvenAllocationFailure', failedTaskRetained: true, originalEvidencePreserved: true, selectedVmSize: 'D2s_v5', location: 'swedencentral', candidateEligibilityVerified: true, liveCapacityGuaranteed: false, newAttemptLimit: 1 };
  const shape = (value, keys) => value !== null && typeof value === 'object'
    && [Object.prototype, null].includes(Object.getPrototypeOf(value)) && Reflect.ownKeys(value).length === keys.length
    && keys.every(key => { const field = Object.getOwnPropertyDescriptor(value, key); return field?.enumerable === true && Object.hasOwn(field, 'value'); });
  if (!shape(expected, digests) || !shape(draft, [...digests, ...Object.keys(fixed), 'changedTabs'])
    || !shape(recovery, [...proofHashes, ...Object.keys(frame)])
    || !digests.every(key => typeof expected[key] === 'string' && /^[0-9A-F]{64}$/.test(expected[key]) && draft[key] === expected[key])
    || !proofHashes.every(key => typeof recovery[key] === 'string' && /^[0-9A-F]{64}$/.test(recovery[key]))
    || !Object.entries(fixed).every(([key, value]) => draft[key] === value)
    || !Object.entries(frame).every(([key, value]) => recovery[key] === value)
    || !Array.isArray(draft.changedTabs) || draft.changedTabs.length !== 1 || draft.changedTabs[0] !== 'Join to AD') throw new Error('AdJoinRecoveryDraftRejected');
  return true;
}

if (typeof process !== 'undefined' && process.argv.includes('--check-only')) {
  const assert = await import('node:assert/strict');
  const originalContracts = await import('./Stage-ProfileAdJoin.mjs');
  const NON_CREDENTIAL_HASH = 'A'.repeat(64), NON_CREDENTIAL_OTHER_HASH = 'B'.repeat(64);
  const digestKeys = ['accountNameSha256', 'shareNameSha256', 'originSha256', 'profileSha256', 'networkSha256', 'resourceGroupSha256', 'helperNameSha256'];
  const proofKeys = ['originalFailureSha256', 'originalSubmittedSourceSha256', 'cleanupVerificationSha256'];
  const expected = Object.freeze(Object.fromEntries(digestKeys.map(key => [key, NON_CREDENTIAL_HASH])));
  const originalDraft = Object.freeze({ schemaVersion: 1, ...expected, path: '/storage/azure-files', visibleDialogs: 1, joinEnabled: true, computerJoined: true, vmSize: 'B2as_v2', osDisk: 'E10', image: 'WindowsServer2019', stagedImage: false, infrastructureWarning: false, defaultSharePermission: 'None', ntfsAssignment: false, autoscale: false, changedTabs: Object.freeze(['Join to AD']) });
  const draft = Object.freeze({ ...originalDraft, vmSize: 'D2s_v5' });
  const recovery = Object.freeze({ schemaVersion: 1, scope: 'OneFreshSameRegionAdJoinAfterProvenAllocationFailure', ...Object.fromEntries(proofKeys.map(key => [key, NON_CREDENTIAL_HASH])), failedTaskRetained: true, originalEvidencePreserved: true, selectedVmSize: 'D2s_v5', location: 'swedencentral', candidateEligibilityVerified: true, liveCapacityGuaranteed: false, newAttemptLimit: 1 });
  const validate = new Function(`return (${validateAdJoinRecoveryDraft.toString()});`)();
  const reject = (candidate = draft, bindings = expected, frame = recovery) => assert.throws(() => validate(candidate, bindings, frame), /AdJoinRecoveryDraftRejected/);
  const reverse = value => Object.fromEntries(Object.entries(value).reverse());
  let checks = 0;
  const check = operation => { operation(); checks++; };
  check(() => {
    const snapshot = JSON.stringify([originalDraft, draft, expected, recovery]);
    assert.equal(validate(draft, expected, recovery), true);
    assert.equal(validate(reverse(draft), reverse(expected), reverse(recovery)), true);
    assert.equal(validate(Object.assign(Object.create(null), draft), Object.assign(Object.create(null), expected), Object.assign(Object.create(null), recovery)), true);
    assert.equal(JSON.stringify([originalDraft, draft, expected, recovery]), snapshot);
  });
  check(() => {
    assert.equal(validateAdJoinDraft(originalDraft, expected), true);
    reject(originalDraft);
    assert.throws(() => validateAdJoinDraft(draft, expected), /AdJoinDraftRejected/);
    assert.equal(originalDraft.vmSize, 'B2as_v2');
    assert.equal(draft.vmSize, 'D2s_v5');
  });
  check(() => {
    for (const override of [{ location: 'NON_CREDENTIAL_OTHER_REGION' }, { selectedVmSize: 'B2as_v2' }, { candidateEligibilityVerified: false }, { liveCapacityGuaranteed: true }, { newAttemptLimit: 2 }]) reject(draft, expected, { ...recovery, ...override });
  });
  check(() => {
    for (const key of proofKeys) {
      const missing = { ...recovery }; delete missing[key]; reject(draft, expected, missing);
      for (const value of [null, 64, 'NON_CREDENTIAL_NOT_A_DIGEST', 'a'.repeat(64), 'A'.repeat(63), 'A'.repeat(65)]) reject(draft, expected, { ...recovery, [key]: value });
    }
  });
  check(() => {
    for (const override of [{ schemaVersion: 2 }, { scope: 'NON_CREDENTIAL_OTHER_SCOPE' }, { failedTaskRetained: false }, { originalEvidencePreserved: false }]) reject(draft, expected, { ...recovery, ...override });
    for (const key of ['failedTaskRetained', 'originalEvidencePreserved', 'candidateEligibilityVerified', 'liveCapacityGuaranteed', 'schemaVersion', 'newAttemptLimit']) reject(draft, expected, { ...recovery, [key]: String(recovery[key]) });
  });
  check(() => {
    for (const key of digestKeys) {
      reject({ ...draft, [key]: NON_CREDENTIAL_OTHER_HASH });
      reject(draft, { ...expected, [key]: NON_CREDENTIAL_OTHER_HASH });
      reject({ ...draft, [key]: 'a'.repeat(64) }, { ...expected, [key]: 'a'.repeat(64) });
      const missing = { ...expected }; delete missing[key]; reject(draft, missing);
    }
    reject(draft, { ...expected, extra: true });
  });
  check(() => {
    for (const override of [{ schemaVersion: '1' }, { path: '/storage/other' }, { visibleDialogs: 2 }, { joinEnabled: false }, { computerJoined: false }, { vmSize: 'Standard_D2s_v5' }, { osDisk: 'NON_CREDENTIAL_OTHER_DISK' }, { image: 'NON_CREDENTIAL_OTHER_IMAGE' }, { stagedImage: true }, { infrastructureWarning: true }, { defaultSharePermission: 'Contributor' }, { ntfsAssignment: true }, { autoscale: true }, { changedTabs: [] }, { changedTabs: 'Join to AD' }, { changedTabs: ['Share & Permissions'] }, { changedTabs: ['Join to AD', 'Share & Permissions'] }]) reject({ ...draft, ...override });
  });
  check(() => {
    for (const [index, source] of [draft, expected, recovery].entries()) {
      const accessor = { ...source };
      Object.defineProperty(accessor, Object.keys(source)[0], { enumerable: true, get() { throw new Error('NON_CREDENTIAL_GETTER_INVOKED'); } });
      for (const invalid of [null, [], Object.create(source), { ...source, extra: true }, { ...source, [Symbol('NON_CREDENTIAL_EXTRA')]: true }, Object.defineProperty({ ...source }, 'hidden', { value: true }), accessor]) {
        const args = [draft, expected, recovery]; args[index] = invalid; reject(...args);
      }
    }
    assert.equal(submitReviewedAdJoin, originalContracts.submitReviewedAdJoin);
    assert.equal(validateAdJoinPlanApproval, originalContracts.validateAdJoinPlanApproval);
    assert.equal(validateAdJoinDraft(originalDraft, expected), true);
  });
  console.log(JSON.stringify({ offlineChecksPassed: checks, exportedContracts: ['submitReviewedAdJoin', 'validateAdJoinPlanApproval', 'validateAdJoinRecoveryDraft'], liveBrowserActions: 0, cloudRequests: 0, NoCloud: true }));
}