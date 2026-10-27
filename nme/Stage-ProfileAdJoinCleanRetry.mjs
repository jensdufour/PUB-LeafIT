/*
 * Caller must independently verify the full archived terminal vendor-bootstrap failure task,
 * owner cleanup/current native absence of the old helper, and repaired network/ADWS access
 * with Get-ADDomain proof from that network, same account/share baselines and explicit new user approval.
 * Hashes/booleans prove consistency only; fresh SKU eligibility is not capacity or live acceptance.
 * Preserve every old source/intent byte; bind fresh metadataNonce, private intent and approval to
 * this exact source/draft/frame/baselines/preview, then independently revalidate before submission.
 * Keep the original submit one-page gate; never reset/override consumed intents or reuse the
 * old allocation-failure frame. A distinct helper name is parent-selected only after CAF/vendor
 * constraints and seven-digest binding. No cleanup, generic fallback, new role/account or AD deletion.
 * Only caller-invoked original submit can act; completion requires independent readback.
 */
import { submitReviewedAdJoin, validateAdJoinPlanApproval } from './Stage-ProfileAdJoin.mjs';
export { submitReviewedAdJoin, validateAdJoinPlanApproval };

export async function cleanFailedProfileHelper(page, frame, phase) {
  if (!frame || frame.scope !== 'NmeOwnerCleanupExactFailedProfileHelper' || !/^[a-f0-9]{32}$/.test(frame.nonce) || !['sourceSha256','rowSha256','originSha256','resourceProofSha256'].every(key => /^[A-F0-9]{64}$/.test(frame[key])) || frame.operatorApproved !== true || frame.accountAndShareMustSurvive !== true || frame.requestLimit !== 1 || !['Open','Confirm'].includes(phase)) throw new Error('OwnerCleanupEvidenceRejected');
  const rows = page.locator('table tbody tr');
  const found = await rows.evaluateAll(async (nodes, expected) => { const matches = []; for (let index = 0; index < nodes.length; index++) { const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(nodes[index].innerText.replace(/\s+/g,' ').trim())); const hash = Array.from(new Uint8Array(bytes), value => value.toString(16).padStart(2,'0')).join('').toUpperCase(); if (hash === expected) matches.push(index); } return { count: matches.length, index: matches[0] }; }, frame.rowSha256);
  if (found.count !== 1) throw new Error('ExactFailedCleanupTaskRequired');
  const button = phase === 'Open' ? rows.nth(found.index).locator('button:visible').nth(1) : page.getByRole('dialog').getByRole('button',{name:'OK',exact:true});
  if (await button.count() !== 1 || !await button.isVisible() || !await button.isEnabled()) throw new Error('OwnerCleanupControlRejected');
  if (phase === 'Open') { await button.hover(); await page.locator('[role=tooltip][data-state=open]').filter({hasText:/^Cleanup$/}).waitFor({state:'visible',timeout:3000}); }
  await page.evaluate(async ({ frame, phase, currentUrl }) => {
    const url = new URL(currentUrl), hash = async text => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text))), value => value.toString(16).padStart(2,'0')).join('').toUpperCase();
    if (url.protocol !== 'https:' || url.pathname !== '/storage/azure-files/tasks' || url.search || url.hash || url.username || url.password || window.location.href !== currentUrl || await hash(url.origin) !== frame.originSha256) throw new Error('OwnerCleanupOriginRejected');
    const gate = phase === 'Open' ? '__leafitProfileOwnerCleanupOpen' : '__leafitProfileOwnerCleanupConfirm';
    if (gate in window) throw new Error('OwnerCleanupMustNotReplay');
    if (phase === 'Open') {
      const tips = Array.from(document.querySelectorAll('[role=tooltip][data-state=open]')).filter(node => node.getClientRects().length && getComputedStyle(node).visibility !== 'hidden');
      if (tips.length !== 1 || tips[0].textContent.trim() !== 'Cleanup') throw new Error('OwnerCleanupControlRejected');
    } else {
      if (window.__leafitProfileOwnerCleanupOpen?.nonce !== frame.nonce) throw new Error('OwnerCleanupOriginalIntentRequired');
      const dialogs = Array.from(document.querySelectorAll('[role=dialog]')).filter(node => node.getClientRects().length && getComputedStyle(node).visibility !== 'hidden');
      const text = dialogs.length === 1 ? dialogs[0].innerText.replace(/\s+/g,' ') : '';
      if (!/clean\s*up|cleanup/i.test(text) || !/Join Storage Account to AD/i.test(text) || /delete (?:the )?(?:storage account|file share)/i.test(text)) throw new Error('OwnerCleanupConfirmationRejected');
    }
    Object.defineProperty(window,gate,{value:Object.freeze({...frame,status:'Intent'}),configurable:false,writable:false});
  },{frame,phase,currentUrl:page.url()});
  let status = 'Unknown'; try { await button.click({timeout:5000}); status = 'SubmittedOnce'; } catch {}
  return {status,phase,completion:'Unknown',clickAttempts:1,retryAllowed:false};
}

export function validateProfileCleanRetryDraft(draft, expected, frame) {
  const digests = ['accountNameSha256', 'shareNameSha256', 'originSha256', 'profileSha256', 'networkSha256', 'resourceGroupSha256', 'helperNameSha256'];
  const fixed = { schemaVersion: 1, path: '/storage/azure-files', visibleDialogs: 1, joinEnabled: true, computerJoined: true, vmSize: 'D2s_v5', osDisk: 'E10', image: 'WindowsServer2019', stagedImage: false, infrastructureWarning: false, defaultSharePermission: 'None', ntfsAssignment: false, autoscale: false };
  const proofHashes = ['latestTerminalFailureSha256', 'rootRepairCompletionSha256', 'ownerCleanupVerificationSha256', 'originalSubmittedSourceSha256'];
  const frameFixed = { schemaVersion: 1, scope: 'OneCleanHelperAdJoinAfterKnownTerminalBootstrapFailure', failedEvidenceRetained: true, originalIntentsUnchanged: true, location: 'swedencentral', selectedVmSize: 'D2s_v5', freshCandidateEligibilityVerified: true, capacityGuaranteed: false, freshHelperScopeVerified: true, newAttemptLimit: 1 };
  const shape = (value, keys) => value !== null && typeof value === 'object'
    && [Object.prototype, null].includes(Object.getPrototypeOf(value)) && Reflect.ownKeys(value).length === keys.length
    && keys.every(key => { const field = Object.getOwnPropertyDescriptor(value, key); return field?.enumerable === true && Object.hasOwn(field, 'value'); });
  if (!shape(expected, digests) || !shape(draft, [...digests, ...Object.keys(fixed), 'changedTabs'])
    || !shape(frame, [...proofHashes, ...Object.keys(frameFixed)])
    || !digests.every(key => typeof expected[key] === 'string' && /^[0-9A-F]{64}$/.test(expected[key]) && draft[key] === expected[key])
    || !proofHashes.every(key => typeof frame[key] === 'string' && /^[0-9A-F]{64}$/.test(frame[key]))
    || !Object.entries(fixed).every(([key, value]) => draft[key] === value)
    || !Object.entries(frameFixed).every(([key, value]) => frame[key] === value)
    || !Array.isArray(draft.changedTabs) || draft.changedTabs.length !== 1 || draft.changedTabs[0] !== 'Join to AD') throw new Error('ProfileCleanRetryDraftRejected');
  return true;
}

if (typeof process !== 'undefined' && process.argv.includes('--check-only')) {
  const assert = await import('node:assert/strict');
  const originalContracts = await import('./Stage-ProfileAdJoin.mjs');
  const NON_CREDENTIAL_HASH = 'A'.repeat(64), NON_CREDENTIAL_OTHER_HASH = 'B'.repeat(64);
  const digestKeys = ['accountNameSha256', 'shareNameSha256', 'originSha256', 'profileSha256', 'networkSha256', 'resourceGroupSha256', 'helperNameSha256'];
  const proofKeys = ['latestTerminalFailureSha256', 'rootRepairCompletionSha256', 'ownerCleanupVerificationSha256', 'originalSubmittedSourceSha256'];
  const expected = Object.freeze(Object.fromEntries(digestKeys.map(key => [key, NON_CREDENTIAL_HASH])));
  const draft = Object.freeze({ schemaVersion: 1, ...expected, path: '/storage/azure-files', visibleDialogs: 1, joinEnabled: true, computerJoined: true, vmSize: 'D2s_v5', osDisk: 'E10', image: 'WindowsServer2019', stagedImage: false, infrastructureWarning: false, defaultSharePermission: 'None', ntfsAssignment: false, autoscale: false, changedTabs: Object.freeze(['Join to AD']) });
  const frame = Object.freeze({ schemaVersion: 1, scope: 'OneCleanHelperAdJoinAfterKnownTerminalBootstrapFailure', ...Object.fromEntries(proofKeys.map(key => [key, NON_CREDENTIAL_HASH])), failedEvidenceRetained: true, originalIntentsUnchanged: true, location: 'swedencentral', selectedVmSize: 'D2s_v5', freshCandidateEligibilityVerified: true, capacityGuaranteed: false, freshHelperScopeVerified: true, newAttemptLimit: 1 });
  const validate = new Function(`return (${validateProfileCleanRetryDraft.toString()});`)();
  const reject = (candidate = draft, bindings = expected, context = frame) => assert.throws(() => validate(candidate, bindings, context), /ProfileCleanRetryDraftRejected/);
  const reverse = value => Object.fromEntries(Object.entries(value).reverse());
  let checks = 0;
  const check = operation => { operation(); checks++; };
  check(() => {
    const snapshot = JSON.stringify([draft, expected, frame]);
    assert.equal(validate(draft, expected, frame), true);
    assert.equal(validate(reverse(draft), reverse(expected), reverse(frame)), true);
    assert.equal(validate(Object.assign(Object.create(null), draft), Object.assign(Object.create(null), expected), Object.assign(Object.create(null), frame)), true);
    assert.equal(JSON.stringify([draft, expected, frame]), snapshot);
  });
  check(() => {
    for (const override of [{ schemaVersion: 2 }, { path: '/storage/other' }, { visibleDialogs: 0 }, { visibleDialogs: 2 }, { joinEnabled: false }, { computerJoined: false }, { vmSize: 'B2as_v2' }, { vmSize: 'Standard_D2s_v5' }, { osDisk: 'NON_CREDENTIAL_OTHER_DISK' }, { image: 'NON_CREDENTIAL_OTHER_IMAGE' }, { stagedImage: true }, { infrastructureWarning: true }, { defaultSharePermission: 'Contributor' }, { ntfsAssignment: true }, { autoscale: true }, { changedTabs: [] }, { changedTabs: 'Join to AD' }, { changedTabs: ['Share & Permissions'] }, { changedTabs: ['Join to AD', 'Share & Permissions'] }]) reject({ ...draft, ...override });
    for (const [key, value] of Object.entries(draft)) if (typeof value === 'boolean' || typeof value === 'number') reject({ ...draft, [key]: String(value) });
  });
  check(() => {
    for (const override of [{ schemaVersion: 2 }, { scope: 'OneFreshSameRegionAdJoinAfterProvenAllocationFailure' }, { location: 'NON_CREDENTIAL_OTHER_REGION' }, { selectedVmSize: 'B2as_v2' }, { failedEvidenceRetained: false }, { originalIntentsUnchanged: false }, { freshCandidateEligibilityVerified: false }, { capacityGuaranteed: true }, { freshHelperScopeVerified: false }, { newAttemptLimit: 2 }]) reject(draft, expected, { ...frame, ...override });
    for (const [key, value] of Object.entries(frame)) if (typeof value === 'boolean' || typeof value === 'number') reject(draft, expected, { ...frame, [key]: String(value) });
  });
  check(() => {
    for (const key of digestKeys) {
      reject({ ...draft, [key]: NON_CREDENTIAL_OTHER_HASH });
      reject(draft, { ...expected, [key]: NON_CREDENTIAL_OTHER_HASH });
      for (const value of [null, 64, 'NON_CREDENTIAL_NOT_A_DIGEST', 'a'.repeat(64), 'A'.repeat(63), 'A'.repeat(65)]) reject({ ...draft, [key]: value }, { ...expected, [key]: value });
    }
    for (const key of proofKeys) for (const value of [null, 64, 'NON_CREDENTIAL_NOT_A_DIGEST', 'a'.repeat(64), 'A'.repeat(63), 'A'.repeat(65)]) reject(draft, expected, { ...frame, [key]: value });
  });
  check(() => {
    for (const [index, source] of [draft, expected, frame].entries()) {
      const accessor = { ...source };
      Object.defineProperty(accessor, Object.keys(source)[0], { enumerable: true, get() { throw new Error('NON_CREDENTIAL_GETTER_INVOKED'); } });
      for (const invalid of [null, [], Object.create(source), { ...source, extra: true }, { ...source, [Symbol('NON_CREDENTIAL_EXTRA')]: true }, Object.defineProperty({ ...source }, 'hidden', { value: true }), accessor]) {
        const args = [draft, expected, frame]; args[index] = invalid; reject(...args);
      }
      for (const key of Object.keys(source)) {
        const missing = { ...source }; delete missing[key];
        const args = [draft, expected, frame]; args[index] = missing; reject(...args);
      }
    }
  });
  check(() => {
    assert.equal(submitReviewedAdJoin, originalContracts.submitReviewedAdJoin);
    assert.equal(validateAdJoinPlanApproval, originalContracts.validateAdJoinPlanApproval);
    assert.equal(originalContracts.validateAdJoinDraft({ ...draft, vmSize: 'B2as_v2' }, expected), true);
    assert.throws(() => originalContracts.validateAdJoinDraft(draft, expected), /AdJoinDraftRejected/);
  });
  for (const phase of ['Open','Confirm']) await assert.rejects(() => cleanFailedProfileHelper(undefined, {scope:'NON_CREDENTIAL_WRONG_SCOPE'}, phase), /OwnerCleanupEvidenceRejected/);
  assert.equal((cleanFailedProfileHelper.toString().match(/\.click\(/g)||[]).length,1);
  console.log(JSON.stringify({ offlineChecksPassed: checks + 1, exportedContracts: ['submitReviewedAdJoin', 'validateAdJoinPlanApproval', 'validateProfileCleanRetryDraft','cleanFailedProfileHelper'], originalContractIdentityPreserved: true, liveBrowserActions: 0, cloudRequests: 0, NoCloud: true }));
}