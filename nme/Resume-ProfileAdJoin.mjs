/*
 * Parent must verify the fixed failed-recovery, repair-completion, after-probe and reader-removal
 * receipts, exact retained helper, actual default AD domain and source bindings before calling.
 * Preserve original evidence and durably record one approved intent first; hashes/flags alone
 * are not provenance. Only exact DOM Resume labels or the hovered single-open tooltip qualify.
 * No direct API or journal IO. The window gate survives failure, not navigation; parent intent
 * must forbid replay. One native click stops at submission/unknown; parent must inspect dialogs.
 */
export function validateProfileResumeEvidence(frame) {
  const hashes = ['sourceSha256', 'failedRecoverySha256', 'repairCompletionSha256', 'afterProbeSha256', 'readerRemovalSha256', 'originSha256', 'rowSha256'];
  const fixed = { schemaVersion: 1, scope: 'ResumeExactFailedStorageAdJoinAfterVerifiedAdwsRepair', exactFailedTaskVerified: true, sameHelperInstanceVerified: true, defaultAdDomainNowSucceeded: true, actionLimit: 1 };
  const keys = [...Object.keys(fixed), ...hashes, 'nonce'];
  const shape = candidate => candidate !== null && typeof candidate === 'object'
    && [Object.prototype, null].includes(Object.getPrototypeOf(candidate)) && Reflect.ownKeys(candidate).length === keys.length
    && keys.every(key => { const field = Object.getOwnPropertyDescriptor(candidate, key); return field?.enumerable === true && Object.hasOwn(field, 'value'); });
  if (!shape(frame) || !Object.entries(fixed).every(([key, value]) => frame[key] === value)
    || typeof frame.nonce !== 'string' || !/^[0-9a-f]{32}$/.test(frame.nonce)
    || !hashes.every(key => typeof frame[key] === 'string' && /^[0-9A-F]{64}$/.test(frame[key]))) throw new Error('ProfileResumeEvidenceRejected');
  return true;
}

export async function resumeProfileAdJoin(page, frame, buttonIndex) {
  const hashes = ['sourceSha256', 'failedRecoverySha256', 'repairCompletionSha256', 'afterProbeSha256', 'readerRemovalSha256', 'originSha256', 'rowSha256'];
  const fixed = { schemaVersion: 1, scope: 'ResumeExactFailedStorageAdJoinAfterVerifiedAdwsRepair', exactFailedTaskVerified: true, sameHelperInstanceVerified: true, defaultAdDomainNowSucceeded: true, actionLimit: 1 };
  const keys = [...Object.keys(fixed), ...hashes, 'nonce'];
  const shape = candidate => candidate !== null && typeof candidate === 'object'
    && [Object.prototype, null].includes(Object.getPrototypeOf(candidate)) && Reflect.ownKeys(candidate).length === keys.length
    && keys.every(key => { const field = Object.getOwnPropertyDescriptor(candidate, key); return field?.enumerable === true && Object.hasOwn(field, 'value'); });
  if (!shape(frame) || !Object.entries(fixed).every(([key, value]) => frame[key] === value)
    || typeof frame.nonce !== 'string' || !/^[0-9a-f]{32}$/.test(frame.nonce)
    || !hashes.every(key => typeof frame[key] === 'string' && /^[0-9A-F]{64}$/.test(frame[key]))) throw new Error('ProfileResumeEvidenceRejected');
  if (!Number.isInteger(buttonIndex) || buttonIndex < 0 || buttonIndex > 3) throw new Error('ProfileResumeControlRejected');
  const reviewed = Object.freeze({ ...frame });
  let button;
  try {
    const candidates = page.locator('table tbody tr');
    const selected = await candidates.evaluateAll(async (elements, expected) => { const matches = []; for (let index = 0; index < elements.length; index++) { const text = elements[index].innerText.replace(/\s+/g, ' ').trim(); const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)); const digest = Array.from(new Uint8Array(bytes), value => value.toString(16).padStart(2, '0')).join('').toUpperCase(); if (digest === expected) matches.push(index); } return { count: matches.length, index: matches[0] }; }, reviewed.rowSha256);
    if (selected.count !== 1) throw new Error('ProfileResumeControlsRejected');
    const rows = candidates.nth(selected.index);
    const controls = rows.getByRole('button').and(rows.locator('button:visible'));
    if (await rows.count() !== 1 || !await rows.isVisible() || await page.getByRole('dialog').count() !== 0
      || await controls.count() <= buttonIndex || await controls.count() > 4) throw new Error('ProfileResumeControlsRejected');
    button = await controls.nth(buttonIndex).elementHandle();
    const row = await rows.elementHandle();
    if (!row || !button || !await button.isVisible() || !await button.isEnabled()) throw new Error('ProfileResumeControlsRejected');
    await page.evaluate(async ({ row, button, reviewed, currentUrl }) => {
      const gate = '__leafitProfileAdJoinResumeAttempt';
      if (gate in window) throw new Error('ProfileResumeAttemptAlreadyExists');
      const target = new URL(currentUrl);
      if (target.protocol !== 'https:' || target.username || target.password || target.search || target.hash
        || target.pathname !== '/storage/azure-files/tasks' || window.location.href !== currentUrl) throw new Error('ProfileResumeTargetRejected');
      const text = row.innerText.replace(/\s+/g, ' ').trim();
      const liveResumeTooltip = () => { const open = Array.from(row.ownerDocument.querySelectorAll('[role="tooltip"][data-state="open"]')).filter(element => element.getClientRects().length && !element.hidden); return button.matches(':hover') && open.length === 1 && open[0].textContent.trim() === 'Resume'; };
      const eligible = () => row.isConnected && button.isConnected && row.contains(button) && button.closest('tr,[role="row"]') === row
        && button.tagName === 'BUTTON' && !button.disabled && button.getAttribute('aria-disabled') !== 'true'
        && (button.innerText.trim() === 'Resume' || ['aria-label', 'title', 'data-tooltip-content'].some(name => button.getAttribute(name) === 'Resume')
          || (button.getAttribute('aria-describedby') || '').split(/\s+/).some(id => row.ownerDocument.getElementById(id)?.textContent?.trim() === 'Resume') || liveResumeTooltip());
      if (!eligible() || !/join.*AD/i.test(text) || !/\b(?:ERROR|Failed)\b/i.test(text)) throw new Error('ProfileResumeControlsRejected');
      const hash = async value => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))), byte => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
      if (await hash(target.origin) !== reviewed.originSha256 || await hash(text) !== reviewed.rowSha256 || window.location.href !== currentUrl
        || row.innerText.replace(/\s+/g, ' ').trim() !== text || !eligible()) throw new Error('ProfileResumeBindingRejected');
      if (gate in window) throw new Error('ProfileResumeAttemptAlreadyExists');
      Object.defineProperty(window, gate, { value: Object.freeze({ ...reviewed, status: 'Intent' }), configurable: false, writable: false });
    }, { row, button, reviewed, currentUrl: page.url() });
  } catch { throw new Error('ProfileResumePageRejected'); }
  let status = 'Unknown';
  try { await button.click({ timeout: 5000 }); status = 'SubmittedOnce'; } catch {}
  return { status, completion: 'Unknown', clickAttempts: 1, retryAllowed: false };
}

export async function confirmProfileAdJoinResume(page, frame) {
  if (!frame || frame.scope !== 'ResumeExactFailedStorageAdJoinAfterVerifiedAdwsRepair' || frame.actionLimit !== 1 || !/^[0-9a-f]{32}$/.test(frame.nonce)) throw new Error('ProfileResumeConfirmationRejected');
  const dialog = page.getByRole('dialog'), button = dialog.getByRole('button', { name: 'OK', exact: true });
  if (await dialog.count() !== 1 || !await dialog.isVisible() || await button.count() !== 1 || !await button.isVisible() || !await button.isEnabled()) throw new Error('ProfileResumeConfirmationRejected');
  await page.evaluate(async ({ frame, currentUrl }) => {
    const prior = window.__leafitProfileAdJoinResumeAttempt, target = new URL(currentUrl);
    if (!prior || Object.keys(frame).some(key => frame[key] !== prior[key]) || '__leafitProfileAdJoinResumeConfirmation' in window || target.protocol !== 'https:' || target.pathname !== '/storage/azure-files/tasks' || target.search || target.hash || target.username || target.password || window.location.href !== currentUrl) throw new Error('ProfileResumeConfirmationRejected');
    const hash = async text => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))), value => value.toString(16).padStart(2, '0')).join('').toUpperCase();
    const dialogs = Array.from(document.querySelectorAll('[role=dialog]')).filter(node => node.getClientRects().length && getComputedStyle(node).visibility !== 'hidden');
    if (dialogs.length !== 1 || await hash(target.origin) !== frame.originSha256) throw new Error('ProfileResumeConfirmationRejected');
    const text = dialogs[0].innerText.replace(/\s+/g, ' ');
    if (!/restart task Join Storage Account to AD\?/.test(text) || !/resume the task at the step where it previously failed\./.test(text)) throw new Error('ProfileResumeConfirmationRejected');
    let matches = 0;
    for (const row of document.querySelectorAll('table tbody tr')) if (await hash(row.innerText.replace(/\s+/g, ' ').trim()) === frame.rowSha256) matches++;
    if (matches !== 1 || '__leafitProfileAdJoinResumeConfirmation' in window) throw new Error('ProfileResumeConfirmationRejected');
    Object.defineProperty(window, '__leafitProfileAdJoinResumeConfirmation', { value: Object.freeze({ ...frame, status: 'Intent' }), configurable: false, writable: false });
  }, { frame, currentUrl: page.url() });
  let status = 'Unknown';
  try { await button.click({ timeout: 5000 }); status = 'SubmittedOnce'; } catch {}
  return { status, completion: 'Unknown', confirmationClicks: 1, retryAllowed: false };
}

if (typeof process !== 'undefined' && process.argv.includes('--check-only')) {
  const assert = await import('node:assert/strict');
  const hash = async value => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))), byte => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
  const NON_CREDENTIAL_HASH = 'A'.repeat(64), NON_CREDENTIAL_URL = 'https://non-credential.invalid/storage/azure-files/tasks';
  const frame = { schemaVersion: 1, scope: 'ResumeExactFailedStorageAdJoinAfterVerifiedAdwsRepair', nonce: '0'.repeat(32), ...Object.fromEntries(['sourceSha256', 'failedRecoverySha256', 'repairCompletionSha256', 'afterProbeSha256', 'readerRemovalSha256', 'originSha256', 'rowSha256'].map(key => [key, NON_CREDENTIAL_HASH])), exactFailedTaskVerified: true, sameHelperInstanceVerified: true, defaultAdDomainNowSucceeded: true, actionLimit: 1 };
  frame.originSha256 = await hash(new URL(NON_CREDENTIAL_URL).origin); frame.rowSha256 = await hash('Join to AD Failed');
  const validate = new Function(`return (${validateProfileResumeEvidence.toString()});`)(), resume = new Function(`return (${resumeProfileAdJoin.toString()});`)();
  const makePage = (options = {}) => {
    const state = { location: { href: options.url ?? NON_CREDENTIAL_URL }, __leafitProfileAdJoinAttempt: 'NON_CREDENTIAL_PRESERVE' }; let clicks = 0;
    if (Object.hasOwn(options, 'attempt')) Object.defineProperty(state, '__leafitProfileAdJoinResumeAttempt', { value: options.attempt });
    const row = { innerText: options.text ?? '  Join to AD\n Failed  ', isConnected: true, contains: element => element === button, ownerDocument: { getElementById: () => ({ textContent: options.description ?? '' }), querySelectorAll: () => options.hovered ? [{ textContent: options.tooltip ?? 'Resume', hidden: false, getClientRects: () => [{}] }] : [] } };
    const button = { tagName: 'BUTTON', isConnected: true, disabled: false, innerText: '', closest: () => row, getAttribute: name => name === (options.attribute ?? 'title') ? (options.label ?? 'Resume') : null,
      matches: () => options.hovered === true, isVisible: async () => true, isEnabled: async () => true, click: async settings => { assert.deepEqual(settings, { timeout: 5000 }); clicks++; if (options.failClick) throw new Error('NON_CREDENTIAL_CLICK_FAILURE'); } };
    const controls = { and: other => { assert.equal(other, controls); return controls; }, count: async () => options.buttons ?? 1, nth: () => ({ elementHandle: async () => button }) };
    const rows = { filter: () => rows, nth: () => rows, evaluateAll: (callback, expected) => callback(Array.from({ length: options.rows ?? 1 }, () => row), expected), count: async () => 1, isVisible: async () => true, getByRole: role => { assert.equal(role, 'button'); return controls; }, locator: selector => { assert.equal(selector, 'button:visible'); return controls; }, elementHandle: async () => row };
    const page = { url: () => options.url ?? NON_CREDENTIAL_URL, locator: selector => { assert.equal(selector, 'table tbody tr'); return rows; }, getByRole: role => role === 'dialog' ? { count: async () => options.dialogs ?? 0 } : rows,
      evaluate: (callback, argument) => new Function('window', 'argument', `return (${callback.toString()})(argument);`)(state, argument) };
    return { page, state, clicks: () => clicks };
  };
  assert.equal(validate(frame), true); assert.equal(validate(Object.fromEntries(Object.entries(frame).reverse())), true);
  const invalid = [null, [], { ...frame, extra: true }, { ...frame, schemaVersion: '1' }, { ...frame, scope: 'NON_CREDENTIAL_WRONG_SCOPE' }, { ...frame, nonce: 'A'.repeat(32) }, { ...frame, actionLimit: 2 }, ...['exactFailedTaskVerified', 'sameHelperInstanceVerified', 'defaultAdDomainNowSucceeded'].flatMap(key => [false, 'true', 1].map(value => ({ ...frame, [key]: value }))), ...Object.keys(frame).filter(key => key.endsWith('Sha256')).map(key => ({ ...frame, [key]: 'a'.repeat(64) }))];
  for (const candidate of invalid) { assert.throws(() => validate(candidate)); await assert.rejects(() => resume(undefined, candidate, 0), /ProfileResumeEvidenceRejected/); }
  for (const key of Object.keys(frame)) { const candidate = { ...frame }; delete candidate[key]; assert.throws(() => validate(candidate)); }
  for (const index of [-1, 4, 0.5, '0']) await assert.rejects(() => resume(undefined, frame, index), /ProfileResumeControlRejected/);
  const accepted = makePage(); assert.deepEqual(await resume(accepted.page, frame, 0), { status: 'SubmittedOnce', completion: 'Unknown', clickAttempts: 1, retryAllowed: false });
  await assert.rejects(() => resume(accepted.page, { ...frame, nonce: '1'.repeat(32) }, 0)); assert.equal(accepted.clicks(), 1);
  assert.equal(Object.getOwnPropertyDescriptor(accepted.state, '__leafitProfileAdJoinResumeAttempt').configurable, false); assert.equal(Object.isFrozen(accepted.state.__leafitProfileAdJoinResumeAttempt), true); assert.equal(accepted.state.__leafitProfileAdJoinAttempt, 'NON_CREDENTIAL_PRESERVE');
  for (const options of [{ attempt: undefined }, { attempt: null }, { attempt: { status: 'Failed' } }, { rows: 2 }, { buttons: 0 }, { dialogs: 1 }, { label: 'Retry' }, { label: '', hovered: false }, { label: '', hovered: true, tooltip: 'Details' }, { text: 'Join to AD Completed' }, { text: 'Join to AD ERROR' }, { url: 'http://non-credential.invalid/storage/azure-files/tasks' }, { url: NON_CREDENTIAL_URL + '?NON_CREDENTIAL' }, { url: 'https://other-non-credential.invalid/storage/azure-files/tasks' }]) { const rejected = makePage(options); await assert.rejects(() => resume(rejected.page, frame, 0)); assert.equal(rejected.clicks(), 0); }
  for (const options of [{ attribute: 'aria-label' }, { attribute: 'data-tooltip-content' }, { attribute: 'aria-describedby', label: 'NON_CREDENTIAL_TOOLTIP', description: 'Resume' }, { label: '', hovered: true }]) { const eligible = makePage(options); assert.equal((await resume(eligible.page, frame, 0)).status, 'SubmittedOnce'); }
  const failed = makePage({ failClick: true }); assert.deepEqual(await resume(failed.page, frame, 0), { status: 'Unknown', completion: 'Unknown', clickAttempts: 1, retryAllowed: false }); await assert.rejects(() => resume(failed.page, frame, 0)); assert.equal(failed.clicks(), 1);
  const concurrent = makePage(), results = await Promise.allSettled([resume(concurrent.page, frame, 0), resume(concurrent.page, frame, 0)]); assert.equal(results.filter(result => result.status === 'fulfilled').length, 1); assert.equal(concurrent.clicks(), 1);
  const source = await (await import('node:fs/promises')).readFile(new URL(import.meta.url), 'utf8'), sourceLines = source.trimEnd().split(/\r?\n/).length;
  const confirm = new Function(`return (${confirmProfileAdJoinResume.toString()});`)();
  const confirmationState = { location: { href: NON_CREDENTIAL_URL }, __leafitProfileAdJoinResumeAttempt: { ...frame, status: 'Intent' } }; let confirmations = 0;
  const confirmationDocument = { querySelectorAll: selector => selector === '[role=dialog]' ? [{ getClientRects: () => [{}], innerText: 'Confirm Action Are you sure you want to restart task Join Storage Account to AD? This will resume the task at the step where it previously failed. Cancel OK' }] : [{ innerText: 'Join to AD Failed' }] };
  const confirmationButton = { count: async () => 1, isVisible: async () => true, isEnabled: async () => true, click: async () => { confirmations++; } };
  const confirmationDialog = { count: async () => 1, isVisible: async () => true, getByRole: (role, query) => { assert.equal(role, 'button'); assert.deepEqual(query, { name: 'OK', exact: true }); return confirmationButton; } };
  const confirmationPage = { url: () => NON_CREDENTIAL_URL, getByRole: () => confirmationDialog, evaluate: (callback, argument) => new Function('window', 'document', 'getComputedStyle', 'argument', `return (${callback.toString()})(argument);`)(confirmationState, confirmationDocument, () => ({ visibility: 'visible' }), argument) };
  assert.equal((await confirm(confirmationPage, frame)).status, 'SubmittedOnce'); assert.equal(confirmations, 1);
  await assert.rejects(() => confirm(confirmationPage, frame)); assert.equal(confirmations, 1);
  assert.ok(sourceLines <= 160); assert.equal((resume.toString().match(/\.click\(/g) || []).length, 1); assert.equal((confirm.toString().match(/\.click\(/g) || []).length, 1);
  console.log(JSON.stringify({ offlineCheckGroupsPassed: 4, sourceLines, testedExports: ['validateProfileResumeEvidence', 'resumeProfileAdJoin', 'confirmProfileAdJoinResume'], liveBrowserActions: 0, cloudRequests: 0 }));
}