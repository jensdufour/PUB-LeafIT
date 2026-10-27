/*
 * Public contract: validate the exact draft and seven expected digest bindings before submission.
 * The parent must durably bind this exact source, draft, target and baseline/preview to current
 * operator approval, then independently revalidate the draft immediately before calling submit.
 * Matching hashes prove consistency, not provenance. Extracted exports need no module closure.
 * Submission reads URL/control metadata only; completion requires independent parent readback.
 * The window intent survives failure, not reload/navigation; durable parent intent forbids replay.
 */
export function validateAdJoinDraft(draft, expected) {
  const digests = ['accountNameSha256', 'shareNameSha256', 'originSha256', 'profileSha256', 'networkSha256', 'resourceGroupSha256', 'helperNameSha256'];
  const fixed = { schemaVersion: 1, path: '/storage/azure-files', visibleDialogs: 1, joinEnabled: true, computerJoined: true, vmSize: 'B2as_v2', osDisk: 'E10', image: 'WindowsServer2019', stagedImage: false, infrastructureWarning: false, defaultSharePermission: 'None', ntfsAssignment: false, autoscale: false };
  const shape = (value, keys) => value !== null && typeof value === 'object'
    && [Object.prototype, null].includes(Object.getPrototypeOf(value)) && Reflect.ownKeys(value).length === keys.length
    && keys.every(key => { const field = Object.getOwnPropertyDescriptor(value, key); return field?.enumerable === true && Object.hasOwn(field, 'value'); });
  if (!shape(expected, digests) || !shape(draft, [...digests, ...Object.keys(fixed), 'changedTabs'])
    || !digests.every(key => typeof expected[key] === 'string' && /^[0-9A-F]{64}$/.test(expected[key]) && draft[key] === expected[key])
    || !Object.entries(fixed).every(([key, value]) => draft[key] === value)
    || !Array.isArray(draft.changedTabs) || draft.changedTabs.length !== 1 || draft.changedTabs[0] !== 'Join to AD') throw new Error('AdJoinDraftRejected');
  return true;
}

export function validateAdJoinPlanApproval(plan, approval) {
  const hashes = ['sourceSha256', 'draftSha256', 'previewSha256', 'originSha256'];
  const keys = ['schemaVersion', 'nonce', ...hashes, 'path', 'actionLimit'];
  const shape = (value, names) => value !== null && typeof value === 'object'
    && [Object.prototype, null].includes(Object.getPrototypeOf(value)) && Reflect.ownKeys(value).length === names.length
    && names.every(name => { const field = Object.getOwnPropertyDescriptor(value, name); return field?.enumerable === true && Object.hasOwn(field, 'value'); });
  if (!shape(plan, keys) || !shape(approval, [...keys, 'operatorApproved', 'scope'])
    || plan.schemaVersion !== 1 || plan.path !== '/storage/azure-files' || plan.actionLimit !== 1
    || typeof plan.nonce !== 'string' || !/^[0-9a-fA-F]{32}$/.test(plan.nonce)
    || !hashes.every(key => typeof plan[key] === 'string' && /^[0-9A-F]{64}$/.test(plan[key]))
    || !keys.every(key => plan[key] === approval[key]) || approval.operatorApproved !== true
    || approval.scope !== 'SaveAndCloseExistingProfileAccountAdJoinOnly') throw new Error('AdJoinApprovalRejected');
  return true;
}

export async function submitReviewedAdJoin(page, plan, approval) {
  const hashes = ['sourceSha256', 'draftSha256', 'previewSha256', 'originSha256'];
  const keys = ['schemaVersion', 'nonce', ...hashes, 'path', 'actionLimit'];
  const shape = (value, names) => value !== null && typeof value === 'object'
    && [Object.prototype, null].includes(Object.getPrototypeOf(value)) && Reflect.ownKeys(value).length === names.length
    && names.every(name => { const field = Object.getOwnPropertyDescriptor(value, name); return field?.enumerable === true && Object.hasOwn(field, 'value'); });
  if (!shape(plan, keys) || !shape(approval, [...keys, 'operatorApproved', 'scope'])
    || plan.schemaVersion !== 1 || plan.path !== '/storage/azure-files' || plan.actionLimit !== 1
    || typeof plan.nonce !== 'string' || !/^[0-9a-fA-F]{32}$/.test(plan.nonce)
    || !hashes.every(key => typeof plan[key] === 'string' && /^[0-9A-F]{64}$/.test(plan[key]))
    || !keys.every(key => plan[key] === approval[key]) || approval.operatorApproved !== true
    || approval.scope !== 'SaveAndCloseExistingProfileAccountAdJoinOnly') throw new Error('AdJoinApprovalRejected');
  const reviewed = Object.freeze({ ...plan });
  let button;
  try {
    const dialog = page.getByRole('dialog');
    button = dialog.getByRole('button', { name: 'Save and Close', exact: true });
    if (await dialog.count() !== 1 || !await dialog.isVisible() || await button.count() !== 1
      || !await button.isVisible() || !await button.isEnabled()) throw new Error('AdJoinControlsRejected');
    await page.evaluate(async ({ reviewed, currentUrl }) => {
      if ('__leafitProfileAdJoinAttempt' in window) throw new Error('AdJoinAttemptAlreadyExists');
      const target = new URL(currentUrl);
      if (target.protocol !== 'https:' || target.username || target.password || target.search || target.hash
        || target.pathname !== reviewed.path || window.location.href !== currentUrl) throw new Error('AdJoinTargetRejected');
      const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(target.origin));
      const digest = Array.from(new Uint8Array(bytes), value => value.toString(16).padStart(2, '0')).join('').toUpperCase();
      if (digest !== reviewed.originSha256 || window.location.href !== currentUrl) throw new Error('AdJoinTargetRejected');
      if ('__leafitProfileAdJoinAttempt' in window) throw new Error('AdJoinAttemptAlreadyExists');
      Object.defineProperty(window, '__leafitProfileAdJoinAttempt', { value: Object.freeze({ ...reviewed, status: 'Intent' }) });
    }, { reviewed, currentUrl: page.url() });
  } catch {
    throw new Error('AdJoinPageRejected');
  }
  let status = 'Unknown';
  try { await button.click({ timeout: 5000 }); status = 'SubmittedOnce'; } catch {}
  return { status, completion: 'Unknown', clickAttempts: 1, retryAllowed: false };
}

if (typeof process !== 'undefined' && process.argv.includes('--check-only')) {
  const assert = await import('node:assert/strict');
  const NON_CREDENTIAL_HASH = 'A'.repeat(64), NON_CREDENTIAL_OTHER_HASH = 'B'.repeat(64);
  const NON_CREDENTIAL_URL = 'https://non-credential.invalid/storage/azure-files';
  const hash = async value => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))), byte => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
  const expected = Object.fromEntries(['accountNameSha256', 'shareNameSha256', 'originSha256', 'profileSha256', 'networkSha256', 'resourceGroupSha256', 'helperNameSha256'].map(key => [key, NON_CREDENTIAL_HASH]));
  expected.originSha256 = await hash(new URL(NON_CREDENTIAL_URL).origin);
  const draft = { schemaVersion: 1, ...expected, path: '/storage/azure-files', visibleDialogs: 1, joinEnabled: true, computerJoined: true, vmSize: 'B2as_v2', osDisk: 'E10', image: 'WindowsServer2019', stagedImage: false, infrastructureWarning: false, defaultSharePermission: 'None', ntfsAssignment: false, autoscale: false, changedTabs: ['Join to AD'] };
  const plan = { schemaVersion: 1, nonce: '0'.repeat(32), sourceSha256: NON_CREDENTIAL_HASH, draftSha256: await hash(JSON.stringify(draft)), previewSha256: NON_CREDENTIAL_HASH, originSha256: expected.originSha256, path: '/storage/azure-files', actionLimit: 1 };
  const approve = candidate => ({ ...candidate, operatorApproved: true, scope: 'SaveAndCloseExistingProfileAccountAdJoinOnly' });
  const approval = approve(plan), reverse = value => Object.fromEntries(Object.entries(value).reverse());
  const submit = new Function(`return (${submitReviewedAdJoin.toString()});`)();
  let checks = 0, mockedClicks = 0;
  const check = async operation => { await operation(); checks++; };
  const mockPage = (options = {}) => {
    const state = { location: { href: options.locationUrl ?? options.url ?? NON_CREDENTIAL_URL } };
    if (Object.hasOwn(options, 'attempt')) Object.defineProperty(state, '__leafitProfileAdJoinAttempt', { value: options.attempt });
    let clicks = 0;
    const button = { count: async () => options.buttons ?? 1, isVisible: async () => options.visible ?? true, isEnabled: async () => options.enabled ?? true,
      click: async () => { clicks++; mockedClicks++; if (options.failClick) throw new Error('NON_CREDENTIAL_CLICK_FAILURE'); } };
    const dialog = { count: async () => options.dialogs ?? 1, isVisible: async () => options.visible ?? true,
      getByRole: (role, query) => { assert.equal(role, 'button'); assert.deepEqual(query, { name: 'Save and Close', exact: true }); return button; } };
    return { state, clicks: () => clicks, url: () => options.url ?? NON_CREDENTIAL_URL,
      getByRole: role => { assert.equal(role, 'dialog'); return dialog; },
      evaluate: (callback, argument) => new Function('window', 'argument', `return (${callback.toString()})(argument);`)(state, argument) };
  };
  await check(() => {
    assert.equal(validateAdJoinDraft(draft, expected), true);
    assert.equal(validateAdJoinDraft(reverse(draft), reverse(expected)), true);
  });
  await check(() => {
    for (const key of Object.keys(expected)) {
      assert.throws(() => validateAdJoinDraft({ ...draft, [key]: NON_CREDENTIAL_OTHER_HASH }, expected));
      assert.throws(() => validateAdJoinDraft(draft, { ...expected, [key]: NON_CREDENTIAL_OTHER_HASH }));
    }
    for (const bindings of [null, { ...expected, extra: true }, { ...expected, accountNameSha256: 'a'.repeat(64) }]) assert.throws(() => validateAdJoinDraft(draft, bindings));
    assert.throws(() => validateAdJoinDraft({ ...draft, extra: true }, expected));
  });
  await check(() => {
    for (const override of [{ schemaVersion: 2 }, { path: '/storage/other' }, { joinEnabled: false }, { computerJoined: false }, { vmSize: 'NON_CREDENTIAL_OVERSIZED_VM' }, { osDisk: 'NON_CREDENTIAL_OTHER_DISK' }, { image: 'NON_CREDENTIAL_OTHER_IMAGE' }, { stagedImage: true }, { infrastructureWarning: true }, { defaultSharePermission: 'Contributor' }, { ntfsAssignment: true }, { autoscale: true }, { visibleDialogs: 0 }, { visibleDialogs: 2 }, { changedTabs: [] }, { changedTabs: ['Join to AD', 'Share & Permissions'] }]) assert.throws(() => validateAdJoinDraft({ ...draft, ...override }, expected));
  });
  const badPlans = [{ ...plan, schemaVersion: 2 }, { ...plan, actionLimit: 2 }, { ...plan, path: '/storage/other' }, { ...plan, extra: true }, ...['nonce', 'sourceSha256', 'draftSha256', 'previewSha256', 'originSha256'].map(key => ({ ...plan, [key]: 'NON_CREDENTIAL' }))];
  const badBindings = [...badPlans.map(candidate => [candidate, approve(candidate)]),
    ...['sourceSha256', 'draftSha256', 'previewSha256', 'originSha256'].map(key => [plan, { ...approval, [key]: NON_CREDENTIAL_OTHER_HASH }]),
    [plan, { ...approval, nonce: '1'.repeat(32) }], [plan, { ...approval, operatorApproved: false }], [plan, { ...approval, scope: 'NON_CREDENTIAL' }], [plan, { ...approval, extra: true }], [plan, null], [null, approval]];
  await check(() => {
    assert.equal(validateAdJoinPlanApproval(reverse(plan), reverse(approval)), true);
    for (const pair of badBindings) assert.throws(() => validateAdJoinPlanApproval(...pair));
  });
  await check(async () => {
    const page = mockPage();
    assert.deepEqual(await submit(page, reverse(plan), reverse(approval)), { status: 'SubmittedOnce', completion: 'Unknown', clickAttempts: 1, retryAllowed: false });
    await assert.rejects(() => submit(page, plan, approval), /AdJoinPageRejected/);
    await assert.rejects(() => submit(page, { ...plan, nonce: '2'.repeat(32) }, approve({ ...plan, nonce: '2'.repeat(32) })), /AdJoinPageRejected/);
    assert.equal(page.clicks(), 1);
    assert.equal(Object.getOwnPropertyDescriptor(page.state, '__leafitProfileAdJoinAttempt').configurable, false);
    assert.equal(Object.isFrozen(page.state.__leafitProfileAdJoinAttempt), true);
  });
  await check(async () => {
    for (const pair of badBindings) { const page = mockPage(); await assert.rejects(() => submit(page, ...pair), /AdJoinApprovalRejected/); assert.equal(page.clicks(), 0); }
    for (const attempt of [undefined, null, { status: 'Pending' }, { status: 'Failed' }]) { const page = mockPage({ attempt }); await assert.rejects(() => submit(page, plan, approval)); assert.equal(page.clicks(), 0); }
  });
  await check(async () => {
    for (const options of [{ url: 'http://non-credential.invalid/storage/azure-files' }, { url: 'https://changed-non-credential.invalid/storage/azure-files' }, { url: 'https://non-credential.invalid/storage/other' }, { url: NON_CREDENTIAL_URL + '?NON_CREDENTIAL' }, { url: NON_CREDENTIAL_URL + '#NON_CREDENTIAL' }, { url: 'NON_CREDENTIAL_NOT_A_URL' }, { locationUrl: 'https://changed-non-credential.invalid/storage/azure-files' }, { dialogs: 2 }, { buttons: 2 }, { visible: false }, { enabled: false }]) {
      const page = mockPage(options); await assert.rejects(() => submit(page, plan, approval), /AdJoinPageRejected/); assert.equal(page.clicks(), 0);
    }
  });
  await check(async () => {
    const failed = mockPage({ failClick: true });
    assert.deepEqual(await submit(failed, plan, approval), { status: 'Unknown', completion: 'Unknown', clickAttempts: 1, retryAllowed: false });
    await assert.rejects(() => submit(failed, plan, approval)); assert.equal(failed.clicks(), 1);
    assert.equal(failed.state.__leafitProfileAdJoinAttempt.status, 'Intent');
    const concurrent = mockPage(), results = await Promise.allSettled([submit(concurrent, plan, approval), submit(concurrent, plan, approval)]);
    assert.equal(results.filter(result => result.status === 'fulfilled').length, 1); assert.equal(concurrent.clicks(), 1);
  });
  console.log(JSON.stringify({ offlineChecksPassed: checks, mockClickAttempts: mockedClicks, liveBrowserActions: 0, cloudRequests: 0, NoCloud: true }));
}