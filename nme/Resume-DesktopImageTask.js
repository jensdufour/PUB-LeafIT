async function resumeOwnedImageCapture(page, expected) {
  if (!Number.isSafeInteger(expected.jobId) || expected.jobId < 1 ||
      !/^vm-(base|m365)-swc-[0-9]{1,3}$/.test(expected.sourceVmName) ||
      typeof expected.createdLabel !== 'string' || !expected.createdLabel ||
      expected.nativeJobStatus !== 'Failed' || expected.preparationVerified !== true ||
      expected.cloneAutomaticallyStopped !== true || expected.originalCreateRetained !== true ||
      expected.portalResumeIntentRecorded !== true) {
    throw new Error('Exact failed capture, prepared clone and retained resume intent are required.');
  }
  const location = await page.evaluate(() => ({ origin: globalThis.location.origin, path: globalThis.location.pathname }));
  if (location.origin !== expected.portalOrigin || location.path !== '/desktopimages/tasks') {
    throw new Error('The browser is not on the verified target image-task page.');
  }
  const resumePath = '/api/job/' + expected.jobId + '/restart';
  let sent = 0;
  const guard = async route => {
    const request = route.request();
    const path = request.url().replace(/^https?:\/\/[^/]+/, '').split('?')[0];
    if (!['xhr', 'fetch'].includes(request.resourceType())) {
      await route.continue();
      return;
    }
    if (/getTasks|jobTasks|task.?details|task.?result|\/job\/\d+\/tasks|\/download|\/export|resultPlain/i.test(path)) {
      await route.abort();
      return;
    }
    if (request.method() !== 'GET' && request.method() !== 'HEAD') {
      if (expected.execute !== true || request.method() !== 'PUT' || path !== resumePath || request.postData() || sent !== 0) {
        await route.abort();
        return;
      }
      sent++;
    }
    await route.continue();
  };
  const session = await page.context().newCDPSession(page);
  await page.route('**/api/**', guard);
  try {
    await session.send('Emulation.setFocusEmulationEnabled', { enabled: true });
    const row = page.locator('tr')
      .filter({ hasText: expected.sourceVmName })
      .filter({ hasText: 'Power off & set as image' })
      .filter({ hasText: expected.createdLabel });
    if (await row.count() !== 1 || !/\bERROR\b/.test(await row.innerText())) {
      throw new Error('The exact failed capture row is not unique or has changed state.');
    }
    const resume = row.locator('td').last().locator('button').nth(0);
    await resume.hover({ timeout: 5000 });
    const tooltip = page.getByRole('tooltip').filter({ hasText: /^Resume$/ });
    await tooltip.waitFor({ state: 'visible', timeout: 3000 });
    await resume.click({ timeout: 5000 });
    const dialog = page.getByRole('dialog').filter({ hasText: 'This will resume the task at the step where it previously failed.' });
    if (await dialog.count() !== 1 || !/Power off & set as image/.test(await dialog.innerText())) {
      throw new Error('The portal does not confirm the selected resume-at-failed-step operation.');
    }
    if (expected.execute !== true) {
      await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
      return { exactResumeAtFailedStepVerified: true, mutatingRequests: sent, executed: false };
    }
    const responsePromise = page.waitForResponse(response =>
      response.request().method() === 'PUT' &&
      response.url().replace(/^https?:\/\/[^/]+/, '').split('?')[0] === resumePath,
    { timeout: 15000 });
    await dialog.getByRole('button', { name: 'OK', exact: true }).click({ timeout: 5000 });
    const response = await responsePromise;
    if (sent !== 1 || response.status() < 200 || response.status() >= 300) {
      throw new Error('The selected resume request is not confirmed; inspect native state before any retry.');
    }
    return { exactResumeAtFailedStepVerified: true, mutatingRequests: sent, httpStatus: response.status(), executed: true };
  } finally {
    await page.unroute('**/api/**', guard);
    await session.send('Emulation.setFocusEmulationEnabled', { enabled: false });
    await session.detach();
  }
}

if (typeof module !== 'undefined') {
  module.exports = { resumeOwnedImageCapture };
}

if (typeof require !== 'undefined' && require.main === module) {
  const assert = require('node:assert/strict');
  function fixture(execute) {
    const expected = { jobId: 1, sourceVmName: 'vm-base-swc-001', createdLabel: 'Fixture timestamp', nativeJobStatus: 'Failed', preparationVerified: true, cloneAutomaticallyStopped: true, originalCreateRetained: true, portalResumeIntentRecorded: true, portalOrigin: 'https://example.invalid', execute };
    const state = { guard: null, cancelled: 0, continued: 0, aborted: 0, detached: false, focusOff: false };
    const request = { method: () => 'PUT', url: () => 'https://example.invalid/api/job/1/restart', postData: () => null, resourceType: () => 'fetch' };
    const control = { hover: async () => {}, click: async () => {} };
    const row = { filter() { return this; }, count: async () => 1, innerText: async () => 'Power off & set as image ERROR Fixture timestamp', locator() { return this; }, last() { return this; }, nth: () => control };
    const dialog = {
      filter() { return this; },
      count: async () => 1,
      innerText: async () => 'Power off & set as image This will resume the task at the step where it previously failed.',
      getByRole(role, options) {
        assert.equal(role, 'button');
        return { click: async () => {
          if (options.name === 'Cancel') { state.cancelled++; return; }
          await state.guard({ request: () => request, abort: async () => state.aborted++, continue: async () => state.continued++ });
        } };
      }
    };
    const tooltip = { filter() { return this; }, waitFor: async () => {} };
    const page = {
      evaluate: async () => ({ origin: expected.portalOrigin, path: '/desktopimages/tasks' }),
      context: () => ({ newCDPSession: async () => ({ send: async (method, options) => { assert.equal(method, 'Emulation.setFocusEmulationEnabled'); if (!options.enabled) state.focusOff = true; }, detach: async () => { state.detached = true; } }) }),
      route: async (pattern, guard) => { assert.equal(pattern, '**/api/**'); state.guard = guard; },
      unroute: async () => {},
      locator: () => row,
      getByRole: role => role === 'tooltip' ? tooltip : dialog,
      waitForResponse: async predicate => {
        const response = { request: () => request, url: request.url, status: () => 200 };
        assert.equal(predicate(response), true);
        return response;
      }
    };
    return { expected, state, page };
  }
  (async () => {
    const preview = fixture(false);
    const previewResult = await resumeOwnedImageCapture(preview.page, preview.expected);
    assert.equal(previewResult.executed, false);
    assert.equal(previewResult.mutatingRequests, 0);
    assert.equal(preview.state.cancelled, 1);
    assert(preview.state.detached && preview.state.focusOff);
    const execute = fixture(true);
    const executionResult = await resumeOwnedImageCapture(execute.page, execute.expected);
    assert.equal(executionResult.executed, true);
    assert.equal(executionResult.mutatingRequests, 1);
    assert.equal(execute.state.continued, 1);
    assert(execute.state.detached && execute.state.focusOff);
    await execute.state.guard({ request: () => ({ method: () => 'DELETE', url: () => 'https://example.invalid/api/job/2/revert', postData: () => null, resourceType: () => 'fetch' }), abort: async () => execute.state.aborted++, continue: async () => { throw new Error('Unowned mutation escaped'); } });
    assert.equal(execute.state.aborted, 1);
    for (const field of ['preparationVerified', 'cloneAutomaticallyStopped', 'originalCreateRetained', 'portalResumeIntentRecorded']) {
      const invalid = fixture(true);
      invalid.expected[field] = false;
      await assert.rejects(() => resumeOwnedImageCapture(invalid.page, invalid.expected));
      assert.equal(invalid.state.continued, 0);
    }
    const wrongState = fixture(true);
    wrongState.expected.nativeJobStatus = 'Running';
    await assert.rejects(() => resumeOwnedImageCapture(wrongState.page, wrongState.expected));
    console.log('PASS: exact-job portal resume preview, one-write execution, wrong-job rejection, required proof and focus cleanup.');
  })().catch(error => { console.error(error.message); process.exitCode = 1; });
}