export function validateProfileStoragePlan(plan) {
  if (!plan || plan.stage !== 'UnassignedAzureFilesResources' || plan.managementOwner !== 'NerdioManagerForEnterprise' || plan.computeLocation !== 'swedencentral' || plan.regionCode !== 'swc' || plan.performance !== 'Premium' || plan.billing !== 'ProvisionedV2' || plan.replication !== 'LRS' || plan.fileShareName !== 'profiles' || plan.provisionedCapacityGiB !== 100 || plan.provisionedIops !== 3000 || plan.provisionedThroughputMiBps !== 100 || plan.defaultShareLevelPermission !== 'None' || plan.joinDirectoryDuringResourceStage !== false || plan.assignNtfsDuringResourceStage !== false || plan.temporaryVmCreationAllowedDuringResourceStage !== false || plan.enableFslogixDuringResourceStage !== false || !Array.isArray(plan.userOrGroupAssignmentsDuringResourceStage) || plan.userOrGroupAssignmentsDuringResourceStage.length || !/^rg-avd-swc-[0-9]{1,3}$/.test(plan.resourceGroupName) || !/^stavdprofilesswc[0-9]{1,3}$/.test(plan.storageAccountName)) {
    throw new Error('The native storage plan exceeds the exact reviewed unassigned resource stage.');
  }
  const instance = plan.resourceGroupName.slice('rg-avd-swc-'.length);
  if (plan.storageAccountName !== 'stavdprofilesswc' + instance || plan.storageAccountName.length > 24) {
    throw new Error('The native storage account and existing group naming bindings differ.');
  }
  return true;
}

export async function stageProfileStorageUi(page, plan, { submit = false } = {}) {
  validateProfileStoragePlan(plan);
  if (!page.url().startsWith('https://nerdio.') || !page.url().endsWith('/storage/azure-files')) {
    throw new Error('Use the independently verified native Nerdio Azure Files page.');
  }
  if (submit && plan.currentSubmissionReceiptValidated !== true) {
    throw new Error('A current exact-target/source-bound write-ahead receipt is required.');
  }
  const session = await page.context().newCDPSession(page);
  let dialog;
  let style;
  let submitted = false;
  try {
    await session.send('Emulation.setFocusEmulationEnabled', { enabled: true });
    style = await page.addStyleTag({ content: '*,*::before,*::after{animation-duration:0.001ms!important;transition-duration:0s!important;}' });
    dialog = page.getByRole('dialog').filter({ hasText: 'Create Azure Files Share' });
    if (await dialog.count() && await dialog.isVisible()) {
      await dialog.getByRole('button', { name: 'Close', exact: true }).click({ force: true });
      await dialog.waitFor({ state: 'hidden', timeout: 5000 });
    }
    await page.getByRole('button', { name: 'New Azure Files', exact: true }).click({ force: true });
    dialog = page.getByRole('dialog').filter({ hasText: 'Create Azure Files Share' });
    await dialog.waitFor({ state: 'visible', timeout: 10000 });
    const inputFor = async pattern => {
      const fields = await dialog.locator('input[role="combobox"]').evaluateAll(elements => elements.map(element => ({ id: element.id, text: element.parentElement?.parentElement?.parentElement?.parentElement?.innerText || '' })));
      const matches = fields.filter(field => pattern.test(field.text));
      if (matches.length !== 1) throw new Error('A native selector is absent or ambiguous.');
      return dialog.locator('input[id="' + matches[0].id + '"]');
    };
    let input = await inputFor(/Type a storage account name/);
    await input.fill(plan.storageAccountName);
    await page.getByRole('option', { name: 'Create ' + plan.storageAccountName + ' as new Storage account', exact: true }).waitFor({ state: 'visible', timeout: 5000 });
    await input.press('Enter');
    await dialog.getByText('Select resource group', { exact: true }).waitFor({ state: 'visible', timeout: 10000 });
    input = await inputFor(/Select resource group/);
    await input.fill(plan.resourceGroupName);
    await page.getByRole('option', { name: plan.resourceGroupName, exact: true }).waitFor({ state: 'visible', timeout: 10000 });
    await input.press('Enter');
    await dialog.getByText('Select location', { exact: true }).waitFor({ state: 'visible', timeout: 10000 });
    input = await inputFor(/Select location/);
    await input.fill('Sweden Central');
    await page.getByRole('option', { name: 'Sweden Central', exact: true }).waitFor({ state: 'visible', timeout: 10000 });
    await input.press('Enter');
    input = await inputFor(/Provisioned v1/);
    await input.click({ force: true });
    await page.getByRole('option', { name: 'Provisioned v2', exact: true }).click({ force: true });
    const placement = await dialog.innerText();
    if (!placement.includes('Sweden Central') || !placement.includes('Provisioned v2') || !placement.includes('Premium') || !placement.includes('LRS') || await dialog.getByRole('switch', { name: 'Disabled', exact: true }).count() !== 1) throw new Error('Native placement or default share-access preview differs.');
    await dialog.getByRole('tab', { name: 'Active Directory', exact: true }).click({ force: true });
    const joinSwitch = dialog.getByRole('switch');
    if (await joinSwitch.count() !== 1 || await joinSwitch.getAttribute('aria-checked') !== 'false') throw new Error('Native AD join must remain disabled.');
    await dialog.getByRole('tab', { name: 'Share & Permissions', exact: true }).click({ force: true });
    const fieldFor = async pattern => {
      const fields = await dialog.locator('input').evaluateAll(elements => elements.map((element, index) => ({ index, type: element.type, context: element.parentElement?.parentElement?.innerText || '' })));
      const matches = fields.filter(field => field.type !== 'password' && pattern.test(field.context));
      if (matches.length !== 1) throw new Error('A native share input is absent or ambiguous.');
      return dialog.locator('input').nth(matches[0].index);
    };
    await (await fieldFor(/^File share name/)).fill(plan.fileShareName);
    await (await fieldFor(/^Provisioned capacity/)).fill(String(plan.provisionedCapacityGiB));
    await (await fieldFor(/^Provisioned IOPS/)).fill(String(plan.provisionedIops));
    await (await fieldFor(/^Provisioned throughput/)).fill(String(plan.provisionedThroughputMiBps));
    const none = dialog.getByRole('radio', { name: 'None', exact: true });
    if (!await none.isChecked()) {
      const radioId = await none.getAttribute('id');
      const label = dialog.locator('label[for="' + radioId + '"]');
      if (await label.count() === 1) await label.click({ force: true });
      else await dialog.getByText('None', { exact: true }).click({ force: true });
    }
    if (!await none.isChecked()) throw new Error('Native NTFS permission mode must remain None.');
    const permissionFields = await dialog.locator('input[role="combobox"]').evaluateAll(elements => elements.map(element => ({ input: element.value, text: element.parentElement?.parentElement?.parentElement?.parentElement?.innerText || '' })));
    if (permissionFields.some(field => field.input || !/Type user or group name|Select|Loading|^\s*$/.test(field.text))) throw new Error('Native share permissions must remain empty.');
    await dialog.getByRole('tab', { name: 'Tags', exact: true }).click({ force: true });
    const labels = await dialog.getByRole('button').allTextContents();
    const candidates = labels.map(label => label.trim()).filter(label => /^(Create|OK|Save|Submit|Create Azure Files Share)$/.test(label));
    if (candidates.length !== 1) throw new Error('The exact native final-create control is unknown or ambiguous.');
    const result = { placementVerified: true, directoryJoinDisabled: true, capacityGiB: plan.provisionedCapacityGiB, provisionedIops: plan.provisionedIops, provisionedThroughputMiBps: plan.provisionedThroughputMiBps, shareAssignmentsEmpty: true, ntfsModeNone: true, temporaryVmRequired: false, fslogixActivated: false, submitButton: candidates[0], submitted: false };
    if (submit) {
      await dialog.getByRole('button', { name: candidates[0], exact: true }).click();
      submitted = true;
      result.submitted = true;
      await dialog.waitFor({ state: 'hidden', timeout: 15000 });
    }
    return result;
  } finally {
    if (!submitted && dialog && await dialog.count() && await dialog.isVisible()) {
      await dialog.getByRole('button', { name: 'Close', exact: true }).click({ force: true });
      await dialog.waitFor({ state: 'hidden', timeout: 5000 });
    }
    if (style) await style.evaluate(element => element.remove());
    await session.send('Emulation.setFocusEmulationEnabled', { enabled: false });
    await session.detach();
  }
}

if (typeof process !== 'undefined' && process.argv.includes('--check-only')) {
  const assert = await import('node:assert/strict');
  const plan = { stage: 'UnassignedAzureFilesResources', managementOwner: 'NerdioManagerForEnterprise', computeLocation: 'swedencentral', regionCode: 'swc', performance: 'Premium', billing: 'ProvisionedV2', replication: 'LRS', fileShareName: 'profiles', provisionedCapacityGiB: 100, provisionedIops: 3000, provisionedThroughputMiBps: 100, defaultShareLevelPermission: 'None', joinDirectoryDuringResourceStage: false, assignNtfsDuringResourceStage: false, temporaryVmCreationAllowedDuringResourceStage: false, enableFslogixDuringResourceStage: false, userOrGroupAssignmentsDuringResourceStage: [], resourceGroupName: 'rg-avd-swc-99', storageAccountName: 'stavdprofilesswc99' };
  assert.equal(validateProfileStoragePlan(plan), true);
  for (const key of ['joinDirectoryDuringResourceStage', 'assignNtfsDuringResourceStage', 'temporaryVmCreationAllowedDuringResourceStage', 'enableFslogixDuringResourceStage']) assert.throws(() => validateProfileStoragePlan({ ...plan, [key]: true }));
  for (const override of [{ provisionedCapacityGiB: 1024 }, { provisionedIops: 10000 }, { provisionedThroughputMiBps: 1024 }, { computeLocation: 'northeurope' }, { defaultShareLevelPermission: 'Contributor' }, { userOrGroupAssignmentsDuringResourceStage: ['SYNTHETIC-USER'] }, { storageAccountName: 'stavdprofilesswc98' }]) assert.throws(() => validateProfileStoragePlan({ ...plan, ...override }));
  console.log(JSON.stringify({ offlineChecksPassed: true, exactResourceBoundsRequired: true, joinAssignmentsPermissionsAndRegionExpansionRejected: true, browserOrCloudActions: 0 }));
}