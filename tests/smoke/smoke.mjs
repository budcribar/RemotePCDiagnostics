// Smoke test: attach Playwright to the Host's WebView2 over CDP and check the Dashboard renders.
// Requires the Host started with WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=<CDP_PORT>.
import { chromium } from 'playwright';
import { mkdirSync } from 'node:fs';

const port = process.env.CDP_PORT ?? '9222';
const outDir = process.env.ARTIFACT_DIR ?? 'artifacts';
const appPid = process.env.APP_PID ? Number(process.env.APP_PID) : undefined;
mkdirSync(outDir, { recursive: true });

const alive = () => { if (!appPid) return true; try { process.kill(appPid, 0); return true; } catch { return false; } };
const sleep = ms => new Promise(r => setTimeout(r, ms));
// Clicks a tri-state "select all" (some -> all -> none) until the Run button it controls is disabled. Each click waits for the
// page to re-render before the next one: reading the button straight after a click could see the old state and click once too
// often (none -> all again).
const listState = page => page.evaluate(() => document.querySelector('[data-testid="checks-workspace"]')?.dataset.listState ?? '');
// Checks/Stress pages: clicking a row tucks the list to a rail (data-list-state="tucked"), which hides its select-all. Reopens it.
async function openList(page) {
  if (await listState(page) !== 'tucked') return;
  await page.getByTestId('checks-list-toggle').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="checks-workspace"]')?.dataset.listState === 'open', null, { timeout: 10_000 });
}
async function clearSelection(page, toggleId, runId) {
  for (let i = 0; i < 3; i++) {
    if (await page.getByTestId(runId).isDisabled()) return;
    await openList(page);
    const before = await page.evaluate(id => document.querySelector(`[data-testid="${id}"]`)?.outerHTML ?? '', toggleId);
    await page.getByTestId(toggleId).click();
    await page.waitForFunction(([id, html]) => (document.querySelector(`[data-testid="${id}"]`)?.outerHTML ?? '') !== html,
      [toggleId, before], { timeout: 5_000 }).catch(() => {});
  }
}

let browser;
for (let i = 0; i < 60 && !browser; i++) {
  if (!alive()) throw new Error('Host process exited before WebView2 became reachable');
  try { browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`); } catch { await sleep(1000); }
}
if (!browser) throw new Error(`Could not connect to WebView2 CDP on port ${port}`);

let page;
for (let i = 0; i < 30 && !page; i++) {
  const pages = browser.contexts().flatMap(c => c.pages());
  page = pages.find(p => p.url().startsWith('https://0.0.0.1') || p.url().startsWith('https://0.0.0.0') || p.url().includes('index.html'))
    ?? pages.find(p => p.url().startsWith('http'));
  if (!page) await sleep(1000);
}
if (!page) throw new Error('No WebView2 page found');
console.log('Attached to', page.url());

try {
  const title = page.getByTestId('dashboard-title');
  await title.waitFor({ state: 'visible', timeout: 60_000 });
  console.log('Dashboard visible:', await title.textContent());
  await page.screenshot({ path: `${outDir}/dashboard.png`, fullPage: true });

  // The Dashboard is a pure read-only summary page; tests are started from their own nav pages.
  await page.getByTestId('dashboard-identity').waitFor({ state: 'visible', timeout: 10_000 });
  for (const id of ['dashboard-runall', 'dashboard-runall-stress-short', 'dashboard-runall-stress-extended'])
    if (await page.getByTestId(id).count()) throw new Error(`${id} should no longer be on the Dashboard`);

  // Top-bar shop connection pill opens the read-only shop info modal and closes cleanly when present.
  const connectTechBtn = page.getByTestId('shop-connection-pill');
  if (await connectTechBtn.isVisible().catch(() => false)) {
    await connectTechBtn.click();
    await page.getByTestId('shop-info-dialog').waitFor({ state: 'visible', timeout: 10_000 });
    await page.getByTestId('shop-info-close').click();
    await page.getByTestId('shop-info-dialog').waitFor({ state: 'detached', timeout: 10_000 });
    console.log('Shop info dialog: open/close OK');
  }

  // Simulated standard user (RPD_SIMULATE_STANDARD_USER=1) is not connected to the Agent helper,
  // so the Restricted Mode pill is shown until Admin Repair Mode connects the helper.
  const simulateStandardUser = process.env.RPD_SIMULATE_STANDARD_USER === '1';
  if (!simulateStandardUser) {
    await page.getByTestId('admin-mode-restricted').waitFor({ state: 'hidden', timeout: 10_000 });
    console.log('Agent helper connected: Restricted Mode pill hidden');
  }
  // With no Agent installed on the runner the app just has fewer features: no Restricted Mode pill, and the only mention of the Agent is
  // the Dashboard notice. With one installed (not connected yet) the pill shows until Admin Repair Mode connects the helper.
  const noAgentNotice = page.getByTestId('dashboard-agent-notice');
  const noAgent = simulateStandardUser && await noAgentNotice.waitFor({ state: 'visible', timeout: 10_000 }).then(() => true, () => false);
  if (simulateStandardUser && noAgent) {
    if (await page.getByTestId('admin-mode-restricted').isVisible().catch(() => false))
      throw new Error('Restricted Mode pill should not show when no Agent is installed');
    await page.screenshot({ path: `${outDir}/dashboard-no-agent.png`, fullPage: true });
    console.log('Simulated standard user, no Agent installed: Dashboard notice shown, no Restricted Mode pill');
  } else if (simulateStandardUser) {
    await page.getByTestId('admin-mode-restricted').waitFor({ state: 'visible', timeout: 10_000 });
    console.log('Simulated standard user: Restricted Mode pill visible until the helper connects');
  }

  // Theme switcher (on Settings): each choice must update data-theme / data-theme-choice on <html>.
  const attr = n => page.evaluate(k => document.documentElement.getAttribute(k), n);
  const initialChoice = await attr('data-theme-choice');
  const restoreChoice = ['dark', 'light', 'system'].includes(initialChoice) ? initialChoice : 'system';
  try {
    for (const [choice, expected] of [['dark', 'dark'], ['light', 'light']]) {
      await page.getByTestId('nav-settings').click();
      await page.getByTestId(`theme-${choice}`).waitFor({ state: 'visible', timeout: 10_000 });
      await page.getByTestId(`theme-${choice}`).click();
      await page.waitForFunction(t => document.documentElement.getAttribute('data-theme') === t, expected, { timeout: 10_000 });
      console.log(`Theme ${choice}: data-theme=${await attr('data-theme')}`);
      await page.getByTestId('nav-dashboard').click();
      await page.getByTestId('dashboard-title').waitFor({ state: 'visible', timeout: 10_000 });
      await page.screenshot({ path: `${outDir}/dashboard-${choice}.png`, fullPage: true });
    }
    await page.getByTestId('nav-settings').click();
    await page.getByTestId('theme-system').waitFor({ state: 'visible', timeout: 10_000 });
    await page.getByTestId('theme-system').click();
    await page.waitForFunction(() => document.documentElement.getAttribute('data-theme-choice') === 'system', null, { timeout: 10_000 });
    console.log(`Theme system: data-theme=${await attr('data-theme')}`);
  } finally {
    if ((await attr('data-theme-choice').catch(() => null)) !== restoreChoice) {
      await page.getByTestId('nav-settings').click().catch(() => {});
      await page.getByTestId(`theme-${restoreChoice}`).click().catch(() => {});
      await page.waitForFunction(c => document.documentElement.getAttribute('data-theme-choice') === c, restoreChoice, { timeout: 10_000 }).catch(() => {});
    }
  }

  // Sidebar: Checks, Stress tests and Interactive tests are separate items. The security audit is one of the checks.
  for (const id of ['nav-checks', 'nav-stress', 'nav-interactive']) await page.getByTestId(id).waitFor({ state: 'visible', timeout: 10_000 });

  // Checks screen: loads with list open, a row opens the detail pane, Run buttons enable correctly. Stress tests are never started here.
  await page.getByTestId('nav-checks').click();
  await page.getByTestId('checks-title').waitFor({ state: 'visible', timeout: 15_000 });
  const firstRow = page.locator('[data-testid="checks-group-checks"] [data-testid^="checks-row-"]').first();
  await firstRow.waitFor({ state: 'visible', timeout: 10_000 });
  await firstRow.click();
  await page.getByTestId('checks-detail-title').waitFor({ state: 'visible', timeout: 10_000 });
  console.log('Checks detail:', await page.getByTestId('checks-detail-title').innerText());
  if (await page.getByTestId('checks-group-stress').count()) throw new Error('Stress tests should not be listed on the Checks page');
  // Any startup checks must finish first (startup now runs every enabled check); then the Run button is enabled (nothing running, items selected).
  await page.waitForFunction(() => !document.querySelector('[data-testid="checks-run-checks"]')?.disabled, null, { timeout: 300_000 });
  await page.waitForFunction(() => !document.querySelector('[data-testid="checks-run-one"]')?.disabled, null, { timeout: 60_000 });
  await page.screenshot({ path: `${outDir}/checks.png`, fullPage: true });

  // Stress tests screen: its own page; clearing the selection disables its Run button (tri-state: some -> all -> none).
  await page.getByTestId('nav-stress').click();
  await page.getByTestId('checks-group-stress').waitFor({ state: 'visible', timeout: 15_000 });
  if (await page.getByTestId('checks-group-checks').count()) throw new Error('System checks should not be listed on the Stress tests page');
  if (await page.getByTestId('checks-row-securityaudit').count()) throw new Error('The security audit belongs on the Checks page');
  if (noAgent) {
    for (const id of ['checks-row-dismscanhealth', 'checks-row-sfcverifyonly', 'checks-row-disksurfacescan', 'checks-row-driveselftest'])
      if (await page.getByTestId(id).count()) throw new Error(`Agent-only module ${id} should be hidden when no Agent is installed`);
    if (await page.getByTestId('checks-row-cooling').count()) {
      // Wait for the list to expand from the previous page's tucked 40px rail before clicking, and target .ct-row-text
      // so the click can never land on the row's stopPropagation checkbox.
      await page.waitForFunction(() => (document.querySelector('[data-testid="checks-row-cooling"] .ct-row-text')?.getBoundingClientRect().width ?? 0) > 40, null, { timeout: 10_000 });
      await page.getByTestId('checks-row-cooling').locator('.ct-row-text').click();
      // The detail title can already show an earlier selection, so wait for the row click itself: it tucks the list.
      await page.waitForFunction(() => document.querySelector('[data-testid="checks-workspace"]')?.dataset.listState === 'tucked', null, { timeout: 10_000 });
      await page.getByTestId('checks-detail-title').waitFor({ state: 'visible', timeout: 10_000 });
      if (await page.getByTestId('cooling-switch-modes').count()) throw new Error('cooling-switch-modes should be hidden when no Agent is installed');
      console.log('No-Agent degradation on Stress page: Agent-only tests and cooling thermal-modes checkbox hidden');
      // Selecting a stress test row tucks the list to focus that test; reopen the list before testing select-all.
      await openList(page);
    }
  }
  // Right after the list opens the page may still be drawing; if the button stays off, say why (nothing ticked, or what is running).
  await page.waitForFunction(() => document.querySelector('[data-testid="checks-run-stress"]')?.disabled === false, null, { timeout: 30_000 }).catch(async () => {
    const b = await page.evaluate(() => { const e = document.querySelector('[data-testid="checks-run-stress"]'); return e && { text: e.innerText, ids: e.dataset.selectedCheckIds, busy: e.dataset.busyReason, action: e.dataset.action }; });
    throw new Error(`Run selected (stress) should be enabled when idle: ${JSON.stringify(b)}`);
  });
  await clearSelection(page, 'checks-selectall-stress', 'checks-run-stress');
  await page.waitForFunction(() => document.querySelector('[data-testid="checks-run-stress"]')?.disabled === true, null, { timeout: 10_000 });
  // Tick them again: the ticks are this PC's settings, and the next smoke pass (the Store edition) runs on the same PC.
  await page.getByTestId('checks-selectall-stress').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="checks-run-stress"]')?.disabled === false, null, { timeout: 10_000 });
  console.log('Checks and Stress tests pages: run buttons OK');
  await page.screenshot({ path: `${outDir}/stress.png`, fullPage: true });

  // Interactive tests: own sidebar item and page; list of tests with selection and details pane.
  await page.getByTestId('nav-interactive').click();
  await page.getByTestId('interactive-title').waitFor({ state: 'visible', timeout: 15_000 });
  await page.getByTestId('interactive-guidance-banner').waitFor({ state: 'visible', timeout: 10_000 });
  await page.getByTestId('interactive-workspace').waitFor({ state: 'visible', timeout: 10_000 });
  await page.getByTestId('interactive-group').waitFor({ state: 'visible', timeout: 10_000 });
  await page.getByTestId('interactive-detail').waitFor({ state: 'visible', timeout: 10_000 });
  if (noAgent && await page.getByTestId('interactive-row-batterydrain').count())
    throw new Error('Battery drain & runtime should be hidden on Interactive page when no Agent is installed');
  if (await page.getByTestId('interactive-run-selected').isDisabled()) throw new Error('Run selected (interactive) should be enabled when idle');
  await clearSelection(page, 'interactive-select-all', 'interactive-run-selected');
  await page.waitForFunction(() => document.querySelector('[data-testid="interactive-run-selected"]')?.disabled === true, null, { timeout: 10_000 });
  console.log('Interactive tests page: loaded and selection OK');
  await page.screenshot({ path: `${outDir}/interactive.png`, fullPage: true });

  // Back to Checks for the resource hogs row.
  await page.getByTestId('nav-checks').click();

  // Security audit: one of the checks (not started here). With no Agent it isn't offered.
  await page.getByTestId('checks-row-resourcehogs').waitFor({ state: 'attached', timeout: 15_000 });
  const auditRow = page.getByTestId('checks-row-securityaudit');
  if (!noAgent) await auditRow.waitFor({ state: 'attached', timeout: 15_000 });
  else if (await auditRow.count()) throw new Error('Security audit should be hidden when no Agent is installed');

  // Resource hogs: "Ways to use less memory" renders (suggestions, or the empty/error state). Actions are never clicked here.
  // A check's card shows nothing below it until it has run: run it, then open its Details (a passed check starts collapsed).
  await page.getByTestId('checks-row-resourcehogs').click();
  const hogsHead = '[data-testid="checks-detail"] [data-check-id="ResourceHogs"][data-run-state]';
  await page.locator(hogsHead).waitFor({ state: 'visible', timeout: 15_000 });
  const hogsState = await page.locator(hogsHead).getAttribute('data-run-state');
  if (hogsState === 'notrun') {
    if ((await page.locator('[data-testid="checks-detail-body"]').innerText()).trim() !== '') throw new Error('A not-run check card should show nothing below it');
    await page.waitForFunction(() => !document.querySelector('[data-testid="checks-run-one"]')?.disabled, null, { timeout: 60_000 });
    await page.getByTestId('checks-run-one').click();
  }
  await page.waitForFunction(sel => !['notrun', 'running'].includes(document.querySelector(sel)?.getAttribute('data-run-state') ?? 'notrun'), hogsHead, { timeout: 120_000 });
  const detailsToggle = page.getByTestId('checks-details-toggle');
  if (await detailsToggle.getAttribute('aria-expanded') === 'false') {
    if (await page.getByTestId('checks-detail-body').isVisible()) throw new Error('Collapsed Details should hide the result');
    await detailsToggle.click();
    await page.locator('[data-testid="checks-details-toggle"][aria-expanded="true"]').waitFor({ state: 'visible', timeout: 10_000 });
  }
  console.log('Resource hogs card: ran, Details', await detailsToggle.getAttribute('aria-expanded') === 'true' ? 'open' : 'closed');
  await page.getByTestId('mem-suggest-title').waitFor({ state: 'visible', timeout: 60_000 });
  await page.locator('[data-testid^="mem-sug-"], [data-testid="mem-empty"], [data-testid="mem-error"]').first().waitFor({ state: 'visible', timeout: 120_000 });
  console.log(`Memory suggestions: ${await page.locator('[data-testid^="mem-sug-"]').count()} card(s); ${await page.getByTestId('mem-summary').innerText().catch(() => 'no summary')}`);
  await page.screenshot({ path: `${outDir}/memory-suggestions.png`, fullPage: true });

  // History & Undo page: shows saved undoable changes (per-user journal in Store/no-Agent mode) and past results.
  await page.getByTestId('nav-history').click();
  await page.getByTestId('history-title').waitFor({ state: 'visible', timeout: 15_000 });
  await page.locator('[data-testid="history-empty"], [data-testid="history-table"]').first().waitFor({ state: 'visible', timeout: 15_000 });
  console.log('History page:', await page.getByTestId('history-empty').count() ? 'empty state' : `${await page.getByTestId('history-row').count()} row(s)`);
  await page.screenshot({ path: `${outDir}/history.png`, fullPage: true });

  // QA Certificate page: renders Hardware QA Check (with select all/none) and live 1-page QR certificate preview.
  // Not in the menu any more (the Service page makes the certificate); the page itself is still there.
  await page.evaluate(() => window.Blazor.navigateTo('certificates'));
  await page.getByTestId('branding-title').waitFor({ state: 'visible', timeout: 15_000 });
  await page.getByTestId('bench-qa-select-all').waitFor({ state: 'visible', timeout: 15_000 });
  await page.getByTestId('bench-qa-start').waitFor({ state: 'visible', timeout: 15_000 });
  await page.getByTestId('qa-cert-card').waitFor({ state: 'visible', timeout: 15_000 });
  await page.getByTestId('qa-save-html').waitFor({ state: 'visible', timeout: 15_000 });
  // The certificate preview starts collapsed.
  await page.getByTestId('qa-preview-toggle').click();
  await page.getByTestId('qa-preview-frame').waitFor({ state: 'visible', timeout: 15_000 });
  console.log('QA Certificate ID:', await page.getByTestId('qa-live-id').innerText());
  await page.screenshot({ path: `${outDir}/certificates.png`, fullPage: true });

  // Service workflow + live Named-Pipe Admin Repair Mode helper connection when running in simulated Standard User mode.
  const storeSmoke = process.env.STORE_EDITION_SMOKE === '1';
  if (storeSmoke) {
    // Store edition without Agent + no relay: no shop pill at all (nothing to connect to), no Agent helper is started.
    await page.getByTestId('nav-dashboard').waitFor({ state: 'visible', timeout: 10_000 });
    if (await page.getByTestId('shop-connection-pill').count()) throw new Error('Store no-relay smoke should not show a shop-connection-pill');
    if (await page.getByTestId('agent-mode-badge').count()) throw new Error('Store no-relay smoke should not show the Local only pill');
    console.log('Store edition smoke (no Agent, no relay): stayed in Local-only degraded mode cleanly');
  } else if (simulateStandardUser && noAgent) {
    // Turning on Admin Repair Mode from the Dashboard notice starts the Agent helper; the notice goes once it connects.
    await page.getByTestId('nav-dashboard').click().catch(() => {});
    await page.getByTestId('dashboard-agent-enable').click();
    await page.getByTestId('dashboard-agent-notice').waitFor({ state: 'detached', timeout: 15_000 });
    console.log('Admin Repair Mode helper connected over Named Pipe from the Dashboard notice');
    // What was hidden for want of the Agent comes back by itself.
    await page.getByTestId('nav-checks').click();
    await auditRow.waitFor({ state: 'attached', timeout: 15_000 });
    console.log('Security audit: hidden without the Agent, back once it connected');
  } else if (simulateStandardUser) {
    await page.getByTestId('nav-workflow').click();
    await page.getByTestId('wf-title').waitFor({ state: 'visible', timeout: 15_000 });
    await page.getByTestId('wf-start-checks').waitFor({ state: 'visible', timeout: 15_000 });
    await page.screenshot({ path: `${outDir}/workflow-standard-user.png`, fullPage: true });

    console.log('Service page: opens on step 1');
  }

  await page.getByTestId('nav-about').click();
  await page.getByTestId('about-title').waitFor({ state: 'visible', timeout: 15_000 });
  // The full version (with +commit) is on data-rpcd-version; the text drops the +commit since the Git commit row shows it.
  const aboutVersion = page.getByTestId('about-version');
  const buildVersion = (await aboutVersion.getAttribute('data-rpcd-version')) || await aboutVersion.innerText();
  if (!/^\d+\.\d+\.\d+-(local|ci\.)/.test(buildVersion)) throw new Error(`Missing build identity: ${buildVersion}`);
  if (process.env.GITHUB_SHA && !buildVersion.includes(process.env.GITHUB_SHA)) throw new Error(`Wrong Git revision: ${buildVersion}`);
  if (process.env.GITHUB_RUN_NUMBER && !buildVersion.includes(`-ci.${process.env.GITHUB_RUN_NUMBER}.1`)) throw new Error(`Wrong CI build: ${buildVersion}`);
  console.log('About build:', buildVersion);
  await page.screenshot({ path: `${outDir}/about.png`, fullPage: true });
} catch (e) {
  await page.screenshot({ path: `${outDir}/failure.png`, fullPage: true }).catch(() => {});
  throw e;
}

await sleep(5000);
if (!alive()) throw new Error('Host process did not stay up');
console.log('Host process still running. Smoke test passed.');
await browser.close().catch(() => {}); // detaches only; does not close the app
