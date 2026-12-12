'use strict';

const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

function redact(value, token = process.env.SRE_UI_TOKEN) {
  const message = value instanceof Error ? value.stack || value.message : String(value);
  return token ? message.split(token).join('[REDACTED]') : message;
}

function readConfig() {
  if (process.argv.length !== 3) {
    throw new Error('usage: node scripts/ci/legacy-dashboard-browser.cjs <config.json>');
  }
  const config = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  for (const key of ['url', 'module']) {
    if (!config[key]) throw new Error(`browser config is missing ${key}`);
  }
  return config;
}

async function assertModalClosed(page, reason) {
  const modal = page.locator('#modal-backdrop');
  await page.waitForFunction(() => {
    const element = document.querySelector('#modal-backdrop');
    return element && element.getAttribute('aria-hidden') === 'true' && getComputedStyle(element).display === 'none';
  });
  assert.equal(await modal.getAttribute('aria-hidden'), 'true', `${reason}: modal must be aria-hidden`);
  assert.equal(await modal.evaluate(element => getComputedStyle(element).display), 'none', `${reason}: modal must be display:none`);
}

async function assertThemeModes(page) {
  await page.waitForSelector('#triage-queue [data-issue-row]');
  const themeSelect = page.locator('#theme-select');
  assert.equal(await themeSelect.count(), 1, 'dashboard must expose a theme selector');

  const assertVisualState = async (mode, expected) => {
    const styles = await page.evaluate(() => {
      const issueName = document.querySelector('[data-issue-name]');
      const issueDetails = document.querySelector('[data-issue-row] .text-gray-400');
      const body = getComputedStyle(document.body);
      const search = getComputedStyle(document.querySelector('#filter-search'));
      return {
        theme: document.documentElement.dataset.theme,
        bodyBackground: body.backgroundColor,
        bodyColor: body.color,
        issueNameColor: issueName ? getComputedStyle(issueName).color : '',
        issueDetailsColor: issueDetails ? getComputedStyle(issueDetails).color : '',
        searchBackground: search.backgroundColor,
        searchColor: search.color
      };
    });
    assert.equal(styles.theme, mode, `${mode} theme must be selected`);
    assert.equal(styles.bodyBackground, expected.bodyBackground, `${mode} body background must match theme`);
    assert.equal(styles.bodyColor, expected.bodyColor, `${mode} body text must match theme`);
    assert.equal(styles.issueNameColor, expected.issueNameColor, `${mode} issue names must be readable`);
    assert.equal(styles.issueDetailsColor, expected.issueDetailsColor, `${mode} issue details must be readable`);
    assert.equal(styles.searchBackground, expected.searchBackground, `${mode} controls must match theme`);
    assert.equal(styles.searchColor, expected.searchColor, `${mode} control text must match theme`);
  };

  await page.emulateMedia({colorScheme: 'light'});
  await themeSelect.selectOption('light');
  await assertVisualState('light', {
    bodyBackground: 'rgb(246, 248, 251)',
    bodyColor: 'rgb(22, 32, 51)',
    issueNameColor: 'rgb(22, 32, 51)',
    issueDetailsColor: 'rgb(71, 84, 103)',
    searchBackground: 'rgb(255, 255, 255)',
    searchColor: 'rgb(22, 32, 51)'
  });

  await themeSelect.selectOption('dark');
  await assertVisualState('dark', {
    bodyBackground: 'rgb(13, 17, 23)',
    bodyColor: 'rgb(240, 246, 252)',
    issueNameColor: 'rgb(255, 255, 255)',
    issueDetailsColor: 'rgb(156, 163, 175)',
    searchBackground: 'rgb(13, 17, 23)',
    searchColor: 'rgb(229, 231, 235)'
  });

  await page.emulateMedia({colorScheme: 'dark'});
  await themeSelect.selectOption('system');
  await assertVisualState('system', {
    bodyBackground: 'rgb(13, 17, 23)',
    bodyColor: 'rgb(240, 246, 252)',
    issueNameColor: 'rgb(255, 255, 255)',
    issueDetailsColor: 'rgb(156, 163, 175)',
    searchBackground: 'rgb(13, 17, 23)',
    searchColor: 'rgb(229, 231, 235)'
  });

  await page.emulateMedia({colorScheme: 'light'});
  await assertVisualState('system', {
    bodyBackground: 'rgb(246, 248, 251)',
    bodyColor: 'rgb(22, 32, 51)',
    issueNameColor: 'rgb(22, 32, 51)',
    issueDetailsColor: 'rgb(71, 84, 103)',
    searchBackground: 'rgb(255, 255, 255)',
    searchColor: 'rgb(22, 32, 51)'
  });
}

async function assertModernWebAndMobileErgonomics(page) {
  const checks = await page.evaluate(() => {
    const textScale = document.querySelector('meta[name="text-scale"]')?.getAttribute('content');
    const header = document.querySelector('body > header');
    const headerHeight = header ? header.getBoundingClientRect().height : 0;
    let hasUserInvalid = false;
    let hasReducedMotion = false;
    for (const sheet of Array.from(document.styleSheets)) {
      let rules;
      try {
        rules = sheet.cssRules;
      } catch (_) {
        continue;
      }
      for (const rule of Array.from(rules)) {
        if (rule.cssText && rule.cssText.includes(':user-invalid')) hasUserInvalid = true;
        if (rule instanceof CSSMediaRule && rule.conditionText.includes('prefers-reduced-motion')) hasReducedMotion = true;
      }
    }
    return {
      textScale,
      headerHeight,
      hasUserInvalid,
      hasReducedMotion,
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth
    };
  });
  assert.equal(checks.textScale, 'scale', 'missing meta[name="text-scale"][content="scale"]');
  assert.ok(checks.headerHeight <= 108, `desktop header height ${checks.headerHeight}px must be <= 108px`);
  assert.equal(checks.hasUserInvalid, true, 'expected :user-invalid stylesheet rule');
  assert.equal(checks.hasReducedMotion, true, 'expected prefers-reduced-motion media rule');
  assert.ok(checks.scrollWidth <= checks.clientWidth + 1, `desktop horizontal overflow: ${checks.scrollWidth} > ${checks.clientWidth}`);

  for (const vp of [{width: 390, height: 844}, {width: 360, height: 640}]) {
    await page.setViewportSize(vp);
    const mobileOverflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth
    }));
    assert.ok(
      mobileOverflow.scrollWidth <= mobileOverflow.clientWidth + 1,
      `mobile (${vp.width}x${vp.height}) horizontal overflow: ${mobileOverflow.scrollWidth} > ${mobileOverflow.clientWidth}`
    );
  }
  await page.setViewportSize({width: 1440, height: 1000});
}

async function openResourceLogs(page, issueRow, issueName) {
  const modal = page.locator('#modal-backdrop');
  await issueRow.getByRole('button', {name: /resource logs/i}).click();
  await modal.waitFor({state: 'visible'});
  assert.equal(await modal.getAttribute('aria-hidden'), 'false', 'opened modal must not be aria-hidden');
  assert.equal((await page.locator('#modal-title').textContent()).trim(), issueName, 'modal must identify the selected issue');
  const logText = (await page.locator('#modal-content').textContent()).trim();
  assert.ok(logText, 'selected issue must have non-empty resource log text');
  return {modal, logText};
}

async function findIssueWithResourceLogs(page) {
  await page.waitForFunction(() => document.querySelectorAll('#triage-queue [data-issue-row]').length > 0);
  const issueRows = page.locator('#triage-queue [data-issue-row]');
  const issueCount = await issueRows.count();
  assert.ok(issueCount, 'triage queue must contain issue rows');

  for (let index = 0; index < issueCount; index += 1) {
    const issueRow = issueRows.nth(index);
    const logsButton = issueRow.getByRole('button', {name: /resource logs/i});
    if (await logsButton.count() === 0) continue;

    const issueName = ((await issueRow.locator('[data-issue-name]').textContent()) || '').trim();
    if (!issueName) continue;

    const modal = page.locator('#modal-backdrop');
    await logsButton.click();
    await modal.waitFor({state: 'visible'});
    assert.equal(await modal.getAttribute('aria-hidden'), 'false', 'opened modal must not be aria-hidden');
    assert.equal((await page.locator('#modal-title').textContent()).trim(), issueName, 'modal must identify the selected issue');
    const logText = ((await page.locator('#modal-content').textContent()) || '').trim();
    if (logText) return {issueRow, issueName, modal};

    await modal.getByRole('button', {name: /close/i}).click();
    await assertModalClosed(page, `empty logs for ${issueName}`);
  }

  throw new Error('triage queue has no issue row with a Resource Logs button and non-empty logs');
}

async function main() {
  const config = readConfig();
  const token = process.env.SRE_UI_TOKEN;
  if (!token) throw new Error('SRE_UI_TOKEN is required for the legacy dashboard browser test');

  const {chromium} = require(config.module);
  const launchOptions = {headless: true};
  if (config.chromium && fs.existsSync(config.chromium)) launchOptions.executablePath = config.chromium;
  const browser = await chromium.launch(launchOptions);
  try {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      viewport: {width: 1440, height: 1000}
    });
    const dashboardOrigin = new URL(config.url).origin;
    await context.route('**/*', async route => {
      const request = route.request();
      let requestOrigin = '';
      try {
        requestOrigin = new URL(request.url()).origin;
      } catch (_) {
        await route.continue();
        return;
      }
      if (requestOrigin !== dashboardOrigin) {
        await route.continue();
        return;
      }
      const headers = {...request.headers()};
      for (const name of Object.keys(headers)) {
        if (name.toLowerCase() === 'authorization') delete headers[name];
      }
      headers.authorization = `Bearer ${token}`;
      await route.continue({headers});
    });
    const page = await context.newPage();
    page.setDefaultTimeout(45000);
    const pageErrors = [];
    page.on('pageerror', error => pageErrors.push(redact(error, token)));

    await page.goto(config.url, {waitUntil: 'domcontentloaded'});
    const globalLinks = page.locator('#global-nav a, #global-nav button');
    assert.equal(await globalLinks.count(), 3, 'global navigation must contain three links');
    for (let index = 0; index < await globalLinks.count(); index += 1) {
      const link = globalLinks.nth(index);
      assert.ok(await link.isVisible(), `global link ${index + 1} must be visible`);
      assert.ok((await link.getAttribute('href'))?.trim() || (await link.getAttribute('data-tab'))?.trim(), `global link ${index + 1} must have an href or data-tab`);
    }

    const sidebar = page.locator('#left-nav');
    assert.ok(await sidebar.isVisible(), 'grouped left navigation must be visible');
    assert.ok(await sidebar.locator('[data-nav-group]').count(), 'left navigation must contain grouped sections');
    assert.ok(await sidebar.locator('a, button').count(), 'left navigation must contain controls');
    assert.doesNotMatch((await page.locator('body').innerText()), /k8sgpt/i, 'dashboard must not expose the external analyzer brand');
    const analyzerResponse = await page.evaluate(async () => {
      const response = await fetch('/api/analyzers', {credentials: 'same-origin'});
      return {ok: response.ok, text: await response.text()};
    });
    assert.equal(analyzerResponse.ok, true, 'analyzer catalog must remain available');
    assert.doesNotMatch(analyzerResponse.text, /k8sgpt/i, 'analyzer API must not expose the external analyzer brand');
    await assertThemeModes(page);
    await assertModernWebAndMobileErgonomics(page);

    const selectedIssue = await findIssueWithResourceLogs(page);
    const issueRow = selectedIssue.issueRow;
    const issueName = selectedIssue.issueName;
    const issueCount = await page.locator('#triage-queue [data-issue-row]').count();
    await page.waitForFunction(expected => {
      const values = ['stat-issues', 'nav-issue-count', 'overview-review']
        .map(id => Number(document.getElementById(id)?.textContent));
      return values.every(value => value === expected);
    }, issueCount);

    let modal = selectedIssue.modal;
    await modal.getByRole('button', {name: /close/i}).click();
    await assertModalClosed(page, 'close button');

    modal = (await openResourceLogs(page, issueRow, issueName)).modal;
    await page.keyboard.press('Escape');
    await assertModalClosed(page, 'Escape');

    modal = (await openResourceLogs(page, issueRow, issueName)).modal;
    await modal.click({position: {x: 1, y: 1}});
    await assertModalClosed(page, 'backdrop');

    if (pageErrors.length) {
      throw new Error(`page errors: ${pageErrors.join('; ')}`);
    }

    if (config.artifacts) {
      fs.mkdirSync(config.artifacts, {recursive: true});
      await page.screenshot({path: path.join(config.artifacts, 'legacy-dashboard-desktop.png'), fullPage: true});
      await page.setViewportSize({width: 390, height: 844});
      await page.screenshot({path: path.join(config.artifacts, 'legacy-dashboard-mobile.png'), fullPage: true});
    }

    console.log('Legacy dashboard browser passed: global navigation, grouped sidebar, issue log modal close paths, and desktop/mobile rendering.');
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  console.error(redact(error));
  process.exitCode = 1;
});
