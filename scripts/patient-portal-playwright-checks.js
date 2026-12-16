#!/usr/bin/env node
/*
 * Live browser checks for the CARLOS patient portal and local mail capture.
 *
 * Defaults are for the local devcontainer:
 *   npm run test:patient-portal-playwright
 *
 * Optional environment:
 *   PORTAL_BASE_URL=http://127.0.0.1:8090
 *   PORTAL_TEST_USER=CarlosPatient
 *   PORTAL_TEST_PASSWORD=the seeded development password
 *   PORTAL_EXPECTED_USER=carlospatient
 *   PORTAL_EXPECTED_EMAIL=example.patient@example.com
 *   PORTAL_MAIL_COMMAND=/scripts/mail, the test inbox the portal's SMTP settings point at: the
 *     sign-in code is read from the email it received (a portal prints no code, #135)
 *   PORTAL_BROWSER_FIXTURE_FILE=/tmp/patient-portal-browser-fixtures.json
 *   PORTAL_SCREENSHOT_DIR=/tmp
 *   PORTAL_CHROME_PATH=/path/to/chrome-or-chromium
 *   PORTAL_PYTHON=python, run with the portal's environment to stand in for the CARLOS polling job
 *   PORTAL_ALLOW_NON_LOCAL_BASE_URL=true only for an intentional non-production test target
 *   PORTAL_EXPECT_SELF_SIGNUP=true when the server runs with PATIENT_PORTAL_SELF_SIGNUP_ENABLED=true;
 *     otherwise the check expects the sign-up page to be off (404, no link)
 *   PORTAL_EXPECT_EMAIL_FOOTER=false for a server without a clinic footer provider;
 *     the check otherwise expects email-change confirmations to be delivered
 *   PORTAL_DEVELOPMENT_MAIL_OUTBOX=/path/to/the/private/test/outbox.jsonl to verify captured mail
 */

const { execFileSync } = require('node:child_process');
const { mkdirSync, readFileSync } = require('node:fs');
const { isIP } = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright');
const { assertNoSeriousAxeIssues } = require('./patient-portal-axe');
const { mailRunner, readCapturedMfaCode } = require('./patient-portal-mail-capture');

const allowNonLocalBaseUrl = (
  process.env.PORTAL_ALLOW_NON_LOCAL_BASE_URL
  ?? process.env.ALLOW_NON_LOCAL_BASE_URL
) === 'true';
const baseUrl = validateBaseUrl(process.env.PORTAL_BASE_URL || 'http://127.0.0.1:8090');
const testUser = process.env.PORTAL_TEST_USER || 'CarlosPatient';
const testPassword = process.env.PORTAL_TEST_PASSWORD || ['Nectar', 'Sparrow', 'Quartz', '87!'].join('-');
const expectedUser = process.env.PORTAL_EXPECTED_USER || testUser.toLowerCase();
const expectedEmail = process.env.PORTAL_EXPECTED_EMAIL || 'example.patient@example.com';
const changedPassword = ['Orbit', 'Lantern', 'Meadow', '49!'].join('-');
const mailCommand = process.env.PORTAL_MAIL_COMMAND || '/scripts/mail';
const screenshotDir = path.resolve(process.env.PORTAL_SCREENSHOT_DIR || os.tmpdir());
const chromePath = process.env.PORTAL_CHROME_PATH || process.env.CHROME_PATH || '';
const pythonCommand = process.env.PORTAL_PYTHON || 'python';
const expectSelfSignup = process.env.PORTAL_EXPECT_SELF_SIGNUP === 'true';
const expectEmailFooter = process.env.PORTAL_EXPECT_EMAIL_FOOTER !== 'false';
const browserSeedScript = path.join(__dirname, '..', 'tests', 'seed_browser.py');
const fixturePath = process.env.PORTAL_BROWSER_FIXTURE_FILE
  || path.join(os.tmpdir(), 'patient-portal-browser-fixtures.json');
const browserFixtures = JSON.parse(readFileSync(fixturePath, 'utf8'));
const activationFixture = browserFixtures.activation;
const nonLatinActivationFixture = browserFixtures.nonLatinActivation;
const passwordResetFixture = browserFixtures.passwordReset;

mkdirSync(screenshotDir, { recursive: true });

assert(
  activationFixture
    && activationFixture.inviteCode
    && activationFixture.email
    && activationFixture.dateOfBirth
    && activationFixture.healthCardNumber
    && activationFixture.username
    && activationFixture.password,
  `activation fixture is incomplete in ${fixturePath}`
);
assert(
  nonLatinActivationFixture
    && nonLatinActivationFixture.inviteCode
    && nonLatinActivationFixture.email
    && nonLatinActivationFixture.dateOfBirth
    && nonLatinActivationFixture.healthCardNumber
    && nonLatinActivationFixture.username
    && nonLatinActivationFixture.password === '松雲海竹星河雨石山鳥風林月湖雪花',
  `non-Latin activation fixture is incomplete in ${fixturePath}`
);
assert(
  passwordResetFixture
    && passwordResetFixture.email
    && passwordResetFixture.username
    && passwordResetFixture.oldPassword
    && passwordResetFixture.newPassword
    && passwordResetFixture.token,
  `password-reset fixture is incomplete in ${fixturePath}`
);

function validateBaseUrl(rawBaseUrl) {
  const parsed = new URL(rawBaseUrl);
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error(`PORTAL_BASE_URL must use HTTP or HTTPS, got ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('PORTAL_BASE_URL must not contain embedded credentials');
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const localHosts = new Set(['localhost', '127.0.0.1', '::1', '0.0.0.0', 'host.docker.internal']);
  const ipv4Parts = isIP(host) === 4 ? host.split('.').map(Number) : null;
  const privateIpv4 = ipv4Parts !== null && (
    ipv4Parts[0] === 10
    || (ipv4Parts[0] === 192 && ipv4Parts[1] === 168)
    || (ipv4Parts[0] === 172 && ipv4Parts[1] >= 16 && ipv4Parts[1] <= 31)
  );
  if (
    !localHosts.has(host)
    && !privateIpv4
    && !allowNonLocalBaseUrl
  ) {
    throw new Error(
      `Refusing non-local PORTAL_BASE_URL host ${host}; set PORTAL_ALLOW_NON_LOCAL_BASE_URL=true only for an intentional test target`
    );
  }
  parsed.pathname = parsed.pathname.replace(/\/$/, '');
  return parsed;
}

function portalUrl(portalPath) {
  if (!portalPath.startsWith('/') || portalPath.startsWith('//')) {
    throw new Error(`Portal path must be root-relative, got ${portalPath}`);
  }
  return new URL(portalPathname(portalPath), baseUrl.origin).toString();
}

function portalPathname(portalPath) {
  const basePath = baseUrl.pathname === '/' ? '' : baseUrl.pathname.replace(/\/+$/, '');
  return `${basePath}${portalPath}`;
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

// Picks a two-step method the way a patient does: by its card. The radio inside is see-through
// (styles.css .choice-card input), so the card is what takes the click.
async function chooseMfaMethod(form, value) {
  const selector = `input[type="radio"][name="preferred_mfa_method"][value="${value}"]`;
  const radio = form.locator(selector);
  // A `has` locator is matched inside each card, so it starts from the page, not the form.
  await form.locator('label.choice-card', { has: form.page().locator(selector) }).click();
  assert(await radio.isChecked(), `the ${value} two-step method could not be chosen`);
}

async function assertAccessiblePage(page, surface) {
  const problems = await page.evaluate(() => {
    const duplicateIds = [...document.querySelectorAll('[id]')]
      .map((element) => element.id)
      .filter((id, index, ids) => id && ids.indexOf(id) !== index);
    const visibleControls = [...document.querySelectorAll(
      'input:not([type="hidden"]), select, textarea, button'
    )].filter((element) => element.getClientRects().length > 0);
    const unnamedControls = visibleControls.filter((element) => {
      const labelledBy = (element.getAttribute('aria-labelledby') || '')
        .split(/\s+/)
        .filter(Boolean)
        .map((id) => document.getElementById(id)?.textContent || '')
        .join(' ')
        .trim();
      return !(
        (element.getAttribute('aria-label') || '').trim()
        || labelledBy
        || [...(element.labels || [])].some((label) => (label.textContent || '').trim())
        || (element instanceof HTMLButtonElement && (element.textContent || '').trim())
        || (element.getAttribute('title') || '').trim()
      );
    });
    const imagesWithoutAlt = [...document.querySelectorAll('img:not([alt])')];
    return {
      duplicateIds: [...new Set(duplicateIds)],
      imagesWithoutAlt: imagesWithoutAlt.length,
      mainLandmarks: document.querySelectorAll('main').length,
      unnamedControls: unnamedControls.map((element) => (
        `${element.tagName.toLowerCase()}[name="${element.getAttribute('name') || ''}"]`
      )),
      visibleHeadings: [...document.querySelectorAll('h1')]
        .filter((element) => element.getClientRects().length > 0).length,
    };
  });
  assert(problems.mainLandmarks === 1, `${surface} must have exactly one main landmark`);
  assert(problems.visibleHeadings === 1, `${surface} must have exactly one visible h1`);
  assert(problems.duplicateIds.length === 0,
    `${surface} has duplicate IDs: ${problems.duplicateIds.join(', ')}`);
  assert(problems.imagesWithoutAlt === 0, `${surface} has an image without alt text`);
  assert(problems.unnamedControls.length === 0,
    `${surface} has unnamed controls: ${problems.unnamedControls.join(', ')}`);
  await assertNoSeriousAxeIssues(page, surface);
}

// The way to a section on any screen (#254): its tab where the tab row shows, wider than a phone.
// A phone has no tab row: back to the Dashboard by the "← Dashboard" bar (unless already there),
// then the section's card.
async function openSection(page, path) {
  const reached = () => page.waitForURL((url) => url.pathname === portalPathname(path));
  const tab = page.locator(`.module-nav a[href$="${path}"]`);
  if (await tab.isVisible()) {
    await Promise.all([reached(), tab.click()]);
    return;
  }
  const back = page.locator('#module-content a.dashboard-return');
  if (await back.isVisible()) {
    await Promise.all([
      page.waitForURL((url) => url.pathname === portalPathname('/portal')),
      back.click(),
    ]);
  }
  await Promise.all([
    reached(),
    page.locator(`#module-content a.module-tile[href$="${path}"]`).first().click(),
  ]);
}

async function checkAccessiblePreferences(page) {
  const focused = (control) => control.evaluate((element) => element === document.activeElement);
  // The Preferences tab where the tab row shows; on a phone, the Dashboard's Preferences card.
  const preferences = page.locator(
    '.module-nav a[href$="/portal/preferences"], #module-content a.module-tile[href$="/portal/preferences"]',
  ).filter({ visible: true });
  for (let tab = 0; tab < 20 && !(await focused(preferences)); tab += 1) {
    await page.keyboard.press('Tab');
  }
  assert(await focused(preferences), 'Preferences was not reachable by Tab from the dashboard');
  await Promise.all([
    page.waitForURL((url) => url.pathname === portalPathname('/portal/preferences')),
    page.keyboard.press('Enter'),
  ]);
  await page.getByRole('heading', { name: 'Preferences', exact: true }).waitFor();

  await page.keyboard.press('Tab');
  const skip = page.getByRole('link', { name: 'Skip to main content', exact: true });
  assert(await focused(skip), 'Preferences did not start with the skip link');
  await page.keyboard.press('Enter');
  assert(await focused(page.locator('#module-content')), 'the skip link did not focus the Preferences workspace');

  const scheme = page.getByRole('group', { name: 'Colour scheme', exact: true });
  const system = scheme.getByRole('radio', { name: 'System', exact: true });
  // On a phone the section starts with its "← Dashboard" bar (#254): Tab reaches it first.
  const wayBack = page.locator('#module-content a.dashboard-return');
  if (await wayBack.isVisible()) {
    await page.keyboard.press('Tab');
    assert(await focused(wayBack), 'Tab from the Preferences workspace did not reach the "← Dashboard" bar');
  }
  await page.keyboard.press('Tab');
  assert(await focused(system) && await system.isChecked(), 'Tab did not reach the selected System radio');
  // High contrast is the last choice of the same group, so the arrow keys alone reach it.
  for (const label of ['Light', 'Dark', 'High contrast']) {
    await page.keyboard.press('ArrowRight');
    const radio = scheme.getByRole('radio', { name: label, exact: true });
    assert(await focused(radio) && await radio.isChecked(), `the arrow key did not select ${label}`);
  }
  // Each choice is saved at once. One more arrow wraps to System, and waiting for that save keeps
  // the next journey on the seeded appearance.
  const restored = page.waitForResponse((response) => response.request().method() === 'POST'
    && (response.request().postData() || '').includes('theme=system') && response.ok());
  await page.keyboard.press('ArrowRight');
  await restored;
  assert(await system.isChecked(), 'the arrow key did not wrap back to System');
  await page.keyboard.press('Tab');
  assert(await page.evaluate(() => document.activeElement.closest('.language-switch') !== null),
    'Tab did not go from the colour scheme to the language choice');

  await assertAccessiblePage(page, 'Preferences page');
  await assertLargeWorkspaceFits(page, 'Preferences', 4);

  // French gives the same navigation and theme controls longer labels.
  await page.locator('.language-switch a[lang="fr"]').click();
  await page.locator('html[lang="fr"]').waitFor();
  if (await page.locator('.module-nav').isVisible()) {
    assert(await page.locator('.module-nav').getByRole('link', {
      name: 'Mots de passe des documents', exact: true,
    }).count() === 1, 'French Preferences lacks the long document-passwords link');
  } else {
    // A phone has no tab row (#254): its way around is the bar, with the longer French label.
    assert((await page.locator('#module-content a.dashboard-return').innerText()).includes('Tableau de bord'),
      'French Preferences lacks the "← Tableau de bord" bar');
  }
  assert(await page.getByRole('radio', { name: 'Système', exact: true }).count() === 1,
    'French Preferences lacks the System theme control');
  await assertLargeWorkspaceFits(page, 'French Preferences', 4);
  await page.locator('.language-switch a[lang="en"]').click();
  await page.locator('html[lang="en"]').waitFor();
}

async function withDoubledDefaultText(page, check) {
  const viewport = page.viewportSize();
  const defaultTextSize = await page.locator('html').evaluate((root) => parseFloat(getComputedStyle(root).fontSize));
  const doubledSize = defaultTextSize * 2;
  const session = await page.context().newCDPSession(page);
  try {
    await page.setViewportSize({ width: 320, height: viewport.height });
    await session.send('Page.setFontSizes', { fontSizes: { standard: doubledSize } });
    await check(doubledSize);
  } finally {
    await session.send('Page.setFontSizes', { fontSizes: { standard: defaultTextSize } });
    await session.detach();
    await page.setViewportSize(viewport);
  }
}

async function assertLargeDateOfBirthFits(page, surface) {
  await withDoubledDefaultText(page, async (doubledSize) => {
    const layout = await page.locator('.date-of-birth-parts').evaluate((parts) => {
      const row = parts.getBoundingClientRect();
      const controls = [...parts.querySelectorAll('input, select')];
      const clipped = controls.filter((control) => {
        const box = control.getBoundingClientRect();
        return box.width <= 0 || box.left < Math.max(0, row.left) - 1
          || box.right > Math.min(window.innerWidth, row.right) + 1;
      }).map((control) => control.name);
      return {
        count: controls.length,
        clipped,
        textSize: parseFloat(getComputedStyle(document.documentElement).fontSize),
        viewportWidth: window.innerWidth,
        documentWidth: document.documentElement.scrollWidth,
      };
    });
    assert(layout.textSize === doubledSize && layout.count === 3,
      `${surface} did not render all three date controls at 200% text`);
    assert(layout.clipped.length === 0,
      `${surface} at 320px with 200% text clips ${layout.clipped.join(', ')}`);
    assert(layout.documentWidth <= layout.viewportWidth + 1,
      `${surface} at 320px with 200% text scrolls sideways (${layout.documentWidth}px)`);
  });
}

// themeChoices is how many Appearance choices the page shows: 4 on Preferences, 0 elsewhere. It is
// asserted, so a selector that matches nothing can no longer pass the clipping check unseen.
async function assertLargeWorkspaceFits(page, surface, themeChoices = 0) {
  await withDoubledDefaultText(page, async (doubledSize) => {
    const layout = await page.evaluate(() => {
      const nav = document.querySelector('.module-nav');
      const documentPasswords = nav.querySelector('a[href$="/portal/email-passwords"]');
      const navBox = nav.getBoundingClientRect();
      const linkBox = documentPasswords?.getBoundingClientRect();
      // A phone has no tab row (#254); its way around is the "← Dashboard" bar on every section.
      const wayBack = document.querySelector('#module-content a.dashboard-return');
      const wayBackBox = wayBack?.getClientRects().length ? wayBack.getBoundingClientRect() : null;
      const themeLabels = [...document.querySelectorAll('.segmented-control-four .segmented-option')];
      // A label hidden by CSS stays in the DOM with a zero-sized box at one left edge: it would pass
      // the count, column and clipping checks, so each must be counted as rendered first.
      const hiddenThemeLabels = themeLabels
        .filter((label) => {
          const box = label.getBoundingClientRect();
          return box.width < 1 || box.height < 1 || !label.checkVisibility({ visibilityProperty: true });
        })
        .map((label) => label.textContent.trim());
      const clipped = themeLabels
        .filter((label) => label.scrollWidth > label.clientWidth + 1)
        .map((label) => label.textContent.trim());
      // At 320px with 200% text the choices stack, one per row: every label starts at the same left edge.
      const themeColumns = new Set(themeLabels.map((label) => Math.round(label.getBoundingClientRect().left))).size;
      const outside = [...document.querySelectorAll(
        '#module-content input:not([type="hidden"]), #module-content select, #module-content button',
      )].filter((control) => {
        if (!control.getClientRects().length) return false;
        const box = control.getBoundingClientRect();
        return box.left < -1 || box.right > window.innerWidth + 1;
      }).map((control) => control.name || control.textContent.trim());
      return {
        textSize: parseFloat(getComputedStyle(document.documentElement).fontSize),
        viewportWidth: window.innerWidth,
        documentWidth: document.documentElement.scrollWidth,
        navShown: nav.getClientRects().length > 0,
        onDashboard: document.querySelector('#module-content a.module-tile') !== null,
        wayBackBounds: wayBackBox && { left: wayBackBox.left, right: wayBackBox.right },
        navWidth: nav.clientWidth,
        navScrollWidth: nav.scrollWidth,
        navBounds: { left: navBox.left, right: navBox.right },
        linkBounds: linkBox && { left: linkBox.left, right: linkBox.right },
        themeLabelCount: themeLabels.length,
        hiddenThemeLabels,
        themeColumns,
        clipped,
        outside,
      };
    });
    assert(layout.textSize === doubledSize, `${surface} did not render at 200% default text`);
    assert(layout.documentWidth <= layout.viewportWidth + 1,
      `${surface} at 320px with 200% text scrolls sideways (${layout.documentWidth}px)`);
    if (layout.navShown) {
      assert(layout.navScrollWidth <= layout.navWidth + 1,
        `${surface} navigation at 320px with 200% text scrolls sideways (${layout.navScrollWidth}px)`);
      assert(layout.linkBounds, `${surface} is missing the document-passwords navigation link`);
      assert(
        layout.linkBounds.left >= layout.navBounds.left - 1 && layout.linkBounds.right <= layout.navBounds.right + 1,
        `${surface} clips the document-passwords navigation link (${layout.linkBounds.left}–${layout.linkBounds.right}px)`,
      );
    } else if (!layout.onDashboard) {
      // 320px is a phone: no tab row, and the section's way back must show whole.
      assert(layout.wayBackBounds, `${surface} at 320px with 200% text has no "← Dashboard" bar`);
      assert(
        layout.wayBackBounds.left >= -1 && layout.wayBackBounds.right <= layout.viewportWidth + 1,
        `${surface} clips the "← Dashboard" bar (${layout.wayBackBounds.left}–${layout.wayBackBounds.right}px)`,
      );
    }
    assert(layout.themeLabelCount === themeChoices,
      `${surface} shows ${layout.themeLabelCount} theme choices, expected ${themeChoices}`);
    assert(layout.hiddenThemeLabels.length === 0,
      `${surface} hides theme choices: ${layout.hiddenThemeLabels.join(', ')}`);
    assert(themeChoices === 0 || layout.themeColumns === 1,
      `${surface} theme choices did not stack at 320px with 200% text (${layout.themeColumns} columns)`);
    assert(layout.clipped.length === 0, `${surface} theme choices clip ${layout.clipped.join(', ')}`);
    assert(layout.outside.length === 0, `${surface} controls exceed the viewport: ${layout.outside.join(', ')}`);
  });
}

// A phone (640px and narrower) has no tab row (#254, replacing #266's scrolled row): every section
// opens with a full-width "← Dashboard" bar, and the Dashboard's cards reach every section. Every
// module page, loaded at 390px with the default text and again with 200% text, shows no tab row,
// and either the Dashboard's cards or the whole bar inside the screen, without the page having
// moved sideways; and a page loaded at 844px (with its tab row) turned to 390px, as a phone turned
// to portrait, swaps the tab row for the bar.
async function phoneSectionView(page) {
  return page.evaluate(() => {
    const nav = document.querySelector('.module-nav');
    const bar = document.querySelector('#module-content a.dashboard-return');
    const barBox = bar?.getClientRects().length ? bar.getBoundingClientRect() : null;
    return {
      textSize: parseFloat(getComputedStyle(document.documentElement).fontSize),
      navShown: nav.getClientRects().length > 0,
      cards: [...document.querySelectorAll('#module-content a.module-tile')]
        .filter((card) => card.getClientRects().length > 0).length,
      bar: barBox && { left: barBox.left, right: barBox.right, top: barBox.top },
      width: window.innerWidth,
      page: { x: window.scrollX },
    };
  });
}

function assertPhoneWayAround(view, surface, dashboard) {
  assert(!view.navShown, `${surface} shows the tab row on a phone`);
  if (dashboard) {
    assert(view.cards >= 5, `${surface} shows ${view.cards} section cards`);
  } else {
    assert(view.bar, `${surface} has no "← Dashboard" bar`);
    assert(view.bar.left >= -1 && view.bar.right <= view.width + 1,
      `${surface}: the "← Dashboard" bar (${Math.round(view.bar.left)}–${Math.round(view.bar.right)}px) `
        + `is not inside the screen (${view.width}px)`);
  }
  assert(view.page.x === 0, `${surface}: the page moved sideways (${view.page.x})`);
}

async function assertPhoneWayAroundEverySection(page) {
  const viewport = page.viewportSize();
  const modules = await page.locator('.module-nav a').evaluateAll((links) => links.map((link) => ({
    href: link.getAttribute('href'),
    label: link.textContent.trim(),
  })));
  assert(modules.length >= 5, `the module navigation lists ${modules.length} modules`);
  const defaultTextSize = await page.locator('html').evaluate((root) => parseFloat(getComputedStyle(root).fontSize));
  const session = await page.context().newCDPSession(page);
  try {
    await page.setViewportSize({ width: 390, height: viewport.height });
    for (const [textName, textSize] of [['default', defaultTextSize], ['200%', defaultTextSize * 2]]) {
      await session.send('Page.setFontSizes', { fontSizes: { standard: textSize } });
      for (const module of modules) {
        // Each module page is loaded afresh by its address: on a phone there is no tab to click.
        const target = new URL(module.href, page.url());
        await page.goto(target.href, { waitUntil: 'load' });
        const view = await phoneSectionView(page);
        const surface = `${module.label} at 390px with ${textName} text`;
        assert(view.textSize === textSize, `${surface} did not render at ${textSize}px text`);
        assertPhoneWayAround(view, surface, target.pathname === portalPathname('/portal'));
        await page.screenshot({
          path: screenshotPath(`patient-portal-current-tab-390-${textName === 'default' ? '100' : '200'}-${module.label}`),
        });
      }
    }
    // A phone turned from landscape to portrait after the page loaded: the tab row it showed at
    // 844px gives way to the bar.
    await session.send('Page.setFontSizes', { fontSizes: { standard: defaultTextSize } });
    const last = modules[modules.length - 1];
    await page.setViewportSize({ width: 844, height: viewport.height });
    await page.goto(new URL(last.href, page.url()).href, { waitUntil: 'load' });
    assert((await phoneSectionView(page)).navShown, `${last.label} at 844px does not show the tab row`);
    await page.setViewportSize({ width: 390, height: viewport.height });
    await page.waitForTimeout(400);
    assertPhoneWayAround(await phoneSectionView(page), `${last.label} loaded at 844px, then turned to 390px`, false);
    await page.screenshot({ path: screenshotPath('patient-portal-current-tab-844-to-390') });
  } finally {
    await session.send('Page.setFontSizes', { fontSizes: { standard: defaultTextSize } });
    await session.detach();
    await page.setViewportSize(viewport);
  }
}

// Preferences > Appearance: four choices in one radio group (System, Light, Dark, High contrast); a
// choice applies the moment it is made, with no page load and no Save button; the server then
// paints the same choice first on the next load; an earlier build's `portal_contrast=more` cookie
// reads as High contrast; and High contrast really is black and white with a yellow accent, like
// myCarlos's, not a sharper dark. The seeded appearance (System) is put back at the end.
async function checkAppearanceModes(page) {
  await openSection(page, '/portal/preferences');
  await page.getByRole('heading', { name: 'Preferences', exact: true }).waitFor();
  const group = page.getByRole('group', { name: 'Colour scheme', exact: true });
  const theme = () => page.evaluate(() => document.documentElement.getAttribute('data-theme'));
  assert(await group.getByRole('radio').count() === 4,
    'Appearance should be one group of four: System, Light, Dark and High contrast');
  assert(await page.locator('input[type="checkbox"], input[name="contrast"]').count() === 0,
    'High contrast is a choice in the group, not a checkbox');
  assert(await page.getByRole('button', { name: 'Save preferences', exact: true }).count() === 0,
    'with script a choice applies at once: the Save button is only for a browser without script');
  const choose = async (label, expected) => {
    // A marker proves the page was not reloaded: it would be gone after a navigation.
    await page.evaluate(() => { window.carlosNoReload = true; });
    await group.locator('label.segmented-option', { hasText: label }).click();
    await page.waitForFunction(
      (wanted) => document.documentElement.getAttribute('data-theme') === wanted,
      expected,
    );
    assert(await page.evaluate(() => window.carlosNoReload === true),
      `choosing ${label} reloaded the page`);
    await page.locator('#portal-live-status').filter({ hasText: 'Preferences saved.' }).waitFor();
    // The same choice is what the server paints first on the next load.
    await page.reload();
    assert(await theme() === expected, `${label} was not kept after a reload`);
    assert(await group.getByRole('radio', { name: label, exact: true }).isChecked(),
      `${label} is not shown as chosen after a reload`);
  };
  await choose('Dark', 'dark');
  await choose('Light', 'light');
  await choose('High contrast', 'high-contrast');
  const look = await page.evaluate(() => {
    const style = (selector, property) => getComputedStyle(document.querySelector(selector))[property];
    return {
      page: style('body', 'backgroundColor'),
      text: style('h1', 'color'),
      border: style('.settings-section', 'borderTopColor'),
      scheme: document.querySelector('meta[name="color-scheme"]').getAttribute('content'),
    };
  });
  assert(look.scheme === 'dark', `High contrast says color-scheme ${look.scheme}, not dark`);
  assert(['rgb(0, 0, 0)'].includes(look.page), `High contrast should sit on black, not ${look.page}`);
  assert(look.border === 'rgb(255, 255, 255)', `High contrast borders should be white, not ${look.border}`);
  await assertAccessiblePage(page, 'Preferences page in High contrast');
  await page.screenshot({ path: screenshotPath('patient-portal-preferences-high-contrast'), fullPage: true });
  // An earlier build kept High contrast in its own cookie: it must still read as High contrast, and
  // any new choice must replace it.
  await choose('System', null);
  // At the site's root path, as the server set it (a cookie made from a page URL would be scoped to
  // that page's directory, and the server's deletion at "/" would never match it).
  await page.context().addCookies([
    { name: 'portal_contrast', value: 'more', domain: new URL(page.url()).hostname, path: '/' },
  ]);
  await page.reload();
  assert(await theme() === 'high-contrast', 'the earlier build\'s contrast cookie did not read as High contrast');
  assert(await group.getByRole('radio', { name: 'High contrast', exact: true }).isChecked(),
    'the earlier build\'s contrast cookie is not shown as High contrast');
  await choose('Light', 'light');
  assert(!(await page.context().cookies()).some((cookie) => cookie.name === 'portal_contrast'),
    'choosing a new appearance should delete the earlier contrast cookie');
  await choose('System', null);
}

// Stands in for the CARLOS polling job: reports a result for the patient's pending pick on the
// seeded offer. The browser run has no CARLOS and no internal API token, so the seed script calls
// the same service function the internal choice-result endpoint uses.
function reportBookingResult(result) {
  execFileSync(pythonCommand, [browserSeedScript, 'choice-result', result], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 30000,
  });
}

// The mail command when there is one, else the development mail outbox file (a portal prints no
// code, #135; with no SMTP host it writes its email there).
const runMailCommand = mailRunner({
  mailCommand,
  execFileSync,
  useCommand: process.env.PORTAL_DEVELOPMENT_MAIL_OUTBOX ? false : undefined,
});

function sleep(milliseconds) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, milliseconds);
}

async function readBrowserMfaCode(page, expectedRecipient) {
  return readCapturedMfaCode({
    expectedRecipient,
    readLatest: () => runMailCommand('read', 'latest'),
    wait: sleep,
  });
}

function screenshotPath(name) {
  const safeName = name.replace(/[^a-z0-9_-]/gi, '-');
  return path.join(screenshotDir, `${safeName}.png`);
}

(async () => {
  const badResponses = [];
  const browserIssues = [];
  let expectedAuthConsoleErrors = 0;
  let expectedAuthFailures = 0;
  let expectedResetConsoleErrors = 0;
  let expectedResetFailures = 0;
  let expectedActivationFailures = 0;
  let expectedActivationConsoleErrors = 0;
  let expectedSignUpFailures = 0;
  let expectedSignUpConsoleErrors = 0;
  let expectedRevealFailures = 0;
  const browser = await chromium.launch({
    headless: true,
    ...(chromePath ? { executablePath: chromePath } : {}),
  });
  const context = await browser.newContext({
    viewport: { width: 1440, height: 1000 },
    permissions: ['clipboard-read', 'clipboard-write'],
  });
  const page = await context.newPage();
  let passwordChanged = false;
  let passwordRestoration = null;

  async function restoreSeededPassword() {
    if (!passwordChanged) {
      return;
    }
    if (passwordRestoration !== null) {
      await passwordRestoration;
      return;
    }
    passwordRestoration = (async () => {
      try {
        // portalUrl requires a root-relative path; validateBaseUrl defaults to local/private hosts.
        // nosemgrep: javascript.playwright.security.audit.playwright-goto-injection.playwright-goto-injection
        await page.goto(portalUrl('/portal/account'), {
          waitUntil: 'networkidle',
          timeout: 30000,
        });
        const cleanupPasswordForm = page.locator('form', {
          has: page.locator('input[name="new_password"]'),
        });
        await cleanupPasswordForm.locator('input[name="current_password"]').fill(changedPassword);
        await cleanupPasswordForm.locator('input[name="new_password"]').fill(testPassword);
        await cleanupPasswordForm.locator('input[name="new_password_confirmation"]').fill(testPassword);
        await Promise.all([
          page.waitForURL((url) => (
            url.pathname === portalPathname('/portal/account')
            && url.searchParams.get('status') === 'password-updated'
          )),
          cleanupPasswordForm.getByRole('button', { name: 'Update password' }).click(),
        ]);
        passwordChanged = false;
      } catch (cleanupError) {
        console.error(`Failed to restore seeded portal password: ${cleanupError.message}`);
      }
    })();
    await passwordRestoration;
  }

  let signalHandled = false;
  for (const [signal, exitCode] of [['SIGINT', 130], ['SIGTERM', 143]]) {
    process.once(signal, () => {
      if (signalHandled) {
        return;
      }
      signalHandled = true;
      void (async () => {
        await restoreSeededPassword();
        await context.close().catch(() => {});
        await browser.close().catch(() => {});
        process.exit(exitCode);
      })();
    });
  }

  page.on('response', (response) => {
    const responsePath = new URL(response.url()).pathname;
    const isExpectedMfaCooldown = response.status() === 429
      && responsePath === portalPathname('/auth/mfa/resend');
    const isExpectedAuthFailure = response.status() === 401
      && expectedAuthFailures > 0
      && [
        portalPathname('/auth/login'),
        portalPathname('/auth/mfa/verify'),
      ].includes(responsePath);
    if (isExpectedAuthFailure) {
      expectedAuthFailures -= 1;
    }
    const isExpectedResetFailure = response.status() === 400
      && expectedResetFailures > 0
      && responsePath === portalPathname('/auth/password-reset/complete');
    if (isExpectedResetFailure) {
      expectedResetFailures -= 1;
    }
    const isExpectedActivationFailure = response.status() === 400
      && expectedActivationFailures > 0
      && responsePath === portalPathname('/auth/activate');
    if (isExpectedActivationFailure) {
      expectedActivationFailures -= 1;
    }
    const isExpectedSignUpFailure = response.status() === 400
      && expectedSignUpFailures > 0
      && responsePath === portalPathname('/auth/sign-up');
    if (isExpectedSignUpFailure) {
      expectedSignUpFailures -= 1;
    }
    const isExpectedRevealFailure = response.status() === 503
      && expectedRevealFailures > 0
      && responsePath.startsWith(portalPathname('/portal/email-passwords/'))
      && responsePath.endsWith('/reveal');
    if (isExpectedRevealFailure) {
      expectedRevealFailures -= 1;
    }
    if (
      response.status() >= 400
      && !isExpectedMfaCooldown
      && !isExpectedAuthFailure
      && !isExpectedResetFailure
      && !isExpectedActivationFailure
      && !isExpectedSignUpFailure
      && !isExpectedRevealFailure
    ) {
      badResponses.push({ status: response.status(), url: response.url() });
    }
  });
  page.on('console', (message) => {
    const isExpectedAuthFailureConsoleError = message.text().includes(
      'Failed to load resource: the server responded with a status of 401'
    ) && expectedAuthConsoleErrors > 0;
    if (isExpectedAuthFailureConsoleError) {
      expectedAuthConsoleErrors -= 1;
    }
    const isExpectedResetFailureConsoleError = message.text().includes(
      'Failed to load resource: the server responded with a status of 400'
    ) && expectedResetConsoleErrors > 0;
    if (isExpectedResetFailureConsoleError) {
      expectedResetConsoleErrors -= 1;
    }
    const isExpectedActivationFailureConsoleError = !isExpectedResetFailureConsoleError
      && message.text().includes(
        'Failed to load resource: the server responded with a status of 400'
      ) && expectedActivationConsoleErrors > 0;
    if (isExpectedActivationFailureConsoleError) {
      expectedActivationConsoleErrors -= 1;
    }
    const isExpectedSignUpFailureConsoleError = !isExpectedResetFailureConsoleError
      && !isExpectedActivationFailureConsoleError
      && message.text().includes(
        'Failed to load resource: the server responded with a status of 400'
      ) && expectedSignUpConsoleErrors > 0;
    if (isExpectedSignUpFailureConsoleError) {
      expectedSignUpConsoleErrors -= 1;
    }
    const isExpectedMfaCooldownConsoleError = message.text().includes(
      'Failed to load resource: the server responded with a status of 429'
    );
    const isExpectedRevealFailureConsoleError = message.text().includes(
      'Failed to load resource: the server responded with a status of 503'
    );
    if (
      message.type() === 'error'
      && !isExpectedAuthFailureConsoleError
      && !isExpectedResetFailureConsoleError
      && !isExpectedActivationFailureConsoleError
      && !isExpectedSignUpFailureConsoleError
      && !isExpectedMfaCooldownConsoleError
      && !isExpectedRevealFailureConsoleError
    ) {
      browserIssues.push(`console: ${message.text()}`);
    }
  });
  page.on('pageerror', (error) => {
    browserIssues.push(`pageerror: ${error.stack || error.message}`);
  });

  try {
    runMailCommand('clear');
    await page.goto(portalUrl('/portal/email-passwords'), {
      waitUntil: 'networkidle',
      timeout: 30000,
    });
    await page.waitForURL((url) => url.pathname === portalPathname('/'));
    await page.getByRole('heading', { name: 'Sign in' }).waitFor();
    await assertAccessiblePage(page, 'sign-in page');

    await page.goto(portalUrl('/'), { waitUntil: 'networkidle', timeout: 30000 }); // nosemgrep: javascript.playwright.security.audit.playwright-goto-injection.playwright-goto-injection -- portalUrl requires a root-relative path and validateBaseUrl restricts targets to local/private hosts by default

    await page.getByRole('heading', { name: 'Sign in' }).waitFor();
    const logoLoaded = await page.locator('.brand-logo').evaluate(
      (image) => image.complete && image.naturalWidth > 0 && image.naturalHeight > 0
    );
    assert(logoLoaded, 'CARLOS logo did not load');
    assert(
      await page.locator('link[rel="icon"][href$="/static/carlos-birdman.png"]').count() === 1,
      'CARLOS favicon is not declared'
    );
    // Six links plus a span for the active locale — the switcher navigates now rather than
    // opening a "language unavailable" modal, so these are no longer buttons.
    assert(await page.locator('.language-switch .text-tab').count() === 7, 'expected seven languages');
    assert(
      await page.locator(
        `.language-switch a[href^="${portalPathname('/locale/')}"]`
      ).count() === 6,
      'expected six selectable languages'
    );
    await page.locator(
      `.language-switch a[href^="${portalPathname('/locale/fr')}"]`
    ).click();
    // The page now reads in French: the heading is the catalogue's, not the English fallback.
    await page.getByRole('heading', { name: 'Connexion' }).waitFor();
    assert(
      await page.locator('.language-switch .text-tab.selected[lang="fr"]').count() === 1,
      'selecting a language did not persist'
    );
    // Back to English so the rest of the run reads the locale it asserts against.
    await page.locator(
      `.language-switch a[href^="${portalPathname('/locale/en')}"]`
    ).click();
    await page.getByRole('heading', { name: 'Sign in' }).waitFor();
    assert(
      await page.locator('.language-switch .text-tab.selected[lang="en"]').count() === 1,
      'could not switch back to English'
    );

    const signInPassword = page.locator('input[name="password"]');
    assert(await signInPassword.getAttribute('type') === 'password', 'password starts visible');
    await page.getByRole('button', { name: 'Show password' }).click();
    assert(await signInPassword.getAttribute('type') === 'text', 'show-password control failed');
    // The words change and carry the state; there is no aria-pressed (D133).
    assert(
      await page.getByRole('button', { name: 'Hide password' }).getAttribute('aria-pressed') === null,
      'the show-password control must not use aria-pressed'
    );
    await page.getByRole('button', { name: 'Hide password' }).click();
    assert(await signInPassword.getAttribute('type') === 'password', 'hide-password control failed');
    // A page restored from the back/forward cache must not come back with the password showing.
    await page.getByRole('button', { name: 'Show password' }).click();
    await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })));
    assert(
      await signInPassword.getAttribute('type') === 'password'
        && await page.getByRole('button', { name: 'Show password' }).count() === 1,
      'a page restored from the back/forward cache kept the password showing'
    );

    // The language tabs used to be this page's modal trigger. They navigate now, so the modal's
    // focus trap and focus restoration are exercised through Clinic help instead -- the assertions
    // are about the modal, not about which control opened it.
    const modalTrigger = page.getByRole('button', { name: 'Clinic help' });
    const modal = page.locator('#portal-message-modal');
    await modalTrigger.click();
    await modal.waitFor({ state: 'visible' });
    await modal.getByRole('heading', { name: 'Clinic help' }).waitFor();
    await page.keyboard.press('Tab');
    assert(
      await page.evaluate(() => Boolean(document.activeElement?.closest('#portal-message-modal'))),
      'keyboard focus escaped the open modal'
    );
    await page.keyboard.press('Escape');
    await modal.waitFor({ state: 'hidden' });
    assert(await modalTrigger.evaluate((element) => element === document.activeElement),
      'closing the modal did not restore focus to its trigger');
    await modalTrigger.click();
    await modal.waitFor({ state: 'visible' });
    await modal.locator('[data-modal-close]').click();
    await modal.waitFor({ state: 'hidden' });

    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({
      path: screenshotPath('patient-portal-sign-in-mobile'),
      fullPage: true,
    });

    // Self sign-up (carlos-portal#15) is off unless the server enables it. Off, the page must not
    // exist at all; on, every request gets the same "if your details match" page.
    const signUpLink = page.getByRole('link', { name: 'Request a portal account' });
    if (!expectSelfSignup) {
      assert(await signUpLink.count() === 0, 'sign-in page links self sign-up while it is off');
      const offResponse = await page.request.get(portalUrl('/auth/sign-up'));
      assert(offResponse.status() === 404, `self sign-up answered ${offResponse.status()} while off`);
    } else {
      await signUpLink.click();
      await page.getByRole('heading', { name: 'Request a portal account' }).waitFor();
      await assertAccessiblePage(page, 'self sign-up page');
      await assertLargeDateOfBirthFits(page, 'self sign-up page');
      const signUpMobileLayout = await page.evaluate(() => ({
        viewportWidth: window.innerWidth,
        documentWidth: document.documentElement.scrollWidth,
      }));
      assert(
        signUpMobileLayout.documentWidth <= signUpMobileLayout.viewportWidth + 1,
        `mobile self sign-up page overflows horizontally: ${signUpMobileLayout.documentWidth}px > ${signUpMobileLayout.viewportWidth}px`
      );
      await page.screenshot({
        path: screenshotPath('patient-portal-sign-up-mobile'),
        fullPage: true,
      });
      // The Day, Month and Year boxes activation uses, never a browser date field.
      assert(
        await page.locator('fieldset.date-of-birth').count() === 1
          && await page.locator('input[type="date"]').count() === 0
          && await page.getByRole('textbox', { name: 'Day', exact: true }).count() === 1
          && await page.getByRole('combobox', { name: 'Month', exact: true }).count() === 1
          && await page.getByRole('textbox', { name: 'Year', exact: true }).count() === 1,
        'self sign-up must ask for the date of birth as Day, Month and Year boxes'
      );
      const fillSignUpForm = async ({ day, month }) => {
        // FAKE details: no chart has them, and the answer must not say so.
        await page.locator('input[name="health_card_number"]').fill('9876 543 210 XY');
        await page.getByRole('textbox', { name: 'Day', exact: true }).fill(day);
        await page.getByRole('combobox', { name: 'Month', exact: true }).selectOption(month);
        await page.getByRole('textbox', { name: 'Year', exact: true }).fill('1975');
        await page.locator('input[name="email"]').fill('fake.patient@example.test');
      };
      // 31 February: activation's date message, every entry kept, nothing stored.
      await fillSignUpForm({ day: '31', month: '2' });
      expectedSignUpFailures += 1;
      expectedSignUpConsoleErrors += 1;
      const [badDateResponse] = await Promise.all([
        page.waitForResponse((response) => (
          new URL(response.url()).pathname === portalPathname('/auth/sign-up')
          && response.request().method() === 'POST'
        )),
        page.getByRole('button', { name: 'Request account' }).click(),
      ]);
      assert(badDateResponse.status() === 400, `a bad date answered ${badDateResponse.status()}`);
      await page.getByText('Check the date of birth: enter a real date').waitFor();
      assert(
        await page.locator('input[name="health_card_number"]').inputValue() === '9876 543 210 XY'
          && await page.getByRole('textbox', { name: 'Day', exact: true }).inputValue() === '31'
          && await page.getByRole('combobox', { name: 'Month', exact: true }).inputValue() === '2'
          && await page.getByRole('textbox', { name: 'Year', exact: true }).inputValue() === '1975'
          && await page.locator('input[name="email"]').inputValue() === 'fake.patient@example.test',
        'self sign-up did not keep the entries after a bad date'
      );
      await fillSignUpForm({ day: '14', month: '3' });
      const [signUpResponse] = await Promise.all([
        page.waitForResponse((response) => (
          new URL(response.url()).pathname === portalPathname('/auth/sign-up')
          && response.request().method() === 'POST'
        )),
        page.getByRole('button', { name: 'Request account' }).click(),
      ]);
      assert(signUpResponse.status() === 202, `self sign-up answered ${signUpResponse.status()}`);
      assert(
        (await signUpResponse.headerValue('cache-control')) === 'no-store',
        'self sign-up answer is cacheable'
      );
      await page.getByRole('heading', { name: 'Request received' }).waitFor();
      await page.getByText('If your details match our records').waitFor();
      await assertAccessiblePage(page, 'self sign-up answer');
      await page.screenshot({
        path: screenshotPath('patient-portal-sign-up-result-mobile'),
        fullPage: true,
      });
      await page.goto(portalUrl('/'), { waitUntil: 'networkidle', timeout: 30000 }); // nosemgrep: javascript.playwright.security.audit.playwright-goto-injection.playwright-goto-injection -- portalUrl requires a root-relative path and validateBaseUrl restricts targets to local/private hosts by default
      await page.getByRole('heading', { name: 'Sign in' }).waitFor();
    }
    await page.getByRole('link', { name: 'Activate account' }).click();
    await page.getByRole('heading', { name: 'Activate your account' }).waitFor();
    await assertAccessiblePage(page, 'activation page');
    // Date of birth is three boxes (Day, Month by name, Year) in a fieldset whose legend names
    // it and whose hint gives an example, not a date field that reads typed digits month-first.
    const dateOfBirth = page.locator('fieldset.date-of-birth');
    assert(
      await dateOfBirth.count() === 1
        && (await dateOfBirth.locator('legend').innerText()).trim() === 'Date of birth'
        && await page.locator('input[name="date_of_birth"]').count() === 0
        && await page.locator('input[type="date"]').count() === 0,
      'activation must ask for the date of birth in a "Date of birth" fieldset, not a date field'
    );
    const dateOfBirthHint = await dateOfBirth.evaluate((fieldset) => {
      const hint = document.getElementById(fieldset.getAttribute('aria-describedby') || '');
      return hint ? hint.textContent.trim() : '';
    });
    assert(
      dateOfBirthHint === 'For example, 15 June 1985.',
      `the date-of-birth fieldset is not described by its hint (got "${dateOfBirthHint}")`
    );
    assert(
      await page.getByRole('group', { name: 'Date of birth', exact: true }).count() === 1
        && await page.getByRole('textbox', { name: 'Day', exact: true }).count() === 1
        && await page.getByRole('combobox', { name: 'Month', exact: true }).count() === 1
        && await page.getByRole('textbox', { name: 'Year', exact: true }).count() === 1
        && await page.locator('select[name="date_of_birth_month"] option[value]:not([value=""])').count() === 12,
      'the Day, Month (12 named months) and Year boxes are not each labelled'
    );
    await assertLargeDateOfBirthFits(page, 'activation page');
    await page.setViewportSize({ width: 390, height: 844 });
    const activationMobileLayout = await page.evaluate(() => ({
      viewportWidth: window.innerWidth,
      documentWidth: document.documentElement.scrollWidth,
    }));
    assert(
      activationMobileLayout.documentWidth <= activationMobileLayout.viewportWidth + 1,
      `mobile activation page overflows horizontally: ${activationMobileLayout.documentWidth}px > ${activationMobileLayout.viewportWidth}px`
    );
    await page.screenshot({
      path: screenshotPath('patient-portal-activation-mobile'),
      fullPage: true,
    });
    assert(
      await page.locator(
        'select[name="mfa_delivery_method"] option[value="email"]'
      ).count() === 1
        && await page.locator(
          'select[name="mfa_delivery_method"] option[value="sms"]'
        ).count() === 1,
      'activation must render both MFA delivery methods'
    );
    const [birthYear, birthMonth, birthDay] = activationFixture.dateOfBirth.split('-');
    const fillActivationForm = async ({ day, month, year }) => {
      await page.locator('input[name="invite_code"]').fill(activationFixture.inviteCode);
      await page.locator('input[name="email"]').fill(activationFixture.email);
      // By accessible name: the Month label wraps its select, so its plain text holds every
      // month name, but its accessible name is just "Month".
      await page.getByRole('textbox', { name: 'Day', exact: true }).fill(day);
      await page.getByRole('combobox', { name: 'Month', exact: true }).selectOption(month);
      await page.getByRole('textbox', { name: 'Year', exact: true }).fill(year);
      await page.locator('input[name="health_card_number"]').fill(
        activationFixture.healthCardNumber
      );
      await page.locator('input[name="username"]').fill(activationFixture.username);
      await page.locator('input[name="password"]').fill(activationFixture.password);
      await page.locator('input[name="password_confirmation"]').fill(
        activationFixture.password
      );
    };
    // 31 February: every box is filled correctly, but there is no such date. The page must say
    // to check the date of birth, and the invite must stay usable.
    await fillActivationForm({ day: '31', month: '2', year: birthYear });
    // Show password (#29): one control shows and hides both boxes, and sending the form hides them.
    const activationPasswordTypes = () => page
      .locator('#activation-password, #activation-password-confirmation')
      .evaluateAll((inputs) => inputs.map((input) => input.type).join(','));
    assert(await activationPasswordTypes() === 'password,password', 'activation passwords start visible');
    await page.getByRole('button', { name: 'Show password' }).click();
    assert(
      await activationPasswordTypes() === 'text,text',
      'Show password did not show both activation password boxes'
    );
    await page.screenshot({
      path: screenshotPath('patient-portal-activation-password-shown'),
      fullPage: true,
    });
    // Recorded by a listener on the form, after the page's own capture-phase handler has run; it
    // survives the navigation in sessionStorage.
    await page.evaluate(() => {
      const form = document.querySelector('form[action$="/auth/activate"]');
      form.addEventListener('submit', () => {
        sessionStorage.setItem('activationPasswordTypesAtSubmit', [
          ...document.querySelectorAll('#activation-password, #activation-password-confirmation'),
        ].map((input) => input.type).join(','));
      });
    });
    expectedActivationFailures += 1;
    expectedActivationConsoleErrors += 1;
    const impossibleDateResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname === portalPathname('/auth/activate')
        && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: 'Activate account' }).click();
    const impossibleDateResponse = await impossibleDateResponsePromise;
    assert(
      impossibleDateResponse.status() === 400,
      `an impossible date of birth returned ${impossibleDateResponse.status()}`
    );
    assert(
      await page.evaluate(() => sessionStorage.getItem('activationPasswordTypesAtSubmit')) === 'password,password',
      'the activation passwords were still showing when the form was sent'
    );
    const impossibleDateAlert = (await page.getByRole('alert').innerText()).trim();
    assert(
      impossibleDateAlert === 'Check the date of birth: enter a real date, for example 15 June 1985.'
        + ' Your other entries are kept: enter your password again.',
      `an impossible date of birth showed "${impossibleDateAlert}"`
    );
    // Everything typed comes back except the two passwords, so only the mistake needs fixing.
    const keptEntries = {
      invite_code: await page.locator('input[name="invite_code"]').inputValue(),
      email: await page.locator('input[name="email"]').inputValue(),
      day: await page.getByRole('textbox', { name: 'Day', exact: true }).inputValue(),
      month: await page.getByRole('combobox', { name: 'Month', exact: true }).inputValue(),
      year: await page.getByRole('textbox', { name: 'Year', exact: true }).inputValue(),
      health_card_number: await page.locator('input[name="health_card_number"]').inputValue(),
      username: await page.locator('input[name="username"]').inputValue(),
      password: await page.locator('input[name="password"]').inputValue(),
      password_confirmation: await page.locator('input[name="password_confirmation"]').inputValue(),
    };
    assert(
      JSON.stringify(keptEntries) === JSON.stringify({
        invite_code: activationFixture.inviteCode,
        email: activationFixture.email,
        day: '31',
        month: '2',
        year: birthYear,
        health_card_number: activationFixture.healthCardNumber,
        username: activationFixture.username,
        password: '',
        password_confirmation: '',
      }),
      'a refused activation did not keep the entries (or kept a password)'
    );
    await page.getByRole('textbox', { name: 'Day', exact: true }).fill(String(Number(birthDay)));
    await page.getByRole('combobox', { name: 'Month', exact: true }).selectOption(
      String(Number(birthMonth))
    );
    await page.locator('input[name="password"]').fill(activationFixture.password);
    await page.locator('input[name="password_confirmation"]').fill(activationFixture.password);
    // The whole card as printed, version code included: the clinic stored it without one (#23).
    await page.locator('input[name="health_card_number"]').fill(
      `${activationFixture.healthCardNumber}-AB`
    );
    const activationResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname === portalPathname('/auth/activate')
        && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: 'Activate account' }).click();
    const activationResponse = await activationResponsePromise;
    assert(activationResponse.status() === 201, `activation returned ${activationResponse.status()}`);
    await page.getByRole('heading', { name: 'Account activated' }).waitFor();
    await assertAccessiblePage(page, 'activation result page');
    const activationResultText = await page.locator('body').innerText();
    assert(
      !activationResultText.includes(activationFixture.inviteCode)
        && !activationResultText.includes(activationFixture.healthCardNumber)
        && !activationResultText.includes(activationFixture.password),
      'activation result echoed a proof value or credential'
    );
    await page.getByRole('link', { name: 'Sign in' }).click();
    await page.locator('input[name="username"]').fill(activationFixture.username);
    await page.locator('input[name="password"]').fill(activationFixture.password);
    await Promise.all([
      page.waitForURL((url) => url.pathname === portalPathname('/auth/login')),
      page.getByRole('button', { name: 'Sign in' }).click(),
    ]);
    await page.getByRole('heading', { name: 'Sign-in code' }).waitFor();
    await assertAccessiblePage(page, 'MFA page');
    const activationMfaCode = await readBrowserMfaCode(page, activationFixture.email);
    await page.locator('input[name="code"]').fill(activationMfaCode);
    await Promise.all([
      page.waitForURL((url) => url.pathname === portalPathname('/portal')),
      page.getByRole('button', { name: 'Verify' }).click(),
    ]);
    assert(
      (await page.locator('.signed-in-user').textContent() || '').trim()
        === activationFixture.username.toLowerCase(),
      'activated account did not reach its authenticated portal session'
    );
    await Promise.all([
      page.waitForURL((url) => url.pathname === portalPathname('/')),
      page.getByRole('button', { name: 'Logout' }).click(),
    ]);
    await page.getByRole('heading', { name: 'Sign in' }).waitFor();

    // A separate invite keeps the ASCII activation above as a control. A long, repeated Han
    // password must still fail strength screening; a strong Han password must survive the
    // actual phone-sized activation form and then authenticate through normal sign-in and MFA.
    await page.setViewportSize({ width: 360, height: 800 });
    await page.getByRole('link', { name: 'Activate account' }).click();
    await page.getByRole('heading', { name: 'Activate your account' }).waitFor();
    const nonLatin = nonLatinActivationFixture;
    const [nonLatinBirthYear, nonLatinBirthMonth, nonLatinBirthDay] = nonLatin.dateOfBirth.split('-');
    for (const [name, value] of Object.entries({
      invite_code: nonLatin.inviteCode,
      email: nonLatin.email,
      health_card_number: nonLatin.healthCardNumber,
      username: nonLatin.username,
      password: '松'.repeat(16),
      password_confirmation: '松'.repeat(16),
    })) {
      await page.locator(`input[name="${name}"]`).fill(value);
    }
    await page.getByRole('textbox', { name: 'Day', exact: true }).fill(String(Number(nonLatinBirthDay)));
    await page.getByRole('combobox', { name: 'Month', exact: true }).selectOption(String(Number(nonLatinBirthMonth)));
    await page.getByRole('textbox', { name: 'Year', exact: true }).fill(nonLatinBirthYear);
    expectedActivationFailures += 1;
    expectedActivationConsoleErrors += 1;
    const weakNonLatinResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname === portalPathname('/auth/activate')
        && response.request().method() === 'POST'
    );
    await page.locator('input[name="password_confirmation"]').press('Enter');
    assert((await weakNonLatinResponsePromise).status() === 400,
      'a repeated non-Latin password bypassed activation strength screening');
    await page.getByRole('alert').filter({ hasText: 'Choose a different password:' }).waitFor();
    assert(
      await page.locator('input[name="invite_code"]').inputValue() === nonLatin.inviteCode
        && await page.locator('input[name="username"]').inputValue() === nonLatin.username
        && await page.locator('input[name="password"]').inputValue() === ''
        && await page.locator('input[name="password_confirmation"]').inputValue() === '',
      'non-Latin activation retry lost the invite/username or retained a password'
    );
    await page.locator('input[name="password"]').fill(nonLatin.password);
    await page.locator('input[name="password_confirmation"]').fill(nonLatin.password);
    const nonLatinActivationResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname === portalPathname('/auth/activate')
        && response.request().method() === 'POST'
    );
    await page.locator('input[name="password_confirmation"]').press('Enter');
    assert((await nonLatinActivationResponsePromise).status() === 201,
      'a strong non-Latin password did not activate the same invite after a refused attempt');
    await page.getByRole('heading', { name: 'Account activated' }).waitFor();
    const nonLatinActivationText = await page.locator('body').innerText();
    assert(
      !nonLatinActivationText.includes(nonLatin.password)
        && !nonLatinActivationText.includes(nonLatin.inviteCode)
        && !nonLatinActivationText.includes(nonLatin.healthCardNumber),
      'non-Latin activation result echoed a credential or identity proof'
    );
    await page.getByRole('link', { name: 'Sign in' }).click();
    await page.locator('input[name="username"]').fill(nonLatin.username);
    await page.locator('input[name="password"]').fill('松'.repeat(16));
    expectedAuthFailures += 1;
    expectedAuthConsoleErrors += 1;
    const wrongNonLatinLoginPromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname === portalPathname('/auth/login')
        && response.request().method() === 'POST'
    );
    await page.locator('input[name="password"]').press('Enter');
    assert((await wrongNonLatinLoginPromise).status() === 401,
      'non-Latin activation account accepted a different password');
    await page.getByRole('alert').filter({ hasText: 'Incorrect Username or Password' }).waitFor();
    assert(await page.locator('input[name="password"]').inputValue() === '',
      'failed non-Latin sign-in retained the attempted password');
    await page.locator('input[name="username"]').fill(nonLatin.username);
    await page.locator('input[name="password"]').fill(nonLatin.password);
    await page.locator('input[name="password"]').press('Enter');
    await page.getByRole('heading', { name: 'Sign-in code' }).waitFor();
    assert(
      !(await context.cookies()).some((cookie) => cookie.name === 'carlos_portal_session'),
      'non-Latin sign-in established a session before MFA'
    );
    const nonLatinMfaCode = await readBrowserMfaCode(page, nonLatin.email);
    await page.locator('input[name="code"]').fill(nonLatinMfaCode);
    await page.locator('input[name="code"]').press('Enter');
    await page.getByRole('heading', { name: 'Patient portal' }).waitFor();
    assert(
      new URL(page.url()).pathname === portalPathname('/portal')
        && (await page.locator('.signed-in-user').innerText()).trim() === nonLatin.username.toLowerCase()
        && (await context.cookies()).some((cookie) => cookie.name === 'carlos_portal_session'),
      'the newly activated non-Latin credential did not establish its own authenticated dashboard'
    );
    const nonLatinLayout = await page.evaluate(() => ({
      viewport: window.innerWidth,
      document: document.documentElement.scrollWidth,
    }));
    assert(nonLatinLayout.document <= nonLatinLayout.viewport + 1,
      'the newly activated account dashboard overflows at 360px');
    await page.screenshot({
      path: screenshotPath('patient-portal-nonlatin-activation-dashboard-mobile'),
      fullPage: true,
    });
    await page.getByRole('button', { name: 'Logout' }).click();
    await page.getByRole('heading', { name: 'Sign in' }).waitFor();
    assert(!(await context.cookies()).some((cookie) => cookie.name === 'carlos_portal_session'),
      'non-Latin activation account logout left a session cookie');
    await page.goto(portalUrl('/portal/account'), { waitUntil: 'networkidle' });
    await page.getByRole('heading', { name: 'Sign in' }).waitFor();
    assert(new URL(page.url()).pathname === portalPathname('/'),
      'signed-out non-Latin activation account could reopen protected account details');
    await page.setViewportSize({ width: 390, height: 844 });

    await page.getByRole('link', { name: 'Forgot username or password?' }).click();
    await page.getByRole('heading', { name: 'Reset your password' }).waitFor();
    await assertAccessiblePage(page, 'password-reset request page');
    const resetMobileLayout = await page.evaluate(() => ({
      viewportWidth: window.innerWidth,
      documentWidth: document.documentElement.scrollWidth,
    }));
    assert(
      resetMobileLayout.documentWidth <= resetMobileLayout.viewportWidth + 1,
      `mobile password-reset page overflows horizontally: ${resetMobileLayout.documentWidth}px > ${resetMobileLayout.viewportWidth}px`
    );
    await page.screenshot({
      path: screenshotPath('patient-portal-password-reset-mobile'),
      fullPage: true,
    });

    // Public reset requests must return the same generic success for an unknown identity and must
    // never expose a reset link. This browser check complements the timing-focused unit coverage.
    await page.locator('input[name="username"]').fill('no-such-playwright-reset-user');
    await page.locator('input[name="email"]').fill('unknown.reset@example.com');
    const unknownResetResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname
        === portalPathname('/auth/password-reset/request')
        && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: 'Send reset link' }).click();
    const unknownResetResponse = await unknownResetResponsePromise;
    assert(
      unknownResetResponse.status() === 202,
      `unknown-account reset request returned ${unknownResetResponse.status()}`
    );
    await page.getByRole('status').filter({
      hasText: 'If the account details match, a password reset link has been sent by email.',
    }).waitFor();
    await assertAccessiblePage(page, 'password-reset request result');
    assert(
      await page.getByRole('link', { name: 'Open reset page' }).count() === 0,
      'unknown-account reset request exposed a development reset link'
    );

    // A reset completion page opened without a fragment must fail client-side without posting an
    // empty credential. The real token below then exercises fragment scrubbing and both server
    // validation outcomes before it is consumed.
    await page.goto(portalUrl('/auth/password-reset/complete'), {
      waitUntil: 'networkidle',
      timeout: 30000,
    });
    await page.getByRole('heading', { name: 'Choose a new password' }).waitFor();
    await assertAccessiblePage(page, 'password-reset completion page');
    await page.locator('input[name="new_password"]').fill(passwordResetFixture.newPassword);
    await page.locator('input[name="new_password_confirmation"]').fill(
      passwordResetFixture.newPassword
    );
    let missingTokenPosts = 0;
    const countMissingTokenPost = (request) => {
      if (
        request.method() === 'POST'
        && new URL(request.url()).pathname === portalPathname('/auth/password-reset/complete')
      ) {
        missingTokenPosts += 1;
      }
    };
    page.on('request', countMissingTokenPost);
    await page.getByRole('button', { name: 'Update password' }).click();
    await page.locator('[data-reset-token-error]:visible').waitFor();
    page.off('request', countMissingTokenPost);
    assert(missingTokenPosts === 0, 'password-reset form submitted without a token');
    await page.getByRole('link', { name: 'Back to sign in' }).click();

    const resetCompletionUrl = portalUrl(
      `/auth/password-reset/complete#token=${encodeURIComponent(passwordResetFixture.token)}`
    );
    await page.goto(resetCompletionUrl, { waitUntil: 'networkidle', timeout: 30000 });
    await page.waitForFunction(() => window.location.hash === '');
    assert(
      await page.locator('input[name="reset_token"]').inputValue()
        === passwordResetFixture.token,
      'password-reset token was not copied from the URL fragment into the form'
    );
    assert(!page.url().includes('#'), 'password-reset token remained in browser history');

    // A language switch reloads this page through a redirect. The token rides along in the
    // fragment, so it never reaches the server, and lands in the form again; then it is stripped.
    const requestsCarryingResetToken = [];
    // Only the part before "#" is sent; Playwright may report a navigation's fragment too.
    const recordResetTokenRequest = (request) => {
      if (request.url().split('#')[0].includes(passwordResetFixture.token)) {
        requestsCarryingResetToken.push(request.url());
      }
    };
    page.on('request', recordResetTokenRequest);
    for (const languageCode of ['fr', 'en']) {
      const languageLink = page.locator(
        `.language-switch a[href^="${portalPathname(`/locale/${languageCode}`)}"]`
      );
      assert(
        !(await languageLink.getAttribute('href')).includes('#'),
        'a language link holds the password-reset token before it is clicked'
      );
      await languageLink.click();
      await page.locator(`.language-switch .text-tab.selected[lang="${languageCode}"]`).waitFor();
      await page.waitForFunction(() => window.location.hash === '');
      assert(
        await page.locator('input[name="reset_token"]').inputValue()
          === passwordResetFixture.token,
        `switching to ${languageCode} lost the password-reset token`
      );
      assert(!page.url().includes('#'), 'password-reset token remained in browser history');
    }
    page.off('request', recordResetTokenRequest);
    assert(
      requestsCarryingResetToken.length === 0,
      `the password-reset token reached the server: ${requestsCarryingResetToken.length} requests`
    );

    await page.locator('input[name="new_password"]').fill(passwordResetFixture.newPassword);
    await page.locator('input[name="new_password_confirmation"]').fill(
      `${passwordResetFixture.newPassword}-mismatch`
    );
    expectedResetConsoleErrors += 1;
    expectedResetFailures += 1;
    const mismatchResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname
        === portalPathname('/auth/password-reset/complete')
        && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: 'Update password' }).click();
    const mismatchResponse = await mismatchResponsePromise;
    assert(mismatchResponse.status() === 400,
      `mismatched reset password returned ${mismatchResponse.status()}`);
    await page.getByRole('alert').filter({
      hasText: 'The password confirmation does not match.',
    }).waitFor();
    assert(
      await page.locator('input[name="reset_token"]').inputValue()
        === passwordResetFixture.token,
      'password-reset validation error discarded the one-time token'
    );

    await page.locator('input[name="new_password"]').fill(passwordResetFixture.newPassword);
    await page.locator('input[name="new_password_confirmation"]').fill(
      passwordResetFixture.newPassword
    );
    const successfulResetResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname
        === portalPathname('/auth/password-reset/complete')
        && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: 'Update password' }).click();
    const successfulResetResponse = await successfulResetResponsePromise;
    assert(successfulResetResponse.status() === 200,
      `valid password reset returned ${successfulResetResponse.status()}`);
    await page.getByRole('heading', { name: 'Password reset' }).waitFor();
    await assertAccessiblePage(page, 'password-reset result page');
    const resetResultText = await page.locator('body').innerText();
    assert(
      !resetResultText.includes(passwordResetFixture.token)
        && !resetResultText.includes(passwordResetFixture.newPassword),
      'password-reset result echoed the token or new password'
    );
    await page.getByRole('link', { name: 'Sign in' }).click();

    await page.goto(resetCompletionUrl, { waitUntil: 'networkidle', timeout: 30000 });
    await page.locator('input[name="new_password"]').fill(passwordResetFixture.oldPassword);
    await page.locator('input[name="new_password_confirmation"]').fill(
      passwordResetFixture.oldPassword
    );
    expectedResetConsoleErrors += 1;
    expectedResetFailures += 1;
    const replayedResetResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname
        === portalPathname('/auth/password-reset/complete')
        && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: 'Update password' }).click();
    const replayedResetResponse = await replayedResetResponsePromise;
    assert(replayedResetResponse.status() === 400,
      `replayed password reset returned ${replayedResetResponse.status()}`);
    await page.locator('[role="alert"]').filter({
      hasText: 'The password reset link is invalid or has expired.',
    }).first().waitFor();
    await assertAccessiblePage(page, 'password-reset page with an invalid link');

    await page.getByRole('link', { name: 'Back to sign in' }).click();
    await page.locator('input[name="username"]').fill(passwordResetFixture.username);
    await page.locator('input[name="password"]').fill(passwordResetFixture.oldPassword);
    expectedAuthConsoleErrors += 1;
    expectedAuthFailures += 1;
    const oldResetPasswordResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname === portalPathname('/auth/login')
        && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: 'Sign in' }).click();
    const oldResetPasswordResponse = await oldResetPasswordResponsePromise;
    assert(oldResetPasswordResponse.status() === 401,
      `old reset-account password returned ${oldResetPasswordResponse.status()}`);
    await page.getByRole('alert').filter({ hasText: 'Incorrect Username or Password' }).waitFor();

    await page.locator('input[name="username"]').fill(passwordResetFixture.username);
    await page.locator('input[name="password"]').fill(passwordResetFixture.newPassword);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.getByRole('heading', { name: 'Sign-in code' }).waitFor();
    const resetAccountMfaCode = await readBrowserMfaCode(page, passwordResetFixture.email);
    await page.locator('input[name="code"]').fill(resetAccountMfaCode);
    await page.getByRole('button', { name: 'Verify' }).click();
    await page.getByRole('heading', { name: 'Patient portal' }).waitFor();
    await assertAccessiblePage(page, 'patient dashboard');
    assert(
      (await page.locator('.signed-in-user').textContent() || '').trim()
        === passwordResetFixture.username.toLowerCase(),
      'reset account did not sign in with its new password'
    );
    await page.getByRole('button', { name: 'Logout' }).click();
    await page.getByRole('heading', { name: 'Sign in' }).waitFor();
    await page.setViewportSize({ width: 1440, height: 1000 });

    await page.locator('input[name="username"]').fill('no-such-playwright-user');
    await page.locator('input[name="password"]').fill('incorrect-playwright-password');
    expectedAuthConsoleErrors += 1;
    expectedAuthFailures += 1;
    const invalidLoginResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname === portalPathname('/auth/login')
        && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: 'Sign in' }).click();
    const invalidLoginResponse = await invalidLoginResponsePromise;
    assert(
      invalidLoginResponse.status() === 401,
      `invalid sign-in returned ${invalidLoginResponse.status()}`
    );
    await page.getByRole('alert').filter({ hasText: 'Incorrect Username or Password' }).waitFor();
    await page.getByRole('heading', { name: 'Sign in' }).waitFor();
    await assertAccessiblePage(page, 'sign-in page after a failed sign-in');

    // The "request failed" notice a browser gets when a form arrives with a form token the portal
    // refuses (service_notice.jinja, a 403: an expired or tampered page). Opened in its own browser
    // context: the 403 and its console line stay out of this page's expected-error counters, and
    // the refused post cannot replace the form-token cookie this page's next sign-in relies on.
    const noticeContext = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
    const noticePage = await noticeContext.newPage();
    try {
      await noticePage.goto(portalUrl('/auth/password-reset'), {
        waitUntil: 'networkidle',
        timeout: 30000,
      });
      const noticeResponsePromise = noticePage.waitForResponse(
        (response) => new URL(response.url()).pathname
            === portalPathname('/auth/password-reset/request')
          && response.request().method() === 'POST'
      );
      await noticePage.evaluate(() => {
        const form = document.querySelector('form[action$="/auth/password-reset/request"]');
        form.querySelector('input[name="csrf_token"]').value = 'not-a-valid-token';
        form.submit();
      });
      const noticeResponse = await noticeResponsePromise;
      assert(noticeResponse.status() === 403,
        `a password-reset request with a bad form token returned ${noticeResponse.status()}`);
      await noticePage.getByRole('alert').first().waitFor();
      await assertAccessiblePage(noticePage, 'request-failed notice page');
    } finally {
      await noticeContext.close();
    }

    await page.locator('input[name="username"]').fill(testUser);
    await page.locator('input[name="password"]').fill(testPassword);
    await Promise.all([
      page.waitForURL((url) => url.pathname === portalPathname('/auth/login'), { timeout: 30000 }),
      page.getByRole('button', { name: 'Sign in' }).click(),
    ]);
    await page.getByRole('heading', { name: 'Sign-in code' }).waitFor();

    await page.setViewportSize({ width: 390, height: 844 });
    const mfaMobileLayout = await page.evaluate(() => ({
      viewportWidth: window.innerWidth,
      documentWidth: document.documentElement.scrollWidth,
    }));
    assert(
      mfaMobileLayout.documentWidth <= mfaMobileLayout.viewportWidth + 1,
      `mobile MFA page overflows horizontally: ${mfaMobileLayout.documentWidth}px > ${mfaMobileLayout.viewportWidth}px`
    );
    assert(
      await page.locator('.mfa-method-switch input[type="radio"]').count() === 2,
      'expected email and SMS MFA delivery options'
    );
    assert(
      await page.locator('.mfa-method-switch input[value="sms"]:disabled').count() === 1,
      'SMS MFA must stay disabled until a sender is configured'
    );
    await page.getByRole('button', { name: 'Help' }).click();
    await modal.waitFor({ state: 'visible' });
    await modal.getByRole('heading', { name: 'Clinic help' }).waitFor();
    await modal.locator('[data-modal-close]').click();
    await modal.waitFor({ state: 'hidden' });
    await page.screenshot({
      path: screenshotPath('patient-portal-mfa-mobile'),
      fullPage: true,
    });

    const mfaCode = await readBrowserMfaCode(page, expectedEmail);

    // The MFA page has no GET route, so its language buttons post the challenge back: the same
    // sign-in continues in the new language and no new code is sent (the resend below still hits
    // the cooldown from the first code).
    const challengeTokenField = page.locator('form.form-stack input[name="mfa_challenge_token"]');
    const challengeTokenBeforeSwitch = await challengeTokenField.inputValue();
    const mfaLanguageResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname === portalPathname('/auth/mfa/language')
    );
    await page.locator('.language-switch button[value="fr"]').click();
    const mfaLanguageResponse = await mfaLanguageResponsePromise;
    assert(
      mfaLanguageResponse.status() === 200,
      `MFA language switch returned ${mfaLanguageResponse.status()}`
    );
    await page.locator('.language-switch .text-tab.selected[lang="fr"]').waitFor();
    assert(
      await challengeTokenField.inputValue() === challengeTokenBeforeSwitch,
      'the MFA language switch lost the sign-in'
    );
    await page.locator('.language-switch button[value="en"]').click();
    await page.locator('.language-switch .text-tab.selected[lang="en"]').waitFor();
    await page.getByRole('heading', { name: 'Sign-in code' }).waitFor();
    const resendResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname === portalPathname('/auth/mfa/resend')
    );
    await page.getByRole('button', { name: 'Resend code' }).click();
    const resendResponse = await resendResponsePromise;
    assert(resendResponse.status() === 429, `expected resend cooldown, got ${resendResponse.status()}`);
    await page.getByRole('alert').filter({ hasText: 'A code was sent recently.' }).waitFor();
    await page.getByRole('heading', { name: 'Sign-in code' }).waitFor();

    const incorrectMfaCode = mfaCode === '000000' ? '111111' : '000000';
    await page.locator('input[name="code"]').fill(incorrectMfaCode);
    expectedAuthConsoleErrors += 1;
    expectedAuthFailures += 1;
    const invalidMfaResponsePromise = page.waitForResponse(
      (response) => new URL(response.url()).pathname === portalPathname('/auth/mfa/verify')
        && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: 'Verify' }).click();
    const invalidMfaResponse = await invalidMfaResponsePromise;
    assert(
      invalidMfaResponse.status() === 401,
      `invalid MFA verification returned ${invalidMfaResponse.status()}`
    );
    await page.getByRole('alert').filter({
      hasText: 'The code was not accepted. Try again or request a new code.',
    }).waitFor();
    await page.getByRole('heading', { name: 'Sign-in code' }).waitFor();
    await assertAccessiblePage(page, 'MFA page after a wrong code');

    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.locator('input[name="code"]').fill(mfaCode);
    await Promise.all([
      page.waitForURL((url) => url.pathname === portalPathname('/portal'), { timeout: 30000 }),
      page.getByRole('button', { name: 'Verify' }).click(),
    ]);

    await page.getByRole('heading', { name: 'Patient portal' }).waitFor();
    await page.locator('.signed-in-user').filter({ hasText: expectedUser }).waitFor();
    const sessionCookie = (await context.cookies()).find(
      (cookie) => cookie.name === 'carlos_portal_session'
    );
    assert(sessionCookie, 'authenticated browser has no portal session cookie');
    assert(sessionCookie.httpOnly, 'portal session cookie must be HttpOnly');
    assert(sessionCookie.sameSite === 'Strict', 'portal session cookie must use SameSite=Strict');
    assert(sessionCookie.path === portalPathname('/portal'), 'portal session cookie path is too broad');
    const authenticatedResponse = await page.reload({ waitUntil: 'networkidle' });
    assert(authenticatedResponse, 'authenticated page reload returned no response');
    assert(
      authenticatedResponse.headers()['cache-control'] === 'no-store',
      'authenticated portal response must disable browser caching'
    );
    await page.screenshot({
      path: screenshotPath('patient-portal-live-desktop'),
      fullPage: true,
    });

    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({
      path: screenshotPath('patient-portal-dashboard-mobile'),
      fullPage: true,
    });

    // The sidebar remains visible at tablet widths. Three minimum-width cards previously made the
    // dashboard 813px wide in a 768px viewport, clipping the final card off-screen.
    await page.setViewportSize({ width: 768, height: 1024 });
    const dashboardTabletLayout = await page.evaluate(() => ({
      viewportWidth: window.innerWidth,
      documentWidth: document.documentElement.scrollWidth,
    }));
    assert(
      dashboardTabletLayout.documentWidth <= dashboardTabletLayout.viewportWidth + 1,
      `tablet dashboard overflows horizontally: ${dashboardTabletLayout.documentWidth}px > ${dashboardTabletLayout.viewportWidth}px`
    );

    await page.setViewportSize({ width: 390, height: 844 });
    await assertLargeWorkspaceFits(page, 'Dashboard');
    await checkAccessiblePreferences(page);
    await checkAppearanceModes(page);
    await openSection(page, '/portal/account');
    await page.getByRole('heading', { name: 'Account' }).waitFor();
    await assertAccessiblePage(page, 'account page');
    await assertLargeWorkspaceFits(page, 'Account');
    assert(
      await page.locator('input[name="new_password_confirmation"][required]').count() === 1,
      'account password confirmation is missing'
    );
    // The method is a pair of radio cards (#252): text message stays visible but disabled, with
    // its reason named as the radio's description.
    const smsMethod = page.locator('input[type="radio"][name="preferred_mfa_method"][value="sms"]');
    assert(
      await smsMethod.count() === 1
        && await smsMethod.isDisabled()
        && await smsMethod.getAttribute('aria-describedby') === 'mfa-sms-unavailable'
        && await page.locator('#mfa-sms-unavailable').isVisible(),
      'account SMS option must reflect the unavailable test sender'
    );
    const mfaSettingsForm = page.locator('form', {
      has: page.locator('input[name="preferred_mfa_method"]'),
    });
    await chooseMfaMethod(mfaSettingsForm, 'email');
    await mfaSettingsForm.locator('input[name="current_password"]').fill(testPassword);
    await Promise.all([
      page.waitForURL((url) => (
        url.pathname === portalPathname('/portal/account')
        && url.searchParams.get('status') === 'mfa-updated'
      )),
      mfaSettingsForm.getByRole('button', { name: 'Update two-step verification' }).click(),
    ]);
    await page.getByRole('status').filter({ hasText: 'Two-step verification settings updated.' }).waitFor();

    // With a working footer, the account keeps its current address until the new mailbox
    // confirms. With no footer provider, it must report that delivery failed and keep the current
    // address. test_portal_pages.py covers link redemption.
    const contactForm = page.locator('form', {
      has: page.locator('input[name="email"]'),
    });
    const originalEmail = await contactForm.locator('input[name="email"]').inputValue();
    const newEmail = 'playwright.patient@example.com';
    await contactForm.locator('input[name="email"]').fill(newEmail);
    await contactForm.locator('input[name="current_password"]').fill(testPassword);
    const emailChangeStatus = expectEmailFooter
      ? 'email-confirmation-required'
      : 'email-confirmation-notice-failed';
    const emailChangeNotice = expectEmailFooter
      ? 'Check the new email address for a confirmation link.'
      : 'Confirmation could not be emailed to the new address.';
    await Promise.all([
      page.waitForURL((url) => (
        url.pathname === portalPathname('/portal/account')
        && url.searchParams.get('status') === emailChangeStatus
      )),
      contactForm.getByRole('button', { name: 'Update contact' }).click(),
    ]);
    await page.getByRole('status').filter({
      hasText: emailChangeNotice,
    }).waitFor();
    assert(
      await contactForm.locator('input[name="email"]').inputValue() === originalEmail,
      'an unconfirmed email change must not move the account address'
    );
    const outboxFile = process.env.PORTAL_DEVELOPMENT_MAIL_OUTBOX;
    if (outboxFile) {
      const confirmation = readFileSync(outboxFile, 'utf8').trim().split('\n')
        .map((line) => JSON.parse(line))
        .find((record) => record.kind === 'email_change_confirmation' && record.recipient === newEmail);
      if (expectEmailFooter) {
        assert(confirmation?.footer?.trim(), 'the captured confirmation must include the clinic footer');
        const link = new URL(confirmation.confirmation_url);
        assert(link.pathname === portalPathname('/auth/email-change/confirm') && link.hash.startsWith('#token='),
          'the captured confirmation must link to email-change confirmation');
      } else {
        assert(!confirmation, 'the outbox must not record a confirmation when the footer is unavailable');
      }
    }

    // A phone-only change also waits for ownership proof. This smoke environment deliberately has
    // no SMS sender, so delivery fails closed and the account keeps the original phone number.
    const originalPhone = await contactForm.locator('input[name="phone_number"]').inputValue();
    await contactForm.locator('input[name="phone_number"]').fill('+1 555 010 9090');
    await contactForm.locator('input[name="current_password"]').fill(testPassword);
    await Promise.all([
      page.waitForURL((url) => (
        url.pathname === portalPathname('/portal/account')
        && url.searchParams.get('status') === 'phone-confirmation-notice-failed'
      )),
      contactForm.getByRole('button', { name: 'Update contact' }).click(),
    ]);
    // A result that says something did not happen is an alert, not a status (#251).
    await page.getByRole('alert').filter({
      hasText: 'A confirmation code could not be sent to the new phone number.',
    }).waitFor();
    assert(
      await contactForm.locator('input[name="phone_number"]').inputValue() === originalPhone,
      'an unconfirmed phone change must not move the account phone number'
    );

    const passwordForm = page.locator('form', {
      has: page.locator('input[name="new_password"]'),
    });
    await passwordForm.locator('input[name="current_password"]').fill(testPassword);
    await passwordForm.locator('input[name="new_password"]').fill(changedPassword);
    await passwordForm.locator('input[name="new_password_confirmation"]').fill(changedPassword);
    passwordChanged = true;
    await Promise.all([
      page.waitForURL((url) => (
        url.pathname === portalPathname('/portal/account')
        && url.searchParams.get('status') === 'password-updated'
      )),
      passwordForm.getByRole('button', { name: 'Update password' }).click(),
    ]);
    await page.getByRole('status').filter({ hasText: 'Password updated.' }).waitFor();
    await page.screenshot({
      path: screenshotPath('patient-portal-account-mobile'),
      fullPage: true,
    });
    await openSection(page, '/portal/messages');
    await page.getByRole('heading', { name: 'Messages' }).waitFor();
    await assertAccessiblePage(page, 'messages page');
    const seededPrompt = page.locator('.message-row').filter({
      hasText: 'Book a follow-up appointment',
    });
    assert(
      await seededPrompt.locator('.message-badge').count() === 1,
      'the seeded booking prompt should be marked new before it is opened'
    );
    await page.screenshot({
      path: screenshotPath('patient-portal-messages-mobile'),
      fullPage: true,
    });
    await seededPrompt.click();
    await page.waitForURL((url) => url.pathname.startsWith(portalPathname('/portal/messages/')));
    await page.getByRole('heading', { name: 'Book a follow-up appointment' }).waitFor();
    await assertAccessiblePage(page, 'booking prompt');
    for (const expectedText of [
      'Dr. Singh suggested this appointment.',
      'Please book within the next few weeks.',
      'Appointments cannot be booked in this portal.',
    ]) {
      assert(
        await page.getByText(expectedText, { exact: true }).count() === 1,
        `booking prompt should say: ${expectedText}`
      );
    }
    assert(
      await page.locator('.message-detail form, .message-detail button').count() === 0
        && await page.locator('.message-detail a').count() === 1
        && await page.locator('.message-detail a').innerText() === 'Back to messages',
      'a booking prompt must offer no way to book: its only link goes back to the list'
    );
    await page.screenshot({
      path: screenshotPath('patient-portal-message-mobile'),
      fullPage: true,
    });
    await page.getByRole('link', { name: 'Back to messages', exact: true }).click();
    await page.waitForURL((url) => url.pathname === portalPathname('/portal/messages'));
    assert(
      await seededPrompt.locator('.message-badge').count() === 0,
      'an opened booking prompt should no longer be marked new'
    );

    // Offered times: pick one, the clinic reports it taken, pick another, the clinic books it.
    const offerPrompt = page.locator('.message-row').filter({ hasText: 'Book your annual exam' });
    await offerPrompt.click();
    await page.waitForURL((url) => url.pathname.startsWith(portalPathname('/portal/messages/')));
    const offerPath = new URL(page.url()).pathname;
    await page.getByRole('heading', { name: 'Book your annual exam' }).waitFor();
    await assertAccessiblePage(page, 'booking prompt with offered times');
    const offeredTimes = page.getByRole('group', { name: 'Available times' }).getByRole('radio');
    assert(await offeredTimes.count() === 3, 'the seeded offer should list three times');
    assert(
      await page.getByRole('button', { name: 'None of these work', exact: true }).count() === 1,
      'an offer must let the patient say none of the times work'
    );
    const takenTime = (await page.locator('.booking-slot-when').first().innerText()).trim();
    await page.clock.install();
    await offeredTimes.first().check();
    await page.screenshot({
      path: screenshotPath('patient-portal-offered-times-mobile'),
      fullPage: true,
    });
    await Promise.all([
      page.waitForURL((url) => url.pathname === offerPath),
      page.getByRole('button', { name: 'Choose this time', exact: true }).click(),
    ]);
    await page.getByText('We are confirming your time with the clinic.', { exact: true }).waitFor();
    assert(
      await page.locator('input[name="slot"]').count() === 0,
      'a patient waiting on the clinic must not be offered another pick'
    );

    // The page must change its advice without a navigation or manual refresh.
    // The page's own idle sign-out (#149) counts these minutes too: a patient who is reading the
    // page keeps it alive, so the jump is made in steps with some use of the page between them
    // (each use sends a keep-alive, and the server's answer restarts the countdown).
    for (let step = 0; step < 4; step += 1) {
      await page.clock.fastForward(4 * 60 * 1000);
      const kept = page.waitForResponse(
        (response) => response.url().includes('/portal/session/keepalive'),
      );
      await page.mouse.move(20 + step, 20 + step);
      await kept;
    }
    await page.getByText(
      'The clinic will confirm your time. If it is urgent, call the clinic.',
      { exact: true },
    ).waitFor();
    reportBookingResult('slot_unavailable');
    await page.reload();
    await page.getByText('That time was just taken. Please pick another.', { exact: true })
      .waitFor();
    await assertAccessiblePage(page, 'booking prompt after a taken time');
    const remainingTimes = page.getByRole('group', { name: 'Available times' }).getByRole('radio');
    assert(
      await remainingTimes.count() === 3,
      'the two remaining times and one replacement should be offered'
    );
    assert(
      !(await page.locator('.booking-slot-when').allInnerTexts())
        .map((text) => text.trim())
        .includes(takenTime),
      'the taken time must no longer be offered'
    );
    await remainingTimes.last().check();
    await Promise.all([
      page.waitForURL((url) => url.pathname === offerPath),
      page.getByRole('button', { name: 'Choose this time', exact: true }).click(),
    ]);
    await page.getByText('We are confirming your time with the clinic.', { exact: true }).waitFor();

    reportBookingResult('booked');
    await page.reload();
    await page.getByText(/^Booked for .+ at \d{2}:\d{2}\.$/).waitFor();
    assert(
      await page.locator('.message-detail form, input[name="slot"]').count() === 0,
      'a booked prompt must offer nothing more to pick'
    );
    await page.screenshot({
      path: screenshotPath('patient-portal-booked-mobile'),
      fullPage: true,
    });
    await page.getByRole('link', { name: 'Back to messages', exact: true }).click();
    await page.waitForURL((url) => url.pathname === portalPathname('/portal/messages'));
    assert(
      await page.locator('.message-badge').count() === 0,
      'opened booking prompts should no longer be marked new'
    );
    await openSection(page, '/portal/help');
    await page.getByRole('heading', { name: 'Help' }).waitFor();
    await assertAccessiblePage(page, 'help page');
    await page.screenshot({
      path: screenshotPath('patient-portal-help-mobile'),
      fullPage: true,
    });
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.getByRole('link', { name: 'Document passwords', exact: true }).click();
    await page.waitForURL(
      (url) => url.pathname === portalPathname('/portal/email-passwords')
    );
    await page.getByRole('heading', { name: 'Document passwords' }).waitFor();
    await assertAccessiblePage(page, 'email-password page');
    assert(
      await page.locator('select[name="provider"]').count() === 1
        && await page.locator('input[name="date_from"][type="date"]').count() === 1
        && await page.locator('input[name="date_to"][type="date"]').count() === 1,
      'email-password filters are incomplete'
    );
    assert(
      await page.locator('.email-password-table tbody tr').count() >= 3,
      'expected seeded email-password records'
    );
    assert(
      await page.getByRole('button', { name: 'Reveal' }).count() >= 3,
      'expected Reveal controls for seeded email-password records'
    );
    assert(
      await page.locator('.copy-action:visible').count() === 0,
      'Copy controls must stay hidden before an explicit reveal'
    );
    const revealPasswordInput = page.locator('[data-reveal-password]');
    assert(
      await revealPasswordInput.count() === 1
        && await revealPasswordInput.getAttribute('type') === 'password'
        && await revealPasswordInput.getAttribute('autocomplete') === 'current-password',
      'email-password reveal step-up control is incomplete'
    );
    await page.setViewportSize({ width: 390, height: 844 });
    expectedRevealFailures = 1;
    await page.route('**/portal/email-passwords/*/reveal', (route) => {
      void route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ detail: 'email password unavailable' }),
      });
    }, { times: 1 });
    await revealPasswordInput.fill(changedPassword);
    await page.getByRole('button', { name: 'Reveal' }).first().click();
    await page.getByRole('button', { name: 'Password could not be revealed.' }).waitFor();
    assert(expectedRevealFailures === 0, 'expected reveal failure response was not observed');
    await page.waitForTimeout(2600);
    await page.getByRole('button', { name: 'Reveal' }).first().waitFor();
    await page.setViewportSize({ width: 1440, height: 1000 });

    await revealPasswordInput.fill(changedPassword);
    await page.getByRole('button', { name: 'Reveal' }).first().click();
    await page.getByRole('button', { name: 'Copy' }).first().waitFor();
    const firstPassphrase = (await page.locator('.copyable-password').first().textContent() || '').trim();
    await page.getByRole('button', { name: 'Copy' }).first().click();
    await page.getByRole('button', { name: 'Copied' }).waitFor();
    const clipboardPassphrase = await page.evaluate(() => navigator.clipboard.readText());
    assert(
      clipboardPassphrase === firstPassphrase,
      'Copy control did not write the displayed passphrase'
    );
    await page.evaluate(() => {
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: {
          writeText: () => Promise.reject(new Error('clipboard denied by test')),
        },
      });
    });
    const secondPasswordRow = page.locator('.email-password-table tbody tr').nth(1);
    await revealPasswordInput.fill(changedPassword);
    await secondPasswordRow.getByRole('button', { name: 'Reveal' }).click();
    await secondPasswordRow.getByRole('button', { name: 'Copy' }).click();
    await secondPasswordRow.getByRole('button', { name: 'Select and copy manually' }).waitFor();
    assert(
      await secondPasswordRow.locator('.copyable-password').evaluate(
        (element) => window.getSelection().toString() === element.textContent.trim()
      ),
      'clipboard denial fallback did not select the displayed passphrase'
    );

    await page.locator('input[name="q"]').fill('Care');
    await Promise.all([
      page.waitForURL((url) => (
        url.pathname === portalPathname('/portal/email-passwords')
        && url.searchParams.get('q') === 'Care'
      )),
      page.getByRole('button', { name: 'Search' }).click(),
    ]);
    assert(
      await page.locator('.email-password-table tbody tr').count() === 1,
      'Care search should return exactly one seeded email-password record'
    );
    await page.getByText('Care plan password', { exact: true }).waitFor();
    assert(
      await page.getByText('Referral package password', { exact: true }).count() === 0,
      'Care search returned a non-matching email-password record'
    );
    await Promise.all([
      page.waitForURL((url) => url.pathname === portalPathname('/portal/email-passwords')),
      page.getByRole('link', { name: 'Clear filters' }).click(),
    ]);
    await Promise.all([
      page.waitForURL((url) => url.searchParams.get('page') === '2'),
      page.getByRole('link', { name: 'Next' }).click(),
    ]);
    await page.getByText('Page 2 of 2', { exact: true }).waitFor();
    assert(
      await page.locator('.email-password-table tbody tr').count() === 2,
      'second page should contain the final two seeded records'
    );
    await Promise.all([
      page.waitForURL((url) => url.pathname === portalPathname('/portal/email-passwords')),
      page.getByRole('link', { name: 'Previous' }).click(),
    ]);
    await page.locator('input[name="q"]').fill('No such message');
    await Promise.all([
      page.waitForURL((url) => url.searchParams.get('q') === 'No such message'),
      page.getByRole('button', { name: 'Search' }).click(),
    ]);
    await page.getByText('No matching document passwords', { exact: true }).waitFor();
    await Promise.all([
      page.waitForURL((url) => url.pathname === portalPathname('/portal/email-passwords')),
      page.getByRole('link', { name: 'Clear filters' }).click(),
    ]);

    await page.setViewportSize({ width: 390, height: 844 });
    await page.reload({ waitUntil: 'networkidle' });
    const layout = await page.evaluate(() => ({
      viewportWidth: window.innerWidth,
      documentWidth: document.documentElement.scrollWidth,
    }));
    assert(
      layout.documentWidth <= layout.viewportWidth + 1,
      `mobile page overflows horizontally: ${layout.documentWidth}px > ${layout.viewportWidth}px`
    );
    const logoutBox = await page.getByRole('button', { name: 'Logout' }).boundingBox();
    assert(logoutBox !== null, 'mobile logout button is not visible');
    assert(
      logoutBox.x + logoutBox.width <= 390,
      'mobile logout button extends beyond the viewport'
    );
    await page.screenshot({
      path: screenshotPath('patient-portal-live-mobile'),
      fullPage: true,
    });
    await assertPhoneWayAroundEverySection(page);

    // Leave the documented seeded account reusable for the next smoke-test run.
    await restoreSeededPassword();

    await Promise.all([
      page.waitForURL((url) => url.pathname === portalPathname('/'), { timeout: 30000 }),
      page.getByRole('button', { name: 'Logout' }).click(),
    ]);
    await page.getByRole('heading', { name: 'Sign in' }).waitFor();
    assert(
      !(await context.cookies()).some((cookie) => cookie.name === 'carlos_portal_session'),
      'logout did not clear the portal session cookie'
    );

    // Reinsert the exact old browser credential to prove logout revoked it server-side as well as
    // deleting it from this browser. A copied or restored cookie must not reopen the portal.
    await context.addCookies([sessionCookie]);
    await page.goto(portalUrl('/portal/email-passwords'), {
      waitUntil: 'networkidle',
      timeout: 30000,
    });
    await page.waitForURL((url) => url.pathname === portalPathname('/'));
    await page.getByRole('heading', { name: 'Sign in' }).waitFor();
    assert(
      !(await context.cookies()).some((cookie) => cookie.name === 'carlos_portal_session'),
      'rejected replay cookie was not cleared'
    );

    assert(expectedAuthFailures === 0, 'expected browser authentication failures were not observed');
    assert(expectedAuthConsoleErrors === 0, 'expected authentication console errors were not observed');
    assert(expectedResetFailures === 0, 'expected password-reset failures were not observed');
    assert(expectedResetConsoleErrors === 0,
      'expected password-reset console errors were not observed');
    assert(expectedActivationFailures === 0, 'the expected refused activation was not observed');
    assert(expectedActivationConsoleErrors === 0,
      'the expected refused-activation console error was not observed');
    assert(badResponses.length === 0, `unexpected HTTP errors: ${JSON.stringify(badResponses)}`);
    assert(browserIssues.length === 0, `browser errors: ${JSON.stringify(browserIssues)}`);
    console.log('Patient portal Playwright checks passed');
    console.log(`Sign-in mobile screenshot: ${screenshotPath('patient-portal-sign-in-mobile')}`);
    console.log(`Activation mobile screenshot: ${screenshotPath('patient-portal-activation-mobile')}`);
    if (expectSelfSignup) {
      console.log(`Self sign-up mobile screenshot: ${screenshotPath('patient-portal-sign-up-mobile')}`);
    }
    console.log(`Password-reset mobile screenshot: ${screenshotPath('patient-portal-password-reset-mobile')}`);
    console.log(`MFA mobile screenshot: ${screenshotPath('patient-portal-mfa-mobile')}`);
    console.log(`Desktop screenshot: ${screenshotPath('patient-portal-live-desktop')}`);
    console.log(`Dashboard mobile screenshot: ${screenshotPath('patient-portal-dashboard-mobile')}`);
    console.log(`Account mobile screenshot: ${screenshotPath('patient-portal-account-mobile')}`);
    console.log(`Help mobile screenshot: ${screenshotPath('patient-portal-help-mobile')}`);
    console.log(`Mobile screenshot: ${screenshotPath('patient-portal-live-mobile')}`);
  } finally {
    await restoreSeededPassword();
    await context.close().catch(() => {});
    await browser.close().catch(() => {});
  }
})().catch((error) => {
  console.error(error && error.stack ? error.stack : error);
  process.exit(1);
});
