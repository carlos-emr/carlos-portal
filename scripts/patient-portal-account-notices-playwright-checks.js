#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * Browser check for the Account page: each form's result in its own section (#251) and the
 * two-step verification method as two choice buttons (#252).
 *
 * Starts its own throwaway portal twice (tests/serve_account_notices_browser.py: an in-memory
 * database, the seeded FAKE patient already signed in), once with a phone number on the account
 * and once without, so it needs no running server and touches no real data:
 *
 *   node scripts/patient-portal-account-notices-playwright-checks.js
 *
 * Optional environment:
 *   PORTAL_PYTHON=python        the interpreter with the portal's dependencies
 *   PORTAL_ACCOUNT_NOTICES_PORT=8441   (the second portal uses the next port)
 *   PORTAL_SCREENSHOT_DIR=/tmp
 *   PORTAL_CHROME_PATH=/path/to/chrome-or-chromium
 *
 * At 1280 px and at 390 px it checks:
 *   - every Account status shows once, inside its own section, as role="alert" (a failure) or
 *     role="status" (a confirmation), on screen and holding the keyboard focus;
 *   - "No account changes" follows the section named in the address;
 *   - a real submission of the two-step verification form lands on its own section's message;
 *   - a refused password change says what to fix (#262): the confirmation does not match, the
 *     new password is too short, too common or holds the username, or the current password is
 *     wrong, each in the password section and not the general text;
 *   - the method is a radio group of two cards and no dropdown: side by side at 1280 px, one
 *     above the other at 390 px, each at least 44 px tall, chosen with the arrow keys;
 *   - without a phone number the text message card is disabled and names its reason;
 *   - no sideways scroll, and axe finds no serious accessibility issue.
 */

const { spawn } = require('node:child_process');
const { mkdirSync, readFileSync, existsSync, rmSync } = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright');
const { assertNoSeriousAxeIssues } = require('./patient-portal-axe');

const pythonCommand = process.env.PORTAL_PYTHON || 'python';
const firstPort = Number(process.env.PORTAL_ACCOUNT_NOTICES_PORT || 8441);
const screenshotDir = path.resolve(process.env.PORTAL_SCREENSHOT_DIR || os.tmpdir());
const chromePath = process.env.PORTAL_CHROME_PATH || process.env.CHROME_PATH || '';
const root = path.join(__dirname, '..');
const VIEWPORTS = [[1280, 900], [390, 844]];
const catalogueScript = `
import json, sys
sys.path.insert(0, ${JSON.stringify(root)})
from carlos_patient_portal.i18n import portal_text
from carlos_patient_portal.routes.portal import PASSWORD_RULE_MESSAGE_VALUES
text = dict(portal_text("en"))
# The password-length texts as the page shows them, with the rule's own lengths filled in.
for key in ("account_password_too_short", "account_password_too_long"):
    text[key] = text[key].format(**PASSWORD_RULE_MESSAGE_VALUES)
print(json.dumps(text))
`;

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function flat(value) {
  return value.replace(/\s+/g, ' ').trim();
}

async function waitForServer(url, server) {
  const deadline = Date.now() + 60000;
  for (;;) {
    if (server.exitCode !== null) throw new Error('the throwaway portal exited before it was ready');
    try {
      const response = await fetch(url);
      if (response.ok) return;
    } catch {
      // not up yet
    }
    if (Date.now() > deadline) throw new Error('the throwaway portal did not start in 60 s');
    await new Promise((resolve) => setTimeout(resolve, 300));
  }
}

async function startPortal(mode, port) {
  const fixturePath = path.join(os.tmpdir(), `patient-portal-account-notices-${process.pid}-${mode}.json`);
  const server = spawn(
    pythonCommand,
    [path.join(root, 'tests', 'serve_account_notices_browser.py'), fixturePath, String(port), mode],
    { stdio: ['ignore', 'inherit', 'inherit'], cwd: root },
  );
  const origin = `http://127.0.0.1:${port}`;
  try {
    await waitForServer(`${origin}/`, server);
    assert(existsSync(fixturePath), 'the throwaway portal wrote no session fixture');
    const fixture = JSON.parse(readFileSync(fixturePath, 'utf8'));
    return { server, origin, fixture, fixturePath };
  } catch (error) {
    server.kill('SIGTERM');
    throw error;
  }
}

async function signedInPage(browser, portal, width, height) {
  const context = await browser.newContext({ viewport: { width, height }, locale: 'en' });
  await context.addCookies([
    {
      name: portal.fixture.cookie_name, value: portal.fixture.cookie_value, domain: '127.0.0.1',
      path: '/portal', httpOnly: true, sameSite: 'Strict',
    },
    { name: 'portal_locale', value: 'en', domain: '127.0.0.1', path: '/' },
  ]);
  const page = await context.newPage();
  page.setDefaultTimeout(20000);
  // A script error or a blocked script is why a message would not take the focus; keep them so
  // that a failure says so.
  page.problems = [];
  page.on('pageerror', (error) => page.problems.push(`error: ${error.message}`));
  page.on('console', (message) => {
    if (message.type() === 'error') page.problems.push(`console: ${message.text()}`);
  });
  page.on('requestfailed', (request) => page.problems.push(`failed: ${new URL(request.url()).pathname}`));
  return { context, page };
}

// Where the one notice on the page is, and what holds the focus.
function noticeState() {
  const notices = [...document.querySelectorAll('#account-section-notice')];
  const notice = notices[0] || null;
  const sectionOf = (element) => {
    for (const id of ['phone-confirmation', 'password', 'contact', 'mfa']) {
      const section = document.getElementById(id);
      if (section && section.contains(element)) return id;
    }
    return null;
  };
  const box = notice ? notice.getBoundingClientRect() : null;
  const first = document.getElementById('password');
  return {
    count: notices.length,
    section: notice ? sectionOf(notice) : null,
    role: notice ? notice.getAttribute('role') : null,
    classes: notice ? notice.className : '',
    text: notice ? notice.textContent : '',
    focused: notice !== null && document.activeElement === notice,
    focusHolder: document.activeElement
      ? `${document.activeElement.tagName.toLowerCase()}#${document.activeElement.id}` : 'nothing',
    top: box ? box.top : null,
    bottom: box ? box.bottom : null,
    viewportHeight: window.innerHeight,
    documentWidth: document.documentElement.scrollWidth,
    viewportWidth: window.innerWidth,
    // Anything that announces itself above the first section would be the old page-level line.
    announcedAbove: [...document.querySelectorAll('[role="status"], [role="alert"]')]
      .filter((element) => first && (element.compareDocumentPosition(first) & Node.DOCUMENT_POSITION_FOLLOWING)
        && element.textContent.trim() !== '').length,
  };
}

// The page moves the focus to the message one turn after it has loaded, because the browser's
// own move to the fragment takes the focus first. Wait for it, then read the state a moment
// later, so that a focus the browser takes back afterwards is a failure.
async function settledNoticeState(page) {
  await page.locator('#account-section-notice').waitFor();
  await page.waitForFunction(
    () => document.activeElement === document.getElementById('account-section-notice'),
    null, { timeout: 3000 },
  ).catch(() => {});
  await page.waitForTimeout(250);
  return page.evaluate(noticeState);
}

async function checkNotice(page, portal, text, surface, address, status, section) {
  await page.goto(`${portal.origin}${address}`, { waitUntil: 'load' });
  const state = await settledNoticeState(page);
  const isError = portal.fixture.errors.includes(status);
  const message = flat(text[portal.fixture.messages[status]]);
  assert(state.count === 1, `${surface}: ${state.count} notices on the page`);
  assert(state.section === section, `${surface}: the message is in "${state.section}", not "${section}"`);
  assert(flat(state.text) === message, `${surface}: the message reads ${JSON.stringify(flat(state.text))}`);
  assert(state.role === (isError ? 'alert' : 'status'), `${surface}: role is "${state.role}"`);
  assert(state.classes.includes(isError ? 'form-error' : 'form-notice'), `${surface}: styled as "${state.classes}"`);
  assert(state.focused, `${surface}: the message does not hold the focus (${state.focusHolder} does; `
    + `page problems: ${JSON.stringify(page.problems)})`);
  assert(state.top >= 0 && state.bottom <= state.viewportHeight + 1,
    `${surface}: the message is off screen (${state.top} to ${state.bottom} of ${state.viewportHeight})`);
  assert(state.announcedAbove === 0, `${surface}: a message is also announced above the sections`);
  assert(state.documentWidth <= state.viewportWidth + 1,
    `${surface}: sideways scroll (${state.documentWidth}px > ${state.viewportWidth}px)`);
}

function cardState() {
  const form = document.querySelector('#mfa form');
  const radios = [...form.querySelectorAll('input[type="radio"][name="preferred_mfa_method"]')];
  const reason = document.getElementById('mfa-sms-unavailable');
  return {
    selects: form.querySelectorAll('select').length,
    legend: form.querySelector('fieldset legend') ? form.querySelector('fieldset legend').textContent.trim() : null,
    cards: radios.map((radio) => {
      const box = radio.closest('label').getBoundingClientRect();
      return {
        value: radio.value, checked: radio.checked, disabled: radio.disabled,
        describedBy: radio.getAttribute('aria-describedby'),
        name: radio.closest('label').querySelector('.choice-card-name').textContent.trim(),
        display: getComputedStyle(radio.closest('label')).display,
        lines: radio.closest('label').querySelectorAll('span').length,
        nameBox: (() => {
          const name = radio.closest('label').querySelector('.choice-card-name').getBoundingClientRect();
          return { centreX: (name.left + name.right) / 2, centreY: (name.top + name.bottom) / 2 };
        })(),
        left: box.left, right: box.right, top: box.top, bottom: box.bottom,
        width: box.width, height: box.height,
      };
    }),
    reason: reason ? { text: reason.textContent.trim(), visible: reason.getBoundingClientRect().height > 0 } : null,
    documentWidth: document.documentElement.scrollWidth,
    viewportWidth: window.innerWidth,
  };
}

async function checkCards(page, portal, text, surface, width, withPhone) {
  await page.goto(`${portal.origin}/portal/account#mfa`, { waitUntil: 'load' });
  const state = await page.evaluate(cardState);
  assert(state.selects === 0, `${surface}: the form still has a dropdown`);
  assert(state.legend === text.mfa_method, `${surface}: the group is named ${JSON.stringify(state.legend)}`);
  assert(state.cards.length === 2, `${surface}: ${state.cards.length} method cards`);
  const [email, sms] = state.cards;
  assert(email.value === 'email' && sms.value === 'sms', `${surface}: the cards are ${email.value}, ${sms.value}`);
  assert(email.name === text.mfa_email && sms.name === text.mfa_sms, `${surface}: the cards are named ${email.name}, ${sms.name}`);
  assert(email.checked && !sms.checked, `${surface}: the saved method (email) is not the one shown as chosen`);
  for (const card of state.cards) {
    assert(card.height >= 44, `${surface}: the ${card.value} card is ${card.height}px tall`);
    assert(card.left >= -1 && card.right <= state.viewportWidth + 1, `${surface}: the ${card.value} card is outside the screen`);
    // The form's own label rule (a small grid) must not win over the card: the name sits in the
    // middle of the card, across and, when it is the only line, down.
    assert(card.display === 'flex', `${surface}: the ${card.value} card is laid out as "${card.display}"`);
    assert(Math.abs(card.nameBox.centreX - (card.left + card.right) / 2) <= 2,
      `${surface}: the ${card.value} card's name is not centred across the card`);
    if (card.lines === 1) {
      assert(Math.abs(card.nameBox.centreY - (card.top + card.bottom) / 2) <= 2,
        `${surface}: the ${card.value} card's name is not centred down the card`);
    }
  }
  if (width > 390) {
    assert(Math.abs(email.top - sms.top) <= 1 && sms.left >= email.right,
      `${surface}: the cards are not side by side (${JSON.stringify([email.top, sms.top, email.right, sms.left])})`);
  } else {
    assert(sms.top >= email.bottom && Math.abs(email.left - sms.left) <= 1,
      `${surface}: the cards are not one above the other (${JSON.stringify([email.bottom, sms.top])})`);
  }
  assert(state.documentWidth <= state.viewportWidth + 1, `${surface}: sideways scroll`);
  if (withPhone) {
    assert(!sms.disabled && state.reason === null, `${surface}: the text message card is disabled with a phone number`);
    // Keyboard only: Tab to the group lands on the chosen radio; an arrow key chooses the other.
    await page.locator('#mfa input[type="radio"][value="email"]').focus();
    await page.keyboard.press('ArrowRight');
    assert(await page.locator('#mfa input[type="radio"][value="sms"]').isChecked(),
      `${surface}: the right arrow did not choose the text message card`);
    await page.keyboard.press('ArrowLeft');
    assert(await page.locator('#mfa input[type="radio"][value="email"]').isChecked(),
      `${surface}: the left arrow did not choose the email card again`);
  } else {
    assert(sms.disabled, `${surface}: the text message card can be chosen without a phone number`);
    assert(sms.describedBy === 'mfa-sms-unavailable', `${surface}: the disabled card names no reason`);
    assert(state.reason && state.reason.visible && state.reason.text === text.mfa_sms_unavailable_no_phone,
      `${surface}: the reason reads ${JSON.stringify(state.reason)}`);
    await page.locator('#mfa label.choice-card.disabled').click({ force: true });
    assert(await page.locator('#mfa input[type="radio"][value="email"]').isChecked(),
      `${surface}: clicking the disabled card changed the choice`);
  }
}

async function main() {
  mkdirSync(screenshotDir, { recursive: true });
  const text = JSON.parse(await new Promise((resolve, reject) => {
    const child = spawn(pythonCommand, ['-c', catalogueScript], { stdio: ['ignore', 'pipe', 'inherit'] });
    let out = '';
    child.stdout.on('data', (chunk) => { out += chunk; });
    child.on('exit', (code) => (code === 0 ? resolve(out) : reject(new Error('could not read the catalogue'))));
  }));

  const portals = [];
  let browser;
  let checked = 0;
  try {
    const withPhone = await startPortal('with-phone', firstPort);
    portals.push(withPhone);
    const noPhone = await startPortal('no-phone', firstPort + 1);
    portals.push(noPhone);
    browser = await chromium.launch({
      headless: true,
      ...(chromePath ? { executablePath: chromePath } : {}),
      args: ['--no-sandbox'],
    });
    for (const [width, height] of VIEWPORTS) {
      // Every status, in its own section.
      {
        const { context, page } = await signedInPage(browser, withPhone, width, height);
        for (const [status, section] of Object.entries(withPhone.fixture.sections)) {
          const surface = `Account, ${status}, ${width}px`;
          await checkNotice(page, withPhone, text, surface, `/portal/account?status=${status}#${section}`, status, section);
          checked += 1;
          if (['password-updated', 'phone-confirmation-invalid', 'contact-updated-notice-failed', 'mfa-updated'].includes(status)) {
            await page.screenshot({ path: path.join(screenshotDir, `account-notice-${status}-${width}.png`) });
          }
        }
        for (const section of ['password', 'contact', 'mfa']) {
          const surface = `Account, no-change in ${section}, ${width}px`;
          await checkNotice(page, withPhone, text, surface,
            `/portal/account?status=no-change&section=${section}#${section}`, 'no-change', section);
          checked += 1;
        }
        await page.goto(`${withPhone.origin}/portal/account?status=mfa-updated#mfa`, { waitUntil: 'load' });
        await assertNoSeriousAxeIssues(page, `Account with a confirmation, ${width}px`);
        await page.goto(`${withPhone.origin}/portal/account?status=phone-confirmation-invalid#phone-confirmation`, { waitUntil: 'load' });
        await assertNoSeriousAxeIssues(page, `Account with a failure, ${width}px`);
        await context.close();
      }
      // The two cards, with and without a phone number.
      for (const [portal, hasPhone] of [[withPhone, true], [noPhone, false]]) {
        const { context, page } = await signedInPage(browser, portal, width, height);
        const surface = `Two-step verification method, ${hasPhone ? 'with' : 'without'} a phone number, ${width}px`;
        await checkCards(page, portal, text, surface, width, hasPhone);
        await page.locator('#mfa').screenshot({
          path: path.join(screenshotDir, `account-mfa-cards-${hasPhone ? 'with' : 'no'}-phone-${width}.png`),
        });
        await page.screenshot({
          path: path.join(screenshotDir, `account-page-${hasPhone ? 'with' : 'no'}-phone-${width}.png`), fullPage: true,
        });
        await assertNoSeriousAxeIssues(page, surface);
        await context.close();
      }
    }
    // A refused password change says what to fix (#262), in the password section, at both widths.
    // None of these changes the password: each is refused before it is saved.
    for (const [width, height] of VIEWPORTS) {
      const valid = 'violet harbour lantern 47';
      const cases = [
        ['mismatch', withPhone.fixture.password, valid, 'violet harbour lantern 48', 'account_password_mismatch'],
        ['too-short', withPhone.fixture.password, 'short', 'short', 'account_password_too_short'],
        ['too-common', withPhone.fixture.password, 'password1234', 'password1234', 'account_password_too_common'],
        ['account-information', withPhone.fixture.password, `${withPhone.fixture.username} violet harbour`,
          `${withPhone.fixture.username} violet harbour`, 'account_password_account_information'],
        ['wrong-current-password', 'not-the-password', valid, valid, 'account_current_password_wrong'],
      ];
      for (const [name, current, next, confirmation, key] of cases) {
        const { context, page } = await signedInPage(browser, withPhone, width, height);
        const surface = `Password change refused, ${name}, ${width}px`;
        await page.goto(`${withPhone.origin}/portal/account`, { waitUntil: 'load' });
        await page.locator('#change-current-password').fill(current);
        await page.locator('#change-new-password').fill(next);
        await page.locator('#change-new-password-confirmation').fill(confirmation);
        await Promise.all([
          page.waitForURL(/\/portal\/account\/password$/),
          page.locator('#password form button[type="submit"]').click(),
        ]);
        const state = await settledNoticeState(page);
        assert(state.count === 1 && state.section === 'password' && state.role === 'alert' && state.focused,
          `${surface}: the error is ${JSON.stringify([state.count, state.section, state.role, state.focused])}`);
        assert(flat(state.text) === flat(text[key]), `${surface}: the error reads ${JSON.stringify(flat(state.text))}`);
        assert(flat(state.text) !== flat(text.account_change_error), `${surface}: still the general text`);
        assert(state.announcedAbove === 0, `${surface}: an error is also shown above the sections`);
        assert(state.top >= 0 && state.bottom <= state.viewportHeight + 1, `${surface}: the error is off screen`);
        assert(state.documentWidth <= state.viewportWidth + 1,
          `${surface}: sideways scroll (${state.documentWidth}px > ${state.viewportWidth}px)`);
        await page.screenshot({ path: path.join(screenshotDir, `account-password-refused-${name}-${width}.png`) });
        if (name === 'too-common') await assertNoSeriousAxeIssues(page, surface);
        checked += 1;
        await context.close();
      }
    }
    // A refused form: the wrong current password is answered in place, and the error is in the
    // form's own section, not at the top of the page.
    {
      const { context, page } = await signedInPage(browser, withPhone, 390, 844);
      const surface = 'Two-step verification, wrong current password, 390px';
      await page.goto(`${withPhone.origin}/portal/account`, { waitUntil: 'load' });
      await page.locator('#mfa-current-password').fill('not-the-password');
      await Promise.all([
        page.waitForURL(/\/portal\/account\/mfa$/),
        page.locator('#mfa form button[type="submit"]').click(),
      ]);
      const state = await settledNoticeState(page);
      assert(state.count === 1 && state.section === 'mfa' && state.role === 'alert' && state.focused,
        `${surface}: the error is ${JSON.stringify([state.count, state.section, state.role, state.focused])}`);
      // A wrong current password that has not locked the account is named as such (#262).
      assert(flat(state.text) === flat(text.account_current_password_wrong), `${surface}: the error reads ${JSON.stringify(flat(state.text))}`);
      assert(state.announcedAbove === 0, `${surface}: an error is also shown above the sections`);
      assert(state.top >= 0 && state.bottom <= state.viewportHeight + 1, `${surface}: the error is off screen`);
      await page.screenshot({ path: path.join(screenshotDir, 'account-mfa-refused-390.png') });
      await context.close();
    }
    // A real submission: choose the text message card, give the password, and land on the message.
    {
      const { context, page } = await signedInPage(browser, withPhone, 390, 844);
      const surface = 'Two-step verification, saved from the cards, 390px';
      await page.goto(`${withPhone.origin}/portal/account`, { waitUntil: 'load' });
      await page.locator('#mfa label.choice-card', { hasText: text.mfa_sms }).click();
      await page.locator('#mfa-current-password').fill(withPhone.fixture.password);
      await Promise.all([
        page.waitForURL(/status=mfa-updated#mfa$/),
        page.locator('#mfa form button[type="submit"]').click(),
      ]);
      const state = await settledNoticeState(page);
      assert(state.section === 'mfa' && state.role === 'status' && state.focused,
        `${surface}: after saving, the message is ${JSON.stringify([state.section, state.role, state.focused])}`);
      assert(state.top >= 0 && state.bottom <= state.viewportHeight + 1, `${surface}: the message is off screen after saving`);
      assert(await page.locator('#mfa input[type="radio"][value="sms"]').isChecked(),
        `${surface}: the saved method is not the one shown as chosen`);
      await page.screenshot({ path: path.join(screenshotDir, 'account-mfa-saved-390.png') });
      await context.close();
    }
    console.log(`Account notices OK: ${checked} status pages and the two-step verification cards at ${VIEWPORTS.map((v) => v[0]).join(' and ')} px.`);
  } finally {
    if (browser) await browser.close().catch(() => {});
    for (const portal of portals) {
      portal.server.kill('SIGTERM');
      rmSync(portal.fixturePath, { force: true });
    }
  }
}

main().catch((error) => {
  console.error(error.message || error);
  process.exit(1);
});
