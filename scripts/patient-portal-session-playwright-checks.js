#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * Live browser checks for the sign-in and session flows that scripts/patient-portal-playwright-checks.js
 * and scripts/patient-portal-account-playwright-checks.js do not drive:
 *
 *   1. Signing in with a code sent by SMS: the code arrives at the clinic's SMS webhook (a
 *      capture-only receiver here, scripts/patient-portal-sms-capture.js), a wrong code is refused,
 *      the right one signs in; Resend inside the cooldown is refused, after it a NEW code arrives
 *      and the old one no longer works. The same resend proof for the email method.
 *   2. Changing the phone number: the number is confirmed by a code sent by SMS to the new number
 *      (wrong code refused, Resend gives a second code, the first is then refused), and once
 *      confirmed SMS can be chosen as the sign-in method.
 *   3. The signed-in pages in every locale the portal defines: sign-in, code page, dashboard,
 *      account, messages and help render that locale's catalog (html lang, headings, navigation,
 *      status text), nothing overflows at phone width, and logout returns to the localized sign-in.
 *   4. The notice pages a browser gets instead of JSON: an unknown route, a form posted with a
 *      stale CSRF token, and the sign-in throttle (429 with Retry-After).
 *   6. The page's idle sign-out (#149, step "signout"): a warning before the limit, Stay signed in
 *      and plain activity extend, a hidden page is blanked, a page left alone leaves for a
 *      sign-in page that says why, and Back does not bring the records back.
 *   5. Idle session expiry: a session alive halfway through the limit ends once the limit has
 *      passed with no request, and the old cookie is then dead.
 *   7. Two-tab idle sign-out (step "signout-tabs"): a keep-alive in one tab extends the other,
 *      and signing out leaves a hidden tab blank until its fresh sign-in page arrives.
 *
 * Separate script, own seed (tests/seed_browser_session.py) and fixture file; it never touches the
 * fixtures or steps of scripts/patient-portal-playwright-checks.js.
 * The helpers between readFixtures and assertNoHorizontalOverflow are the ones that script and
 * scripts/patient-portal-account-playwright-checks.js use, copied so the three scripts stay
 * independent.
 *
 * Run recipe. The throttle and the idle expiry are stateful, so every run needs a fresh database.
 * From the repository root:
 *
 *   export PORTAL_SESSION_CHECK_DIR="$(mktemp -d)"
 *   new_secret() { python3 -c 'import secrets; print(secrets.token_urlsafe(32))'; }
 *   export PATIENT_PORTAL_ENVIRONMENT=development
 *   export PATIENT_PORTAL_DATABASE_URL="sqlite+pysqlite:///$PORTAL_SESSION_CHECK_DIR/portal.db"
 *   export PATIENT_PORTAL_IDENTITY_PROOF_SECRET="$(new_secret)"
 *   export PATIENT_PORTAL_AUDIT_HASH_SECRET="$(new_secret)"
 *   export PATIENT_PORTAL_SESSION_SECRET="$(new_secret)"
 *   export PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET="$(new_secret)"
 *   # The SMS capture: the portal posts codes here; the token is shared with the receiver only.
 *   export PATIENT_PORTAL_SMS_WEBHOOK_TOKEN="$(new_secret)"
 *   export PATIENT_PORTAL_SMS_WEBHOOK_URL=http://127.0.0.1:8496/sms
 *   export PORTAL_SMS_CAPTURE_FILE="$PORTAL_SESSION_CHECK_DIR/sms.jsonl"
 *   # Short waits so the check finishes in minutes: the resend cooldowns, the idle limit (its
 *   # minimum), and a sign-in budget the throttle step can exhaust on purpose at the end.
 *   export PATIENT_PORTAL_MFA_EMAIL_RESEND_COOLDOWN_SECONDS=30
 *   export PATIENT_PORTAL_MFA_SMS_RESEND_COOLDOWN_SECONDS=60
 *   export PATIENT_PORTAL_SESSION_IDLE_TIMEOUT_SECONDS=60
 *   export PATIENT_PORTAL_AUTH_RATE_LIMIT_MAX_REQUESTS=30
 *   export PATIENT_PORTAL_AUTH_RATE_LIMIT_WINDOW_SECONDS=60
 *   export PYTHONPATH=.
 *   export PORTAL_BASE_URL=http://127.0.0.1:8495
 *   export PORTAL_SESSION_FIXTURE_FILE="$PORTAL_SESSION_CHECK_DIR/session-fixtures.json"
 *   # The email codes are read from the test inbox the portal's SMTP settings point at (a portal
 *   # prints no code, #135), through the same command the other browser checks use:
 *   export PORTAL_MAIL_COMMAND=/scripts/mail
 *   export PORTAL_SCREENSHOT_DIR="$PORTAL_SESSION_CHECK_DIR/screenshots"
 *   node scripts/patient-portal-sms-capture.js --serve --port 8496 --file "$PORTAL_SMS_CAPTURE_FILE" &
 *   python -m alembic -c alembic.ini upgrade head
 *   python tests/seed_browser_session.py
 *   python -m uvicorn carlos_patient_portal.main:create_app --factory --host 127.0.0.1 --port 8495 &
 *   npm run test:patient-portal-session-playwright
 *
 * PORTAL_SESSION_STEPS=signout-tabs (or any comma list of the step names) runs a subset.
 * maintenance is explicit-only and requires its own configured maintenance instance. Set
 * PORTAL_SESSION_STEPS=maintenance for both the seed and browser commands: the seed then writes
 * only a private locale fixture, without a database, accounts, MFA codes or SMS capture. Keep
 * the normal server settings; maintenance does not need the short idle/high throttle recipe.
 *
 * Every 4xx the check provokes is declared before it happens; any other 4xx/5xx fails the run.
 */
'use strict';

const { randomBytes } = require('node:crypto');
const { mkdirSync, readFileSync, statSync } = require('node:fs');
const { isIP } = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { chromium } = require('playwright');
const { assertNoSeriousAxeIssues } = require('./patient-portal-axe');
const { mailRunner, readCapturedMfaCode } = require('./patient-portal-mail-capture');
const { readCapturedSmsCode, readCaptures } = require('./patient-portal-sms-capture');

const baseUrl = validateBaseUrl(process.env.PORTAL_BASE_URL || 'http://127.0.0.1:8495');
const fixturePath = process.env.PORTAL_SESSION_FIXTURE_FILE
  || path.join(os.tmpdir(), 'patient-portal-session-fixtures.json');
const mailCommand = process.env.PORTAL_MAIL_COMMAND || '/scripts/mail';
const smsCaptureFile = process.env.PORTAL_SMS_CAPTURE_FILE || '';
const screenshotDir = path.resolve(process.env.PORTAL_SCREENSHOT_DIR || os.tmpdir());
const chromePath = process.env.PORTAL_CHROME_PATH || process.env.CHROME_PATH || '';
// PORTAL_SESSION_STEPS runs only the named steps (default: all except maintenance).
const STEP_NAMES = ['sms', 'phone', 'locales', 'idle', 'signout', 'signout-tabs', 'notices', 'maintenance'];
const selectedSteps = (process.env.PORTAL_SESSION_STEPS || '').split(',').map((name) => name.trim()).filter(Boolean);

const fixtures = readFixtures(fixturePath);
const settings = fixtures.settings;
const accounts = fixtures.accounts;
const locales = fixtures.locales;

assert(Array.isArray(locales) && locales.length >= 2 && locales.some((locale) => locale.code === settings.defaultLocale),
  'the fixture must list the portal locales including the default');
for (const name of selectedSteps) {
  assert(STEP_NAMES.includes(name), `PORTAL_SESSION_STEPS names an unknown step ${name}; known: ${STEP_NAMES.join(', ')}`);
}
assert(!selectedSteps.includes('maintenance') || selectedSteps.length === 1,
  'maintenance must run alone on its separate configured instance');
const runs = (name) => selectedSteps.length === 0 || selectedSteps.includes(name);
// Maintenance uses only the public notice and language preference, with no patient sign-in.
if (!selectedSteps.includes('maintenance')) {
  assert(smsCaptureFile, 'PORTAL_SMS_CAPTURE_FILE must name the SMS capture file');
  for (const role of ['sms', 'phone', 'locale', 'throttle', 'idle', 'warning']) {
    assert(accounts[role] && accounts[role].username && accounts[role].password && accounts[role].email,
      `${role} account fixture is incomplete in ${fixturePath}`);
  }
  assert(accounts.sms.phone && fixtures.newPhone, 'the SMS account needs a phone number and the fixture a new one');
  // The sign-in budget is one bucket per client: every POST /auth/login of this run counts.
  // Before deliberate throttling: SMS/email 3, phone 4, non-default locales one each,
  // idle 1, idle sign-out 1, two-tab sign-out 1, and the stale-CSRF notice 1 (even a rejected
  // CSRF request spends the budget).
  const plannedSignInRequests = 3 + 4 + (locales.length - 1) + 1 + 1 + 1 + 1;
  assert(settings.authRateLimitMaxRequests > plannedSignInRequests,
    `PATIENT_PORTAL_AUTH_RATE_LIMIT_MAX_REQUESTS is ${settings.authRateLimitMaxRequests}; it must exceed the `
      + `${plannedSignInRequests} sign-ins the steps before the throttle step make (the recipe uses 30)`);
  assert(settings.idleTimeoutSeconds <= 120,
    `PATIENT_PORTAL_SESSION_IDLE_TIMEOUT_SECONDS is ${settings.idleTimeoutSeconds}; the idle step waits it out, keep it at the 60 s minimum`);
}

function readFixtures(filePath) {
  // The fixture holds generated test passwords and a one-time confirmation token.
  const mode = statSync(filePath).mode & 0o777;
  if ((mode & 0o077) !== 0) {
    throw new Error(
      `${filePath} has mode ${mode.toString(8)}; it must be readable by its owner only (0600)`
    );
  }
  return JSON.parse(readFileSync(filePath, 'utf8'));
}

// Loopback only, with no override: this check exhausts a sign-in budget and lets sessions expire, so it is only
// ever meant for a throwaway local portal.
function validateBaseUrl(rawBaseUrl) {
  const parsed = new URL(rawBaseUrl);
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error(`PORTAL_BASE_URL must use HTTP or HTTPS, got ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('PORTAL_BASE_URL must not contain embedded credentials');
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const isLoopback = host === 'localhost'
    || host === '::1'
    || (isIP(host) === 4 && host.split('.')[0] === '127');
  if (!isLoopback) {
    throw new Error(`Refusing non-loopback PORTAL_BASE_URL host ${host}`);
  }
  parsed.pathname = parsed.pathname.replace(/\/$/, '');
  return parsed;
}

// portalUrl and portalPathname: copied from scripts/patient-portal-playwright-checks.js.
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

// The portal's own English string for `key`, exported by the seed from carlos_patient_portal/i18n.
function t(key) {
  const value = fixtures.text && fixtures.text[key];
  assert(typeof value === 'string' && value.length > 0, `fixture text is missing ${key}`);
  return value;
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function exactText(value) {
  return new RegExp(`^\\s*${escapeRegExp(value)}\\s*$`);
}

// A throwaway credential for wrong-password attempts; random, never a literal in the source.
function fakePassword() {
  return randomBytes(18).toString('base64url');
}

function emailDomain(address) {
  return address.slice(address.indexOf('@'));
}

// assertAccessiblePage: copied from scripts/patient-portal-playwright-checks.js.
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

function screenshotPath(name) {
  const safeName = name.replace(/[^a-z0-9_-]/gi, '-');
  return path.join(screenshotDir, `${safeName}.png`);
}

const badResponses = [];
const browserIssues = [];
// HTTP errors a step provokes on purpose. Each is matched once, by status and exact pathname;
// any other 4xx/5xx is a failure, and an expected one that never happened is a failure too.
const expectedErrors = [];
// Chromium logs "Failed to load resource" for each error response. Those are allowed per status,
// up to the number of errors expected with that status; the response match above stays strict.
const allowedConsoleErrors = new Map();

function expectHttpError(status, pathname) {
  expectedErrors.push({ status, pathname, seen: false });
  allowedConsoleErrors.set(status, (allowedConsoleErrors.get(status) || 0) + 1);
}

function watchContext(context, label) {
  context.on('response', (response) => {
    const status = response.status();
    if (status < 400) {
      return;
    }
    const responsePath = new URL(response.url()).pathname;
    const expected = expectedErrors.find((candidate) => (
      !candidate.seen && candidate.status === status && candidate.pathname === responsePath
    ));
    if (expected) {
      expected.seen = true;
      return;
    }
    badResponses.push({ context: label, status, url: response.url() });
  });
}

function watchPage(page, label) {
  page.on('console', (message) => {
    if (message.type() !== 'error') {
      return;
    }
    const statusMatch = message.text().match(
      /Failed to load resource: the server responded with a status of (\d{3})/
    );
    const status = statusMatch ? Number(statusMatch[1]) : null;
    if (status !== null && (allowedConsoleErrors.get(status) || 0) > 0) {
      allowedConsoleErrors.set(status, allowedConsoleErrors.get(status) - 1);
      return;
    }
    browserIssues.push(`${label} console: ${message.text()}`);
  });
  page.on('pageerror', (error) => {
    browserIssues.push(`${label} pageerror: ${error.stack || error.message}`);
  });
}

function atPath(page, pathname) {
  return new URL(page.url()).pathname === pathname;
}

async function open(page, portalPath) {
  // portalUrl requires a root-relative path; validateBaseUrl allows loopback hosts only.
  // nosemgrep: javascript.playwright.security.audit.playwright-goto-injection.playwright-goto-injection
  return page.goto(portalUrl(portalPath), { waitUntil: 'load', timeout: 30000 });
}

// Click a control that submits a form, and wait for both the form's own response (status and
// headers are asserted on it, before any redirect is followed) and the document that ends up
// shown. Waiting on the navigation, not the URL, matters when a form posts to the page's own URL.
async function submit(page, control, { pathname, method = 'POST' }) {
  const responsePromise = page.waitForResponse((response) => (
    response.request().method() === method
    && new URL(response.url()).pathname === pathname
  ));
  const navigated = page.waitForEvent('framenavigated', {
    predicate: (frame) => frame === page.mainFrame(),
  });
  // If the click itself fails, these waits time out later; keep that from surfacing as an
  // unhandled rejection on top of the real error. Awaiting them below still sees a rejection.
  responsePromise.catch(() => {});
  navigated.catch(() => {});
  await control.click();
  const response = await responsePromise;
  await navigated;
  await page.waitForLoadState('load');
  return response;
}


/* Drops expectations that were declared for a status that then did not happen (a loop that stops
 * at the first throttled answer declares both outcomes for each attempt). */
function forgetUnseen(status, pathname) {
  for (let index = expectedErrors.length - 1; index >= 0; index -= 1) {
    const candidate = expectedErrors[index];
    if (!candidate.seen && candidate.status === status && candidate.pathname === pathname) {
      expectedErrors.splice(index, 1);
      allowedConsoleErrors.set(status, Math.max(0, (allowedConsoleErrors.get(status) || 0) - 1));
    }
  }
}

function wait(milliseconds) {
  return new Promise((resolve) => { setTimeout(resolve, milliseconds); });
}

async function waitForCooldown(account, seconds, what) {
  if (!account.lastCodeSentAt) return;
  const remaining = account.lastCodeSentAt + (seconds * 1000) + 2000 - Date.now();
  if (remaining > 0) {
    console.log(`Waiting ${Math.ceil(remaining / 1000)}s for the ${what} cooldown of ${account.username}`);
    await wait(remaining);
  }
}

// The mail command when there is one, else the development mail outbox file (#135).
const runMailCommand = mailRunner({ mailCommand, execFileSync });

function sleepSync(milliseconds) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, milliseconds);
}

/* The sign-in code the portal emailed to `account` (the newest message in the test inbox: clear it
 * with runMailCommand('clear') just before the step that sends). A portal prints no code (#135). */
function emailCode(account) {
  return readCapturedMfaCode({
    expectedRecipient: account.email,
    readLatest: () => runMailCommand('read', 'latest'),
    wait: sleepSync,
  });
}

/* The code the portal just sent by SMS to `to` (captured after `since`). The sign-in that follows
 * proves the SMS carried the code the server expects: a wrong one would be refused. */
async function smsCode(_page, to, since) {
  const captured = await readCapturedSmsCode({ file: smsCaptureFile, to, after: since, wait });
  assert(captured.senderId === settings.smsSenderId,
    `the SMS came from sender ${captured.senderId}, expected ${settings.smsSenderId}`);
  return captured.code;
}

async function fillSignIn(page, username, password, text = t) {
  await page.getByRole('heading', { name: text('sign_in_heading'), exact: true }).waitFor();
  await page.locator('input[name="username"]').fill(username);
  await page.locator('input[name="password"]').fill(password);
}

function signInButton(page, text = t) {
  return page.getByRole('button', { name: text('sign_in_button'), exact: true });
}

/* Posts the sign-in form and lands on the code page; returns the login response. */
async function startSignIn(page, account, text = t) {
  await open(page, '/');
  await fillSignIn(page, account.username, account.password, text);
  const loginResponse = await submit(page, signInButton(page, text), { pathname: portalPathname('/auth/login') });
  assert(loginResponse.status() === 200, `sign-in for ${account.username} returned ${loginResponse.status()}`);
  account.lastCodeSentAt = Date.now();
  await page.getByRole('heading', { name: text('mfa_heading'), exact: true }).waitFor();
  return loginResponse;
}

async function verifyCode(page, code, { expectRefused = false, text = t } = {}) {
  await page.locator('input[name="code"]').fill(code);
  if (expectRefused) expectHttpError(401, portalPathname('/auth/mfa/verify'));
  const response = await submit(page, page.getByRole('button', { name: text('mfa_verify'), exact: true }),
    { pathname: portalPathname('/auth/mfa/verify') });
  if (expectRefused) {
    assert(response.status() === 401, `a wrong code returned ${response.status()}`);
    await page.getByRole('alert').waitFor();
    return response;
  }
  assert(response.status() === 303, `the code returned ${response.status()}`);
  assert(atPath(page, portalPathname('/portal')), 'the code did not open the dashboard');
  await page.getByRole('heading', { name: text('dashboard_greeting'), exact: true }).waitFor();
  return response;
}

async function signInWithEmailCode(page, account, text = t) {
  await waitForCooldown(account, settings.mfaEmailCooldownSeconds, 'email');
  runMailCommand('clear');
  await startSignIn(page, account, text);
  await verifyCode(page, emailCode(account), { text });
}

async function signOut(page, context, text = t) {
  const response = await submit(page, page.getByRole('button', { name: text('logout'), exact: true }),
    { pathname: portalPathname('/portal/logout') });
  assert(response.status() === 303, `logout returned ${response.status()}`);
  assert(atPath(page, portalPathname('/')), 'logout did not return to sign-in');
  await page.getByRole('heading', { name: text('sign_in_heading'), exact: true }).waitFor();
  assert(!(await context.cookies()).some((cookie) => cookie.name === settings.sessionCookieName),
    'logout left the portal session cookie behind');
}

async function openModule(page, labelKey, portalPath, text = t) {
  await page.locator('.module-nav').getByRole('link', { name: text(labelKey), exact: true }).click();
  await page.waitForURL((url) => url.pathname === portalPathname(portalPath));
  await page.locator('.module-workspace h1').waitFor();
}

function accountDetail(page, labelKey, text = t) {
  return page.locator('.detail-list > div')
    .filter({ has: page.locator('dt', { hasText: exactText(text(labelKey)) }) })
    .locator('dd');
}

async function assertNoHorizontalOverflow(page, surface) {
  const layout = await page.evaluate(() => ({
    viewportWidth: window.innerWidth,
    documentWidth: document.documentElement.scrollWidth,
  }));
  assert(layout.documentWidth <= layout.viewportWidth + 1,
    `${surface} overflows horizontally: ${layout.documentWidth}px > ${layout.viewportWidth}px`);
}

// Results that say something did not happen are announced as alerts, not statuses (#251;
// web_support.ACCOUNT_ERROR_STATUSES).
const ACCOUNT_ERROR_STATUSES = new Set([
  'contact-updated-notice-failed',
  'email-confirmation-notice-failed',
  'phone-confirmation-invalid',
  'phone-confirmation-notice-failed',
  'phone-confirmation-rate-limited',
]);

async function accountStatus(page, key) {
  await page.waitForURL((url) => url.pathname === portalPathname('/portal/account') && url.searchParams.get('status') === key);
  const role = ACCOUNT_ERROR_STATUSES.has(key) ? 'alert' : 'status';
  await page.getByRole(role).filter({ hasText: t(`account_status_${key.replace(/-/g, '_')}`) }).waitFor();
}

/* The resend form on the code page: declared status (429 inside a cooldown), then the page again. */
async function resendCode(page, { expectThrottled = false } = {}) {
  if (expectThrottled) expectHttpError(429, portalPathname('/auth/mfa/resend'));
  const response = await submit(page, page.getByRole('button', { name: t('mfa_resend'), exact: true }),
    { pathname: portalPathname('/auth/mfa/resend') });
  await page.getByRole('heading', { name: t('mfa_heading'), exact: true }).waitFor();
  return response;
}

// ---- Step 1: sign in by SMS; resend after the cooldown (SMS and email) ----
async function checkSmsSignInAndResend(page, context) {
  const account = accounts.sms;
  const since = Date.now();
  await startSignIn(page, account);
  const sentTo = (await page.locator('.mfa-destination').innerText()).trim();
  assert(sentTo.includes(t('mfa_sms')), `the code page should say the code went by SMS, page says: ${sentTo}`);
  assert(!sentTo.includes(account.phone), `the code page shows the full phone number: ${sentTo}`);
  const first = await smsCode(page, account.phone, since);

  // Inside the cooldown a resend is refused and no second SMS is sent.
  const sentBefore = readCaptures(smsCaptureFile).filter((entry) => entry.to === account.phone).length;
  await resendCode(page, { expectThrottled: true });
  await wait(1000);
  assert(readCaptures(smsCaptureFile).filter((entry) => entry.to === account.phone).length === sentBefore,
    'a refused resend still sent an SMS');

  await verifyCode(page, `${first.slice(1)}${first[0] === '9' ? '0' : '9'}`, { expectRefused: true });
  await verifyCode(page, first);
  await signOut(page, context);

  // After the cooldown, Resend sends a new code by SMS; the old one no longer works.
  await waitForCooldown(account, settings.mfaSmsCooldownSeconds, 'SMS');
  const secondStart = Date.now();
  await startSignIn(page, account);
  const before = await smsCode(page, account.phone, secondStart);
  await waitForCooldown(account, settings.mfaSmsCooldownSeconds, 'SMS');
  const resendAt = Date.now();
  const resent = await resendCode(page);
  assert(resent.status() === 200 || resent.status() === 303, `resend returned ${resent.status()}`);
  account.lastCodeSentAt = Date.now();
  const after = await smsCode(page, account.phone, resendAt);
  assert(after !== before, 'Resend did not send a new code');
  await verifyCode(page, before, { expectRefused: true });
  await verifyCode(page, after);
  await signOut(page, context);

  // The email method: the same resend proof with the code read from the test inbox.
  const emailAccount = accounts.throttle;
  await waitForCooldown(emailAccount, settings.mfaEmailCooldownSeconds, 'email');
  runMailCommand('clear');
  await startSignIn(page, emailAccount);
  const emailBefore = emailCode(emailAccount);
  await resendCode(page, { expectThrottled: true });
  await waitForCooldown(emailAccount, settings.mfaEmailCooldownSeconds, 'email');
  runMailCommand('clear');
  await resendCode(page);
  emailAccount.lastCodeSentAt = Date.now();
  const emailAfter = emailCode(emailAccount);
  assert(emailAfter && emailAfter !== emailBefore, 'Resend by email did not send a new code');
  await verifyCode(page, emailBefore, { expectRefused: true });
  await verifyCode(page, emailAfter);
  await signOut(page, context);
}

// ---- Step 2: change the phone number, confirmed by SMS ----
async function checkPhoneChange(page, context) {
  const account = accounts.phone;
  const newPhone = fixtures.newPhone;
  await signInWithEmailCode(page, account);
  await openModule(page, 'account', '/portal/account');

  const contactForm = page.locator('form[action$="/portal/account/contact"]');
  await contactForm.locator('input[name="phone_number"]').fill(newPhone);
  await contactForm.locator('input[name="current_password"]').fill(account.password);
  const since = Date.now();
  const requested = await submit(page, contactForm.getByRole('button', { name: t('update_contact'), exact: true }),
    { pathname: portalPathname('/portal/account/contact') });
  assert(requested.status() === 303, `the phone change returned ${requested.status()}`);
  await accountStatus(page, 'phone-confirmation-required');
  // The account page carries the number only in the contact form; it stays empty until confirmed.
  assert(await page.locator('form[action$="/portal/account/contact"] input[name="phone_number"]').inputValue() === '',
    'the new number is shown before it is confirmed');
  const confirmForm = page.locator('form[action$="/portal/account/contact/confirm-phone"]');
  await confirmForm.locator('input[name="phone_confirmation_code"]').waitFor();
  const first = await readCapturedSmsCode({ file: smsCaptureFile, to: newPhone, after: since, wait });

  // A wrong code changes nothing.
  await confirmForm.locator('input[name="phone_confirmation_code"]').fill(`${first.code.slice(1)}${first.code[0] === '9' ? '0' : '9'}`);
  const wrong = await submit(page, confirmForm.getByRole('button', { name: t('confirm_phone'), exact: true }),
    { pathname: portalPathname('/portal/account/contact/confirm-phone') });
  assert(wrong.status() === 303, `a wrong phone code returned ${wrong.status()}`);
  await accountStatus(page, 'phone-confirmation-invalid');

  // Resend inside the cooldown is refused (status, no SMS); after the cooldown a second code
  // arrives and the first is then refused.
  const resendForm = () => page.locator('form[action$="/portal/account/contact/resend-phone"]');
  const resendButton = () => resendForm().getByRole('button', { name: t('resend_phone_confirmation'), exact: true });
  const sentSoFar = readCaptures(smsCaptureFile).filter((entry) => entry.to === newPhone).length;
  const early = await submit(page, resendButton(), { pathname: portalPathname('/portal/account/contact/resend-phone') });
  assert(early.status() === 303, `resend inside the cooldown returned ${early.status()}`);
  await accountStatus(page, 'phone-confirmation-rate-limited');
  assert(readCaptures(smsCaptureFile).filter((entry) => entry.to === newPhone).length === sentSoFar,
    'a refused phone-code resend still sent an SMS');
  // The cooldown is waited out signed out (the pending change outlives the session), then the
  // patient signs in again and asks for a new code.
  await signOut(page, context);
  console.log(`Waiting ${settings.mfaSmsCooldownSeconds + 2}s for the phone-code resend cooldown`);
  await wait((settings.mfaSmsCooldownSeconds + 2) * 1000);
  await signInWithEmailCode(page, account);
  await openModule(page, 'account', '/portal/account');
  const resendAt = Date.now();
  const resent = await submit(page, resendButton(), { pathname: portalPathname('/portal/account/contact/resend-phone') });
  assert(resent.status() === 303, `resend returned ${resent.status()}`);
  await accountStatus(page, 'phone-confirmation-required');
  const second = await readCapturedSmsCode({ file: smsCaptureFile, to: newPhone, after: resendAt, wait });
  assert(second.code !== first.code, 'the resent phone code is the first one again');
  const confirmAgain = page.locator('form[action$="/portal/account/contact/confirm-phone"]');
  await confirmAgain.locator('input[name="phone_confirmation_code"]').fill(first.code);
  const stale = await submit(page, confirmAgain.getByRole('button', { name: t('confirm_phone'), exact: true }),
    { pathname: portalPathname('/portal/account/contact/confirm-phone') });
  assert(stale.status() === 303, `the first phone code returned ${stale.status()}`);
  await accountStatus(page, 'phone-confirmation-invalid');

  // The right code applies the number. Moving a contact destination signs every session out
  // (the result page says so and the cookie is cleared), so the patient signs in again to see it.
  const confirmLast = page.locator('form[action$="/portal/account/contact/confirm-phone"]');
  await confirmLast.locator('input[name="phone_confirmation_code"]').fill(second.code);
  const applied = await submit(page, confirmLast.getByRole('button', { name: t('confirm_phone'), exact: true }),
    { pathname: portalPathname('/portal/account/contact/confirm-phone') });
  assert(applied.status() === 200, `the right phone code returned ${applied.status()}`);
  await page.getByRole('heading', { name: t('contact_change_success_heading'), exact: true }).waitFor();
  assert(!(await context.cookies()).some((cookie) => cookie.name === settings.sessionCookieName),
    'applying the contact change left the session cookie behind');
  await page.screenshot({ path: screenshotPath('patient-portal-session-phone-confirmed'), fullPage: true });
  await signInWithEmailCode(page, account);
  await openModule(page, 'account', '/portal/account');
  assert(await page.locator('form[action$="/portal/account/contact"] input[name="phone_number"]').inputValue() === newPhone,
    'the confirmed number is not shown on the account page');

  // With a confirmed number, SMS can be chosen as the sign-in method.
  const mfaForm = page.locator('form[action$="/portal/account/mfa"]');
  // The method is a pair of radio cards (#252); the see-through radio sits under its card.
  const smsSelector = 'input[type="radio"][name="preferred_mfa_method"][value="sms"]';
  const smsMethod = mfaForm.locator(smsSelector);
  // A `has` locator is matched inside each card, so it starts from the page, not the form.
  await mfaForm.locator('label.choice-card', { has: page.locator(smsSelector) }).click();
  assert(await smsMethod.isChecked(), 'SMS could not be chosen after confirming the number');
  await mfaForm.locator('input[name="current_password"]').fill(account.password);
  const chosen = await submit(page, mfaForm.getByRole('button', { name: t('update_mfa'), exact: true }),
    { pathname: portalPathname('/portal/account/mfa') });
  assert(chosen.status() === 303, `choosing SMS after confirming the number returned ${chosen.status()}`);
  await accountStatus(page, 'mfa-updated');
  assert(await page.locator('form[action$="/portal/account/mfa"] input[name="preferred_mfa_method"]:checked').getAttribute('value') === 'sms',
    'the account page does not show SMS as the chosen method');
  await signOut(page, context);

  // The confirmed number must work for this patient's next sign-in.
  const nextSignInSince = Date.now();
  await startSignIn(page, account);
  const destination = (await page.locator('.mfa-destination').innerText()).trim();
  assert(destination.includes(t('mfa_sms')),
    'the next sign-in did not send its code by SMS');
  assert(!destination.includes(newPhone),
    'the next sign-in shows the full confirmed phone number');
  await verifyCode(page, await smsCode(page, newPhone, nextSignInSince));
  await signOut(page, context);
}

// ---- Step 3: every locale on the signed-in pages ----
async function checkLocales(page, context) {
  const account = accounts.locale;
  const english = locales.find((locale) => locale.code === settings.defaultLocale);
  const keysOnPages = ['sign_in_heading', 'mfa_heading', 'dashboard_greeting', 'account', 'messages', 'help', 'logout'];
  for (const locale of locales) {
    if (locale.code === settings.defaultLocale) continue;
    const text = (key) => {
      const value = locale.text[key];
      assert(typeof value === 'string' && value.length > 0, `locale ${locale.code} is missing ${key}`);
      return value;
    };
    // Switch on the sign-in page: the link named in its own language, the choice kept in a cookie.
    await open(page, '/');
    await page.locator(`.language-switch a.text-tab[lang="${locale.code}"]`).click();
    await page.waitForURL((url) => url.pathname === portalPathname('/'));
    assert((await context.cookies()).some((cookie) => cookie.name === settings.localeCookieName),
      `choosing ${locale.code} set no locale cookie`);
    assert(await page.locator('html').getAttribute('lang') === locale.code, `the sign-in page is not lang=${locale.code}`);
    await page.getByRole('heading', { name: text('sign_in_heading'), exact: true }).waitFor();

    await signInWithEmailCode(page, account, text);
    for (const [key, portalPath] of [['account', '/portal/account'], ['messages', '/portal/messages'], ['help', '/portal/help']]) {
      await openModule(page, key, portalPath, text);
      assert(await page.locator('html').getAttribute('lang') === locale.code, `${portalPath} is not lang=${locale.code} in ${locale.code}`);
      const body = await page.locator('body').innerText();
      for (const other of keysOnPages) {
        // A key whose translation differs from English must not show the English on the page.
        if (locale.text[other] && english.text[other] && locale.text[other] !== english.text[other]
            && ['account', 'messages', 'help', 'logout'].includes(other)) {
          assert(!new RegExp(`(^|\\s)${escapeRegExp(english.text[other])}(\\s|$)`).test(body),
            `${portalPath} in ${locale.code} still shows the English "${english.text[other]}"`);
        }
      }
      await assertAccessiblePage(page, `${portalPath} in ${locale.code}`);
      await page.setViewportSize({ width: 360, height: 780 });
      await assertNoHorizontalOverflow(page, `${portalPath} in ${locale.code} at 360px`);
      await page.setViewportSize({ width: 1280, height: 900 });
    }
    await page.screenshot({ path: screenshotPath(`patient-portal-session-locale-${locale.code}`), fullPage: true });
    await signOut(page, context, text);
  }
  // Back to the default locale for the steps that follow.
  await open(page, '/');
  await page.locator(`.language-switch a.text-tab[lang="${english.code}"]`).click();
  await page.waitForURL((url) => url.pathname === portalPathname('/'));
  await page.getByRole('heading', { name: t('sign_in_heading'), exact: true }).waitFor();
}

// Explicit-only: the normal default five steps still run on a non-maintenance instance.
async function checkMaintenanceLocale(page, context) {
  await page.setViewportSize({ width: 360, height: 800 });
  const polish = locales.find((locale) => locale.code === 'pl');
  const translated = (key) => {
    const value = polish?.text[key];
    assert(typeof value === 'string' && value.length > 0, 'the Polish notice fixture is incomplete');
    return value;
  };
  assert(translated('service_maintenance_heading') !== t('service_maintenance_heading'),
    'the Polish maintenance heading must differ from English');
  function assertUnavailable(response) {
    assert(response && response.status() === 503, 'maintenance did not keep the portal unavailable');
    assert(/^[0-9]+$/.test(response.headers()['retry-after'] || ''), 'the notice lost Retry-After');
    assert((response.headers()['cache-control'] || '').includes('no-store'), 'the notice became cacheable');
  }
  expectHttpError(503, portalPathname('/'));
  const landing = await page.goto(portalUrl('/'), { waitUntil: 'load', timeout: 30000 });
  assertUnavailable(landing);
  await page.getByRole('heading', { name: t('service_maintenance_heading'), exact: true }).waitFor();
  assert(await page.locator('input[name="password"]').count() === 0, 'maintenance still offers sign-in');

  expectHttpError(503, portalPathname('/'));
  const choicePromise = page.waitForResponse((response) => response.request().method() === 'GET'
    && new URL(response.url()).pathname === portalPathname('/locale/pl'));
  const noticePromise = page.waitForResponse((response) => response.request().isNavigationRequest()
    && new URL(response.url()).pathname === portalPathname('/') && response.status() === 503);
  choicePromise.catch(() => {});
  noticePromise.catch(() => {});
  await page.locator('.language-switch a[lang="pl"]').click();
  assert((await choicePromise).status() === 303, 'language selection did not redirect locally');
  assertUnavailable(await noticePromise);
  await page.getByRole('heading', { name: translated('service_maintenance_heading'), exact: true }).waitFor();
  assert(await page.locator('html').getAttribute('lang') === 'pl', 'the notice did not select Polish');
  await page.getByRole('alert').filter({ hasText: translated('service_maintenance_details') }).waitFor();
  assert((await context.cookies()).some((cookie) => cookie.name === settings.localeCookieName
    && cookie.value === 'pl' && cookie.path === '/'), 'the real locale cookie was not kept');
  assert(await page.locator('.language-switch span.text-tab.selected[lang="pl"][aria-current="true"]').count() === 1,
    'Polish is not the selected language');

  expectHttpError(503, portalPathname('/'));
  assertUnavailable(await page.reload({ waitUntil: 'load' }));
  await page.getByRole('heading', { name: translated('service_maintenance_heading'), exact: true }).waitFor();
  assert(await page.locator('html').getAttribute('lang') === 'pl', 'reload lost the selected language');
  assert(await page.locator('.brand-logo').evaluate((image) => image instanceof HTMLImageElement
    && image.complete && image.naturalWidth > 0), 'the maintenance logo did not load');
  await assertNoHorizontalOverflow(page, 'Polish maintenance notice');
  await page.getByRole('button', { name: translated('clinic_help'), exact: true }).click();
  const help = page.getByRole('dialog');
  await help.getByRole('heading', { name: translated('clinic_help'), exact: true }).waitFor();
  await help.getByText(translated('clinic_help_message'), { exact: true }).waitFor();
  await help.getByRole('button', { name: translated('modal_close'), exact: true }).click();
  await help.waitFor({ state: 'hidden' });
  // Keep the pointer open/close check above, then use its restored focus to reopen with the
  // keyboard. The real production modal must trap both Tab directions and restore its opener.
  const helpTrigger = page.getByRole('button', { name: translated('clinic_help'), exact: true });
  assert(await helpTrigger.evaluate((element) => element === document.activeElement),
    'closing maintenance Help did not restore focus to its trigger');
  await page.keyboard.press('Enter');
  await help.waitFor({ state: 'visible' });
  await help.getByRole('heading', { name: translated('clinic_help'), exact: true }).waitFor();
  await help.getByText(translated('clinic_help_message'), { exact: true }).waitFor();
  assert(await help.getByRole('button', { name: translated('modal_close'), exact: true })
    .evaluate((element) => element === document.activeElement),
  'keyboard-opened maintenance Help did not focus Close');
  for (const key of ['Tab', 'Shift+Tab']) {
    await page.keyboard.press(key);
    assert(await help.evaluate((dialog) => dialog.contains(document.activeElement)),
      `${key} moved focus outside maintenance Help`);
  }
  await assertNoHorizontalOverflow(page, 'Polish maintenance Help');
  const helpBox = await help.boundingBox();
  assert(helpBox && helpBox.x >= -1 && helpBox.x + helpBox.width <= 361,
    'maintenance Help extends outside the 360px viewport');
  await page.screenshot({
    path: screenshotPath('patient-portal-maintenance-pl-help-keyboard-mobile'), fullPage: true,
  });
  await page.keyboard.press('Escape');
  await help.waitFor({ state: 'hidden' });
  assert(await helpTrigger.evaluate((element) => element === document.activeElement),
    'Escape did not restore focus to the maintenance Help trigger');
  await page.screenshot({ path: screenshotPath('patient-portal-maintenance-pl-prefixed'), fullPage: true });

  expectHttpError(503, portalPathname('/portal/account'));
  assertUnavailable(await page.goto(portalUrl('/portal/account'), { waitUntil: 'load', timeout: 30000 }));
  await page.getByRole('heading', { name: translated('service_maintenance_heading'), exact: true }).waitFor();
  assert(await page.locator('form input[name="current_password"]').count() === 0,
    'language selection bypassed the maintenance restriction');
  assert(await page.locator('html').getAttribute('lang') === 'pl'
    && (await context.cookies()).some((cookie) => cookie.name === settings.localeCookieName
      && cookie.value === 'pl' && cookie.path === '/'),
  'keyboard Help or protected-page navigation lost the Polish locale');
  await assertNoHorizontalOverflow(page, 'Protected Polish maintenance notice');
}

// ---- Step 4: the notice pages a browser gets ----
async function checkNoticePages(page) {
  // An unknown route: the notice page, not JSON.
  expectHttpError(404, portalPathname('/no-such-page'));
  const missing = await page.goto(portalUrl('/no-such-page'), { waitUntil: 'load', timeout: 30000 });
  assert(missing.status() === 404, `an unknown route returned ${missing.status()}`);
  assert((missing.headers()['content-type'] || '').includes('text/html'), 'an unknown route answered a browser without HTML');
  await page.getByRole('heading', { name: t('request_failed_heading'), exact: true }).waitFor();
  await page.getByRole('alert').filter({ hasText: t('request_failed_details') }).waitFor();
  await page.getByRole('link', { name: t('back_to_sign_in'), exact: true }).click();
  await page.waitForURL((url) => url.pathname === portalPathname('/'));

  // A form posted with a stale CSRF token: the notice page with a way back, not JSON.
  await fillSignIn(page, accounts.throttle.username, fakePassword());
  await page.evaluate(() => {
    document.querySelector('form[action$="/auth/login"] input[name="csrf_token"]').value = 'stale';
  });
  expectHttpError(403, portalPathname('/auth/login'));
  const refused = await submit(page, signInButton(page), { pathname: portalPathname('/auth/login') });
  assert(refused.status() === 403, `a stale CSRF token returned ${refused.status()}`);
  await page.getByRole('heading', { name: t('request_failed_heading'), exact: true }).waitFor();
  await page.getByRole('link', { name: t('back_to_sign_in'), exact: true }).click();
  await page.waitForURL((url) => url.pathname === portalPathname('/'));

  // The sign-in throttle: wrong passwords until the bucket is empty, then the 429 notice.
  let throttled = null;
  for (let attempt = 1; attempt <= settings.authRateLimitMaxRequests + 1 && !throttled; attempt += 1) {
    await fillSignIn(page, accounts.throttle.username, fakePassword());
    expectHttpError(401, portalPathname('/auth/login'));
    expectHttpError(429, portalPathname('/auth/login'));
    const response = await submit(page, signInButton(page), { pathname: portalPathname('/auth/login') });
    if (response.status() === 429) {
      throttled = response;
      forgetUnseen(401, portalPathname('/auth/login'));
    } else {
      assert(response.status() === 401, `wrong password ${attempt} returned ${response.status()}`);
      forgetUnseen(429, portalPathname('/auth/login'));
      await page.getByRole('alert').filter({ hasText: t('incorrect_username_or_password') }).waitFor();
    }
  }
  assert(throttled, `no 429 after ${settings.authRateLimitMaxRequests + 1} sign-ins`);
  assert(/^\d+$/.test(throttled.headers()['retry-after'] || ''), 'the throttle answer has no Retry-After');
  await page.getByRole('alert').waitFor();
  assert(await page.locator('input[name="password"]').count() === 0, 'the throttle notice still offers the sign-in form');
  await page.getByRole('link', { name: t('back_to_sign_in'), exact: true }).waitFor();
  await page.screenshot({ path: screenshotPath('patient-portal-session-throttled'), fullPage: true });
}

// ---- Step 5: idle session expiry ----
// Activity within the idle window must keep the same session alive beyond its original idle
// deadline. A full quiet window must still expire it and reject the copied old credential.
async function checkIdleExpiry(page, context) {
  const account = accounts.idle;
  const limitMs = settings.idleTimeoutSeconds * 1000;
  const verifiedPromise = page.waitForResponse((response) => response.request().method() === 'POST'
    && new URL(response.url()).pathname === portalPathname('/auth/mfa/verify'));
  verifiedPromise.catch(() => {});
  await signInWithEmailCode(page, account);
  const verified = await verifiedPromise;
  assert(verified.status() === 303, 'idle test did not establish its session through actual MFA');
  // This timestamp is AFTER the session cookie was issued and the dashboard loaded, so waiting
  // a whole limit from here conservatively crosses the session's original idle deadline.
  const signedInAt = Date.now();
  function serverDate(response) {
    const value = Date.parse(response.headers()['date'] || '');
    assert(Number.isFinite(value), 'idle test response has no real server Date header');
    return value;
  }
  const issuedServerAt = serverDate(verified);
  const cookie = (await context.cookies()).find((candidate) => candidate.name === settings.sessionCookieName);
  assert(cookie, 'no session cookie while signed in');
  // Halfway through the limit the session is alive.
  await wait(limitMs * 0.5);
  const midpoint = await open(page, '/portal/account');
  assert(atPath(page, portalPathname('/portal/account')), 'the session ended before the idle limit');
  assert(midpoint.status() === 200, 'midpoint account activity did not succeed');
  const midpointAt = Date.now();
  const midpointServerAt = serverDate(midpoint);
  console.log(JSON.stringify({ check: 'idle midpoint', sinceDashboardMs: midpointAt - signedInAt }));
  await wait(Math.max(0, signedInAt + limitMs + 5000 - Date.now()));
  const activeRequestAt = Date.now();
  assert(activeRequestAt - midpointAt < limitMs,
    'the test waited an idle window before its active-session request');
  const active = await open(page, '/portal');
  const activeServerAt = serverDate(active);
  assert(active.status() === 200 && !active.request().redirectedFrom()
    && atPath(page, portalPathname('/portal')),
  'normal activity did not keep the session alive beyond its original idle deadline');
  assert(activeServerAt - issuedServerAt > limitMs
    && activeServerAt - midpointServerAt < limitMs,
  'real server timing did not cross the original deadline inside the renewed idle window');
  assert((await page.locator('.signed-in-user').innerText()).trim() === account.username.toLowerCase()
    && (await context.cookies()).some((candidate) => candidate.name === settings.sessionCookieName
      && candidate.value === cookie.value), 'activity did not retain the same account and session');
  console.log(JSON.stringify({ check: 'active session beyond original idle deadline',
    sinceDashboardMs: activeRequestAt - signedInAt,
    sinceMidpointMs: activeRequestAt - midpointAt,
    serverSinceMfaMs: activeServerAt - issuedServerAt,
    serverSinceMidpointMs: activeServerAt - midpointServerAt, sameAccountAndCookie: true }));
  await page.screenshot({ path: screenshotPath('patient-portal-session-active-renewal'), fullPage: true });
  const lastPageAt = Date.now();
  // Idle for the whole limit after that page: the next request lands on sign-in and the old
  // cookie is dead.
  console.log(`Waiting ${Math.ceil(limitMs / 1000) + 5}s for the idle limit`);
  await wait(Math.max(0, lastPageAt + limitMs + 5000 - Date.now()));
  const expired = await open(page, '/portal');
  assert(atPath(page, portalPathname('/')), 'an idle session was not ended');
  await page.getByRole('heading', { name: t('sign_in_heading'), exact: true }).waitFor();
  assert(serverDate(expired) - activeServerAt >= limitMs,
    'the test did not leave a full quiet interval before checking expiry');
  assert(!(await context.cookies()).some((candidate) => candidate.name === settings.sessionCookieName),
    'quiet expiry did not clear the session cookie');
  await page.screenshot({ path: screenshotPath('patient-portal-session-expired-after-renewal'), fullPage: true });
  await context.addCookies([cookie]);
  await open(page, '/portal/account');
  assert(atPath(page, portalPathname('/')), 'the expired session cookie still opens the account page');
  assert(!(await context.cookies()).some((candidate) => candidate.name === settings.sessionCookieName),
    'the rejected expired replay cookie was not cleared');
  console.log(JSON.stringify({ check: 'renewed session quiet expiry and replay rejected',
    serverQuietMs: serverDate(expired) - activeServerAt, cookieCleared: true }));
}

// ---- Step 6: the page's idle sign-out (#149) ----
// What a patient sees: a warning 20 seconds before a 60 second limit (a third of it; a longer
// limit warns 60 seconds before), "Stay signed in" extends, plain activity extends without the
// button, a page that is hidden is blanked, and a page left alone leaves by itself for the sign-in
// page, which says why; Back does not bring the records back.
async function checkIdleSignOut(page, context) {
  const account = accounts.warning;
  const limitSeconds = settings.idleTimeoutSeconds;
  const leadSeconds = limitSeconds < 180 ? Math.floor(limitSeconds / 3) : 60;
  const warning = page.getByRole('alertdialog', { name: t('idle_warning_title'), exact: true });
  await signInWithEmailCode(page, account);
  const keepalivePath = portalPathname('/portal/session/keepalive');
  const keepalives = [];
  page.on('response', (response) => {
    if (response.request().method() === 'POST' && new URL(response.url()).pathname === keepalivePath) {
      keepalives.push(response);
    }
  });

  // The page is told how long is left, in seconds, and its limit.
  const given = await page.evaluate(() => ({
    remaining: Number(document.getElementById('portal-idle-config').dataset.idleRemainingSeconds),
    limit: Number(document.getElementById('portal-idle-config').dataset.idleLimitSeconds),
  }));
  assert(given.limit === limitSeconds, `the page's idle limit is ${given.limit}, not ${limitSeconds}`);
  assert(given.remaining > limitSeconds - 15 && given.remaining <= limitSeconds,
    `the page was told ${given.remaining} s left of a ${limitSeconds} s limit`);
  const loadedAt = Date.now();

  // No warning early; then it opens, with the countdown, the page behind inert, focus on Stay.
  await wait(Math.max(0, (limitSeconds - leadSeconds) * 500));
  assert(await warning.count() === 0 || !(await warning.isVisible()), 'the warning opened too early');
  await warning.waitFor({ state: 'visible', timeout: (limitSeconds - leadSeconds + 15) * 1000 });
  assert(Date.now() - loadedAt > (limitSeconds - leadSeconds - 5) * 1000, 'the warning opened before its time');
  assert(/\d+/.test(await page.locator('#portal-idle-body').innerText()), 'the warning gives no countdown');
  assert(await page.locator('.app-shell').evaluate((shell) => shell.inert === true),
    'the page behind the warning is not inert');
  const stay = warning.getByRole('button', { name: t('idle_stay_signed_in'), exact: true });
  assert(await stay.evaluate((button) => button === document.activeElement), 'focus is not on Stay signed in');
  await page.screenshot({ path: screenshotPath('patient-portal-idle-warning'), fullPage: true });

  // Stay signed in: one keep-alive, the warning closes, and the new number of seconds is the limit.
  await stay.click();
  await warning.waitFor({ state: 'hidden' });
  assert(keepalives.length === 1 && keepalives[0].status() === 200, 'Stay signed in did not extend the session');
  const answer = await keepalives[0].json();
  assert(answer.remaining_seconds > limitSeconds - 5 && answer.remaining_seconds <= limitSeconds,
    `the keep-alive answered ${answer.remaining_seconds} s`);
  assert(keepalives[0].headers()['cache-control'] === 'no-store', 'the keep-alive answer may be cached');
  assert(atPath(page, portalPathname('/portal')), 'Stay signed in left the page');

  // Plain activity keeps the session past a whole limit, with no warning and no button.
  const activeFrom = Date.now();
  while (Date.now() - activeFrom < (limitSeconds + 10) * 1000) {
    await page.mouse.move(100 + (Date.now() % 200), 200);
    await wait(12000);
    assert(await warning.count() === 0 || !(await warning.isVisible()), 'the warning opened while the patient was active');
  }
  assert(keepalives.length >= 3, `activity sent ${keepalives.length - 1} keep-alives`);
  assert(keepalives.every((response) => response.status() === 200), 'a keep-alive was refused');
  assert(atPath(page, portalPathname('/portal')), 'the page left while the patient was active');
  assert(await page.locator('.signed-in-user').innerText() === account.username.toLowerCase(),
    'the session did not survive a whole limit of activity');

  // A hidden page is blanked, and is fetched afresh (not shown as it was) when it comes back.
  // Headless Chromium has no real hidden state, so the page is given the events a browser sends.
  const blankAfterSeconds = Math.min(120, Math.max(5, Math.floor(limitSeconds / 2)));
  await page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await page.locator('body[data-idle-blank]').waitFor({ state: 'attached', timeout: (blankAfterSeconds + 15) * 1000 });
  assert(await page.locator('.app-shell').evaluate((shell) => getComputedStyle(shell).display === 'none'),
    'a hidden page was not blanked');
  const reloaded = page.waitForEvent('framenavigated', { predicate: (frame) => frame === page.mainFrame() });
  reloaded.catch(() => {});
  await page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await reloaded;
  await page.waitForLoadState('load');
  assert(await page.locator('body[data-idle-blank]').count() === 0, 'the page came back still blank');
  assert(atPath(page, portalPathname('/portal')), 'a page that came back left the portal');

  // Left alone, it leaves by itself, for a sign-in page that says why.
  const quietFrom = Date.now();
  await page.waitForURL((url) => url.pathname === portalPathname('/') && url.searchParams.get('signed_out') === 'idle',
    { timeout: (limitSeconds + 20) * 1000 });
  assert(Date.now() - quietFrom > (limitSeconds - 15) * 1000, 'the page left before the idle limit');
  await page.getByRole('heading', { name: t('sign_in_heading'), exact: true }).waitFor();
  await page.getByText(t('signed_out_idle_notice'), { exact: true }).waitFor();
  assert(await page.locator('.signed-in-user').count() === 0, 'the sign-in page shows the signed-in page');
  await page.screenshot({ path: screenshotPath('patient-portal-idle-signed-out'), fullPage: true });

  // Back does not return to the records, and the server holds the session as ended.
  // The entry before is the answer to the sign-in code's POST, which the browser cannot show again
  // (net::ERR_CACHE_MISS, as it must be: the page is no-store): either that error or a sign-in
  // page, never the records.
  await page.goBack({ waitUntil: 'commit' }).catch((error) => {
    assert(String(error.message).includes('ERR_CACHE_MISS'), `Back failed unexpectedly: ${error.message}`);
  });
  assert(await page.locator('.signed-in-user').count() === 0 && await page.locator('.module-nav').count() === 0,
    'Back brought the signed-in page back');
  // The page is told whole seconds, rounded down, so it may leave up to a second before the server
  // ends the session (never after): give the server that second and a little more.
  await wait(3000);
  await open(page, '/portal');
  assert(atPath(page, portalPathname('/')), 'the idle session still opens the dashboard');

  // The reason is a whitelist: any other value shows no notice, and nothing is echoed.
  await open(page, '/?signed_out=%3Cb%3Eoops%3C%2Fb%3E');
  assert(await page.getByText(t('signed_out_idle_notice'), { exact: true }).count() === 0,
    'an unknown signed_out reason showed the notice');
  // The language links carry the page's own address, percent-encoded, as they always did; the
  // value is never markup (no <b> element) and never a notice.
  assert(await page.locator('b', { hasText: 'oops' }).count() === 0
    && await page.locator('.form-notice').count() === 0, 'an unknown signed_out reason was echoed');
  console.log(JSON.stringify({ check: 'idle sign-out', limitSeconds, leadSeconds,
    keepalives: keepalives.length, leftByItself: true, backShowsNoRecords: true }));
}

async function checkIdleAcrossTabs(browser) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: 'en-CA' });
  context.setDefaultTimeout(15_000);
  watchContext(context, 'idle-tabs');
  const limitSeconds = settings.idleTimeoutSeconds;
  const leadSeconds = Math.floor(limitSeconds / 3);
  const blankAfterSeconds = Math.max(5, Math.floor(limitSeconds / 2));
  try {
    const observer = await context.newPage();
    const active = await context.newPage();
    watchPage(observer, 'idle-tabs-observer');
    watchPage(active, 'idle-tabs-active');
    // The clock belongs to this context. Both documents use it, while the server and the
    // other session journeys keep real time.
    const now = Date.now();
    await observer.clock.install({ time: now });
    await observer.clock.pauseAt(now + 60_000);
    await signInWithEmailCode(observer, accounts.warning);
    await open(active, '/portal');
    assert(atPath(active, portalPathname('/portal')), 'the other tab did not share the signed-in session');

    const warning = (page) => page.getByRole('alertdialog', { name: t('idle_warning_title'), exact: true });
    const keepalivePath = portalPathname('/portal/session/keepalive');
    const isKeepalive = (request) => request.method() === 'POST' && new URL(request.url()).pathname === keepalivePath;
    let observerKeepalives = 0;
    let observerNavigations = 0;
    observer.on('request', (request) => {
      if (isKeepalive(request)) observerKeepalives += 1;
    });
    observer.on('framenavigated', (frame) => {
      if (frame === observer.mainFrame()) observerNavigations += 1;
    });

    await observer.clock.runFor((limitSeconds - leadSeconds + 2) * 1000);
    await warning(observer).waitFor({ state: 'visible' });
    await warning(active).waitFor({ state: 'visible' });
    const renewal = active.waitForResponse((response) => isKeepalive(response.request()));
    renewal.catch(() => {});
    // Use the newer tab for the existing CSRF form token and exercise actual pointer activity.
    await active.mouse.move(140, 150);
    const renewed = await renewal;
    assert(renewed.status() === 200 && renewed.headers()['cache-control'] === 'no-store',
      'activity in the newer tab did not get a fresh keep-alive');
    await warning(observer).waitFor({ state: 'hidden' });
    await warning(active).waitFor({ state: 'hidden' });
    await observer.clock.runFor((leadSeconds + 1) * 1000);
    assert(await observer.locator('.signed-in-user').isVisible()
      && observerKeepalives === 0 && observerNavigations === 0,
    'the other tab did not stay signed in past its original deadline on the shared renewal');

    // Headless Chromium does not hide a tab when it loses focus. Send the browser event and
    // advance the real client code to the point where it conceals that background page.
    const visibility = (state) => observer.evaluate((value) => {
      Object.defineProperty(document, 'visibilityState', { value, configurable: true });
      document.dispatchEvent(new Event('visibilitychange'));
    }, state);
    await visibility('hidden');
    await observer.clock.runFor((blankAfterSeconds + 1) * 1000);
    assert(await observer.locator('body[data-idle-blank]').count() === 1
      && !(await observer.locator('.app-shell').isVisible()), 'the hidden tab was still showing the dashboard');

    // Return to the old document during the real logout message, just after its idle handler
    // starts leaving and before the browser can commit the navigation.
    const signInPath = portalPathname('/');
    const returnMarker = 'idle-tabs-returned-after-logout';
    await observer.evaluate((marker) => {
      sessionChannel.addEventListener('message', (message) => {
        if (message.data !== 'ended') return;
        Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true });
        document.dispatchEvent(new Event('visibilitychange'));
        const stayedBlank = document.body.hasAttribute('data-idle-blank')
          && getComputedStyle(document.querySelector('.app-shell')).display === 'none';
        console.log(`${marker} ${stayedBlank}`);
      });
    }, returnMarker);
    const returned = observer.waitForEvent('console', {
      predicate: (message) => message.text().startsWith(returnMarker),
      timeout: 15_000,
    });
    returned.catch(() => {});
    const logout = await submit(active, warning(active).getByRole('button', { name: t('logout'), exact: true }),
      { pathname: portalPathname('/portal/logout') });
    assert(logout.status() === 303 && atPath(active, signInPath), 'the active tab did not sign out');
    assert((await returned).text() === `${returnMarker} true`,
      'showing the signed-out tab revealed the old dashboard');
    await observer.getByRole('heading', { name: t('sign_in_heading'), exact: true }).waitFor({ timeout: 15_000 });
    assert(atPath(observer, signInPath) && await observer.locator('.signed-in-user, .module-nav').count() === 0,
      'the second tab did not finish on a clean sign-in page');
    assert(!(await context.cookies()).some((cookie) => cookie.name === settings.sessionCookieName),
      'signing out left the shared session cookie behind');
    console.log(JSON.stringify({ check: 'idle sign-out across tabs', sharedRenewal: true, hiddenDashboardStayedBlank: true }));
  } finally {
    await context.close();
  }
}

(async () => {
  mkdirSync(screenshotDir, { recursive: true, mode: 0o700 });
  const browser = await chromium.launch({
    executablePath: chromePath || undefined,
    headless: true,
  });
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: 'en-CA' });
  watchContext(context, 'main');
  const page = await context.newPage();
  watchPage(page, 'main');
  try {
    if (selectedSteps.includes('maintenance')) await checkMaintenanceLocale(page, context);
    if (runs('sms')) await checkSmsSignInAndResend(page, context);
    if (runs('phone')) await checkPhoneChange(page, context);
    if (runs('locales')) await checkLocales(page, context);
    if (runs('idle')) await checkIdleExpiry(page, context);
    if (runs('signout')) await checkIdleSignOut(page, context);
    if (runs('signout-tabs')) await checkIdleAcrossTabs(browser);
    if (runs('notices')) await checkNoticePages(page);
    const unseen = expectedErrors.filter((candidate) => !candidate.seen);
    assert(unseen.length === 0,
      `expected HTTP errors never happened: ${unseen.map((e) => `${e.status} ${e.pathname}`).join(', ')}`);
    assert(badResponses.length === 0, `unexpected HTTP errors: ${JSON.stringify(badResponses)}`);
    assert(browserIssues.length === 0, `browser issues: ${browserIssues.join('; ')}`);
    console.log(`Patient portal session Playwright checks passed${selectedSteps.length ? ` (steps: ${selectedSteps.join(', ')})` : ''}`);
  } finally {
    await browser.close();
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
