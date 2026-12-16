#!/usr/bin/env node
/*
 * Browser playtest for a successful password-reveal answer that arrives late (carlos-emr/mycarlos#194,
 * first item).
 *
 * The patient asks to reveal a document password; the portal has already answered successfully
 * (the passphrase is in the answer) but the answer is held on its way to the page. While it is held
 * the session ends or the page goes away. The held answer is then released. What must be true:
 * the password is never put on the page after that, it is in no part of the page's markup, and the
 * Reveal button is usable again. Nothing is mocked but the timing: the real portal answers, the
 * browser holds the answer (Playwright `route.fetch`, then `route.fulfill` on release).
 *
 * Starts its own throwaway portal for each scenario that signs out (tests/serve_large_browser.py:
 * an in-memory database, the FAKE patient signed in with the large history of tests/seed_large.py,
 * 320 email passwords), so it needs no running server and touches no real data:
 *
 *   npm run test:patient-portal-reveal-race-playwright
 *
 * Optional environment:
 *   PORTAL_PYTHON=python        the interpreter with the portal's dependencies
 *   PORTAL_REVEAL_RACE_PORT=8441  first of the ports it uses (one per throwaway portal); by default
 *                                 each portal gets a free port the system picks. A port that is
 *                                 not free is refused with a message, never shared with a server
 *                                 that is already there
 *   PORTAL_SCREENSHOT_DIR=/tmp  where reveal-race-summary.json goes
 *   PORTAL_CHROME_PATH=/path/to/chrome-or-chromium
 *   PORTAL_REVEAL_RACE_CONTROLS=1  also run the controls: portal.js served with its late-answer guard
 *                                 removed (A, C1), and idle-session.js without its call that
 *                                 conceals what is revealed (G); each scenario must then fail
 *
 * Scenarios, at 1280x800 and at 390x844:
 *   A   sign out in this tab while the answer is held (the logout request itself is held too, so
 *       the page is still there when the answer arrives)
 *   B   sign out in another tab of the browser while the answer is held
 *   C1  the page is hidden when the answer arrives
 *   C2  a revealed password on a page left hidden for more than the limit
 *   D1  the page is left (a link) while the answer is held, then Back
 *   D2  a revealed password, the page is left, then Back (back/forward cache when the browser
 *       keeps the page; it is reported which happened)
 *   D3  a revealed password, then a reload
 *   E   control: an answer that is not held shows the password, and nothing of it is kept in
 *       localStorage or sessionStorage
 *   G   the page's own idle sign-out fires while the answer is held and the sign-in page is slow
 *
 * Limit: headless Chromium has no real hidden state, so C1 and C2 give the page the events and the
 * `visibilityState` a browser reports for a hidden tab (as the session check does).
 */

const { spawn } = require('node:child_process');
const { mkdirSync, readFileSync, writeFileSync, existsSync, rmSync } = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright');

const pythonCommand = process.env.PORTAL_PYTHON || 'python';
// null: each throwaway portal gets a free port picked by the system.
const firstPort = process.env.PORTAL_REVEAL_RACE_PORT ? Number(process.env.PORTAL_REVEAL_RACE_PORT) : null;
const screenshotDir = path.resolve(process.env.PORTAL_SCREENSHOT_DIR || os.tmpdir());
const chromePath = process.env.PORTAL_CHROME_PATH || process.env.CHROME_PATH || '';
const withControls = process.env.PORTAL_REVEAL_RACE_CONTROLS === '1';
// The seeded FAKE patient's own password (tests/support.py STRONG_PASSWORD): the step-up the
// Reveal button asks for.
const STEP_UP_PASSWORD = 'Stronger1!word';
// PORTAL_REVEAL_RACE_ONLY=A,G runs just those scenarios at the first size; _TRACE=1 names each step.
const only = (process.env.PORTAL_REVEAL_RACE_ONLY || '').split(',').filter(Boolean);
const trace = process.env.PORTAL_REVEAL_RACE_TRACE === '1';
function step(text) {
  if (trace) console.log(`  . ${text}`);
}
const SIZES = [
  { name: '1280', viewport: { width: 1280, height: 800 } },
  { name: '390', viewport: { width: 390, height: 844 } },
].slice(0, only.length ? 1 : 2);
let nextPort = firstPort;

// Binds the port for a moment to learn whether it is free (0: any free port), and returns it.
function probePort(port) {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(port, '127.0.0.1', () => {
      const { port: got } = probe.address();
      probe.close(() => resolve(got));
    });
  });
}

async function choosePort() {
  if (firstPort === null) return probePort(0);
  const port = nextPort;
  nextPort += 1;
  try {
    return await probePort(port);
  } catch (error) {
    throw new Error(
      `port ${port} is not free (${error.code || error.message}): stop whatever uses it, or set `
      + 'PORTAL_REVEAL_RACE_PORT to another port, or unset it to let the system pick');
  }
}

// The throwaway portals still running: they are stopped at exit and on a signal, so a run that is
// interrupted never leaves one behind.
const liveServers = new Set();
function killLiveServers() {
  for (const server of liveServers) {
    try { server.kill('SIGKILL'); } catch { /* already gone */ }
  }
}
process.on('exit', killLiveServers);
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    killLiveServers();
    process.exit(130);
  });
}

// Stops one portal and waits until it has gone (SIGKILL if it ignores SIGTERM for 5 s).
async function stopServer(server) {
  if (server.exitCode === null && server.signalCode === null) {
    const exited = new Promise((resolve) => server.once('exit', resolve));
    server.kill('SIGTERM');
    const forced = setTimeout(() => server.kill('SIGKILL'), 5000);
    await exited;
    clearTimeout(forced);
  }
  liveServers.delete(server);
}
// No scenario may hold the run: each has this long, then it fails with a sentence.
const SCENARIO_LIMIT_MS = 120000;

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

async function waitUntil(test, what, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (!test()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

async function waitForServer(url, server) {
  const deadline = Date.now() + 120000;
  for (;;) {
    if (server.exitCode !== null) throw new Error('the throwaway portal exited before it was ready');
    try {
      const response = await fetch(url);
      if (response.ok) return;
    } catch {
      // not up yet
    }
    if (Date.now() > deadline) throw new Error('the throwaway portal did not start in 120 s');
    await new Promise((resolve) => setTimeout(resolve, 300));
  }
}

// One throwaway portal with a signed-in session, for as long as `scenario` runs.
async function withPortal(scenario) {
  const port = await choosePort();
  const origin = `http://127.0.0.1:${port}`;
  const fixturePath = path.join(os.tmpdir(), `patient-portal-reveal-race-${process.pid}-${port}.json`);
  const server = spawn(
    pythonCommand,
    [path.join(__dirname, '..', 'tests', 'serve_large_browser.py'), fixturePath, String(port)],
    { stdio: ['ignore', 'inherit', 'inherit'], cwd: path.join(__dirname, '..') },
  );
  liveServers.add(server);
  try {
    await waitForServer(`${origin}/`, server);
    assert(existsSync(fixturePath), 'the throwaway portal wrote no session fixture');
    return await scenario(origin, JSON.parse(readFileSync(fixturePath, 'utf8')));
  } finally {
    await stopServer(server);
    // The fixture holds the FAKE patient's session cookie: it goes with the portal that issued it.
    rmSync(fixturePath, { force: true });
  }
}

// A page that carries the signed-in cookie. A `mutation` serves one of the portal's scripts with one
// protection taken out (the controls), to prove a scenario can fail.
const MUTATIONS = {
  // A late answer is shown whatever happened meanwhile.
  guardless: [
    'portal.js',
    'if (generation !== revealGeneration || document.visibilityState === "hidden") {',
    'if (false) {',
  ],
  // Another tab's sign-out no longer conceals this page.
  nochannel: ['portal.js', 'if (message.data === "ended") {', 'if (false) {'],
  // The idle sign-out no longer tells portal.js to conceal what is revealed or on its way (#277).
  idleunguarded: ['idle-session.js', 'if (typeof concealRevealed === "function") {', 'if (false) {'],
};

async function openPortal(browser, size, origin, fixture, { mutation = '' } = {}) {
  const context = await browser.newContext({ viewport: size.viewport });
  await context.addCookies([{
    name: fixture.cookie_name, value: fixture.cookie_value, domain: '127.0.0.1', path: '/portal',
    httpOnly: true, sameSite: 'Strict',
  }]);
  if (mutation) {
    const [file, from, to] = MUTATIONS[mutation];
    await context.route(`**/static/${file}*`, async (route) => {
      const response = await route.fetch();
      const source = await response.text();
      const mutated = source.replace(from, to);
      assert(mutated !== source, `the ${mutation} control could not find its line in ${file}`);
      step(`the ${mutation} control served ${file} with its line taken out`);
      await route.fulfill({ response, body: mutated });
    });
  }
  const page = await context.newPage();
  page.setDefaultTimeout(30000);
  await watchPage(page);
  await page.addInitScript(() => {
    window.addEventListener('pageshow', (event) => {
      window.__pageshows = (window.__pageshows || []).concat(Boolean(event.persisted));
    });
  });
  return { context, page };
}

const REVEAL_PAGE = '/portal/email-passwords';

async function openDashboard(page, origin) {
  await page.goto(`${origin}${REVEAL_PAGE}`, { waitUntil: 'load' });
  await page.locator('button[data-reveal-url]').first().waitFor({ state: 'visible' });
}

// Types the step-up password and presses the first Reveal. With `hold`, the answer is fetched
// (the portal has answered successfully) and kept until `release()`.
async function reveal(page, { hold }) {
  const gate = deferred();
  const state = { answered: null, released: false };
  await page.route(/\/portal\/email-passwords\/\d+\/reveal$/, async (route) => {
    const response = await route.fetch();
    state.answered = await response.json();
    if (hold) await gate.promise;
    try {
      await route.fulfill({ response });
    } catch {
      // the page has gone, which is the point of some scenarios
    }
  });
  const button = page.locator('button[data-reveal-url]').first();
  const targetId = await button.getAttribute('data-reveal-target');
  const label = (await button.textContent()).trim();
  const target = page.locator(`#${targetId}`);
  const before = (await target.textContent()).trim();
  await page.locator('#email-password-step-up').fill(STEP_UP_PASSWORD);
  await button.click();
  await waitUntil(() => state.answered !== null, 'the portal to answer the reveal');
  assert(typeof state.answered.passphrase === 'string' && state.answered.passphrase.length >= 8,
    'the portal did not answer the reveal with a passphrase');
  // The page's own reporter needs the password to look for it. A binding's answer is delivered by
  // an evaluate, which waits while a navigation is held, so it is handed over before that.
  const secret = state.answered.passphrase;
  await page.addInitScript((value) => { window.__revealSecretValue = value; }, secret);
  await page.evaluate((value) => { window.__revealSecretValue = value; }, secret);
  return {
    button, target, targetId, label, before,
    passphrase: state.answered.passphrase,
    release() { state.released = true; gate.resolve(); },
  };
}

async function settle(page) {
  await page.waitForTimeout(700);
}

// While a navigation request is held (sign-out, idle sign-out), Playwright's evaluate and a raw
// DevTools evaluate both wait for that navigation, although the old document keeps running. So
// the page reports on itself: a timer in the page (a real one, taken before any fake clock) posts
// the Reveal box's state to this process through a binding, and the check reads the latest
// report. The page also learns the revealed password from the binding's answer, to tell whether
// it ever appeared in the markup.
const watchers = new WeakMap();
async function watchPage(page) {
  const watch = { secret: '', latest: null, leaked: false };
  watchers.set(page, watch);
  await page.exposeBinding('__revealState', (_source, report) => {
    if (report.markupHasSecret) watch.leaked = true;
    watch.latest = { ...report, at: Date.now() };
  });
  await page.addInitScript(() => {
    if (window.__revealWatching) return;
    window.__revealWatching = true;
    const realSetInterval = window.setInterval.bind(window);
    realSetInterval(() => {
      try {
        const button = document.querySelector('button[data-reveal-url]');
        const box = button ? document.getElementById(button.getAttribute('data-reveal-target')) : null;
        const secret = window.__revealSecretValue || '';
        // Not awaited: the binding's answer would wait for a held navigation.
        window.__revealState({
          blank: document.body.hasAttribute('data-idle-blank'),
          markupHasSecret: Boolean(secret) && document.documentElement.outerHTML.includes(secret),
          shown: box ? (box.textContent || '').trim() : null,
          text: button ? (button.textContent || '').trim() : null,
          enabled: button ? !button.disabled : false,
          hidden: button ? button.getClientRects().length === 0 : true,
        });
      } catch {
        // the document is going away
      }
    }, 100);
  });
  return watch;
}

// The next report the page sends after now.
async function freshReport(page, where) {
  const watch = watchers.get(page);
  const since = Date.now();
  const deadline = since + 10000;
  while (!(watch.latest && watch.latest.at > since)) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${where}: the page to report`);
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  return watch.latest;
}

// The password is nowhere on the page, the box is as it was, and Reveal can be pressed again.
// `requireVisible: false` is for a page that was blanked on purpose (idle sign-out, hidden too
// long): its whole app shell is display:none, so the button cannot be seen, only be ready.
async function assertConcealed(page, held, where, { requireVisible = true } = {}) {
  step(`${where}: reading the page`);
  const state = await freshReport(page, where);
  assert(!state.markupHasSecret, `${where}: the password is in the page's markup`);
  assert(state.shown === held.before, `${where}: the password box reads "${state.shown}", not "${held.before}"`);
  assert(state.enabled && state.text === held.label,
    `${where}: the Reveal button is "${state.text}" (${state.enabled ? 'enabled' : 'disabled'})`);
  if (requireVisible) {
    assert(!state.hidden, `${where}: the Reveal button is hidden`);
  }
}

function assertNeverShown(page, where) {
  assert(!watchers.get(page).leaked, `${where}: the password was in the page's markup at some moment`);
}

// A wait that fails with a sentence instead of hanging the whole run.
async function within(promise, ms, what) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`timed out waiting for ${what}`)), ms); }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function closeQuietly(context) {
  try {
    await context.close();
  } catch {
    // the browser is already gone
  }
}

// Follows the first visible link into the portal that is not this page (a module link, the brand
// link, or on a phone the "Dashboard" way back). A link may be written relative or in full (the
// templates' url_for gives the full address), so each one is resolved and must be on this origin.
async function leavePage(page) {
  const here = new URL(page.url());
  const links = page.locator('a[href]:visible');
  const count = await links.count();
  for (let index = 0; index < count; index += 1) {
    const href = await links.nth(index).getAttribute('href');
    const target = href && new URL(href, here);
    if (target && target.origin === here.origin && target.pathname.startsWith('/portal')
      && target.pathname !== here.pathname && !target.pathname.includes('logout')) {
      await links.nth(index).click();
      await page.waitForURL((url) => url.pathname !== here.pathname);
      return;
    }
  }
  throw new Error('no visible portal link leads away from this page');
}

async function setVisibility(page, state) {
  await page.evaluate((value) => {
    Object.defineProperty(document, 'visibilityState', { value, configurable: true });
    document.dispatchEvent(new Event('visibilitychange'));
  }, state);
}

async function cookieGone(context, fixture) {
  const cookies = await context.cookies();
  return !cookies.some((cookie) => cookie.name === fixture.cookie_name && cookie.value);
}

const scenarios = {
  // A: signing out in this tab. The logout request is held too, so the page is still in front of
  // the patient when the held answer arrives.
  async A(browser, size, origin, fixture, options) {
    const { context, page } = await openPortal(browser, size, origin, fixture, options);
    try {
      await openDashboard(page, origin);
      const logoutGate = deferred();
      const logoutSeen = deferred();
      await page.route('**/portal/logout', async (route) => {
        logoutSeen.resolve();
        await logoutGate.promise;
        await route.continue();
      });
      step('A: reveal held');
      const held = await reveal(page, { hold: true });
      step('A: clicking sign out');
      // noWaitAfter: the logout request is held on purpose, so the click must not wait for it.
      await page.locator('form[action$="/portal/logout"] button:visible').first().click({ noWaitAfter: true });
      step('A: waiting for the logout request');
      await within(logoutSeen.promise, 10000, 'the logout request');
      step('A: checking concealed while signing out');
      await assertConcealed(page, held, 'A, while signing out');
      step('A: releasing the held answer');
      held.release();
      await settle(page);
      step('A: checking after the answer');
      await assertConcealed(page, held, 'A, after the held answer arrived');
      assertNeverShown(page, 'A');
      logoutGate.resolve();
      await page.waitForURL((url) => !url.pathname.startsWith('/portal'));
      assert(await cookieGone(context, fixture), 'A: the session cookie is still there after sign-out');
      assert(!(await page.content()).includes(held.passphrase), 'A: the sign-in page holds the password');
      return 'held answer dropped; page concealed; signed out';
    } finally {
      await closeQuietly(context);
    }
  },

  // B: signing out in another tab of the same browser.
  async B(browser, size, origin, fixture, options) {
    const { context, page } = await openPortal(browser, size, origin, fixture, options);
    try {
      // The other tab's sign-out also sends this tab to the sign-in page. That navigation is held
      // so that this document is still there when the held answer arrives.
      const leaveGate = deferred();
      const leaveHeld = deferred();
      page.on('requestfailed', (request) => step(`B: request failed ${request.url().slice(-40)}`));
      page.on('console', (message) => step(`B: console ${message.text().slice(0, 100)}`));
      await page.route('**/*', async (route) => {
        if (route.request().isNavigationRequest() && !route.request().url().endsWith(REVEAL_PAGE)) {
          leaveHeld.resolve();
          await leaveGate.promise;
        }
        await route.fallback();
      });
      await openDashboard(page, origin);
      const held = await reveal(page, { hold: true });
      const other = await context.newPage();
      await other.goto(`${origin}${REVEAL_PAGE}`, { waitUntil: 'load' });
      await other.locator('form[action$="/portal/logout"] button:visible').first().click();
      await other.waitForURL((url) => !url.pathname.startsWith('/portal'));
      assert(await cookieGone(context, fixture), 'B: the session cookie is still there after sign-out');
      await within(leaveHeld.promise, 10000, 'this tab to start leaving after the other tab signed out');
      await assertConcealed(page, held, 'B, after the other tab signed out', { requireVisible: false });
      held.release();
      await settle(page);
      step(`B: last report ${JSON.stringify(watchers.get(page).latest)}`);
      await assertConcealed(page, held, 'B, after the held answer arrived', { requireVisible: false });
      assertNeverShown(page, 'B');
      leaveGate.resolve();
      return 'held answer dropped; this tab concealed by the other tab\'s sign-out';
    } finally {
      await closeQuietly(context);
    }
  },

  // C1: the page is hidden when the held answer arrives.
  async C1(browser, size, origin, fixture, options) {
    const { context, page } = await openPortal(browser, size, origin, fixture, options);
    try {
      await openDashboard(page, origin);
      const held = await reveal(page, { hold: true });
      await setVisibility(page, 'hidden');
      held.release();
      await settle(page);
      await assertConcealed(page, held, 'C1, the answer arrived while hidden');
      await setVisibility(page, 'visible');
      await assertConcealed(page, held, 'C1, after the page was shown again');
      return 'answer dropped while hidden; nothing appeared on return';
    } finally {
      await closeQuietly(context);
    }
  },

  // C2: a revealed password on a page left hidden past the limit (a fake clock runs the minutes).
  async C2(browser, size, origin, fixture, options) {
    const { context, page } = await openPortal(browser, size, origin, fixture, options);
    try {
      await page.clock.install();
      await openDashboard(page, origin);
      const shown = await reveal(page, { hold: false });
      await waitUntil(() => true, 'nothing');
      await page.waitForFunction(
        ([id, passphrase]) => document.getElementById(id).textContent === passphrase,
        [shown.targetId, shown.passphrase],
      );
      await setVisibility(page, 'hidden');
      await page.clock.fastForward(30 * 1000);
      assert((await shown.target.textContent()).trim() === shown.passphrase,
        'C2: a page hidden for only 30 s already lost the password');
      await page.clock.fastForward(100 * 1000);
      await assertConcealed(page, shown, 'C2, after the page was hidden for 130 s', { requireVisible: false });
      await setVisibility(page, 'visible');
      return 'shown at 30 s hidden; concealed by 130 s hidden';
    } finally {
      await closeQuietly(context);
    }
  },

  // D1: the page is left while the answer is held, then the patient comes Back.
  async D1(browser, size, origin, fixture, options) {
    const { context, page } = await openPortal(browser, size, origin, fixture, options);
    try {
      await openDashboard(page, origin);
      const held = await reveal(page, { hold: true });
      await leavePage(page);
      held.release();
      await settle(page);
      await page.goBack({ waitUntil: 'load' });
      await page.locator('button[data-reveal-url]').first().waitFor({ state: 'visible' });
      const shows = await page.evaluate(() => window.__pageshows || []);
      await assertConcealed(page, held, 'D1, after Back');
      return `nothing restored after Back (page shown ${JSON.stringify(shows)})`;
    } finally {
      await closeQuietly(context);
    }
  },

  // D2: a revealed password, the page is left, then Back.
  async D2(browser, size, origin, fixture, options) {
    const { context, page } = await openPortal(browser, size, origin, fixture, options);
    try {
      await openDashboard(page, origin);
      const shown = await reveal(page, { hold: false });
      await page.waitForFunction(
        ([id, passphrase]) => document.getElementById(id).textContent === passphrase,
        [shown.targetId, shown.passphrase],
      );
      await leavePage(page);
      await page.goBack({ waitUntil: 'load' });
      await page.locator('button[data-reveal-url]').first().waitFor({ state: 'visible' });
      const shows = await page.evaluate(() => window.__pageshows || []);
      await assertConcealed(page, shown, 'D2, after Back');
      return `concealed after Back; ${shows.includes(true) ? 'restored from the back/forward cache' : 'reloaded (not kept in the cache)'}`;
    } finally {
      await closeQuietly(context);
    }
  },

  // D3: a revealed password, then a reload.
  async D3(browser, size, origin, fixture, options) {
    const { context, page } = await openPortal(browser, size, origin, fixture, options);
    try {
      await openDashboard(page, origin);
      const shown = await reveal(page, { hold: false });
      await page.waitForFunction(
        ([id, passphrase]) => document.getElementById(id).textContent === passphrase,
        [shown.targetId, shown.passphrase],
      );
      await page.reload({ waitUntil: 'load' });
      await page.locator('button[data-reveal-url]').first().waitFor({ state: 'visible' });
      await assertConcealed(page, shown, 'D3, after a reload');
      return 'concealed after a reload';
    } finally {
      await closeQuietly(context);
    }
  },

  // E: the control that the password is shown when nothing is held, and kept nowhere.
  async E(browser, size, origin, fixture, options) {
    const { context, page } = await openPortal(browser, size, origin, fixture, options);
    try {
      await openDashboard(page, origin);
      const shown = await reveal(page, { hold: false });
      await page.waitForFunction(
        ([id, passphrase]) => document.getElementById(id).textContent === passphrase,
        [shown.targetId, shown.passphrase],
      );
      assert(await shown.button.isHidden(), 'E: the Reveal button stayed after the password was shown');
      const kept = await page.evaluate((passphrase) => ({
        local: JSON.stringify({ ...localStorage }).includes(passphrase),
        session: JSON.stringify({ ...sessionStorage }).includes(passphrase),
        cookie: document.cookie.includes(passphrase),
        history: JSON.stringify(history.state || '').includes(passphrase),
      }), shown.passphrase);
      assert(!kept.local && !kept.session && !kept.cookie && !kept.history,
        `E: the password was kept in the browser (${JSON.stringify(kept)})`);
      return 'password shown when not held; kept in no browser storage';
    } finally {
      await closeQuietly(context);
    }
  },

  // G: the page's own idle sign-out fires while the answer is held and the sign-in page is slow.
  async G(browser, size, origin, fixture, options) {
    const { context, page } = await openPortal(browser, size, origin, fixture, options);
    try {
      await page.clock.install();
      const navigationGate = deferred();
      const navigationHeld = deferred();
      await page.route('**/*', async (route) => {
        if (route.request().isNavigationRequest() && route.request().url() !== `${origin}${REVEAL_PAGE}`) {
          navigationHeld.resolve();
          await navigationGate.promise;
        }
        // Not continue(): a page's route would otherwise keep the context's route (a control's
        // altered script) from ever seeing the request.
        await route.fallback();
      });
      await openDashboard(page, origin);
      const held = await reveal(page, { hold: true });
      step('G: fast-forwarding 11 minutes');
      await within(page.clock.fastForward(11 * 60 * 1000), 20000, 'the clock to fast-forward');
      step('G: waiting for the idle sign-out navigation');
      try {
        await within(navigationHeld.promise, 15000, 'the idle sign-out to leave the page');
      } catch (error) {
        const state = await freshReport(page, 'G').catch(() => null);
        throw new Error(`G: ${error.message} (page report: ${JSON.stringify(state)})`);
      }
      assert((await freshReport(page, 'G')).blank, 'G: the idle sign-out did not blank the page');
      held.release();
      await settle(page);
      await assertConcealed(page, held, 'G, after the held answer arrived on the blanked page',
        { requireVisible: false });
      assertNeverShown(page, 'G');
      navigationGate.resolve();
      return 'idle sign-out: held answer dropped; nothing put on the blanked page';
    } finally {
      await closeQuietly(context);
    }
  },
};

// Which scenarios share a portal: the ones that sign the session out each need their own.
const OWN_PORTAL = new Set(['A', 'B']);

async function runScenario(browser, size, name, options = {}) {
  const started = Date.now();
  try {
    const note = await withPortal((origin, fixture) => within(
      scenarios[name](browser, size, origin, fixture, options), SCENARIO_LIMIT_MS, `scenario ${name}`));
    return { scenario: name, size: size.name, pass: true, note, ms: Date.now() - started };
  } catch (error) {
    return { scenario: name, size: size.name, pass: false, note: error.message, ms: Date.now() - started };
  }
}

// A scenario that shows a bug already filed is expected to fail until the fix: it is reported as
// "xfail" and does not fail the run. If it starts passing, the run fails, so the marker (and this
// entry) get removed with the fix. Only the bug's own failure counts as expected: `symptom` is the
// whole message the scenario's assertion throws when the bug is there (the password written into
// the blanked page), so a timeout, a crashed portal or any other assertion is still a failure.
// None is filed now: G was the one (#277) until the portal's idle sign-out learned to conceal what is
// revealed (#280), and has a control of its own since (idle-session.js without that call).
const KNOWN_BUGS = {};

function markKnown(result) {
  const known = KNOWN_BUGS[result.scenario];
  if (!known || only.length && !only.includes(result.scenario)) return;
  if (result.pass) {
    result.pass = false;
    result.note = `XPASS: ${result.scenario} now passes; remove it from KNOWN_BUGS (${known.link})`;
  } else if (known.symptom.test(result.note)) {
    result.xfail = true;
    result.note = `${result.note} (known bug, ${known.link})`;
  } else {
    result.note = `${result.note} (not the known bug's symptom, ${known.link})`;
  }
}

function show(result, prefix = '') {
  markKnown(result);
  const label = result.xfail ? 'xfail' : result.pass ? 'ok   ' : 'FAIL ';
  console.log(`${label}${prefix}${result.scenario.padEnd(3)} ${result.size.padEnd(5)} ${result.note}`);
}

async function main() {
  mkdirSync(screenshotDir, { recursive: true });
  const browser = await chromium.launch({
    headless: true,
    ...(chromePath ? { executablePath: chromePath } : {}),
    // Playwright switches the back/forward cache off by default; D2 wants the browser's own.
    ignoreDefaultArgs: ['--disable-back-forward-cache'],
    args: ['--no-sandbox'],
  });
  const results = [];
  const controls = [];
  try {
    for (const size of SIZES) {
      // The scenarios that keep the session share one portal; each of A and B has its own.
      const shared = Object.keys(scenarios).filter((name) => !OWN_PORTAL.has(name));
      for (const name of OWN_PORTAL) {
        if (only.length && !only.includes(name)) continue;
        const result = await runScenario(browser, size, name);
        results.push(result);
        show(result);
      }
      await withPortal(async (origin, fixture) => {
        for (const name of shared) {
          if (only.length && !only.includes(name)) continue;
          const started = Date.now();
          let result;
          try {
            const note = await within(
              scenarios[name](browser, size, origin, fixture, {}), SCENARIO_LIMIT_MS, `scenario ${name}`);
            result = { scenario: name, size: size.name, pass: true, note, ms: Date.now() - started };
          } catch (error) {
            result = { scenario: name, size: size.name, pass: false, note: error.message, ms: Date.now() - started };
          }
          results.push(result);
          show(result);
        }
      });
    }
    if (withControls) {
      // A protection removed from portal.js: the scenario that depends on it must then fail.
      const size = SIZES[0];
      // B has no control: with the other-tab line removed it still passes, because the page is
      // blanked by the idle script's own handling of the same message. B stays as a check that
      // nothing is shown after another tab signs out, not as proof of that one line.
      for (const [name, mutation] of [['A', 'guardless'], ['C1', 'guardless'], ['G', 'idleunguarded']]) {
        const result = await runScenario(browser, size, name, { mutation });
        result.mutation = mutation;
        // A control only counts when the scenario's own assertion failed, not a timeout.
        result.caught = !result.pass && !/Timeout|timed out|locator\./.test(result.note);
        controls.push(result);
        console.log(`${result.caught ? 'caught    ' : 'NOT CAUGHT'} control ${name} (${mutation}) ${result.note.split('\n')[0]}`);
      }
    }
  } finally {
    await browser.close();
  }
  const failed = results.filter((result) => !result.pass && !result.xfail);
  const uncaught = controls.filter((result) => !result.caught);
  writeFileSync(path.join(screenshotDir, 'reveal-race-summary.json'),
    `${JSON.stringify({ results, controls }, null, 2)}\n`);
  const expectedFailures = results.filter((result) => result.xfail).length;
  console.log(`Reveal race: ${results.length - failed.length - expectedFailures} of ${results.length} passed`
    + (expectedFailures ? `, ${expectedFailures} known failures (xfail)` : '')
    + (withControls ? `; controls caught ${controls.length - uncaught.length} of ${controls.length}` : ''));
  if (failed.length || uncaught.length) process.exitCode = 1;
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
