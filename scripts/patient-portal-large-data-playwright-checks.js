#!/usr/bin/env node
/*
 * Large-data browser check for every patient portal module (#253).
 *
 * Starts its own throwaway portal (tests/serve_large_browser.py: an in-memory database, myCarlos on,
 * the seeded FAKE patient signed in with the large history from tests/seed_large.py: 520 clinic
 * messages over two years, 48 payment requests, 320 email passwords, 8 myCarlos devices, long names
 * in every language's script), so it needs no running server and touches no real data:
 *
 *   npm run test:patient-portal-large-data-playwright
 *
 * Optional environment:
 *   PORTAL_PYTHON=python        the interpreter with the portal's dependencies
 *   PORTAL_LARGE_DATA_PORT=8437
 *   PORTAL_SCREENSHOT_DIR=/tmp  where the screenshots and large-data-summary.json go
 *   PORTAL_CHROME_PATH=/path/to/chrome-or-chromium
 *
 * For every module page, at 1280x800, at 390x844, and at 1280x800 zoomed to 200% (a 640x400 CSS
 * viewport at device scale 2, which is what the browser's own 200% zoom lays out), it saves a
 * full-page screenshot, records how long the page took to load, and reports:
 *   - sideways scroll: the page is wider than the window;
 *   - navigation out of reach: scrolled to the bottom, no module link is on screen, so the patient
 *     must scroll all the way back up to go anywhere else (the sidebar scrolls away);
 *   - overlapping controls: two links, buttons or fields cover each other;
 *   - clipped controls: a control runs off the side of the page (not counting one in a strip that
 *     scrolls sideways itself, like the module tabs on a phone), or cuts its own text off.
 * On Messages it also checks the list (#255): at most a page of rows, payment requests among the
 * clinic messages newest first (not all first), amounts with thousands separators, five filters with
 * one current and a name, a link to page 2; then, by keyboard only, Tab to "Payments" and Enter lists
 * only payment requests, and page 2 repeats nothing from page 1.
 * Every page and size is checked before it exits; it exits 1 if any of them has a problem.
 */

const { spawn } = require('node:child_process');
const { mkdirSync, readFileSync, writeFileSync, existsSync } = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright');

const pythonCommand = process.env.PORTAL_PYTHON || 'python';
const port = Number(process.env.PORTAL_LARGE_DATA_PORT || 8437);
const screenshotDir = path.resolve(process.env.PORTAL_SCREENSHOT_DIR || os.tmpdir());
const chromePath = process.env.PORTAL_CHROME_PATH || process.env.CHROME_PATH || '';
const fixturePath = path.join(os.tmpdir(), `patient-portal-large-${process.pid}.json`);
const origin = `http://127.0.0.1:${port}`;

const SIZES = [
  { name: '1280', label: '1280x800', viewport: { width: 1280, height: 800 }, deviceScaleFactor: 1 },
  { name: '390', label: '390x844', viewport: { width: 390, height: 844 }, deviceScaleFactor: 1 },
  { name: 'zoom200', label: '1280x800 at 200%', viewport: { width: 640, height: 400 }, deviceScaleFactor: 2 },
];

function modulePages(fixture) {
  return [
    ['dashboard', '/portal'],
    ['account', '/portal/account'],
    ['email-passwords', '/portal/email-passwords'],
    ['messages', '/portal/messages'],
    ['message', `/portal/messages/${fixture.prompt_id}`],
    ['payment-request', `/portal/messages/payment/${fixture.payment_id}`],
    ['help', '/portal/help'],
    ['preferences', '/portal/preferences'],
    ['mycarlos', '/portal/mycarlos'],
  ];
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

// Runs in the page. Everything it names is FAKE seed text.
function layoutProblems() {
  const problems = [];
  const root = document.documentElement;
  const describe = (element) => {
    const text = (element.innerText || element.value || element.getAttribute('aria-label') || '')
      .replace(/\s+/g, ' ').trim().slice(0, 40);
    return `<${element.tagName.toLowerCase()}${element.id ? `#${element.id}` : ''}> "${text}"`;
  };
  const shown = (element) => {
    if (!element.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
    const box = element.getBoundingClientRect();
    if (box.width <= 1 || box.height <= 1) return false;
    // Visually hidden on purpose (the skip link until it has focus, screen-reader text).
    const style = getComputedStyle(element);
    return !(style.clip && style.clip.startsWith('rect(0')) && style.clipPath !== 'inset(50%)';
  };

  if (root.scrollWidth > window.innerWidth + 1) {
    problems.push(`sideways scroll: the page is ${root.scrollWidth}px wide in a ${window.innerWidth}px window`);
  }

  const controls = [...document.querySelectorAll(
    'a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button]',
  )].filter(shown);
  const boxes = controls.map((element) => {
    const box = element.getBoundingClientRect();
    return { element, left: box.left + scrollX, top: box.top + scrollY, right: box.right + scrollX,
      bottom: box.bottom + scrollY };
  });
  const overlaps = [];
  for (let i = 0; i < boxes.length; i += 1) {
    for (let j = i + 1; j < boxes.length; j += 1) {
      const a = boxes[i];
      const b = boxes[j];
      if (a.element.contains(b.element) || b.element.contains(a.element)) continue;
      const width = Math.min(a.right, b.right) - Math.max(a.left, b.left);
      const height = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
      if (width > 2 && height > 2) overlaps.push(`${describe(a.element)} and ${describe(b.element)}`);
    }
  }
  if (overlaps.length) {
    problems.push(`overlapping controls (${overlaps.length}): ${overlaps.slice(0, 3).join('; ')}`);
  }

  // A control past the edge of a strip that scrolls sideways on its own (the module tabs on a
  // phone) is reached by swiping the strip, so it only counts if the strip itself runs off the page.
  const inScrollStrip = (element) => {
    for (let parent = element.parentElement; parent && parent !== document.body; parent = parent.parentElement) {
      if (['auto', 'scroll'].includes(getComputedStyle(parent).overflowX)
        && parent.scrollWidth > parent.clientWidth) {
        const strip = parent.getBoundingClientRect();
        return strip.left >= -1 && strip.right <= root.clientWidth + 1;
      }
    }
    return false;
  };
  const clipped = [];
  for (const { element, left, right } of boxes) {
    if ((right > root.clientWidth + 1 || left < -1) && !inScrollStrip(element)) {
      clipped.push(`${describe(element)} runs off the page (${Math.round(left)}..${Math.round(right)}px)`);
      continue;
    }
    const style = getComputedStyle(element);
    const cuts = ['hidden', 'clip'].includes(style.overflowX) || style.textOverflow === 'ellipsis'
      || element.tagName === 'SELECT';
    if (cuts && element.scrollWidth > element.clientWidth + 1) {
      clipped.push(`${describe(element)} cuts off its text (${element.scrollWidth}px in ${element.clientWidth}px)`);
    }
  }
  if (clipped.length) problems.push(`clipped controls (${clipped.length}): ${clipped.slice(0, 3).join('; ')}`);
  return problems;
}

// Runs in the page, scrolled to the bottom: is any module link on screen?
function navigationOnScreen() {
  const links = [...document.querySelectorAll('nav.module-nav a[href]')];
  if (!links.length) return { found: false, onScreen: false };
  const onScreen = links.some((link) => {
    if (!link.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
    const box = link.getBoundingClientRect();
    return box.width > 1 && box.height > 1 && box.bottom > 0 && box.top < window.innerHeight
      && box.right > 0 && box.left < window.innerWidth;
  });
  return { found: true, onScreen };
}

async function checkPage(page, url) {
  const response = await page.goto(url, { waitUntil: 'load' });
  const problems = [];
  if (!response || response.status() !== 200) problems.push(`answered ${response ? response.status() : 'nothing'}`);
  const timing = await page.evaluate(() => {
    const navigation = performance.getEntriesByType('navigation')[0];
    return { responseMs: Math.round(navigation.responseEnd - navigation.startTime),
      loadMs: Math.round(navigation.loadEventEnd - navigation.startTime) };
  });
  problems.push(...await page.evaluate(layoutProblems));
  const scrollable = await page.evaluate(() => document.documentElement.scrollHeight > window.innerHeight + 1);
  if (scrollable) {
    await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
    await page.waitForTimeout(100);
    const navigation = await page.evaluate(navigationOnScreen);
    if (!navigation.found) problems.push('no module navigation on the page');
    else if (!navigation.onScreen) {
      problems.push('navigation out of reach: scrolled to the bottom, no module link is on screen');
    }
    await page.evaluate(() => window.scrollTo(0, 0));
  }
  return { timing, problems };
}

/** Messages over the seed (#255): one date-ordered list of both kinds, a page at a time, filters. */
function messageListProblems() {
  const problems = [];
  const rows = [...document.querySelectorAll('.message-list .message-row')];
  if (rows.length === 0 || rows.length > 25) problems.push(`messages: ${rows.length} rows on a page (want 1 to 25)`);
  const kinds = rows.map((row) => (row.getAttribute('href').includes('/payment/') ? 'payment' : 'prompt'));
  if (!kinds.includes('payment') || !kinds.includes('prompt')) {
    problems.push(`messages: page 1 does not mix the two kinds (${kinds.join(',')})`);
  } else if (kinds.indexOf('prompt') > kinds.lastIndexOf('payment')) {
    problems.push('messages: every payment request is listed before every clinic message');
  }
  const times = rows.map((row) => row.querySelector('time')?.getAttribute('datetime') || '');
  if (times.some((time) => !time) || times.join() !== [...times].sort().reverse().join()) {
    problems.push('messages: rows are not newest first by their sent time');
  }
  const amounts = [...document.querySelectorAll('.message-amount')].map((amount) => amount.textContent.trim());
  const ungrouped = amounts.filter((amount) => !/^\d{1,3}(,\d{3})*\.\d{2} CAD$/.test(amount));
  if (ungrouped.length) problems.push(`messages: amounts without thousands separators: ${ungrouped.join('; ')}`);
  const filters = [...document.querySelectorAll('nav.message-filters a.message-filter')];
  const current = filters.filter((link) => link.getAttribute('aria-current') === 'page');
  if (filters.length !== 5 || current.length !== 1) {
    problems.push(`messages: ${filters.length} filter links, ${current.length} current (want 5 and 1)`);
  }
  if (!document.querySelector('nav.message-filters')?.getAttribute('aria-label')) {
    problems.push('messages: the filters have no accessible name');
  }
  if (!document.querySelector('nav.pagination-bar a[href*="page=2"]')) problems.push('messages: no link to page 2');
  return problems;
}

/** Keyboard only: Tab to the "Payments" filter, Enter, and only payment requests are listed; then page 2. */
async function messageInteractionProblems(page, url) {
  const problems = [];
  await page.goto(url, { waitUntil: 'load' });
  const firstPage = await page.$$eval('.message-list .message-row', (rows) => rows.map((row) => row.getAttribute('href')));
  let reached = false;
  for (let step = 0; step < 80 && !reached; step += 1) {
    await page.keyboard.press('Tab');
    reached = await page.evaluate(() => document.activeElement?.classList.contains('message-filter')
      && document.activeElement.getAttribute('href').includes('filter=payments'));
  }
  if (!reached) return ['messages: the Payments filter cannot be reached with Tab'];
  await Promise.all([page.waitForNavigation({ waitUntil: 'load' }), page.keyboard.press('Enter')]);
  const filtered = await page.evaluate(() => ({
    url: location.search,
    current: document.querySelector('a.message-filter[aria-current="page"]')?.textContent.trim(),
    kinds: [...document.querySelectorAll('.message-list .message-row')]
      .map((row) => (row.getAttribute('href').includes('/payment/') ? 'payment' : 'prompt')),
  }));
  if (!filtered.url.includes('filter=payments') || filtered.current !== 'Payments'
      || !filtered.kinds.length || filtered.kinds.some((kind) => kind !== 'payment')) {
    problems.push(`messages: the Payments filter gave ${JSON.stringify(filtered)}`);
  }
  await page.goto(`${url}?page=2`, { waitUntil: 'load' });
  const secondPage = await page.$$eval('.message-list .message-row', (rows) => rows.map((row) => row.getAttribute('href')));
  const repeated = secondPage.filter((href) => firstPage.includes(href));
  if (!secondPage.length || repeated.length) {
    problems.push(`messages: page 2 has ${secondPage.length} rows, ${repeated.length} also on page 1`);
  }
  return problems;
}

async function main() {
  mkdirSync(screenshotDir, { recursive: true });
  const server = spawn(
    pythonCommand,
    [path.join(__dirname, '..', 'tests', 'serve_large_browser.py'), fixturePath, String(port)],
    { stdio: ['ignore', 'inherit', 'inherit'], cwd: path.join(__dirname, '..') },
  );
  let browser;
  try {
    await waitForServer(`${origin}/`, server);
    assert(existsSync(fixturePath), 'the throwaway portal wrote no session fixture');
    const fixture = JSON.parse(readFileSync(fixturePath, 'utf8'));
    browser = await chromium.launch({
      headless: true,
      ...(chromePath ? { executablePath: chromePath } : {}),
      args: ['--no-sandbox'],
    });
    const results = [];
    for (const size of SIZES) {
      const context = await browser.newContext({ viewport: size.viewport, deviceScaleFactor: size.deviceScaleFactor });
      await context.addCookies([{
        name: fixture.cookie_name, value: fixture.cookie_value, domain: '127.0.0.1', path: '/portal',
        httpOnly: true, sameSite: 'Strict',
      }]);
      const page = await context.newPage();
      page.setDefaultTimeout(30000);
      for (const [module, url] of modulePages(fixture)) {
        const { timing, problems } = await checkPage(page, `${origin}${url}`);
        if (module === 'messages') problems.push(...await page.evaluate(messageListProblems));
        const screenshot = `large-${module}-${size.name}.png`;
        await page.screenshot({ path: path.join(screenshotDir, screenshot), fullPage: true });
        if (module === 'messages') problems.push(...await messageInteractionProblems(page, `${origin}${url}`));
        results.push({ module, size: size.label, ...timing, screenshot, problems });
        console.log(`${problems.length ? 'FAIL' : 'ok  '} ${module.padEnd(16)} ${size.label.padEnd(17)} `
          + `load ${String(timing.loadMs).padStart(5)} ms${problems.map((problem) => `\n       - ${problem}`).join('')}`);
      }
      await context.close();
    }
    const failed = results.filter((result) => result.problems.length);
    writeFileSync(path.join(screenshotDir, 'large-data-summary.json'),
      `${JSON.stringify({ seedSeconds: fixture.seed_seconds, results }, null, 2)}\n`);
    console.log(`Large data: ${results.length - failed.length} of ${results.length} pages and sizes passed `
      + `(seed ${fixture.seed_seconds} s); screenshots in ${screenshotDir}`);
    if (failed.length) process.exitCode = 1;
  } finally {
    if (browser) await browser.close().catch(() => {});
    server.kill('SIGTERM');
  }
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

main().catch((error) => {
  console.error(error.message || error);
  process.exit(1);
});
