#!/usr/bin/env node
/*
 * Phone navigation browser check: the signed-in portal at 390px and 1280px, with the browser's
 * default text size and with 200% text, on the large FAKE seed.
 *
 * Starts its own throwaway portal (tests/serve_large_browser.py: an in-memory database, myCarlos
 * on so all seven sections are there, the seeded FAKE patient signed in with years of history), so
 * it needs no running server and touches no real data:
 *
 *   npm run test:patient-portal-phone-nav-playwright
 *
 * Optional environment:
 *   PORTAL_PYTHON=python        the interpreter with the portal's dependencies
 *   PORTAL_PHONE_NAV_PORT=8438
 *   PORTAL_SCREENSHOT_DIR=/tmp  where the screenshots and phone-nav-summary.json go
 *   PORTAL_CHROME_PATH=/path/to/chrome-or-chromium
 *
 * At 390px, with either text size:
 *   - no page scrolls sideways; the module tab strip shows all seven tabs, each at least 28px tall
 *     (above WCAG 2.5.8's 24px), Document passwords and Link myCarlos under their short labels
 *     with the full label as the link's name; the strip's height goes in the summary, and with
 *     200% text it must be under 200px (283px before the strip was made compact);
 *   - every section page starts with a full-width "← Dashboard" bar: shown in the first screenful,
 *     at least 44px tall, reached by the keyboard right after the tabs, with a visible focus ring,
 *     and Enter on it opens the dashboard;
 *   - two screens down a long section, the tab strip or the bar is still on screen (issue 254);
 *   - the dashboard has a shown card for every section the tab row lists, Preferences included;
 *     each card is one link over its whole box (its corners and centre are the link), a click near
 *     its corner opens the section, and the keyboard reaches the cards in the order they are shown.
 * At 1280px, with either text size: the tab row shows all seven sections, and neither the link
 * back nor the phone-only Preferences card is shown.
 * Every page, size and text size is checked before it exits; it exits 1 if any check failed.
 */

const { spawn } = require('node:child_process');
const { mkdirSync, readFileSync, writeFileSync, existsSync } = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright');

const pythonCommand = process.env.PORTAL_PYTHON || 'python';
const port = Number(process.env.PORTAL_PHONE_NAV_PORT || 8438);
const screenshotDir = path.resolve(process.env.PORTAL_SCREENSHOT_DIR || os.tmpdir());
const chromePath = process.env.PORTAL_CHROME_PATH || process.env.CHROME_PATH || '';
const fixturePath = path.join(os.tmpdir(), `patient-portal-phone-nav-${process.pid}.json`);
const origin = `http://127.0.0.1:${port}`;

const SIZES = [
  { name: '390', viewport: { width: 390, height: 844 }, phone: true },
  { name: '1280', viewport: { width: 1280, height: 800 }, phone: false },
];
const TEXT_SIZES = [{ name: '100', factor: 1 }, { name: '200', factor: 2 }];

function sectionPages(fixture) {
  return [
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

// Runs in the page: what both sizes check on every page.
function pageLayout() {
  const root = document.documentElement;
  const nav = document.querySelector('nav.module-nav');
  const shown = (element) => Boolean(element)
    && element.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })
    && element.getBoundingClientRect().width > 1;
  const back = document.querySelector('a.dashboard-return');
  const backBox = back ? back.getBoundingClientRect() : null;
  const tabs = nav ? [...nav.querySelectorAll('a[href]')] : [];
  const navBox = nav ? nav.getBoundingClientRect() : null;
  return {
    documentWidth: root.scrollWidth,
    windowWidth: window.innerWidth,
    windowHeight: window.innerHeight,
    navShown: shown(nav),
    navHeight: navBox ? Math.round(navBox.height) : 0,
    shownTabs: tabs.filter(shown).length,
    shortestTab: tabs.length ? Math.min(...tabs.map((tab) => tab.getBoundingClientRect().height)) : 0,
    // What each tab shows, and the name it is announced by.
    tabLabels: tabs.map((tab) => ({
      path: new URL(tab.href).pathname,
      shows: tab.innerText.replace(/\s+/g, ' ').trim(),
      name: tab.getAttribute('aria-label') || tab.innerText.replace(/\s+/g, ' ').trim(),
    })),
    back: back ? {
      shown: shown(back),
      text: back.innerText.replace(/\s+/g, ' ').trim(),
      href: new URL(back.href).pathname,
      top: backBox.top + window.scrollY,
      width: backBox.width,
      height: backBox.height,
    } : null,
  };
}

// Runs in the page: the element the keyboard has focused, and whether its focus ring shows.
function focusedElement() {
  const element = document.activeElement;
  if (!element || element === document.body) return { name: 'body' };
  const style = getComputedStyle(element);
  return {
    name: element.matches('.skip-link') ? 'skip link'
      : element.matches('a.dashboard-return') ? 'dashboard link'
        : element.matches('a.module-link') ? 'tab'
        : element.matches('.logout-form button') ? 'logout'
          : element.matches('a.module-tile') ? `card ${new URL(element.href).pathname}`
            : `${element.tagName.toLowerCase()}${element.className ? `.${element.className}` : ''}`,
    focusVisible: element.matches(':focus-visible'),
    outline: `${style.outlineStyle} ${style.outlineWidth}`,
    outlineShown: style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) >= 2,
    // The dashboard's cards mark focus as they always have: a blue border and a 1px inset shadow
    // inside it (styles.css, a.module-tile:focus-visible), not an outline.
    shadowShown: style.boxShadow !== 'none',
  };
}

// Runs in the page: the dashboard's section tabs and cards.
function dashboardCards() {
  const tabs = [...document.querySelectorAll('nav.module-nav a[href]')]
    .map((link) => new URL(link.href).pathname)
    .filter((pathname) => pathname !== '/portal');
  const cards = [...document.querySelectorAll('a.module-tile')].map((card) => {
    const box = card.getBoundingClientRect();
    const shown = card.checkVisibility({ checkVisibilityCSS: true }) && box.width > 1;
    // The corners (3px in) and the centre: each must be this one link, so the whole card is it.
    const points = [
      [box.left + 3, box.top + 3], [box.right - 3, box.top + 3],
      [box.left + 3, box.bottom - 3], [box.right - 3, box.bottom - 3],
      [box.left + box.width / 2, box.top + box.height / 2],
    ];
    const missed = [];
    if (shown) {
      card.scrollIntoView({ block: 'center' });
      const moved = card.getBoundingClientRect();
      const dx = moved.left - box.left;
      const dy = moved.top - box.top;
      for (const [x, y] of points) {
        const hit = document.elementFromPoint(x + dx, y + dy);
        if (!hit || hit.closest('a') !== card) missed.push(`${Math.round(x - box.left)},${Math.round(y - box.top)}`);
      }
    }
    return {
      path: new URL(card.href).pathname,
      title: (card.querySelector('h2') || card).innerText.trim(),
      shown,
      width: box.width,
      height: box.height,
      top: box.top + window.scrollY,
      missed,
    };
  });
  window.scrollTo(0, 0);
  return { tabs, cards };
}

// The compact strip on a phone: every tab shown and big enough to hit, the two long labels
// shortened with their full label as the name, and the strip short enough with 200% text.
const SHORTENED = {
  '/portal/email-passwords': { shows: 'Passwords', name: 'Document passwords' },
  '/portal/mycarlos': { shows: 'myCarlos', name: 'Link myCarlos' },
};

function checkPhoneTabs(layout, size, fail) {
  if (!layout.navShown || layout.shownTabs !== 7) fail(`tab strip shows ${layout.shownTabs} of 7 tabs`);
  if (layout.shortestTab < 28) fail(`a tab is ${layout.shortestTab}px tall, under 28px`);
  for (const tab of layout.tabLabels) {
    const wanted = SHORTENED[tab.path];
    if (wanted && (tab.shows !== wanted.shows || tab.name !== wanted.name)) {
      fail(`tab ${tab.path} shows "${tab.shows}" named "${tab.name}"`);
    }
    if (!wanted && tab.shows !== tab.name) fail(`tab ${tab.path} shows "${tab.shows}" named "${tab.name}"`);
  }
  if (size.text === 2 && layout.navHeight >= 200) fail(`the tab strip is ${layout.navHeight}px tall`);
}

async function tabTo(page, wanted, limit) {
  const seen = [];
  for (let press = 0; press < limit; press += 1) {
    await page.keyboard.press('Tab');
    const focused = await page.evaluate(focusedElement);
    seen.push(focused);
    if (wanted(focused)) return { focused, seen };
  }
  return { focused: null, seen };
}

async function checkSection(page, url, size, failures, label) {
  await page.goto(url, { waitUntil: 'load' });
  const layout = await page.evaluate(pageLayout);
  const fail = (message) => failures.push(`${label}: ${message}`);
  if (layout.documentWidth > layout.windowWidth + 1) {
    fail(`the page scrolls sideways (${layout.documentWidth}px in ${layout.windowWidth}px)`);
  }
  if (!size.phone) {
    if (!layout.navShown || layout.shownTabs !== 7) fail(`tab row shows ${layout.shownTabs} of 7 tabs`);
    if (layout.back && layout.back.shown) fail('the phone-only "Dashboard" link shows on a wide screen');
    return layout;
  }
  checkPhoneTabs(layout, size, fail);
  if (!layout.back || !layout.back.shown) {
    fail('no "← Dashboard" bar shown');
    return layout;
  }
  if (layout.back.href !== '/portal') fail(`the bar goes to ${layout.back.href}`);
  if (!layout.back.text.startsWith('←')) fail(`the bar reads "${layout.back.text}"`);
  if (layout.back.width < layout.windowWidth - 2 || layout.back.height < 44) {
    fail(`the bar is ${Math.round(layout.back.width)}x${Math.round(layout.back.height)}px, `
      + `not full width and 44px tall`);
  }
  if (layout.back.top + layout.back.height > layout.windowHeight) fail('the bar is below the first screenful');
  // Issue 254: two screens down (or at the end of a shorter page), a way on is still on screen.
  const inReach = await page.evaluate(() => {
    window.scrollTo(0, Math.min(window.innerHeight * 2, document.documentElement.scrollHeight - window.innerHeight));
    const onScreen = (element) => {
      if (!element) return false;
      const box = element.getBoundingClientRect();
      return box.height > 0 && box.top >= -1 && box.bottom <= window.innerHeight + 1;
    };
    const scrolled = window.scrollY;
    return { scrolled, nav: onScreen(document.querySelector('nav.module-nav')),
      bar: onScreen(document.querySelector('a.dashboard-return')) };
  });
  layout.scrolledInReach = inReach;
  if (inReach.scrolled > layout.windowHeight && !inReach.nav && !inReach.bar) {
    fail(`scrolled ${inReach.scrolled}px down, neither the tabs nor the bar is on screen`);
  }
  // From the top of a freshly loaded page: the skip link, Logout, the seven tabs, then the bar.
  await page.evaluate(() => { document.activeElement?.blur(); window.scrollTo(0, 0); });
  const { focused, seen } = await tabTo(page, (element) => element.name === 'dashboard link', 12);
  const order = seen.map((element) => element.name).join(' > ');
  if (!focused) fail(`the keyboard did not reach the bar in 12 presses (${order})`);
  else {
    if (order !== `skip link > logout > ${Array(7).fill('tab').join(' > ')} > dashboard link`) {
      fail(`tab order is ${order}`);
    }
    if (!focused.focusVisible || !focused.outlineShown) fail(`no visible focus ring (${focused.outline})`);
    await Promise.all([page.waitForURL(`${origin}/portal`), page.keyboard.press('Enter')]);
  }
  return layout;
}

async function checkDashboard(page, size, failures, label) {
  await page.goto(`${origin}/portal`, { waitUntil: 'load' });
  const fail = (message) => failures.push(`${label}: ${message}`);
  const layout = await page.evaluate(pageLayout);
  if (layout.documentWidth > layout.windowWidth + 1) {
    fail(`the page scrolls sideways (${layout.documentWidth}px in ${layout.windowWidth}px)`);
  }
  if (layout.back) fail('the dashboard links back to itself');
  const { tabs, cards } = await page.evaluate(dashboardCards);
  const preferences = cards.find((card) => card.path === '/portal/preferences');
  if (!size.phone) {
    if (!layout.navShown || layout.shownTabs !== 7) fail(`tab row shows ${layout.shownTabs} of 7 tabs`);
    if (preferences && preferences.shown) fail('the phone-only Preferences card shows on a wide screen');
    return { tabs, cards, navHeight: layout.navHeight };
  }
  checkPhoneTabs(layout, size, fail);
  if (tabs.length !== 6) fail(`the page lists ${tabs.length} sections, not 6`);
  const shownCards = cards.filter((card) => card.shown);
  for (const section of tabs) {
    const card = shownCards.find((candidate) => candidate.path === section);
    if (!card) {
      fail(`no card shown for ${section}`);
      continue;
    }
  }
  for (const card of shownCards) {
    if (card.height < 44 || card.width < 44) fail(`card ${card.path} is ${card.width}x${card.height}px`);
    if (card.missed.length) fail(`card ${card.path} is not one link at ${card.missed.join(' ')}`);
  }
  // The keyboard reaches every shown card, in the order they are shown, top to bottom.
  await page.evaluate(() => { document.activeElement?.blur(); window.scrollTo(0, 0); });
  const reached = [];
  for (let press = 0; press < 20 && reached.length < shownCards.length; press += 1) {
    await page.keyboard.press('Tab');
    const focused = await page.evaluate(focusedElement);
    if (focused.name.startsWith('card ')) {
      reached.push(focused.name.slice(5));
      if (!focused.focusVisible || !(focused.outlineShown || focused.shadowShown)) {
        fail(`card ${focused.name} has no visible focus ring`);
      }
    }
  }
  const shownOrder = [...shownCards].sort((a, b) => a.top - b.top).map((card) => card.path);
  if (reached.join(' ') !== shownOrder.join(' ')) {
    fail(`the keyboard reaches the cards as ${reached.join(', ')}; they are shown as ${shownOrder.join(', ')}`);
  }
  // A click near a card's corner, where its text is not, opens the section: Preferences, the card
  // that only a phone shows.
  if (preferences && preferences.shown) {
    const card = page.locator('a.module-tile[href$="/portal/preferences"]');
    const box = await card.boundingBox();
    await Promise.all([
      page.waitForURL(`${origin}/portal/preferences`),
      card.click({ position: { x: box.width - 4, y: box.height - 4 } }),
    ]);
  } else fail('no Preferences card shown');
  return { tabs, cards, navHeight: layout.navHeight };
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
    const failures = [];
    const results = [];
    for (const size of SIZES) {
      for (const text of TEXT_SIZES) {
        const context = await browser.newContext({ viewport: size.viewport });
        await context.addCookies([{
          name: fixture.cookie_name, value: fixture.cookie_value, domain: '127.0.0.1', path: '/portal',
          httpOnly: true, sameSite: 'Strict',
        }]);
        const page = await context.newPage();
        page.setDefaultTimeout(30000);
        await page.goto(`${origin}/portal`, { waitUntil: 'load' });
        const defaultTextSize = await page.evaluate(() => parseFloat(getComputedStyle(document.documentElement).fontSize));
        const session = await context.newCDPSession(page);
        await session.send('Page.setFontSizes', { fontSizes: { standard: defaultTextSize * text.factor } });
        const where = `${size.name}px, ${text.name}% text`;
        const before = failures.length;

        const sized = { ...size, text: text.factor };
        const dashboard = await checkDashboard(page, sized, failures, `dashboard at ${where}`);
        await page.goto(`${origin}/portal`, { waitUntil: 'load' });
        const textSize = await page.evaluate(() => parseFloat(getComputedStyle(document.documentElement).fontSize));
        if (textSize !== defaultTextSize * text.factor) failures.push(`${where}: text is ${textSize}px`);
        await page.screenshot({ path: path.join(screenshotDir, `phone-nav-${size.name}-${text.name}-dashboard.png`), fullPage: true });
        results.push({ page: 'dashboard', size: size.name, text: text.name, navHeight: dashboard.navHeight,
          cards: dashboard.cards, tabs: dashboard.tabs });
        for (const [name, url] of sectionPages(fixture)) {
          const layout = await checkSection(page, `${origin}${url}`, sized, failures, `${name} at ${where}`);
          await page.goto(`${origin}${url}`, { waitUntil: 'load' });
          await page.screenshot({ path: path.join(screenshotDir, `phone-nav-${size.name}-${text.name}-${name}.png`), fullPage: true });
          results.push({ page: name, size: size.name, text: text.name, ...layout });
        }
        console.log(`${failures.length > before ? 'FAIL' : 'ok  '} ${where}`
          + `${failures.slice(before).map((failure) => `\n       - ${failure}`).join('')}`);
        await context.close();
      }
    }
    writeFileSync(path.join(screenshotDir, 'phone-nav-summary.json'), `${JSON.stringify({ failures, results }, null, 2)}\n`);
    console.log(`Phone navigation: ${failures.length} problem(s) over 2 sizes x 2 text sizes x 9 pages; `
      + `screenshots in ${screenshotDir}`);
    if (failures.length) process.exitCode = 1;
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
