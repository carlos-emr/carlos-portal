'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(
  path.join(__dirname, '../carlos_patient_portal/static/portal.js'),
  'utf8',
);

// `channels`: an array that collects the BroadcastChannels the page opens (none exists without it).
function revealPage({ channels = null } = {}) {
  class Element {
    constructor(selector) {
      this.selector = selector;
      this.dataset = {};
      this.textContent = '';
      this.hidden = false;
      this.disabled = false;
    }
    closest(selector) {
      return selector === this.selector ? this : null;
    }
  }
  class HTMLElement extends Element {
    focus() {
      this.focused = true;
    }
  }
  class HTMLButtonElement extends HTMLElement {
    getAttribute(name) {
      return this.attributes?.[name] ?? null;
    }
  }
  class HTMLInputElement extends HTMLElement {}
  class HTMLFormElement extends HTMLElement {}
  class HTMLSelectElement extends HTMLElement {}

  const password = new HTMLInputElement();
  password.type = 'password';
  password.value = '';
  const toggle = new HTMLButtonElement('[data-password-toggle]');
  toggle.attributes = { 'aria-controls': 'password' };
  toggle.dataset = { showLabel: 'FAKE show', hideLabel: 'FAKE hide' };
  toggle.hidden = true;
  const reveal = new HTMLButtonElement('[data-reveal-url][data-reveal-target]');
  reveal.dataset = {
    revealUrl: '/portal/email-passwords/123/reveal',
    revealTarget: 'secret',
    csrfToken: 'FAKE-csrf-token',
    revealLabel: 'FAKE reveal',
    revealingLabel: 'FAKE revealing',
    revealFailedLabel: 'FAKE failed',
  };
  const copy = new HTMLButtonElement('[data-copy-target]');
  copy.hidden = true;
  const secret = new HTMLElement();
  secret.textContent = 'Not revealed';
  secret.parentElement = { querySelector: () => copy };
  const elements = { password, secret };
  const listeners = [];
  const timers = [];
  const requests = [];
  let finishFetch;
  const pendingFetch = new Promise((resolve) => {
    finishFetch = resolve;
  });
  const document = {
    addEventListener: (type, callback) => {
      if (type === 'click') listeners.push(callback);
    },
    getElementById: (id) => elements[id] ?? null,
    querySelector: (selector) =>
      selector === '[data-reveal-password]' ? password : null,
    querySelectorAll: (selector) => {
      if (selector === '[data-password-toggle]') return [toggle];
      if (selector === '[data-reveal-target]') return [reveal];
      return [];
    },
  };
  const window = {
    addEventListener: () => {},
    setTimeout: (callback, milliseconds) => {
      timers.push({ callback, milliseconds });
    },
  };
  class FakeBroadcastChannel {
    constructor(name) {
      this.name = name;
      channels.push(this);
    }
    postMessage() {}
  }
  vm.runInNewContext(
    source,
    {
      document,
      window,
      navigator: {},
      ...(channels ? { BroadcastChannel: FakeBroadcastChannel } : {}),
      URLSearchParams,
      Element,
      HTMLElement,
      HTMLButtonElement,
      HTMLInputElement,
      HTMLFormElement,
      HTMLSelectElement,
      fetch: (url, options) => {
        requests.push({
          url,
          options,
          inputValue: password.value,
          inputType: password.type,
        });
        return pendingFetch;
      },
    },
    { filename: 'portal.js' },
  );
  const click = (target) => {
    for (const listener of listeners)
      listener({ target, preventDefault: () => {} });
  };
  return {
    password,
    toggle,
    reveal,
    copy,
    secret,
    timers,
    requests,
    click,
    finishFetch,
  };
}

for (const succeeds of [true, false]) {
  test(`clears and hides the step-up password before a pending ${succeeds ? 'successful' : 'refused'} reveal`, async () => {
    const page = revealPage();
    try {
      const typedPassword = 'FAKE current password +<&';
      page.password.value = typedPassword;
      page.click(page.toggle);
      assert.equal(page.password.type, 'text');
      assert.equal(page.toggle.textContent, 'FAKE hide');

      page.click(page.reveal);
      assert.equal(page.requests.length, 1);
      const request = page.requests[0];
      assert.equal(request.url, '/portal/email-passwords/123/reveal');
      assert.equal(request.options.method, 'POST');
      assert.equal(request.options.credentials, 'same-origin');
      const body = new URLSearchParams(request.options.body);
      assert.equal(body.get('current_password'), typedPassword);
      assert.equal(body.get('csrf_token'), 'FAKE-csrf-token');
      // These observations are captured inside fetch, before its promise settles.
      assert.equal(request.inputValue, '');
      assert.equal(request.inputType, 'password');
      assert.equal(page.password.value, '');
      assert.equal(page.toggle.textContent, 'FAKE show');
      assert.equal(page.reveal.disabled, true);
      assert.equal(page.secret.textContent, 'Not revealed');
      assert.equal(page.copy.hidden, true);

      let jsonReads = 0;
      const disclosed = 'FAKE revealed <&> value';
      page.finishFetch({
        ok: succeeds,
        status: succeeds ? 200 : 503,
        json: async () => {
          jsonReads += 1;
          return { passphrase: disclosed };
        },
      });
      // Drain the real promise chain without a wall-clock retry delay.
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(page.password.value, '');
      assert.equal(page.password.type, 'password');
      if (succeeds) {
        assert.equal(jsonReads, 1);
        assert.equal(page.secret.textContent, disclosed);
        assert.equal(page.secret.focused, true);
        assert.equal(page.copy.hidden, false);
        assert.equal(page.reveal.hidden, true);
        assert.equal(page.timers.length, 0);
      } else {
        assert.equal(jsonReads, 0);
        assert.equal(page.secret.textContent, 'Not revealed');
        assert.equal(page.copy.hidden, true);
        assert.equal(page.reveal.textContent, 'FAKE failed');
        assert.equal(page.timers.length, 1);
        page.timers[0].callback();
        assert.equal(page.reveal.textContent, 'FAKE reveal');
        assert.equal(page.reveal.disabled, false);
        assert.equal(page.password.value, '');
      }
    } finally {
      page.finishFetch({ ok: false, status: 503 });
      await new Promise((resolve) => setImmediate(resolve));
    }
  });
}

// What the session channel says ends the session: the string a sign-out posts, and the object the
// idle sign-out posts (#277). A Reveal answer still on its way is then dropped, and the box is empty.
for (const [label, message] of [
  ['the string a sign-out posts', 'ended'],
  ['the object the idle sign-out posts', { type: 'ended', reason: 'idle' }],
]) {
  test(`${label} conceals the page and drops a Reveal answer that arrives later`, async () => {
    const channels = [];
    const page = revealPage({ channels });
    try {
      assert.equal(channels.length, 1);
      assert.equal(channels[0].name, 'carlos-portal-session');
      page.password.value = 'FAKE current password';
      page.click(page.reveal);
      assert.equal(page.requests.length, 1);

      channels[0].onmessage({ data: message });
      page.finishFetch({
        ok: true,
        status: 200,
        json: async () => ({ passphrase: 'FAKE revealed value' }),
      });
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(page.secret.textContent, '');
      assert.equal(page.copy.hidden, true);
      assert.equal(page.reveal.hidden, false);
      assert.equal(page.reveal.disabled, false);
      assert.equal(page.reveal.textContent, 'FAKE reveal');
    } finally {
      page.finishFetch({ ok: false, status: 503 });
      await new Promise((resolve) => setImmediate(resolve));
    }
  });
}

test('a message that is not an end of session leaves the page alone', async () => {
  const channels = [];
  const page = revealPage({ channels });
  try {
    page.password.value = 'FAKE current password';
    page.click(page.reveal);
    channels[0].onmessage({ data: { type: 'extended', remainingSeconds: 300 } });
    channels[0].onmessage({ data: null });
    page.finishFetch({
      ok: true,
      status: 200,
      json: async () => ({ passphrase: 'FAKE revealed value' }),
    });
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(page.secret.textContent, 'FAKE revealed value');
  } finally {
    page.finishFetch({ ok: false, status: 503 });
    await new Promise((resolve) => setImmediate(resolve));
  }
});

// Relative times on the linked-device cards: whole units rounded down, and "now" for the future or under
// a minute ago (a device clock ahead of the portal's must never read "in 3 minutes").
function relativePage(lang, nowMs, moments) {
  const time = (iso) => {
    const element = {
      dataset: {},
      textContent: 'written date',
      appended: [],
      getAttribute: (name) => (name === 'datetime' ? iso : null),
      append(child) {
        this.appended.push(child);
      },
    };
    return element;
  };
  const elements = moments.map(time);
  const document = {
    addEventListener: () => {},
    getElementById: () => null,
    querySelector: () => null,
    documentElement: { lang },
    createElement: () => ({ className: '', textContent: '' }),
    querySelectorAll: (selector) => (selector === 'time[data-relative]' ? elements : []),
  };
  class FixedDate extends Date {
    static now() {
      return nowMs;
    }
  }
  vm.runInNewContext(
    source,
    {
      document,
      window: { addEventListener: () => {}, setTimeout: () => {} },
      navigator: {},
      URLSearchParams,
      Date: FixedDate,
      Element: class {},
      HTMLElement: class {},
      HTMLButtonElement: class {},
      HTMLInputElement: class {},
      HTMLFormElement: class {},
      HTMLSelectElement: class {},
    },
    { filename: 'portal.js' },
  );
  return elements;
}

test('relative times round down and never read as the future', () => {
  const now = Date.parse('2026-11-20T12:00:00Z');
  const ago = (ms) => new Date(now - ms).toISOString();
  const day = 24 * 60 * 60 * 1000;
  const cases = [
    [ago(30 * 1000), 'now'],
    [new Date(now + 5 * 60 * 1000).toISOString(), 'now'],
    [new Date(now + 3 * day).toISOString(), 'now'],
    [ago(61 * 1000), '1 minute ago'],
    [ago(2 * 60 * 60 * 1000), '2 hours ago'],
    [ago(3 * day), '3 days ago'],
    [ago(45 * day), 'last month'],
    [ago(59 * day), 'last month'],
    [ago(60 * day), '2 months ago'],
    [ago(364 * day), '12 months ago'],
    [ago(400 * day), 'last year'],
  ];
  const elements = relativePage('en', now, cases.map(([iso]) => iso));
  cases.forEach(([, expected], index) => {
    assert.equal(elements[index].textContent, expected, `case ${index}`);
    // The written date stays, after the relative one, for a screen reader.
    assert.equal(elements[index].appended[0].textContent, ' (written date)');
  });
});

test('relative times are written in the page language and leave an invalid date alone', () => {
  const now = Date.parse('2026-11-20T12:00:00Z');
  const elements = relativePage('fr', now, [new Date(now - 3 * 24 * 60 * 60 * 1000).toISOString(), 'not a date']);
  assert.match(elements[0].textContent, /^il y a 3 jours$/);
  assert.equal(elements[1].textContent, 'written date');
  assert.equal(elements[1].appended.length, 0);
});

// Preferences > Appearance: a choice applies at once and is posted in the background.
function appearancePage({ initial = 'system', answers = [] } = {}) {
  class Element {}
  class HTMLElement extends Element {}
  class HTMLInputElement extends HTMLElement {}
  class HTMLFormElement extends HTMLElement {}
  const radio = (value) => {
    const input = new HTMLInputElement();
    input.name = 'theme';
    input.value = value;
    input.checked = value === initial;
    return input;
  };
  const radios = ['system', 'light', 'dark', 'high-contrast'].map(radio);
  const token = new HTMLInputElement();
  token.name = 'csrf_token';
  token.value = 'FAKE-csrf-token';
  const listeners = {};
  const form = new HTMLFormElement();
  form.action = 'https://portal.example.invalid/portal/preferences';
  form.dataset = { savedText: 'FAKE saved', failedText: 'FAKE not saved' };
  form.addEventListener = (type, callback) => {
    listeners[type] = callback;
  };
  form.querySelector = (selector) => {
    if (selector === 'input[name="theme"]:checked') return radios.find((r) => r.checked) ?? null;
    if (selector === 'input[name="csrf_token"]') return token;
    const wanted = /input\[name="theme"\]\[value="([\w-]+)"\]/.exec(selector);
    return wanted ? radios.find((r) => r.value === wanted[1]) ?? null : null;
  };
  const attributes = {};
  const root = {
    setAttribute: (name, value) => {
      attributes[name] = value;
    },
    removeAttribute: (name) => {
      delete attributes[name];
    },
  };
  if (initial !== 'system') attributes['data-theme'] = initial;
  const meta = {
    content: 'light dark',
    setAttribute(name, value) {
      if (name === 'content') this.content = value;
    },
  };
  const live = { textContent: '' };
  const timers = [];
  const requests = [];
  const document = {
    addEventListener: () => {},
    documentElement: root,
    getElementById: (id) => (id === 'portal-live-status' ? live : null),
    querySelector: (selector) => {
      if (selector === 'form[data-appearance-form]') return form;
      if (selector === 'meta[name="color-scheme"]') return meta;
      return null;
    },
    querySelectorAll: () => [],
  };
  const replies = [...answers];
  vm.runInNewContext(
    source,
    {
      document,
      window: {
        addEventListener: () => {},
        setTimeout: (callback) => {
          timers.push(callback);
        },
      },
      navigator: {},
      URLSearchParams,
      Element,
      HTMLElement,
      HTMLButtonElement: class extends HTMLElement {},
      HTMLInputElement,
      HTMLFormElement,
      HTMLSelectElement: class extends HTMLElement {},
      fetch: (url, options) => {
        requests.push({ url, options, body: String(options.body) });
        const reply = {
          headers: { get: () => 'application/json' },
          ...(replies.shift() ?? { ok: true }),
        };
        return reply.reject ? Promise.reject(new Error('offline')) : Promise.resolve(reply);
      },
    },
    { filename: 'portal.js' },
  );
  const choose = async (value) => {
    for (const r of radios) r.checked = r.value === value;
    listeners.change({ target: radios.find((r) => r.value === value) });
    // Let the chained fetch settle, then run the live-region timer announce() sets.
    await new Promise((resolve) => setImmediate(resolve));
    await new Promise((resolve) => setImmediate(resolve));
    for (const callback of timers.splice(0)) callback();
  };
  return { attributes, meta, live, requests, radios, choose };
}

test('a chosen appearance applies at once, with the CSRF token, and says it was saved', async () => {
  const page = appearancePage();
  await page.choose('high-contrast');
  assert.equal(page.attributes['data-theme'], 'high-contrast');
  assert.equal(page.meta.content, 'dark');
  assert.equal(page.requests.length, 1);
  const [request] = page.requests;
  assert.equal(request.options.method, 'POST');
  assert.equal(request.options.credentials, 'same-origin');
  assert.equal(request.options.headers.Accept, 'application/json');
  assert.equal(request.body, 'theme=high-contrast&csrf_token=FAKE-csrf-token');
  assert.equal(page.live.textContent, 'FAKE saved');
});

test('System removes the theme attribute and lets the device decide again', async () => {
  const page = appearancePage({ initial: 'dark' });
  assert.equal(page.attributes['data-theme'], 'dark');
  await page.choose('system');
  assert.equal('data-theme' in page.attributes, false);
  assert.equal(page.meta.content, 'light dark');
  await page.choose('light');
  assert.equal(page.attributes['data-theme'], 'light');
  assert.equal(page.meta.content, 'light');
});

test('a choice that could not be saved goes back to the stored one and says so', async () => {
  for (const reply of [
    { ok: false },
    { reject: true },
    { ok: true, redirected: true },
    { ok: true, headers: { get: () => 'text/html; charset=utf-8' } },
  ]) {
    const page = appearancePage({ initial: 'light', answers: [reply] });
    await page.choose('high-contrast');
    assert.equal(page.attributes['data-theme'], 'light');
    assert.equal(page.meta.content, 'light');
    assert.equal(page.radios.find((r) => r.checked).value, 'light');
    assert.equal(page.live.textContent, 'FAKE not saved');
  }
});

test('quick clicks are saved one after another and end on the last choice', async () => {
  const page = appearancePage();
  await page.choose('light');
  await page.choose('dark');
  assert.deepEqual(
    page.requests.map((request) => request.body),
    ['theme=light&csrf_token=FAKE-csrf-token', 'theme=dark&csrf_token=FAKE-csrf-token'],
  );
  assert.equal(page.attributes['data-theme'], 'dark');
});

test('a failed first save does not put the old look back over a later click', async () => {
  const page = appearancePage({ initial: 'system', answers: [{ ok: false }, { ok: true }] });
  const first = page.choose('light');
  const second = page.choose('dark');
  await Promise.all([first, second]);
  assert.equal(page.attributes['data-theme'], 'dark');
  assert.equal(page.radios.find((r) => r.checked).value, 'dark');
});

test('a page with no appearance form is left alone', () => {
  const page = appearancePage();
  assert.ok(page.requests.length === 0);
});
