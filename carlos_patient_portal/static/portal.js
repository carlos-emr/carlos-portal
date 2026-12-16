// What a button's changed words alone do not announce (Copied, Copy failed, Revealing..., Password
// could not be revealed) is written to the page's polite live region (_live_status.jinja). It is
// in the HTML from the start, empty, so the first message is announced; the text is cleared and
// set again so that the same words twice in a row are announced twice.
const announce = (message) => {
  const liveStatus = document.getElementById("portal-live-status");
  if (!liveStatus) {
    return;
  }
  liveStatus.textContent = "";
  window.setTimeout(() => {
    liveStatus.textContent = message;
  }, 60);
};

// The Messages search reloads the page, and a polite live region that already holds its words when
// the page loads is often not read out. Its own region (the status line under the search box) is
// emptied and refilled once after load, as `announce` does, so the new result count is read. Without
// this script the count is still on the page.
const refreshSearchStatus = () => {
  const status = document.getElementById("message-search-status");
  const words = status ? status.textContent : "";
  if (!status || !words) {
    return;
  }
  status.textContent = "";
  window.setTimeout(() => {
    status.textContent = words;
  }, 60);
};
refreshSearchStatus();

// A revealed password must not outlive the page's session, nor stay on a page left hidden
// (carlos-emr/mycarlos#194). It is cleared at once when the session ends (signing out here or in
// another tab of this browser) and when the page itself goes (it is left, or put in the
// back/forward cache). A brief switch to another tab or app keeps it shown; a page hidden for
// REVEAL_HIDDEN_LIMIT_MS clears it.
// `revealGeneration` counts the times the page concealed what it showed: a Reveal answer that was
// already on its way when that happened belongs to an older generation and is dropped, so a late
// answer can neither put a password on a page whose session ended, nor leave it there. An answer
// that arrives while the page is hidden is dropped too.
const REVEAL_HIDDEN_LIMIT_MS = 2 * 60 * 1000;
let revealGeneration = 0;
const concealRevealed = () => {
  revealGeneration += 1;
  for (const button of document.querySelectorAll("[data-reveal-target]")) {
    if (!(button instanceof HTMLButtonElement)) {
      continue;
    }
    const target = document.getElementById(button.dataset.revealTarget || "");
    if (target instanceof HTMLElement) {
      target.textContent = "";
      const copyButton = target.parentElement?.querySelector("[data-copy-target]");
      if (copyButton instanceof HTMLButtonElement) {
        copyButton.hidden = true;
      }
    }
    button.hidden = false;
    button.disabled = false;
    button.textContent = button.dataset.revealLabel || "Reveal";
  }
};
// Another tab of this browser ended the session: this page keeps no password either. A sign-out
// posts the string "ended"; the idle sign-out (idle-session.js) posts {type: "ended", reason}.
// Either one ends this page's session, so either one conceals.
const sessionChannel = typeof BroadcastChannel === "function"
  ? new BroadcastChannel("carlos-portal-session")
  : null;
if (sessionChannel) {
  sessionChannel.onmessage = (message) => {
    if (message.data === "ended" || message.data?.type === "ended") {
      concealRevealed();
    }
  };
}
window.addEventListener("pagehide", concealRevealed);
// Hidden: a timer clears the password after the limit. A hidden page's timers can run late or not
// at all (the browser slows them, the computer sleeps), so on coming back the time spent hidden is
// checked too, by two clocks: the wall clock, which keeps counting while the computer sleeps, and
// the page's own clock (performance.now), which cannot be set back. Either one reaching the limit
// clears it.
let hiddenSince = null;
let hiddenTimer = null;
const hiddenTooLong = () => hiddenSince !== null && (
  Date.now() - hiddenSince.wall >= REVEAL_HIDDEN_LIMIT_MS
  || performance.now() - hiddenSince.page >= REVEAL_HIDDEN_LIMIT_MS
);
document.addEventListener("visibilitychange", () => {
  if (hiddenTimer !== null) {
    window.clearTimeout(hiddenTimer);
    hiddenTimer = null;
  }
  if (document.visibilityState === "hidden") {
    if (hiddenSince === null) {
      hiddenSince = { wall: Date.now(), page: performance.now() };
    }
    hiddenTimer = window.setTimeout(() => {
      hiddenTimer = null;
      concealRevealed();
    }, REVEAL_HIDDEN_LIMIT_MS);
    return;
  }
  if (hiddenTooLong()) {
    concealRevealed();
  }
  hiddenSince = null;
});
document.addEventListener(
  "submit",
  (event) => {
    if (
      event.target instanceof HTMLFormElement
      && (event.target.getAttribute("action") || "").endsWith("/portal/logout")
    ) {
      concealRevealed();
      sessionChannel?.postMessage("ended");
    }
  },
  true
);

document.addEventListener("click", (event) => {
  if (!(event.target instanceof Element)) {
    return;
  }

  const revealButton = event.target.closest("[data-reveal-url][data-reveal-target]");
  if (!(revealButton instanceof HTMLButtonElement)) {
    return;
  }

  const revealUrl = revealButton.dataset.revealUrl;
  const targetId = revealButton.dataset.revealTarget;
  const csrfToken = revealButton.dataset.csrfToken;
  const target = targetId ? document.getElementById(targetId) : null;
  const passwordInput = document.querySelector("[data-reveal-password]");
  if (
    !revealUrl
    || !csrfToken
    || !(target instanceof HTMLElement)
    || !(passwordInput instanceof HTMLInputElement)
  ) {
    return;
  }
  if (!passwordInput.value) {
    passwordInput.focus();
    return;
  }

  const generation = revealGeneration;
  revealButton.disabled = true;
  revealButton.textContent = revealButton.dataset.revealingLabel || "Revealing...";
  announce(revealButton.textContent);
  const requestBody = new URLSearchParams({
    csrf_token: csrfToken,
    current_password: passwordInput.value,
  });
  passwordInput.value = "";
  // This box has no form, so nothing else hides it again once it is sent.
  for (const toggle of passwordToggles) {
    if (passwordToggleInputs(toggle).includes(passwordInput)) {
      setPasswordsShown(toggle, false);
    }
  }
  void fetch(revealUrl, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: requestBody.toString(),
  })
    .then((response) => {
      if (response.status === 401) {
        window.location.assign(response.headers.get("Location") || "/");
        throw new Error("Portal session expired");
      }
      if (!response.ok) {
        throw new Error("reveal failed");
      }
      return response.json();
    })
    .then((payload) => {
      if (
        typeof payload !== "object"
        || payload === null
        || typeof payload.passphrase !== "string"
      ) {
        throw new Error("invalid reveal response");
      }
      if (generation !== revealGeneration || document.visibilityState === "hidden") {
        // The page was hidden, or its session ended, while this answer was on its way.
        revealButton.textContent = revealButton.dataset.revealLabel || "Reveal";
        revealButton.disabled = false;
        return;
      }
      target.textContent = payload.passphrase;
      const copyButton = target.parentElement?.querySelector("[data-copy-target]");
      if (copyButton instanceof HTMLButtonElement) {
        copyButton.hidden = false;
      }
      revealButton.hidden = true;
      target.focus();
    })
    .catch(() => {
      revealButton.textContent = (
        revealButton.dataset.revealFailedLabel || "Password could not be revealed."
      );
      announce(revealButton.textContent);
      window.setTimeout(() => {
        revealButton.textContent = revealButton.dataset.revealLabel || "Reveal";
        revealButton.disabled = false;
      }, 2500);
    });
});

// "Show password" controls (#29). Each button names the boxes it controls in aria-controls. The
// buttons are hidden in the HTML and revealed here, so without JavaScript the boxes just stay hidden.
const passwordToggles = Array.from(document.querySelectorAll("[data-password-toggle]")).filter(
  (toggle) => toggle instanceof HTMLButtonElement
);
const passwordToggleInputs = (toggle) => (toggle.getAttribute("aria-controls") || "")
  .split(/\s+/)
  .map((id) => document.getElementById(id))
  .filter((input) => input instanceof HTMLInputElement);
// The boxes themselves say whether they are shown; the button's words say what it does next
// ("Show password" / "Hide password"), with no aria-pressed (D133, as GOV.UK does it).
const passwordsShown = (toggle) =>
  passwordToggleInputs(toggle).some((input) => input.type === "text");
const setPasswordsShown = (toggle, shown) => {
  for (const input of passwordToggleInputs(toggle)) {
    input.type = shown ? "text" : "password";
  }
  toggle.textContent = shown
    ? toggle.dataset.hideLabel || "Hide password"
    : toggle.dataset.showLabel || "Show password";
};
for (const toggle of passwordToggles) {
  toggle.hidden = false;
}
document.addEventListener("click", (event) => {
  if (!(event.target instanceof Element)) {
    return;
  }
  const toggle = event.target.closest("[data-password-toggle]");
  if (!(toggle instanceof HTMLButtonElement)) {
    return;
  }
  setPasswordsShown(toggle, !passwordsShown(toggle));
});
// Hide the boxes again when their form is sent and when the page comes back from the
// back/forward cache, so a password is not left showing on a shared screen.
document.addEventListener(
  "submit",
  (event) => {
    if (!(event.target instanceof HTMLFormElement)) {
      return;
    }
    for (const toggle of passwordToggles) {
      if (passwordToggleInputs(toggle).some((input) => event.target.contains(input))) {
        setPasswordsShown(toggle, false);
      }
    }
  },
  true
);
window.addEventListener("pageshow", () => {
  for (const toggle of passwordToggles) {
    setPasswordsShown(toggle, false);
  }
  // A page restored from the back/forward cache never shows what it had revealed.
  concealRevealed();
});

document.addEventListener("click", (event) => {
  if (!(event.target instanceof Element)) {
    return;
  }

  const copyButton = event.target.closest("[data-copy-target]");
  if (!(copyButton instanceof HTMLButtonElement)) {
    return;
  }

  const targetId = copyButton.dataset.copyTarget;
  const target = targetId ? document.getElementById(targetId) : null;
  if (!(target instanceof HTMLElement)) {
    return;
  }

  const copyValue = (
    target instanceof HTMLInputElement ? target.value : target.textContent || ""
  ).trim();
  if (target instanceof HTMLInputElement) {
    target.select();
    target.setSelectionRange(0, target.value.length);
  }
  const originalText = copyButton.textContent || copyButton.dataset.copyLabel || "Copy";
  const copyPromise = navigator.clipboard
    ? navigator.clipboard.writeText(copyValue)
    : Promise.reject(new Error("clipboard unavailable"));
  void copyPromise
    .then(() => {
      copyButton.textContent = copyButton.dataset.copiedLabel || "Copied";
      announce(copyButton.textContent);
    })
    .catch(() => {
      copyButton.textContent = (
        copyButton.dataset.copyFailedLabel || "Select and copy manually"
      );
      announce(copyButton.textContent);
      target.focus();
      const selection = window.getSelection();
      if (!(target instanceof HTMLInputElement) && selection) {
        const range = document.createRange();
        range.selectNodeContents(target);
        selection.removeAllRanges();
        selection.addRange(range);
      }
    })
    .finally(() => {
      window.setTimeout(() => {
        copyButton.textContent = originalText;
      }, 2500);
    });
});

const resetTokenForm = document.querySelector("[data-reset-token-form]");
const resetTokenInput = document.querySelector("[data-reset-token]");
const resetTokenError = document.querySelector("[data-reset-token-error]");

if (
  resetTokenForm instanceof HTMLFormElement
  && resetTokenInput instanceof HTMLInputElement
) {
  const fragmentValues = new URLSearchParams(window.location.hash.slice(1));
  const fragmentResetToken = fragmentValues.get("token") || "";
  const resetToken = fragmentResetToken || resetTokenInput.value;
  resetTokenInput.value = resetToken;
  if (fragmentResetToken) {
    window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
  }
  if (!resetToken && resetTokenError instanceof HTMLElement) {
    resetTokenError.hidden = false;
  }
  // A language link reloads this page through a redirect, and the token must not reach the
  // server. So on the click it rides in the fragment, which the browser keeps across a redirect
  // whose Location has none, and the code above moves it into the form again. Only a plain click
  // on a link that comes back to this same page carries it, and the links themselves never hold
  // it, so it is not shown on hover, copied with the link, or sent anywhere else.
  document.querySelectorAll(".language-switch a[href]").forEach((link) => {
    if (!(link instanceof HTMLAnchorElement)) {
      return;
    }
    link.addEventListener("click", (event) => {
      const currentToken = resetTokenInput.value;
      if (
        !currentToken
        || event.defaultPrevented
        || event.button !== 0
        || event.metaKey
        || event.ctrlKey
        || event.shiftKey
        || event.altKey
      ) {
        return;
      }
      const target = new URL(link.href, window.location.href);
      const thisPage = `${window.location.pathname}${window.location.search}`;
      if (target.origin !== window.location.origin || target.searchParams.get("next") !== thisPage) {
        return;
      }
      event.preventDefault();
      target.hash = new URLSearchParams({ token: currentToken }).toString();
      // Replace, not assign: Back should not return to this page, whose URL no longer holds the
      // token, as an empty form.
      window.location.replace(target.toString());
    });
  });
  resetTokenForm.addEventListener("submit", (event) => {
    if (!resetTokenInput.value) {
      event.preventDefault();
      if (resetTokenError instanceof HTMLElement) {
        resetTokenError.hidden = false;
        resetTokenError.focus();
      }
    }
  });
}

const portalMessageModal = document.getElementById("portal-message-modal");
const portalMessageTitle = document.getElementById("portal-message-title");
const portalMessageBody = document.getElementById("portal-message-body");
let portalMessageOpener = null;
let inertBackgroundElements = [];

function setPortalBackgroundInert() {
  if (!(portalMessageModal instanceof HTMLElement)) {
    return;
  }
  inertBackgroundElements = [];
  let activeBranch = portalMessageModal;
  let parent = activeBranch.parentElement;
  while (parent instanceof HTMLElement) {
    for (const sibling of parent.children) {
      if (sibling !== activeBranch && sibling instanceof HTMLElement && !sibling.inert) {
        sibling.inert = true;
        inertBackgroundElements.push(sibling);
      }
    }
    activeBranch = parent;
    parent = parent.parentElement;
  }
}

function restorePortalBackground() {
  for (const element of inertBackgroundElements) {
    element.inert = false;
  }
  inertBackgroundElements = [];
}

function hidePortalMessageModal() {
  if (!(portalMessageModal instanceof HTMLElement) || portalMessageModal.hidden) {
    return;
  }
  portalMessageModal.hidden = true;
  restorePortalBackground();
  if (portalMessageOpener instanceof HTMLElement) {
    portalMessageOpener.focus();
  }
  portalMessageOpener = null;
}

function showPortalMessageModal(title, message, opener) {
  if (
    !(portalMessageModal instanceof HTMLElement)
    || !(portalMessageTitle instanceof HTMLElement)
    || !(portalMessageBody instanceof HTMLElement)
  ) {
    return;
  }

  portalMessageTitle.textContent = title;
  portalMessageBody.textContent = message;
  portalMessageOpener = opener instanceof HTMLElement ? opener : null;
  portalMessageModal.hidden = false;
  setPortalBackgroundInert();
  const closeButton = portalMessageModal.querySelector("[data-modal-close]");
  if (closeButton instanceof HTMLElement) {
    closeButton.focus();
  }
}

document.addEventListener("click", (event) => {
  if (!(event.target instanceof Element)) {
    return;
  }

  const modalTrigger = event.target.closest("[data-modal-title][data-modal-message]");
  if (modalTrigger instanceof HTMLElement) {
    event.preventDefault();
    showPortalMessageModal(
      modalTrigger.dataset.modalTitle || "",
      modalTrigger.dataset.modalMessage || "",
      modalTrigger,
    );
    return;
  }

  const modalClose = event.target.closest("[data-modal-close]");
  if (modalClose instanceof HTMLElement) {
    event.preventDefault();
    hidePortalMessageModal();
    return;
  }

  if (event.target === portalMessageModal) {
    hidePortalMessageModal();
  }
});

document.addEventListener("keydown", (event) => {
  if (!(portalMessageModal instanceof HTMLElement) || portalMessageModal.hidden) {
    return;
  }
  if (event.key === "Escape") {
    event.preventDefault();
    hidePortalMessageModal();
    return;
  }
  if (event.key !== "Tab") {
    return;
  }
  const focusableElements = [...portalMessageModal.querySelectorAll(
    "a[href], button:not([disabled]), input:not([disabled]), "
      + "select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])",
  )].filter((element) => element instanceof HTMLElement && !element.hidden);
  if (focusableElements.length === 0) {
    event.preventDefault();
    return;
  }
  const firstElement = focusableElements[0];
  const lastElement = focusableElements.at(-1);
  if (event.shiftKey && document.activeElement === firstElement) {
    event.preventDefault();
    lastElement.focus();
  } else if (!event.shiftKey && document.activeElement === lastElement) {
    event.preventDefault();
    firstElement.focus();
  }
});

const activationMfaMethod = document.querySelector("[data-activation-mfa-method]");
const activationPhone = document.querySelector("[data-activation-phone]");
if (activationMfaMethod instanceof HTMLSelectElement && activationPhone instanceof HTMLInputElement) {
  const syncActivationPhoneRequirement = () => {
    const required = activationMfaMethod.value === "sms";
    activationPhone.required = required;
    activationPhone.setAttribute("aria-required", String(required));
  };
  activationMfaMethod.addEventListener("change", syncActivationPhoneRequirement);
  syncActivationPhoneRequirement();
}

// Keep an open waiting page honest even when the patient does not reload it.
const bookingStatus = document.querySelector("[data-booking-wait-ms]");
if (bookingStatus instanceof HTMLElement) {
  const remainingMs = Number(bookingStatus.dataset.bookingWaitMs);
  const overdueNotice = bookingStatus.dataset.bookingOverdueNotice;
  if (Number.isFinite(remainingMs) && remainingMs >= 0 && overdueNotice) {
    window.setTimeout(() => {
      bookingStatus.textContent = overdueNotice;
    }, remainingMs);
  }
}

// Linked devices (issue 100): each moment is first the written date (what a page without script, and a
// screen reader, get). Where the browser can say it as a relative time ("3 days ago", in the
// page's language), that is what is shown; the written date stays as the title (hover) and is
// read after it by a screen reader.
const relativeUnits = [
  ["year", 365 * 24 * 60 * 60 * 1000],
  ["month", 30 * 24 * 60 * 60 * 1000],
  ["day", 24 * 60 * 60 * 1000],
  ["hour", 60 * 60 * 1000],
  ["minute", 60 * 1000],
];
// "3 days ago", "last month", "now": whole units, rounded down, so 45 days is "last month", never "2
// months ago"; a moment in the future (a device clock ahead of the portal's) or under a minute ago
// is "now", never "in 3 minutes".
const relativeText = (formatter, elapsed) => {
  if (elapsed > -60 * 1000) {
    return formatter.format(0, "second");
  }
  const age = -elapsed;
  const [unit, size] = relativeUnits.find(([, ms]) => age >= ms);
  return formatter.format(-Math.floor(age / size), unit);
};
const showRelativeTimes = () => {
  if (typeof Intl === "undefined" || typeof Intl.RelativeTimeFormat !== "function") {
    return;
  }
  // Nothing to do where there is no page to read (the client tests run this file against a
  // reduced document).
  if (!document.documentElement || typeof document.querySelectorAll !== "function") {
    return;
  }
  const formatter = new Intl.RelativeTimeFormat(document.documentElement.lang || undefined, {
    numeric: "auto",
  });
  for (const element of document.querySelectorAll("time[data-relative]")) {
    const moment = Date.parse(element.getAttribute("datetime") || "");
    if (Number.isNaN(moment) || element.dataset.relativeDone === "1") {
      continue;
    }
    const written = element.textContent;
    element.textContent = relativeText(formatter, moment - Date.now());
    element.dataset.relativeDone = "1";
    const full = document.createElement("span");
    full.className = "mycarlos-time-full";
    full.textContent = ` (${written})`;
    element.append(full);
  }
};
showRelativeTimes();

// Preferences > Appearance: a choice applies the moment it is made, with no Save click. The page's
// data-theme changes at once (the same attribute the server puts on <html> for the first paint, so
// the two never disagree) and the choice is posted in the background with the form's own CSRF
// token. If it is not saved, the page goes back to the stored choice and says so, so it never
// shows a look that will not be there next time. Without script the form's own Save button (inside
// <noscript>) posts it as before.
const APPEARANCE_CHOSEN_THEMES = ["light", "dark", "high-contrast"];
const APPEARANCE_COLOR_SCHEMES = { light: "light", dark: "dark", "high-contrast": "dark" };
const applyAppearance = (theme) => {
  const root = document.documentElement;
  if (!root) {
    return;
  }
  if (APPEARANCE_CHOSEN_THEMES.includes(theme)) {
    root.setAttribute("data-theme", theme);
  } else {
    root.removeAttribute("data-theme");
  }
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", APPEARANCE_COLOR_SCHEMES[theme] || "light dark");
  }
};
const setupAppearanceForm = () => {
  if (typeof document.querySelector !== "function") {
    return;
  }
  const form = document.querySelector("form[data-appearance-form]");
  if (!(form instanceof HTMLFormElement) || typeof fetch !== "function") {
    return;
  }
  const checkedTheme = () => {
    const checked = form.querySelector('input[name="theme"]:checked');
    return checked instanceof HTMLInputElement ? checked.value : "system";
  };
  // What the server holds. Saves go one after another, so quick clicks end on the last choice.
  let storedTheme = checkedTheme();
  let saving = Promise.resolve();
  let latest = 0;
  form.addEventListener("change", (event) => {
    const radio = event.target;
    if (!(radio instanceof HTMLInputElement) || radio.name !== "theme") {
      return;
    }
    const theme = radio.value;
    const mine = ++latest;
    applyAppearance(theme);
    const tokenField = form.querySelector('input[name="csrf_token"]');
    const body = new URLSearchParams({
      theme,
      csrf_token: tokenField instanceof HTMLInputElement ? tokenField.value : "",
    });
    saving = saving.then(() =>
      fetch(form.action, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body,
      })
        .then((response) => {
          // A redirect (the session ended: sign-in page) or a page that is not JSON is no save.
          const type = response.headers ? response.headers.get("Content-Type") || "" : "";
          if (!response.ok || response.redirected || !type.includes("json")) {
            throw new Error("not saved");
          }
          storedTheme = theme;
          announce(form.dataset.savedText || "");
        })
        .catch(() => {
          if (mine !== latest) {
            // A later click is still to be saved; it sets the look, so a failed earlier save
            // must not put the old one back over it.
            return;
          }
          applyAppearance(storedTheme);
          const previous = form.querySelector(`input[name="theme"][value="${storedTheme}"]`);
          if (previous instanceof HTMLInputElement) {
            previous.checked = true;
          }
          announce(form.dataset.failedText || "");
        }),
    );
  });
};
setupAppearanceForm();

// On a narrow screen the module tabs are one row that scrolls sideways (styles.css), and the
// current tab can start past its right edge: Messages at 390px (#266). On load, the row alone is
// scrolled so that the whole current tab shows, clear of the row's padding; the page itself does
// not move. A row that wraps, or fits, is left as it is.
const showCurrentModuleTab = () => {
  const nav = document.querySelector(".module-nav");
  if (!nav) {
    return;
  }
  const current = nav.querySelector('[aria-current="page"]');
  if (!(current instanceof HTMLElement) || nav.scrollWidth <= nav.clientWidth + 1) {
    return;
  }
  const style = window.getComputedStyle(nav);
  const navBox = nav.getBoundingClientRect();
  const tabBox = current.getBoundingClientRect();
  const start = navBox.left + nav.clientLeft + (parseFloat(style.paddingLeft) || 0);
  const end = navBox.left + nav.clientLeft + nav.clientWidth - (parseFloat(style.paddingRight) || 0);
  // scrollLeft grows rightwards in a left-to-right and a right-to-left row alike.
  if (tabBox.right > end) {
    nav.scrollLeft += Math.min(tabBox.right - end, tabBox.left - start);
  } else if (tabBox.left < start) {
    nav.scrollLeft -= start - tabBox.left;
  }
};
showCurrentModuleTab();
// Turning a phone from landscape to portrait narrows the row after load, and the current tab can
// fall past its edge again: the same scroll runs once the width has settled. A change of height
// alone (a phone's address bar showing or hiding) leaves the row as the reader scrolled it.
let moduleNavWidth = window.innerWidth;
let moduleNavTimer = 0;
window.addEventListener("resize", () => {
  if (window.innerWidth === moduleNavWidth) {
    return;
  }
  moduleNavWidth = window.innerWidth;
  window.clearTimeout(moduleNavTimer);
  moduleNavTimer = window.setTimeout(showCurrentModuleTab, 150);
});

// After an Account form, the page opens at the section that shows the result (the redirect's
// fragment). A message already in the page when it loads is not announced, so the focus moves to
// it: a screen reader then reads it, and the next Tab continues from that section's form.
// The browser goes to the fragment's section when the page has loaded, and that takes the focus
// away from whatever held it. So the focus moves only after the load, one turn later.
const focusSectionNotice = () => {
  const notice = document.querySelector("[data-focus-on-load]");
  if (!(notice instanceof HTMLElement)) {
    return;
  }
  const focusNotice = () => window.setTimeout(() => notice.focus(), 0);
  if (document.readyState === "complete") {
    focusNotice();
  } else {
    window.addEventListener("load", focusNotice, { once: true });
  }
};
focusSectionNotice();
