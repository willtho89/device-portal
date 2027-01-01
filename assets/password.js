"use strict";

for (const card of document.querySelectorAll("[data-password-url]")) {
  const copy = card.querySelector("[data-copy]");
  const toggle = card.querySelector("[data-toggle]");
  const value = card.querySelector("code");
  const status = card.querySelector('[role="status"]');
  let active;
  let timer;

  function reset() {
    clearTimeout(timer);
    active?.abort();
    active = undefined;
    value.hidden = true;
    value.textContent = "";
    status.textContent = "";
    toggle.textContent = "Anzeigen";
    toggle.setAttribute("aria-expanded", "false");
    copy.disabled = toggle.disabled = false;
  }

  async function load(signal) {
    const response = await fetch(card.dataset.passwordUrl, {
      method: "POST",
      mode: "same-origin",
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      headers: { "X-Portal-Request": "password" },
      body: new URLSearchParams({ csrf: card.dataset.csrf }),
      signal,
    });
    if (!response.ok) throw Error();
    const { password } = await response.json();
    if (typeof password !== "string" || !password) throw Error();
    signal.throwIfAborted();
    return password;
  }

  async function run(shouldCopy) {
    reset();
    active = new AbortController();
    const { signal } = active;
    copy.disabled = toggle.disabled = true;
    status.textContent = "Passwort wird geladen …";
    try {
      if (shouldCopy) {
        // WebKit requires write() in the original click, before the first await.
        if (!navigator.clipboard?.write || typeof ClipboardItem !== "function")
          throw Error();
        const text = load(signal).then(
          (password) => new Blob([password], { type: "text/plain" }),
        );
        // A denied write may never consume the promised clipboard data.
        text.catch(() => {});
        const item = new ClipboardItem({ "text/plain": text });
        await Promise.all([navigator.clipboard.write([item]), text]);
        if (signal.aborted) return;
        status.textContent = "Kopiert";
        timer = setTimeout(reset, 2500);
      } else {
        const password = await load(signal);
        if (signal.aborted) return;
        value.textContent = password;
        value.hidden = false;
        toggle.textContent = "Ausblenden";
        toggle.setAttribute("aria-expanded", "true");
        status.textContent =
          "Zum Kopieren gedrückt halten. Wird nach 20 Sekunden ausgeblendet.";
        timer = setTimeout(reset, 20000);
      }
    } catch {
      if (signal.aborted) return;
      reset();
      status.textContent = shouldCopy
        ? "Kopieren fehlgeschlagen. Tippe auf „Anzeigen“ und halte das Passwort zum Kopieren gedrückt."
        : "Passwort nicht verfügbar. Bitte lade die Seite neu.";
    } finally {
      if (!signal.aborted) copy.disabled = toggle.disabled = false;
    }
  }

  copy.addEventListener("click", () => run(true));
  toggle.addEventListener("click", () => (value.hidden ? run(false) : reset()));
  window.addEventListener("pagehide", reset);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) reset();
  });
}
