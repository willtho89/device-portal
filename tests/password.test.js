import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

const script = readFileSync("assets/password.js", "utf8");
const secret = "<test>& special";
function fixture(
  write,
  fetchResult = async () => ({
    ok: true,
    json: async () => ({ password: secret }),
  }),
) {
  const events = {},
    requests = [],
    timers = new Map();
  function element() {
    return {
      textContent: "",
      addEventListener(name, fn) {
        this[name] = fn;
      },
      setAttribute(name, v) {
        this[name] = v;
      },
    };
  }
  const copy = element(),
    toggle = element(),
    status = element(),
    value = { ...element(), hidden: true };
  const card = {
    dataset: { passwordUrl: "/devices/test/password", csrf: "test-token" },
    querySelector: (q) =>
      ({
        "[data-copy]": copy,
        "[data-toggle]": toggle,
        code: value,
        '[role="status"]': status,
      })[q],
  };
  const document = {
    hidden: false,
    querySelectorAll: () => [card],
    addEventListener: (name, fn) => (events[name] = fn),
  };
  runInNewContext(script, {
    document,
    window: document,
    Blob,
    AbortController,
    URLSearchParams,
    navigator: { clipboard: write ? { write } : undefined },
    ClipboardItem: class {
      constructor(data) {
        this.data = data;
      }
    },
    fetch: (...args) => {
      requests.push(args);
      return fetchResult();
    },
    setTimeout: (fn, delay) => {
      timers.set(delay, fn);
      return delay;
    },
    clearTimeout: (id) => timers.delete(id),
  });
  return { copy, toggle, status, value, events, document, requests, timers };
}
test("clipboard write starts in the click and success requires a completed write", async () => {
  let item;
  const gate = Promise.withResolvers();
  const ui = fixture((items) => {
    item = items[0];
    return gate.promise;
  });
  assert.equal(ui.requests.length, 0);
  const click = ui.copy.click();
  assert.ok(item);
  const blob = await item.data["text/plain"];
  assert.equal(blob.type, "text/plain");
  assert.equal(await blob.text(), secret);
  assert.equal(ui.value.textContent, "");
  assert.notEqual(ui.status.textContent, "Kopiert");
  const [url, opts] = ui.requests[0];
  assert.equal(url, "/devices/test/password");
  assert.equal(opts.method, "POST");
  assert.equal(opts.cache, "no-store");
  assert.equal(opts.mode, "same-origin");
  assert.equal(opts.headers["X-Portal-Request"], "password");
  assert.equal(opts.body.get("csrf"), "test-token");
  gate.resolve();
  await click;
  assert.equal(ui.status.textContent, "Kopiert");
  assert.equal(ui.value.textContent, "");
  ui.timers.get(2500)();
  assert.equal(ui.status.textContent, "");
});
test("clipboard rejection keeps the secret hidden until explicit reveal and removes it on timeout or hide", async () => {
  for (const writer of [
    undefined,
    () => Promise.reject(Error()),
    () => {
      throw Error();
    },
  ]) {
    const ui = fixture(writer);
    await ui.copy.click();
    assert.match(ui.status.textContent, /Anzeigen/);
    assert.equal(ui.value.textContent, "");
    for (const hide of [
      () => ui.toggle.click(),
      () => ui.timers.get(20000)(),
      () => ui.events.pagehide(),
      () => {
        ui.document.hidden = true;
        ui.events.visibilitychange();
      },
    ]) {
      await ui.toggle.click();
      assert.equal(ui.value.textContent, secret);
      assert.equal(ui.value.hidden, false);
      hide();
      assert.equal(ui.value.textContent, "");
      assert.equal(ui.value.hidden, true);
    }
  }
});
test("failed requests or page exit cannot reveal a late password or report clipboard success", async () => {
  const ui = fixture(
    () => Promise.resolve(),
    async () => ({ ok: false }),
  );
  await ui.copy.click();
  assert.doesNotMatch(ui.status.textContent, /Kopiert/);
  const pending = Promise.withResolvers();
  const late = fixture(undefined, () => pending.promise);
  const click = late.toggle.click();
  late.events.pagehide();
  pending.resolve({ ok: true, json: async () => ({ password: secret }) });
  await click;
  assert.equal(late.value.textContent, "");
  assert.equal(late.status.textContent, "");
});
test("Docker production context includes the exact clipboard asset", () => {
  assert.match(
    readFileSync(".dockerignore", "utf8"),
    /^!assets\/password\.js$/m,
  );
  assert.match(
    readFileSync("Dockerfile", "utf8"),
    /^COPY assets\/ \.\/assets\/$/m,
  );
});
