// Drives request-interceptor.js and response-interceptor.js against a stubbed
// chrome.debugger whose commands can be made to fail, checking that a paused
// request is never lost (left paused in Chrome with nothing able to release
// it), that header-only edits don't touch a body CDP never handed over, that
// response bodies are only downloaded when something needs them, and that
// History's "edited" flag uses the request as the page sent it.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";

let calls = [];
let failWhen = () => false; // (method, params) => boolean
const storageArea = { get: async () => ({}), set: async () => {}, remove: async () => {} };
globalThis.chrome = {
  debugger: {
    sendCommand: async (_target, method, params) => {
      calls.push({ method, params });
      if (failWhen(method, params)) throw new Error(`Invalid parameters for ${method}`);
      if (method === "Fetch.getResponseBody") return { body: "hello", base64Encoded: false };
      return {};
    },
  },
  storage: { local: storageArea, session: storageArea },
};

const RQ = await import("../src/interception/request-interceptor.js");
const RS = await import("../src/interception/response-interceptor.js");
const { consumeEdited } = await import("../src/background/edited-tracker.js");

let nextId = 0;
function requestParams(overrides = {}) {
  return {
    requestId: `req-${++nextId}`,
    resourceType: "XHR",
    request: { method: "POST", url: `https://lab.test/upload/${nextId}`, headers: { Accept: "*/*" }, ...overrides },
  };
}
function responseParams() {
  return {
    requestId: `res-${++nextId}`,
    request: { method: "GET", url: `https://lab.test/page/${nextId}`, headers: {} },
    responseStatusCode: 200,
    responseHeaders: [{ name: "Content-Type", value: "text/plain" }],
  };
}
const opts = (extra = {}) => ({ manualPauseEnabled: true, interceptRules: [], emit: () => {}, ...extra });
const sent = (method) => calls.filter((c) => c.method === method);
const pendingIds = (mod, tabId) => mod.getPendingItems(tabId).map((i) => i.fetchRequestId);

beforeEach(() => {
  calls = [];
  failWhen = () => false;
});

// --- #2: a failed Forward / Drop must leave the item paused and listed ---

test("request: a rejected Forward (edited) keeps the item pending so it can still be released", async () => {
  const p = requestParams();
  await RQ.handlePaused(1, p, opts());
  failWhen = (m) => m === "Fetch.continueRequest";
  const item = RQ.getPendingItems(1).find((i) => i.fetchRequestId === p.requestId);
  await assert.rejects(RQ.forwardEdited(1, p.requestId, { ...item.request, headers: [{ name: "Bad Name", value: "x" }] }));
  assert.ok(pendingIds(RQ, 1).includes(p.requestId));
});

test("request: rejected Forward, Drop and Forward-and-don't-intercept keep the item pending", async () => {
  for (const act of [
    (id) => RQ.forward(1, id),
    (id) => RQ.drop(1, id),
    (id, item) => RQ.forwardAndDontInterceptAgain(1, id, item.request),
  ]) {
    failWhen = () => false;
    const p = requestParams();
    await RQ.handlePaused(1, p, opts());
    const item = RQ.getPendingItems(1).find((i) => i.fetchRequestId === p.requestId);
    failWhen = (m) => m === "Fetch.continueRequest" || m === "Fetch.failRequest";
    await assert.rejects(act(p.requestId, item));
    assert.ok(pendingIds(RQ, 1).includes(p.requestId));
  }
});

test("request: a successful Forward removes the item", async () => {
  const p = requestParams();
  await RQ.handlePaused(1, p, opts());
  await RQ.forward(1, p.requestId);
  assert.equal(pendingIds(RQ, 1).includes(p.requestId), false);
});

test("response: rejected Forward (edited) and Drop keep the item pending", async () => {
  for (const act of [(id, item) => RS.forwardEdited(2, id, { ...item.response, statusCode: 0 }), (id) => RS.drop(2, id)]) {
    failWhen = () => false;
    const p = responseParams();
    await RS.handlePaused(2, p, opts());
    const item = RS.getPendingItems(2).find((i) => i.fetchRequestId === p.requestId);
    failWhen = (m) => m === "Fetch.fulfillRequest" || m === "Fetch.failRequest";
    await assert.rejects(act(p.requestId, item));
    assert.ok(pendingIds(RS, 2).includes(p.requestId));
  }
});

test("request: when a rule's rewrite is rejected on the auto path, the request still goes out unmodified", async () => {
  const p = requestParams();
  const applyRules = (item) => ({ ...item, request: { ...item.request, headers: [...item.request.headers, { name: "Bad Name", value: "x" }] } });
  failWhen = (m, params) => m === "Fetch.continueRequest" && params.headers;
  // Still reported (the caller shows it in the Intercept view), but only after the fallback went out.
  await assert.rejects(RQ.handlePaused(1, p, opts({ manualPauseEnabled: false, applyRules })), /sent unmodified/);
  const last = sent("Fetch.continueRequest").at(-1).params;
  assert.deepEqual(last, { requestId: p.requestId });
});

test("response: when a rule's rewrite is rejected on the auto path, the response still goes out unmodified", async () => {
  const p = responseParams();
  const applyRules = (item) => ({ ...item, response: { ...item.response, body: "rewritten" } });
  failWhen = (m) => m === "Fetch.fulfillRequest";
  await assert.rejects(RS.handlePaused(2, p, opts({ manualPauseEnabled: false, applyRules })), /sent unmodified/);
  assert.equal(sent("Fetch.continueResponse").length, 1);
});

// --- #3: a header-only edit must not send a body CDP never provided ---

test("a header-only edit doesn't send an empty body for a request whose body CDP left out", () => {
  const original = { method: "POST", url: "https://lab.test/u", headers: [{ name: "A", value: "1" }], body: null };
  const edited = { ...original, headers: [{ name: "A", value: "2" }], body: "" }; // the editor's empty textarea
  const params = RQ.buildContinueParams("id1", edited, original);
  assert.equal("postData" in params, false);
  assert.ok(params.headers);
});

// --- #9: no body download when nothing will pause and no response rule applies ---

test("response: nothing to pause and no response rules — the body is never downloaded", async () => {
  const p = responseParams();
  await RS.handlePaused(2, p, opts({ manualPauseEnabled: false, hasResponseRules: false }));
  assert.equal(sent("Fetch.getResponseBody").length, 0);
  assert.equal(sent("Fetch.continueResponse").length, 1);
});

test("response: a response rule still gets the body", async () => {
  const p = responseParams();
  await RS.handlePaused(2, p, opts({ manualPauseEnabled: false, hasResponseRules: true, applyRules: (i) => i }));
  assert.equal(sent("Fetch.getResponseBody").length, 1);
});

// --- #10: History's "edited" flag on the request side ---

test("request: plain Forward of a rule-modified request marks it edited, keyed by the URL the page sent", async () => {
  const p = requestParams();
  const pageUrl = p.request.url;
  const applyRules = (item) => ({ ...item, request: { ...item.request, url: pageUrl + "?rewritten=1" } });
  await RQ.handlePaused(1, p, opts({ applyRules }));
  await RQ.forward(1, p.requestId);
  const diff = consumeEdited("POST", pageUrl);
  assert.ok(diff, "marked edited under the page's own URL");
  assert.equal(diff.original.url, pageUrl);
  assert.equal(diff.edited.url, pageUrl + "?rewritten=1");
});

test("request: Forward (edited) after a URL rule is keyed by the URL the page sent, with the pre-rule original", async () => {
  const p = requestParams();
  const pageUrl = p.request.url;
  const applyRules = (item) => ({ ...item, request: { ...item.request, url: pageUrl + "?rewritten=1" } });
  await RQ.handlePaused(1, p, opts({ applyRules }));
  const item = RQ.getPendingItems(1).find((i) => i.fetchRequestId === p.requestId);
  await RQ.forwardEdited(1, p.requestId, { ...item.request, headers: [{ name: "X-Edit", value: "1" }] });
  const diff = consumeEdited("POST", pageUrl);
  assert.ok(diff);
  assert.equal(diff.original.url, pageUrl);
});

// --- a request Chrome has already cancelled must not stay listed forever ---

test("request: when Chrome says the interception is gone, Forward and Drop drop the item from the list", async () => {
  for (const act of [(id) => RQ.forward(1, id), (id) => RQ.drop(1, id)]) {
    failWhen = () => false;
    const p = requestParams();
    await RQ.handlePaused(1, p, opts());
    failWhen = () => true;
    const real = globalThis.chrome.debugger.sendCommand;
    globalThis.chrome.debugger.sendCommand = async () => {
      throw new Error("Invalid InterceptionId.");
    };
    await assert.rejects(act(p.requestId));
    globalThis.chrome.debugger.sendCommand = real;
    assert.equal(pendingIds(RQ, 1).includes(p.requestId), false);
  }
});

test("response: when Chrome says the interception is gone, Drop drops the item from the list", async () => {
  const p = responseParams();
  await RS.handlePaused(2, p, opts());
  const real = globalThis.chrome.debugger.sendCommand;
  globalThis.chrome.debugger.sendCommand = async () => {
    throw new Error("Invalid InterceptionId.");
  };
  await assert.rejects(RS.drop(2, p.requestId));
  globalThis.chrome.debugger.sendCommand = real;
  assert.equal(pendingIds(RS, 2).includes(p.requestId), false);
});
