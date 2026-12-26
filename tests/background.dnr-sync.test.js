// Drives the DNR sync against stubbed chrome.storage / declarativeNetRequest.
// updateDynamicRules is atomic: one rule Chrome rejects used to fail the whole
// update and leave the OLD rule set live — so removing a host from Scope, or
// disabling a rule, silently stopped taking effect (Scope failing open).
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";

let store = {};
let live = []; // the dynamic rules Chrome currently holds
const rejects = (r) => r.condition.regexFilter?.includes("(?=") || r.action.requestHeaders?.[0]?.header === "X-Chrome-Rejects";
globalThis.chrome = {
  storage: {
    local: { get: async (k) => ({ [k]: store[k] }), set: async (o) => Object.assign(store, o) },
    onChanged: { addListener() {} },
  },
  declarativeNetRequest: {
    getDynamicRules: async () => live.map((r) => ({ ...r })),
    updateDynamicRules: async ({ removeRuleIds = [], addRules = [] }) => {
      const bad = addRules.find(rejects);
      if (bad) throw new Error(`Rule with id ${bad.id} is invalid`);
      live = live.filter((r) => !removeRuleIds.includes(r.id)).concat(addRules);
    },
  },
};

const { syncDnrRules, dnrRuleProblem, getDnrSyncStatus } = await import("../src/background/dnr-rules.js");
// Through the storage module (it caches), the way the service worker saves.
const { saveRules, saveScope } = await import("../src/storage/rules.js");

const rule = (over = {}) => ({
  id: "r" + Math.random(),
  name: "rule",
  enabled: true,
  engine: "static",
  scope: "request",
  location: "header",
  headerName: "X-Test",
  urlFilter: "",
  staticAction: "set",
  staticValue: "1",
  ...over,
});
const scope = (include) => ({ enabled: true, include, exclude: [] });

beforeEach(() => {
  store = {};
  live = [];
});

test("dnrRuleProblem catches what DNR would reject", () => {
  const cond = { requestDomains: ["a.test"], resourceTypes: ["xmlhttprequest"] };
  const header = (header, value = "1") => ({ id: 1, condition: cond, action: { type: "modifyHeaders", requestHeaders: [{ header, operation: "set", value }] } });
  assert.equal(dnrRuleProblem(header("X-Ok")), null);
  assert.match(dnrRuleProblem(header("Bad Name")), /header name/i);
  assert.match(dnrRuleProblem(header("X-Ok", "a\r\nb")), /line break/i);
  const redirect = (url) => ({ id: 1, condition: cond, action: { type: "redirect", redirect: { url } } });
  assert.equal(dnrRuleProblem(redirect("https://b.test/x")), null);
  assert.match(dnrRuleProblem(redirect("/relative")), /full URL/i);
  const regex = (regexFilter) => ({ id: 1, condition: { ...cond, regexFilter }, action: { type: "block" } });
  assert.equal(dnrRuleProblem(regex("^https://a\\.test/api")), null);
  assert.match(dnrRuleProblem(regex("(?=a)b")), /lookahead|not supported/i);
  assert.match(dnrRuleProblem(regex("(unclosed")), /regular expression/i);
});

test("one invalid rule is skipped and reported; the others still sync", async () => {
  await saveScope(scope(["a.test"]));
  await saveRules([rule({ name: "good" }), rule({ name: "bad regex", urlFilter: "/(?=a)b/" })]);
  const result = await syncDnrRules();
  assert.equal(live.length, 1);
  assert.equal(live[0].action.requestHeaders[0].header, "X-Test");
  assert.deepEqual(result.skipped.map((s) => s.name), ["bad regex"]);
  assert.deepEqual(getDnrSyncStatus().skipped.map((s) => s.name), ["bad regex"]);
});

test("a rule Chrome rejects that the checks miss can't keep stale rules live (scope fails closed)", async () => {
  await saveScope(scope(["a.test", "b.test"]));
  await saveRules([rule({ name: "good" })]);
  await syncDnrRules();
  assert.deepEqual(live[0].condition.requestDomains, ["a.test", "b.test"]);

  // b.test leaves Scope, and in the same save a rule Chrome rejects appears.
  await saveScope(scope(["a.test"]));
  await saveRules([rule({ name: "good" }), rule({ name: "rejected", headerName: "X-Chrome-Rejects" })]);
  const result = await syncDnrRules();
  assert.equal(live.length, 1, "only the good rule is live");
  assert.deepEqual(live[0].condition.requestDomains, ["a.test"], "the old b.test rule is gone");
  assert.deepEqual(result.skipped.map((s) => s.name), ["rejected"]);
});

test("with nothing wrong, the status has no skipped rules and no error", async () => {
  await saveScope(scope(["a.test"]));
  await saveRules([rule()]);
  await syncDnrRules();
  assert.deepEqual(getDnrSyncStatus(), { error: null, skipped: [] });
});

test("valid RE2 that JavaScript can't parse is kept when Chrome's own check accepts it", async () => {
  chrome.declarativeNetRequest.isRegexSupported = async ({ regex }) => (regex.includes("(?=") ? { isSupported: false, reason: "syntaxError" } : { isSupported: true });
  try {
    await saveScope(scope(["a.test"]));
    await saveRules([rule({ name: "case-insensitive", urlFilter: "/(?i)\\/api\\//" }), rule({ name: "named group", urlFilter: "/(?P<id>\\d+)/" }), rule({ name: "lookahead", urlFilter: "/(?=a)b/" })]);
    const result = await syncDnrRules();
    assert.equal(live.length, 2);
    assert.deepEqual(result.skipped.map((s) => s.name), ["lookahead"]);
  } finally {
    delete chrome.declarativeNetRequest.isRegexSupported;
  }
});

test("the fallback regex check doesn't flag escaped text that only looks like a lookahead or backreference", () => {
  const cond = { requestDomains: ["a.test"], resourceTypes: ["xmlhttprequest"] };
  const regex = (regexFilter) => ({ id: 1, condition: { ...cond, regexFilter }, action: { type: "block" } });
  assert.equal(dnrRuleProblem(regex("\\(\\?=x")), null);
  assert.equal(dnrRuleProblem(regex("a\\\\1")), null);
});
