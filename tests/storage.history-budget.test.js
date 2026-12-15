import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";

// chrome.storage stub whose session area enforces a quota, like Chrome does
// (a set() over QUOTA_BYTES rejects as a whole — nothing is written).
let quota = Infinity;
const stored = { local: {}, session: {} };
const area = (name) => ({
  get: async (key) => (key in stored[name] ? { [key]: stored[name][key] } : {}),
  set: async (items) => {
    const size = new TextEncoder().encode(JSON.stringify(items)).length;
    if (size > quota) throw new Error("Resource::kQuotaBytes quota exceeded");
    Object.assign(stored[name], items);
  },
  remove: async (key) => delete stored[name][key],
});
globalThis.chrome = { storage: { local: area("local"), session: area("session") } };

const { fitToBudget, estimateEntrySize, addHistoryEntry, getHistoryStatus, clearHistory, flushHistory } = await import("../src/storage/history.js");

let nextId = 0;
const entry = (bodyLength, extra = {}) => ({
  id: String(++nextId),
  startedAt: nextId,
  request: { method: "GET", url: `https://a.test/${nextId}`, headers: [], body: null },
  response: { statusCode: 200, headers: [], body: "x".repeat(bodyLength) },
  ...extra,
});

beforeEach(async () => {
  quota = Infinity;
  await clearHistory();
});

test("entries under the budget are left alone", () => {
  const entries = [entry(100), entry(100)];
  const result = fitToBudget(entries, 1_000_000);
  assert.deepEqual(result, { droppedBodies: 0, droppedEntries: 0 });
  assert.equal(entries[0].response.body.length, 100);
});

test("over budget, the OLDEST bodies are dropped first and the entries are kept", () => {
  const entries = [entry(5000), entry(5000), entry(5000)];
  // Room for the two oldest entries without their bodies, plus the findings each keeps (~0.5 KB).
  const budget = estimateEntrySize(entries[2]) + 2 * (estimateEntrySize({ ...entries[0], response: { ...entries[0].response, body: null } }) + 1000);
  const result = fitToBudget(entries, budget);
  assert.equal(entries.length, 3);
  assert.equal(entries[0].response.body, null);
  assert.equal(entries[0].response.bodyDropped, true);
  assert.equal(entries[2].response.body.length, 5000); // newest keeps its body
  assert.ok(result.droppedBodies >= 1);
  assert.equal(result.droppedEntries, 0);
});

test("edited-entry snapshots count, and are dropped like bodies", () => {
  const big = entry(10, { edited: true, editDiff: { kind: "response", original: { body: "o".repeat(8000) }, edited: { body: "e".repeat(8000) } } });
  const entries = [big, entry(10)];
  fitToBudget(entries, 4000);
  assert.equal(entries[0].editDiff.original.body, null);
  assert.equal(entries[0].editDiff.edited.body, null);
});

test("if dropping every body isn't enough, the oldest entries go", () => {
  const entries = Array.from({ length: 20 }, () => entry(0));
  const result = fitToBudget(entries, estimateEntrySize(entries[0]) * 5 + 50);
  assert.ok(entries.length <= 5);
  assert.equal(entries.at(-1).id, String(nextId)); // newest survives
  assert.equal(result.droppedEntries, 20 - entries.length);
});

test("History stays saveable: a stream of large bodies never exceeds the storage quota", async () => {
  quota = 10 * 1024 * 1024; // chrome.storage.session QUOTA_BYTES
  for (let i = 0; i < 120; i++) await addHistoryEntry(entry(200_000)); // 24 MB of bodies
  await flushHistory();
  assert.equal(getHistoryStatus().persistError, null);
  assert.ok(stored.session.history.length === 120);
  assert.ok(getHistoryStatus().droppedBodies > 0);
});

test("a failed save is reported in the status instead of only the console", async () => {
  quota = 10; // nothing fits
  await addHistoryEntry(entry(10));
  await flushHistory();
  assert.match(getHistoryStatus().persistError, /quota/i);
  quota = Infinity;
  await addHistoryEntry(entry(10));
  await flushHistory();
  assert.equal(getHistoryStatus().persistError, null); // cleared by the next successful save
});

test("findings found in a body survive the budget dropping that body", async () => {
  const { findingsForEntry } = await import("../src/parsers/passive-checks.js");
  quota = 10 * 1024 * 1024;
  const leaky = entry(0);
  leaky.response.headers = [{ name: "Content-Type", value: "text/plain" }];
  leaky.response.body = "card on file: 4111 1111 1111 1111 " + "x".repeat(150_000);
  await addHistoryEntry(leaky);
  for (let i = 0; i < 80; i++) await addHistoryEntry(entry(200_000)); // pushes the leaky body out
  assert.equal(leaky.response.body, null);
  assert.ok(findingsForEntry(leaky).some((f) => f.id === "credit-card-disclosed"));
});
