// A capped ring buffer of captured traffic. Backed by chrome.storage.session
// by default (in-memory, cleared on browser restart — see docs/SECURITY.md)
// and optionally chrome.storage.local if the user opts into persistence.
import { getSettings } from "./settings.js";
import { checkResponse } from "../parsers/passive-checks.js";

let memoryHistory = [];
let loaded = false;
let loadPromise = null;
let persistTimer = null;

function storageAreaFor(settings) {
  return settings.persistHistoryToDisk ? chrome.storage.local : chrome.storage.session;
}

// Memoized: the service worker calls this at startup without awaiting, and
// the first addHistoryEntry() (often the very request that woke it) calls it
// again — two independent loads could resolve out of order and replace
// memoryHistory after an entry had already been pushed onto it.
export function loadHistory() {
  if (!loadPromise) {
    loadPromise = (async () => {
      const settings = await getSettings();
      const { history } = await storageAreaFor(settings).get("history");
      memoryHistory = history || [];
      loaded = true;
      return memoryHistory;
    })();
    loadPromise.catch(() => {
      loadPromise = null; // let the next caller retry
    });
  }
  return loadPromise;
}

export async function getHistory() {
  if (!loaded) await loadHistory();
  return memoryHistory;
}

function truncateBodies(entry, maxBodyBytes) {
  // entry.editDiff.{original,edited} (the before/after snapshots kept for
  // edited entries so the UI can show a comparison) are exactly as
  // body-heavy as entry.request/response and need the same cap.
  const sides = [entry.request, entry.response, entry.editDiff?.original, entry.editDiff?.edited];
  for (const side of sides) {
    if (side && typeof side.body === "string" && side.body.length > maxBodyBytes) {
      side.body = side.body.slice(0, maxBodyBytes);
      side.bodyTruncated = true;
    }
  }
  return entry;
}

// Both storage areas cap an extension at 10 MB (QUOTA_BYTES), and a set()
// that would exceed it fails as a whole — nothing is written. Since bodies
// are captured routinely (Intercept and the observe-only capture), the
// entry-count cap alone no longer bounds the size: 1000 entries × 200 KB
// bodies is 200 MB. History is kept under this budget instead, which also
// bounds the service worker's memory and every history:get message. The
// headroom is for the other keys that share the area (Repeater's saved tabs
// in session storage, settings and rules in local storage).
export const HISTORY_BYTE_BUDGET = 8 * 1024 * 1024;

const sizeCache = new WeakMap(); // entry object -> estimated stored bytes

/** Stored size of one entry: its JSON as UTF-8, which is what the quota counts. */
export function estimateEntrySize(entry) {
  return new TextEncoder().encode(JSON.stringify(entry)).length;
}

function cachedSize(entry) {
  let size = sizeCache.get(entry);
  if (size === undefined) {
    size = estimateEntrySize(entry);
    sizeCache.set(entry, size);
  }
  return size;
}

function bodySides(entry) {
  return [entry.request, entry.response, entry.editDiff?.original, entry.editDiff?.edited].filter((s) => s && typeof s.body === "string" && s.body.length > 0);
}

/**
 * Pure (mutates `entries` in place) — brings an oldest-first entry list
 * within `budget` bytes: first by dropping the oldest entries' bodies
 * (marked bodyDropped, so the inspector can say why one is missing), and
 * only when bodies alone aren't enough, by removing the oldest entries.
 * Request/response metadata outlives bodies because it's small and still
 * useful; the newest bodies are the ones a tester is looking at.
 */
export function fitToBudget(entries, budget, sizeOf = cachedSize, beforeDrop = keepFindings) {
  let total = entries.reduce((sum, e) => sum + sizeOf(e), 0);
  let droppedBodies = 0;
  let droppedEntries = 0;
  for (let i = 0; i < entries.length && total > budget; i++) {
    const sides = bodySides(entries[i]);
    if (sides.length === 0) continue;
    const before = sizeOf(entries[i]);
    beforeDrop(entries[i]);
    for (const side of sides) {
      side.body = null;
      side.bodyDropped = true;
      droppedBodies++;
    }
    sizeCache.delete(entries[i]);
    total += sizeOf(entries[i]) - before;
  }
  while (total > budget && entries.length > 1) {
    total -= sizeOf(entries.shift());
    droppedEntries++;
  }
  return { droppedBodies, droppedEntries };
}

// Snapshot the entry's findings before its body goes (see findingsForEntry in
// parsers/passive-checks.js): body-based findings — leaked secrets, card
// numbers, error pages — would otherwise vanish from Findings and the badge.
function keepFindings(entry) {
  if (!entry.droppedBodyFindings) entry.droppedBodyFindings = checkResponse(entry.request, entry.response);
}

let droppedBodiesTotal = 0;
let persistError = null;

/** For the History view: whether the last save failed, and how many bodies were dropped to stay within the budget. */
export function getHistoryStatus() {
  return { persistError, droppedBodies: droppedBodiesTotal, budgetBytes: HISTORY_BYTE_BUDGET };
}

function enforceBudget() {
  droppedBodiesTotal += fitToBudget(memoryHistory, HISTORY_BYTE_BUDGET).droppedBodies;
}

export async function addHistoryEntry(entry) {
  if (!loaded) await loadHistory();
  const settings = await getSettings();
  memoryHistory.push(truncateBodies(entry, settings.maxBodyBytesStored));
  while (memoryHistory.length > settings.maxHistoryEntries) {
    memoryHistory.shift();
  }
  enforceBudget();
  schedulePersist();
  return entry;
}

export async function updateHistoryEntry(id, patch) {
  if (!loaded) await loadHistory();
  const idx = memoryHistory.findIndex((e) => e.id === id);
  if (idx === -1) return null;
  const settings = await getSettings();
  const updated = truncateBodies({ ...memoryHistory[idx], ...patch }, settings.maxBodyBytesStored);
  memoryHistory[idx] = updated;
  enforceBudget();
  schedulePersist();
  // The budget may have dropped this very entry (it was the oldest); report null like an unknown id.
  return memoryHistory.includes(updated) ? updated : null;
}

// Clears both areas, not just the current one: history persisted to disk
// before the user switched persistence off must not survive a "Clear".
export async function clearHistory() {
  memoryHistory = [];
  droppedBodiesTotal = 0;
  persistError = null;
  await Promise.all([chrome.storage.local.remove("history"), chrome.storage.session.remove("history")]);
}

/**
 * Call after settings.persistHistoryToDisk changes: moves the in-memory
 * history to the newly selected area and deletes it from the other one.
 * Turning persistence off must actually take captured Authorization headers
 * and session cookies back off disk (docs/SECURITY.md), not just stop
 * writing new ones there.
 */
export async function applyHistoryPersistence(settings) {
  if (!loaded) await loadHistory();
  const other = settings.persistHistoryToDisk ? chrome.storage.session : chrome.storage.local;
  await persistNow(settings);
  await other.remove("history");
}

function schedulePersist() {
  if (persistTimer) return;
  persistTimer = setTimeout(() => {
    persistTimer = null;
    persistAndRecord();
  }, 400);
}

/** Saves now (cancelling a pending debounced save); for shutdown paths and tests. */
export async function flushHistory() {
  clearTimeout(persistTimer);
  persistTimer = null;
  await persistAndRecord();
}

// Settings are read at save time, not when the save was scheduled —
// otherwise a write queued just before persistence was switched off would
// put history back on disk after applyHistoryPersistence() removed it.
async function persistAndRecord() {
  try {
    await persistNow(await getSettings());
    persistError = null;
  } catch (err) {
    // History stays in memory, but won't survive a service worker restart:
    // recorded for the History view (getHistoryStatus), not just the console.
    persistError = err.message || String(err);
    console.warn("[ZProxy] could not persist history:", persistError);
  }
}

async function persistNow(settings) {
  const area = storageAreaFor(settings);
  await area.set({ history: memoryHistory });
}
