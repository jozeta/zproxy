// Request-stage handling for CDP Fetch.requestPaused (chrome.debugger backend).
// See docs/CAPABILITIES.md rows 6/7 — this is the only way to get a real
// pause-and-edit-before-send workflow in an MV3 extension.
import { textToBase64 } from "../utils/bytes.js";
import { withCorrectedFramingHeaders, headersEqual } from "../parsers/headers.js";
import { markEdited } from "../background/edited-tracker.js";
import { shouldPauseForRules } from "./intercept-rules.js";
import { releasePending } from "./cdp-errors.js";

const pendingByTab = new Map(); // tabId -> Map(fetchRequestId -> PendingItem)
const dontInterceptAgain = new Set(); // "METHOD url" keys, cleared on service worker restart by design
// Pending (possibly rule-modified) item -> the request exactly as CDP paused
// it, so forwarding can send only the fields that actually changed.
const originals = new WeakMap();

function getPending(tabId) {
  if (!pendingByTab.has(tabId)) pendingByTab.set(tabId, new Map());
  return pendingByTab.get(tabId);
}

function matchKey(method, url) {
  return `${method} ${url}`;
}

export function requestActuallyChanged(original, edited) {
  if (!edited) return false;
  return (
    original.method !== edited.method ||
    original.url !== edited.url ||
    (original.body ?? "") !== (edited.body ?? "") ||
    !headersEqual(original.headers, edited.headers)
  );
}

function buildPendingItem(tabId, params) {
  const headers = Object.entries(params.request.headers || {}).map(([name, value]) => ({ name, value }));
  return {
    kind: "request",
    fetchRequestId: params.requestId,
    tabId,
    networkRequestId: params.networkId,
    resourceType: params.resourceType,
    pausedAt: Date.now(),
    request: {
      method: params.request.method,
      url: params.request.url,
      httpVersion: "HTTP/1.1",
      headers,
      body: params.request.postData ?? null,
    },
  };
}

/**
 * Called by background/interception.js for every request-stage pause.
 * `applyRules` is a (item) => item transform (content-engine match/replace).
 * Returns the (possibly rule-modified) item, and queues it for the UI unless
 * the URL is on the "don't intercept again" list, manual pause is disabled,
 * or `interceptRules` (see intercept-rules.js) says this particular request
 * doesn't need a human look.
 */
export async function handlePaused(tabId, params, { applyRules, manualPauseEnabled, interceptRules, emit }) {
  const original = buildPendingItem(tabId, params);
  let item = applyRules ? applyRules(original) : original;

  const key = matchKey(item.request.method, item.request.url);
  const shouldPause = manualPauseEnabled && !dontInterceptAgain.has(key) && shouldPauseForRules(item.request, interceptRules);

  if (!shouldPause) {
    // A content-engine rule silently rewrote this request — flag it in
    // History the same way a manual edit is (see response-interceptor.js
    // for the identical response-side case). Keyed by the ORIGINAL
    // method/URL — see the note on forwardEdited() below for why.
    if (requestActuallyChanged(original.request, item.request)) {
      // Best-effort — never let a History-bookkeeping failure block the
      // actual forward.
      await markEdited(original.request.method, original.request.url, original.pausedAt, {
        kind: "request",
        original: original.request,
        edited: item.request,
      }).catch(() => {});
    }
    try {
      await continueWithItem(tabId, params.requestId, item.request, original.request);
    } catch (err) {
      // CDP rejected the rule's rewrite (e.g. a header name it won't accept).
      // Never leave the request paused with nothing able to release it: send
      // it on as the page made it, then report why the rule didn't apply.
      if (item === original) throw err;
      await chrome.debugger.sendCommand({ tabId }, "Fetch.continueRequest", { requestId: params.requestId });
      throw new Error(`A Match & Replace rule's change to ${original.request.url} was rejected by Chrome, so it was sent unmodified: ${err.message}`);
    }
    return;
  }

  originals.set(item, original.request);
  getPending(tabId).set(params.requestId, item);
  emit({ type: "request-paused", tabId, item });
}

/**
 * Fetch.continueRequest params overriding only what differs from
 * `original` (the request as CDP paused it; when unknown, everything is
 * sent). Every override is optional in CDP, and resending an unchanged
 * field isn't harmless: params.request.postData is a lossy text rendering
 * for binary uploads (CDP's docs point to postDataEntries for that), so
 * re-encoding it would corrupt e.g. a file upload that was only ever
 * forwarded, never edited.
 */
export function buildContinueParams(fetchRequestId, request, original) {
  const cdpParams = { requestId: fetchRequestId };
  if (!original || request.url !== original.url) cdpParams.url = request.url;
  if (!original || request.method !== original.method) cdpParams.method = request.method;
  // null and "" are the same body: CDP leaves postData out for large or
  // file uploads (original.body null), and the inspector's empty textarea
  // reads back as "" — a header-only edit must not send postData: "".
  const bodyChanged = !original || (request.body ?? "") !== (original.body ?? "");
  if (bodyChanged && typeof request.body === "string") cdpParams.postData = textToBase64(request.body);
  // Headers go along with a body change too — the original framing headers
  // describe the old body. Same fix as the response side
  // (response-interceptor.js): Content-Length and friends describe wire
  // framing, not content, and CDP rejects Content-Length outright if set
  // explicitly — always strip these rather than forwarding the original's.
  if (bodyChanged || !headersEqual(original.headers, request.headers)) {
    cdpParams.headers = withCorrectedFramingHeaders(request.headers.map((h) => ({ name: h.name, value: h.value })));
  }
  return cdpParams;
}

async function continueWithItem(tabId, fetchRequestId, request, original) {
  await chrome.debugger.sendCommand({ tabId }, "Fetch.continueRequest", buildContinueParams(fetchRequestId, request, original));
}

/**
 * Marks the eventual History entry as "edited" — see edited-tracker.js.
 * Keyed by the request exactly as the page sent it (`pageRequest`, before
 * any content rule ran), NOT the edited one or the rule-rewritten one —
 * confirmed empirically (a live console trace showed onCompleted reporting
 * the pre-edit URL, never the edited one, for the same transaction) and
 * consistent with Chromium's architecture: chrome.webRequest's
 * onBeforeRequest captures the URL/method before CDP's Fetch domain ever
 * gets a chance to intercept it, and nothing later in that request's
 * webRequest lifecycle updates it — a Fetch.continueRequest URL/method
 * override isn't a real HTTP redirect, it's an in-flight substitution
 * invisible to webRequest's bookkeeping. So History's row for this
 * transaction always shows the page's own method/URL, and that's the only
 * key that can ever correlate with it. Best-effort: bookkeeping never
 * blocks the forward.
 */
async function markIfEdited(item, pageRequest, sentRequest) {
  if (!requestActuallyChanged(pageRequest, sentRequest)) return;
  await markEdited(pageRequest.method, pageRequest.url, item.pausedAt, {
    kind: "request",
    original: pageRequest,
    edited: sentRequest,
  }).catch(() => {});
}

/**
 * Sends `sentRequest` for a paused item, removing the item from the pending
 * list once CDP has accepted it (or says it's already gone — see
 * cdp-errors.js). If CDP rejects the parameters, the request is still paused
 * in Chrome, so it must stay listed (and reachable by "Forward all" /
 * detach) rather than vanish with nothing able to release it.
 */
async function sendPending(tabId, fetchRequestId, sentRequest) {
  const item = getPending(tabId).get(fetchRequestId);
  const pageRequest = item && (originals.get(item) ?? item.request);
  if (item) await markIfEdited(item, pageRequest, sentRequest);
  await releasePending(getPending(tabId), fetchRequestId, () => continueWithItem(tabId, fetchRequestId, sentRequest, pageRequest));
  return pageRequest;
}

/** Forward as shown: with whatever content rules changed (flagged in History like a manual edit). */
export async function forward(tabId, fetchRequestId) {
  const item = getPending(tabId).get(fetchRequestId);
  if (item) {
    await sendPending(tabId, fetchRequestId, item.request);
    return;
  }
  await chrome.debugger.sendCommand({ tabId }, "Fetch.continueRequest", { requestId: fetchRequestId });
}

export async function forwardEdited(tabId, fetchRequestId, editedRequest) {
  if (getPending(tabId).has(fetchRequestId)) {
    await sendPending(tabId, fetchRequestId, editedRequest);
    return;
  }
  await continueWithItem(tabId, fetchRequestId, editedRequest, null);
}

export async function drop(tabId, fetchRequestId, reason = "BlockedByClient") {
  await releasePending(getPending(tabId), fetchRequestId, () =>
    chrome.debugger.sendCommand({ tabId }, "Fetch.failRequest", { requestId: fetchRequestId, errorReason: reason })
  );
}

export async function forwardAndDontInterceptAgain(tabId, fetchRequestId, editedRequest) {
  // Sends what the caller just edited in the inspector (not the captured
  // item), but the skip-rule key uses the page's own method/URL: that's what
  // future real requests from the page will look like — editing the URL here
  // only affects this one forwarded instance.
  if (!getPending(tabId).has(fetchRequestId)) {
    await continueWithItem(tabId, fetchRequestId, editedRequest, null);
    return;
  }
  const pageRequest = await sendPending(tabId, fetchRequestId, editedRequest);
  dontInterceptAgain.add(matchKey(pageRequest.method, pageRequest.url));
}

export function clearDontInterceptAgain() {
  dontInterceptAgain.clear();
}

export function getPendingItems(tabId) {
  return [...getPending(tabId).values()];
}

export function clearTab(tabId) {
  pendingByTab.delete(tabId);
}
