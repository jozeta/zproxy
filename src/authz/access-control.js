// Pure logic behind the Access Control view (Autorize/AuthMatrix-style
// testing): replay requests captured as one user with another identity's
// credentials and compare the responses, to find endpoints that don't
// enforce authorization (OWASP A01: Broken Access Control). DOM- and
// network-free so it's unit-testable; views/access-control.js does the
// sending, via the same http-send.js path Repeater uses — which is what
// lets an identity's Cookie actually replace the browser's own.
import { parseHeaderLines } from "../parsers/headers.js";
import { stripFragment } from "../background/edited-tracker.js";
import { DNR_OVERRIDABLE_HEADERS } from "../ui/components/http-send.js";

export const UNAUTHENTICATED_IDENTITY = Object.freeze({
  id: "unauthenticated",
  name: "Unauthenticated",
  // Empty values strip the header — for Cookie, http-send.js removes it via a DNR rule.
  headersText: "Cookie:\nAuthorization:",
});

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

// webRequest resource types (History's entry.type) that are static assets —
// they're rarely access-controlled and would only drown out the results.
const STATIC_TYPES = new Set(["image", "stylesheet", "font", "script", "media"]);

export function isSafeMethod(method) {
  return SAFE_METHODS.has((method || "").toUpperCase());
}

/**
 * Applies an identity ({headersText: "Name: value" lines}) to `request`:
 * every header the identity names replaces all same-named headers on the
 * request. An empty value means "send without it": dropped outright for
 * ordinary headers, kept as an empty Cookie/Origin/Referer line for the
 * forbidden ones (http-send.js turns that into a DNR remove — otherwise the
 * browser would attach its own cookies). Headers the identity doesn't name
 * pass through unchanged.
 */
export function applyIdentity(request, identity) {
  const overrides = parseHeaderLines(identity.headersText || "").map((h) => ({ name: h.name.trim(), value: h.value.trim() }));
  const named = new Set(overrides.map((h) => h.name.toLowerCase()));
  const headers = request.headers.filter((h) => !named.has(h.name.toLowerCase()));
  for (const h of overrides) {
    if (h.value !== "" || DNR_OVERRIDABLE_HEADERS.has(h.name.toLowerCase())) headers.push(h);
  }
  return { ...request, headers };
}

/**
 * History entries worth an access-control check: completed, not a static
 * asset, safe methods only unless `includeUnsafe`, optionally narrowed to
 * URLs containing `urlContains`, and de-duplicated by method + URL (newest
 * capture wins) so a page polling one endpoint isn't tested 40 times.
 */
export function selectCandidates(history, { includeUnsafe = false, urlContains = "" } = {}) {
  const needle = urlContains.trim().toLowerCase();
  const byKey = new Map();
  for (const entry of history) {
    if (entry.status !== "completed" || !entry.response) continue;
    if (STATIC_TYPES.has(entry.type)) continue;
    if (!includeUnsafe && !isSafeMethod(entry.request.method)) continue;
    if (needle && !entry.request.url.toLowerCase().includes(needle)) continue;
    byKey.set(`${entry.request.method} ${stripFragment(entry.request.url)}`, entry);
  }
  return [...byKey.values()];
}

/**
 * Decides what one replay says about authorization, comparing the response
 * the ORIGINAL user got (`original`) with what another identity got for the
 * same request (`replay`). Both are {statusCode, headers, body} — or null if
 * that send failed outright (network error).
 *
 * Returns one of:
 *   "enforced"  — the identity was clearly refused
 *   "bypassed"  — the identity got what the original user got: likely a finding
 *   "different" — neither: a human needs to look (e.g. a 200 with other content)
 *   "error"     — a send failed, so nothing can be concluded
 *
 * Refused means 401/403, or a redirect to a login/SSO page (a 3xx with that
 * Location, or a followed redirect whose final URL is one). Only a 2xx
 * original can be bypassed (if the original user wasn't let in either,
 * there's nothing to compare). "The same" tolerates small differences —
 * a rotating CSRF token or a timestamp would otherwise hide a real bypass —
 * by comparing the bodies' word sets (see bodiesMatch).
 */
export function judgeReplay(original, replay) {
  if (!original || !replay) return "error";
  if (isRefused(replay)) return "enforced";
  if (!is2xx(original.statusCode)) return "different";
  if (replay.statusCode === original.statusCode && bodiesMatch(original.body, replay.body)) return "bypassed";
  return "different";
}

const LOGIN_LOCATION = /log-?in|sign-?in|auth|sso|session\/new/i;
// Word overlap at or above this counts as "the same page".
export const BODY_MATCH_THRESHOLD = 0.9;
// Large bodies are compared on their first part only (keeps a big replay
// table fast; a different resource differs well before this).
const MAX_COMPARED_CHARS = 200_000;

// Only the path and query: a login word in the host (auth.example.com
// serving the real page) mustn't count, but /login, /signin, /sso/... must.
function pathAndQuery(url) {
  try {
    const u = new URL(url);
    return u.pathname + u.search;
  } catch {
    return String(url || "");
  }
}

function is2xx(status) {
  return status >= 200 && status < 300;
}

function isRefused(response) {
  const status = response.statusCode;
  if (status === 401 || status === 403) return true;
  // Replays go through fetch(), which follows redirects: a bounce to the
  // login page arrives as that page's 200, with only redirected/finalUrl
  // (http-send.js) saying where it ended up.
  if (response.redirected && LOGIN_LOCATION.test(pathAndQuery(response.finalUrl))) return true;
  if (status >= 300 && status < 400) {
    const location = (response.headers || []).find((h) => h.name.toLowerCase() === "location")?.value || "";
    return LOGIN_LOCATION.test(location);
  }
  return false;
}

function words(body) {
  return new Set(String(body ?? "").slice(0, MAX_COMPARED_CHARS).toLowerCase().match(/[\p{L}\p{N}]+/gu) || []);
}

/** True for identical bodies, or bodies whose word sets overlap by at least BODY_MATCH_THRESHOLD (Jaccard). */
export function bodiesMatch(a, b) {
  if ((a ?? "") === (b ?? "")) return true;
  const wa = words(a);
  const wb = words(b);
  if (wa.size === 0 || wb.size === 0) return false;
  let shared = 0;
  for (const w of wa) if (wb.has(w)) shared++;
  return shared / (wa.size + wb.size - shared) >= BODY_MATCH_THRESHOLD;
}
