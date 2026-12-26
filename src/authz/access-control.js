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
 * that send failed outright (network error). `requestUrl` is the replayed
 * request's URL: relative Locations resolve against it, and it tells a
 * redirect to a separate sign-in host from one within the app itself.
 *
 * Returns one of:
 *   "enforced"  — the identity was clearly refused
 *   "bypassed"  — the identity got what the original user got: likely a finding
 *   "different" — neither: a human needs to look (e.g. a 200 with other content)
 *   "error"     — a send failed, so nothing can be concluded
 *
 * Refused means 401/403, or a redirect to a login/SSO page (a 3xx with that
 * Location, or a followed redirect whose final URL is one — see
 * isLoginUrl). Only a 2xx original can be bypassed (if the original user
 * wasn't let in either, there's nothing to compare). "The same" tolerates
 * small differences — a rotating CSRF token or a timestamp would otherwise
 * hide a real bypass — by comparing the bodies' word sets (see bodiesMatch).
 *
 * Getting the original user's page is checked BEFORE the login heuristics:
 * a false "enforced" hides a real bypass, the one mistake this view must
 * not make, so a URL that only looks like a login page never outranks
 * evidence that the identity got in.
 */
export function judgeReplay(original, replay, requestUrl) {
  if (!original || !replay) return "error";
  // The original user wasn't let in either: only a refusal tells us anything.
  if (original.statusCode === 401 || original.statusCode === 403) return replayRefusedOrDifferent(replay, requestUrl);
  // The original re-send carries the browser's own session. If even that
  // landed on a login page, the session has expired: every replay would
  // "match" the same login page, so nothing can be concluded.
  if (redirectsToLogin(original, requestUrl)) return "error";
  if (replay.statusCode === 401 || replay.statusCode === 403) return "enforced";
  if (is2xx(original.statusCode) && replay.statusCode === original.statusCode && sameOutcome(original, replay)) return "bypassed";
  if (redirectsToLogin(replay, requestUrl)) return "enforced";
  return "different";
}

// The original user wasn't let in either (401/403): only a refusal is a
// meaningful answer; anything else needs a human look.
function replayRefusedOrDifferent(replay, requestUrl) {
  return replay.statusCode === 401 || replay.statusCode === 403 || redirectsToLogin(replay, requestUrl) ? "enforced" : "different";
}

// Login-page paths come in two strengths. STRONG — the URL alone says
// "sign in": a log-in/sign-in word as a path segment, which may carry a
// prefix joined by - or _ (/login, /users/sign_in, /wp-login.php,
// /admin-login). WEAK — auth/SSO/SAML endpoints as WHOLE segments
// (/auth/..., /sso, /saml2/idp/SSOService.php), where an app's real pages
// can live too, so the page must also look like a sign-in page. Never a
// bare substring (/authors, /docs/authentication, /docs/token-auth) or the
// query.
const STRONG_SEGMENT = /(?:(?:^|[/_-])(?:log[-_]?in|sign[-_]?in)|(?:^|\/)session\/new)(?=[/.;]|$)/i;
const WEAK_SEGMENT = /(?:^|\/)(?:auth|authorize|sso|ssoservice|cas|saml2?)(?=[/.;]|$)/i;
// What a sign-in page contains: a password field, an identifier-first
// field (email/username first, password on the next step), or a SAML
// auto-post form.
const SIGN_IN_BODY = /<input\b[^>]*\btype\s*=\s*["']?password\b|\bautocomplete\s*=\s*["']?(?:username|current-password|webauthn)\b|\bname\s*=\s*["']?(?:loginfmt|SAML(?:Request|Response))\b/i;
// A dedicated sign-in host (login.microsoftonline.com, accounts.google.com)
// counts only when the URL is also a sign-in flow (OAuth/SAML parameters):
// such hosts can serve real content too.
const LOGIN_HOST_LABEL = new Set(["login", "signin", "sso", "auth", "accounts"]);
const SIGN_IN_FLOW_PARAMS = ["client_id", "response_type", "samlrequest", "relaystate", "redirect_uri"];
// Word overlap at or above this counts as "the same page".
export const BODY_MATCH_THRESHOLD = 0.9;
// Large bodies are compared on their first part only (keeps a big replay
// table fast; a different resource differs well before this).
const MAX_COMPARED_CHARS = 200_000;

/**
 * How strongly `url` (absolute, or relative like a Location header,
 * resolved against `requestUrl`) says "sign-in page": "strong", "weak"
 * (see STRONG_SEGMENT / WEAK_SEGMENT) or null. A sign-in-style host name
 * (login., accounts., …) is strong only when the redirect leaves the
 * request's own host AND carries a sign-in flow (OAuth/SAML parameters):
 * an app on accounts.example.com redirecting to /dashboard, or such a host
 * serving real content, isn't sending anyone to log in.
 */
export function loginUrlStrength(url, requestUrl) {
  let base = null;
  try {
    base = requestUrl ? new URL(requestUrl) : null;
  } catch {
    base = null;
  }
  let u;
  try {
    u = new URL(url, base ?? "https://relative.invalid/");
  } catch {
    return null;
  }
  if (STRONG_SEGMENT.test(u.pathname)) return "strong";
  const leavesHost = !base || u.hostname !== base.hostname;
  if (leavesHost && u.hostname !== "relative.invalid" && LOGIN_HOST_LABEL.has(u.hostname.split(".")[0].toLowerCase())) {
    const params = [...u.searchParams.keys()].map((k) => k.toLowerCase());
    if (SIGN_IN_FLOW_PARAMS.some((p) => params.includes(p))) return "strong";
  }
  return WEAK_SEGMENT.test(u.pathname) ? "weak" : null;
}

/** True when `url` could be a sign-in page (strong or weak — see loginUrlStrength). */
export function isLoginUrl(url, requestUrl) {
  return loginUrlStrength(url, requestUrl) !== null;
}

/**
 * Same outcome as the original user: matching bodies — except that two
 * empty bodies (HEAD, 204) are no evidence, so then the replay must also
 * have ended where the original did, not been redirected somewhere else.
 */
function sameOutcome(original, replay) {
  if (!bodiesMatch(original.body, replay.body)) return false;
  if ((original.body ?? "") !== "" || (replay.body ?? "") !== "") return true;
  return Boolean(original.redirected) === Boolean(replay.redirected) && (original.finalUrl || "") === (replay.finalUrl || "");
}

function is2xx(status) {
  return status >= 200 && status < 300;
}

function redirectsToLogin(response, requestUrl) {
  // Replays go through fetch(), which follows redirects: a bounce to the
  // login page arrives as that page's 200, with only redirected/finalUrl
  // (http-send.js) saying where it ended up. A strong login URL decides on
  // its own (identifier-first and JavaScript-rendered sign-in pages have no
  // password field to find); a weak one — an app's real pages can live
  // under /auth/... — needs the page to look like a sign-in page too, so a
  // bypass isn't hidden behind a URL that only looks like one.
  if (response.redirected) {
    const strength = loginUrlStrength(response.finalUrl, requestUrl);
    if (strength === "strong") return true;
    if (strength !== "weak") return false;
    const body = String(response.body ?? "");
    // An empty body (HEAD, 204) has nothing to check: the URL decides.
    return body === "" || SIGN_IN_BODY.test(body.slice(0, MAX_COMPARED_CHARS));
  }
  if (response.statusCode >= 300 && response.statusCode < 400) {
    const location = (response.headers || []).find((h) => h.name.toLowerCase() === "location")?.value || "";
    return location !== "" && isLoginUrl(location, requestUrl);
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
