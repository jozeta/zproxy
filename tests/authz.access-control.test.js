import { test } from "node:test";
import assert from "node:assert/strict";
import { applyIdentity, selectCandidates, isSafeMethod, UNAUTHENTICATED_IDENTITY } from "../src/authz/access-control.js";

const request = {
  method: "GET",
  url: "https://app.test/api/orders/7",
  headers: [
    { name: "Accept", value: "application/json" },
    { name: "Cookie", value: "session=admin" },
    { name: "Authorization", value: "Bearer admin-token" },
  ],
  body: "",
};

test("applyIdentity replaces exactly the headers the identity names, keeping the rest", () => {
  const out = applyIdentity(request, { headersText: "cookie: session=user\nX-Tenant: 2" });
  assert.deepEqual(out.headers, [
    { name: "Accept", value: "application/json" },
    { name: "Authorization", value: "Bearer admin-token" },
    { name: "cookie", value: "session=user" },
    { name: "X-Tenant", value: "2" },
  ]);
  assert.equal(request.headers.length, 3); // input not mutated
});

test("Unauthenticated keeps an empty Cookie line (so the browser's cookies are removed) and drops Authorization", () => {
  const out = applyIdentity(request, UNAUTHENTICATED_IDENTITY);
  assert.deepEqual(out.headers, [
    { name: "Accept", value: "application/json" },
    { name: "Cookie", value: "" },
  ]);
});

test("isSafeMethod accepts only GET/HEAD/OPTIONS, case-insensitively", () => {
  assert.deepEqual(["get", "HEAD", "Options", "POST", "DELETE", ""].map(isSafeMethod), [true, true, true, false, false, false]);
});

function entry(method, url, extra = {}) {
  return { status: "completed", type: "xmlhttprequest", request: { method, url, headers: [] }, response: { statusCode: 200 }, ...extra };
}

test("selectCandidates skips unsafe methods by default, static assets, errors, and missing responses", () => {
  const history = [
    entry("GET", "https://app.test/api/a"),
    entry("POST", "https://app.test/api/b"),
    entry("GET", "https://app.test/logo.png", { type: "image" }),
    entry("GET", "https://app.test/api/c", { status: "error" }),
    entry("GET", "https://app.test/api/d", { response: null }),
  ];
  assert.deepEqual(selectCandidates(history).map((e) => e.request.url), ["https://app.test/api/a"]);
  assert.deepEqual(selectCandidates(history, { includeUnsafe: true }).map((e) => e.request.method), ["GET", "POST"]);
});

test("selectCandidates de-duplicates by method + URL (fragment ignored), keeping the newest capture", () => {
  const older = entry("GET", "https://app.test/api/a#x", { id: "old" });
  const newer = entry("GET", "https://app.test/api/a", { id: "new" });
  assert.deepEqual(selectCandidates([older, newer]).map((e) => e.id), ["new"]);
});

test("selectCandidates narrows by a case-insensitive URL substring", () => {
  const history = [entry("GET", "https://app.test/API/admin"), entry("GET", "https://app.test/public")];
  assert.equal(selectCandidates(history, { urlContains: " /api/ " }).length, 1);
});

// --- judgeReplay ---
import { judgeReplay as judge } from "../src/authz/access-control.js";

const res = (statusCode, body = "", headers = []) => ({ statusCode, headers, body });
const page = "<h1>Invoice 1042</h1><p>Customer: Jane Doe</p><p>Total: 99.00 EUR</p><p>Address: 1 Main Street</p>".repeat(5);

test("judgeReplay: a failed send on either side is an error", () => {
  assert.equal(judge(null, res(200)), "error");
  assert.equal(judge(res(200), null), "error");
});

test("judgeReplay: 401, 403 and a redirect to a login page are enforced", () => {
  assert.equal(judge(res(200, page), res(401)), "enforced");
  assert.equal(judge(res(200, page), res(403, "Forbidden")), "enforced");
  assert.equal(judge(res(200, page), res(302, "", [{ name: "Location", value: "/login?next=/invoice/1042" }])), "enforced");
  assert.equal(judge(res(200, page), res(303, "", [{ name: "location", value: "https://sso.example.com/auth" }])), "enforced");
});

test("judgeReplay: the same status and body as the original user is a likely bypass", () => {
  assert.equal(judge(res(200, page), res(200, page)), "bypassed");
});

test("judgeReplay: near-identical bodies (a rotating token or timestamp) still count as bypassed", () => {
  const withToken = (t) => page + `<input type=hidden name=csrf value="${t}"><footer>Generated ${t}</footer>`;
  assert.equal(judge(res(200, withToken("a1b2c3")), res(200, withToken("z9y8x7"))), "bypassed");
});

test("judgeReplay: a 200 with other content, a 404, a 5xx or another redirect needs a human look", () => {
  assert.equal(judge(res(200, page), res(200, "<h1>Welcome, guest</h1><p>Please choose a product.</p>")), "different");
  assert.equal(judge(res(200, page), res(404, "Not found")), "different");
  assert.equal(judge(res(200, page), res(500, "Server error")), "different");
  assert.equal(judge(res(200, page), res(302, "", [{ name: "Location", value: "/home" }])), "different");
});

test("judgeReplay: when the original user wasn't let in either, nothing can be a bypass", () => {
  assert.equal(judge(res(403, "Forbidden"), res(403, "Forbidden")), "enforced");
  assert.equal(judge(res(404, "Not found"), res(404, "Not found")), "different");
});

test("judgeReplay: two empty 204 responses are a bypass (same outcome as the original user)", () => {
  assert.equal(judge(res(204), res(204)), "bypassed");
});

test("judgeReplay: fetch() follows redirects, so a replay that ended on a login page is enforced", () => {
  const followed = (finalUrl) => ({ statusCode: 200, headers: [], body: '<form action="/session"><input name="user"><input type="password" name="pw"></form>', redirected: true, finalUrl });
  assert.equal(judge(res(200, page), followed("https://shop.test/login?next=%2Faccount")), "enforced");
  assert.equal(judge(res(200, page), followed("https://shop.test/home")), "different");
});

test("judgeReplay: login words only count as whole path segments or a login host, never in the query", () => {
  const followed = (finalUrl, body = '<form><input type="password" name="pw"></form>') => ({ statusCode: 200, headers: [], body, redirected: true, finalUrl });
  for (const url of ["https://shop.test/authors/42", "https://shop.test/docs/authentication", "https://shop.test/home?ref=login", "https://shop.test/blog/how-to-login-faster"]) {
    assert.equal(judge(res(200, page), followed(url)), "different", url);
  }
  for (const url of ["https://shop.test/users/sign_in", "https://shop.test/auth/realms/x", "https://login.microsoftonline.com/t/oauth2/v2.0/authorize", "https://accounts.example.com/o/oauth2/auth"]) {
    assert.equal(judge(res(200, page), followed(url)), "enforced", url);
  }
  const redirect3xx = (location) => res(302, "", [{ name: "Location", value: location }]);
  assert.equal(judge(res(200, page), redirect3xx("/authors/42")), "different");
  assert.equal(judge(res(200, page), redirect3xx("/login?next=/x")), "enforced");
});

test("judgeReplay: a replay that got the original user's page is a bypass even if it passed through a login-looking URL", () => {
  const followed = { statusCode: 200, headers: [], body: page, redirected: true, finalUrl: "https://shop.test/login/welcome-back" };
  assert.equal(judge(res(200, page), followed), "bypassed");
});

test("judgeReplay: a sign-in-style host name only counts when the redirect leaves the request's host", () => {
  const followed = (finalUrl, body = "<h1>Dashboard</h1>") => ({ statusCode: 200, headers: [], body, redirected: true, finalUrl });
  const signIn = '<form><input type="password" name="pw"></form>';
  const requestUrl = "https://accounts.example.com/profile/7";
  // The app under test lives on accounts.example.com: a same-host redirect to a non-login path is just different.
  assert.equal(judge(res(200, page), followed("https://accounts.example.com/dashboard"), requestUrl), "different");
  assert.equal(judge(res(200, page), followed("https://accounts.example.com/login", signIn), requestUrl), "enforced");
  // Leaving for a separate sign-in host still counts.
  assert.equal(judge(res(200, page), followed("https://login.idp.test/start?client_id=shop&response_type=code", signIn), "https://shop.test/account"), "enforced");
  // A relative Location resolves against the request's own host.
  assert.equal(judge(res(200, page), res(302, "", [{ name: "Location", value: "/dashboard" }]), requestUrl), "different");
});

test("judgeReplay: when the original user's own session has expired, nothing can be concluded", () => {
  const loginPage = { statusCode: 200, headers: [], body: '<form action="/session"><input name="user"><input type="password" name="pw"></form>', redirected: true, finalUrl: "https://app.test/login" };
  assert.equal(judge(loginPage, { ...loginPage }, "https://app.test/account"), "error");
});

test("judgeReplay: prefixed login pages and SAML endpoints count", () => {
  const followed = (finalUrl) => ({ statusCode: 200, headers: [], body: '<form action="/session"><input name="user"><input type="password" name="pw"></form>', redirected: true, finalUrl });
  for (const url of ["https://site.test/wp-login.php?redirect_to=%2Fwp-admin", "https://site.test/admin-login", "https://site.test/user_login", "https://idp.test/saml2/idp/SSOService.php"]) {
    assert.equal(judge(res(200, page), followed(url), "https://site.test/wp-admin/"), "enforced", url);
  }
});

test("judgeReplay: a sign-in-style host serving real content isn't a login page without a sign-in flow", () => {
  const followed = (finalUrl, body = "<h1>Order 7 (partial)</h1>") => ({ statusCode: 200, headers: [], body, redirected: true, finalUrl });
  assert.equal(judge(res(200, page), followed("https://accounts.shop.test/orders/7"), "https://shop.test/orders/7"), "different");
  assert.equal(judge(res(200, page), followed("https://accounts.shop.test/start?SAMLRequest=abc", '<form><input type="password" name="pw"></form>'), "https://shop.test/orders/7"), "enforced");
});

test("judgeReplay: a login-looking URL alone never turns a real bypass into an error or enforced", () => {
  const dashboard = { statusCode: 200, headers: [], body: page, redirected: true, finalUrl: "https://app.test/auth/dashboard" };
  assert.equal(judge(dashboard, { ...dashboard }, "https://app.test/home"), "bypassed");
  const partial = { statusCode: 200, headers: [], body: "<h1>Invoice 1042 (summary)</h1>", redirected: true, finalUrl: "https://app.test/auth/dashboard" };
  assert.equal(judge(res(200, page), partial, "https://app.test/invoice/1042"), "different");
});

test("judgeReplay: a SAML auto-post page counts as a sign-in page", () => {
  const samlPost = { statusCode: 200, headers: [], body: '<form method="post" action="https://idp.test/sso"><input type="hidden" name="SAMLRequest" value="x"></form>', redirected: true, finalUrl: "https://app.test/saml/login" };
  assert.equal(judge(res(200, page), samlPost, "https://app.test/account"), "enforced");
});

test("judgeReplay: a - or _ prefix only counts for log-in / sign-in words", () => {
  const followed = (finalUrl) => ({ statusCode: 200, headers: [], body: '<form><input type="password" name="pw"></form>', redirected: true, finalUrl });
  assert.equal(judge(res(200, page), followed("https://site.test/docs/token-auth"), "https://site.test/x"), "different");
  assert.equal(judge(res(200, page), followed("https://site.test/my-sso"), "https://site.test/x"), "different");
  assert.equal(judge(res(200, page), followed("https://site.test/wp-login.php"), "https://site.test/x"), "enforced");
});

test("judgeReplay: an expired session landing on an identifier-first sign-in (email first) is still an error", () => {
  const emailFirst = { statusCode: 200, headers: [], body: '<form><input type="email" name="identifier" autocomplete="username"><button>Next</button></form>', redirected: true, finalUrl: "https://login.idp.test/authorize?client_id=app&response_type=code" };
  assert.equal(judge(emailFirst, { ...emailFirst }, "https://app.test/account"), "error");
});

test("judgeReplay: a JavaScript-rendered /login route with no form in the HTML still counts", () => {
  const spaLogin = { statusCode: 200, headers: [], body: '<div id="root"></div><script src="/app.js"></script>', redirected: true, finalUrl: "https://app.test/login" };
  assert.equal(judge(spaLogin, { ...spaLogin }, "https://app.test/account"), "error");
  assert.equal(judge(res(200, page), spaLogin, "https://app.test/account"), "enforced");
});

test("judgeReplay: HEAD requests (no body) fall back to the URL check", () => {
  const head = (finalUrl) => ({ statusCode: 200, headers: [], body: "", redirected: true, finalUrl });
  assert.equal(judge(head("https://app.test/login"), head("https://app.test/login"), "https://app.test/account"), "error");
  assert.equal(judge(res(200, ""), head("https://app.test/auth/start"), "https://app.test/account"), "enforced");
});
