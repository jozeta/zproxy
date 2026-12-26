# Changelog

ZProxy follows [semantic versioning](https://semver.org/). The version
lives in `manifest.json` — Settings and the side panel header read it from
there at runtime. `package.json`, the README's version line, and the newest
entry below must match it; `tests/version.test.js` fails if they drift, so
a release bumps all four together.

## Unreleased

## 0.4.6 — 2026-12-26

### Fixed
- Access Control: a URL that only looks like a login page no longer decides a
  verdict on its own. Clear sign-in URLs (`/login`, `/users/sign_in`, an
  off-site OAuth or SAML sign-in) still count by themselves, including
  email-first and JavaScript-rendered sign-in pages. Ambiguous ones
  (`/auth/...`, `/sso`) count only when the page looks like a sign-in page,
  so a real bypass on an app whose pages live under `/auth/...` isn't hidden
  as error or enforced. HEAD requests, which have no body, are judged by URL
  and by where they ended up.
  A `-`/`_` prefix now only counts for log-in/sign-in words
  (`/wp-login.php`), not for auth/SSO/SAML (`/docs/token-auth`).

## 0.4.5 — 2026-12-26

### Fixed
- Access Control: a replay that followed a redirect to any URL merely
  containing a login word (`/authors/42`, `/docs/authentication`,
  `?ref=login`) was marked enforced, which could hide a real bypass. A login
  page is now a whole path segment, optionally prefixed (`/login`,
  `/users/sign_in`, `/wp-login.php`), a SAML endpoint, or a separate sign-in
  host (`login.…`, `accounts.…`) in the middle of an OAuth/SAML sign-in. The
  query is ignored, and a replay that got the original user's page is flagged
  bypassed? before any URL heuristic.
- Access Control: when the original user's own session had expired, every
  replay matched the same login page and read bypassed?. It now reads error:
  log in again and rerun.

## 0.4.4 — 2026-12-26

### Fixed
- Intercept: the Forward/Drop bar disappeared while you edited a paused item
  whenever anything else paused in the tab (constantly, during a page load),
  and getting it back meant re-selecting the item, which threw the edit away.
- Intercept: if Chrome rejected a Forward or Drop (for example a cleared
  status code, or a header name with a space), the item vanished from the list
  while Chrome kept the request paused, with nothing able to release it. Items
  now stay listed until Chrome accepts the action (or reports the request
  already gone, e.g. aborted by the page). A Match & Replace rewrite
  Chrome rejects now sends the request or response on unmodified, with a
  message saying why, instead of leaving it paused.
- Intercept: editing only a header of a request whose body Chrome didn't hand
  over (large or file uploads) sent it with an empty body.
- Intercept: with the response stage on, every response was downloaded and
  decoded even when nothing would pause it and no rule applied, which could
  hold a streaming response (EventSource) forever. The body is now read only
  when it's needed.
- History: requests changed by Match & Replace rules weren't marked as edited
  after a plain Forward, and an edit after a URL rule didn't match its History
  entry.
- Match & Replace and Scope: one static rule Chrome can't apply (a regex with
  a lookahead, a header name with a space, a redirect that isn't a full URL)
  made every later rule update fail silently, so disabled rules stayed active
  and a host removed from Scope kept getting static headers. Invalid rules are
  now skipped and named in both views; the rest always sync, and a failed
  update clears the old rules rather than leaving them live. URL-filter
  regexes are checked by Chrome itself, so RE2 syntax like `(?i)` keeps
  working.
- Scope: a failed save no longer shows "Added … now in Scope"; the view shows
  the saved Scope again.
- Cookies: editing a host-only cookie created a second, domain-wide copy
  instead of changing it. "example.com" now stays host-only, as the form says;
  ".example.com" makes a domain cookie.
- Access Control: replays never got a verdict. Each cell is now marked
  enforced (401/403 or a redirect to a login page, also when followed), bypassed? (same status and
  the same or near-identical body as the original user), check, or error.

### Security
- Dev dependency `cross-spawn` updated to 7.1.2 (critical advisory; it comes
  in only through ESLint and isn't part of the extension).
- Deliberately fake keys in the tests are marked `secret-scan:allow`, and
  `.gitleaksignore` lists the same fake values in older commits, so the
  Security workflow's secret scan passes.

## 0.4.3 — 2026-12-15

### Fixed
- Passive checks could take up to a minute on attacker-shaped response bodies
  (long dotted runs, repeated JWT-like fragments, unclosed comments or form
  tags), blocking the background worker and any paused Intercept requests.
  The email and internal-hostname patterns are now bounded and only run when
  the body could match, and HTML comments and forms are scanned linearly.
- History no longer silently stops being saved once it outgrows Chrome's
  10 MB storage limit (likely since response bodies are captured routinely):
  it stays under an 8 MB budget by dropping the oldest bodies first, and the
  History view shows a warning if a save fails or bodies were dropped.
- Repeater: switching views while saved tabs were being restored could draw
  Repeater over the other view, or replace the restored tabs with a blank
  one; leaving Repeater now also saves the editor again.
- Form checks (missing CSRF token, password form over HTTP) read the wrong
  part of the page when text before a form contained characters such as
  "İ" that change length when lowercased, and stopped at custom elements
  whose names start with "form" (`<form-field>`, `<formly-form>`).
- Findings based on a response body are kept when the History budget drops
  that body, instead of disappearing from Findings, the inspector and the
  toolbar badge.
- package-lock.json: three dev dependencies had their version mislabelled
  0.4.2 by the previous release's version bump.

### Security
- CI: the dependency-review job no longer asks for `pull-requests: write`,
  which it never used.

## 0.4.2 — 2026-11-17

### Security
- Trusted Types enforced on extension pages: `require-trusted-types-for 'script'` and
  `trusted-types zproxy-preview` in the manifest CSP. The only HTML sink, the sandboxed preview
  iframe's `srcdoc` in `src/utils/sanitize.js`, goes through that one policy.
- Removed the unused `alarms` and `declarativeNetRequestFeedback` permissions.
- Threat model section in SECURITY.md; a reason for every permission in `.claude-standards`.
- CI: `security.yml` (Semgrep, gitleaks, npm audit) and `.gitleaks.toml`.

## 0.4.1 — 2026-11-12

- README: What's new section and the screenshots in a captioned HTML grid
- ESLint (flat config with the no-unsanitized rule) as a dev-only tool; CI runs `npm run lint`
  before the tests. Removed an unused import and a needless regex escape

## 0.4.0 — 2026-10-30

### Added
- **Findings, much broader** — researched against OWASP ZAP's passive scan
  rules, Burp's passive issue types and BApp Store extensions, the OWASP
  Secure Headers project, Retire.js, and Gitleaks:
  - **Vulnerable JavaScript libraries** (jQuery, jQuery UI, AngularJS,
    Bootstrap, Lodash, Underscore, Moment, Handlebars, DOMPurify, Vue, React,
    axios, CKEditor, TinyMCE and more), detected from license banners and
    CDN URLs and matched against Retire.js version ranges with CVEs.
  - **Detailed error messages**: Werkzeug/Django/Laravel/Symfony/Rails debug
    pages, ASP.NET yellow screens, Xdebug, SQL/NoSQL/LDAP/template-engine/XML
    errors, stack traces for Java, .NET, Python, PHP, Node, Ruby, Go and Perl,
    default Tomcat/JBoss/Spring error pages, and full path disclosure.
  - **Information leakage**: phpinfo(), server-status, Spring Actuator,
    exposed .git and .env, backup and log files, GraphQL introspection, API
    specs, internal IPs and hostnames, server banners in error pages, ~40
    disclosure headers (OWASP list), X-Powered-By, generator meta tags,
    framework session cookie names, emails, card numbers (Luhn-checked),
    password hashes, serialized Java/PHP objects.
  - **Cookies**: parent-domain scoping, broken __Host-/__Secure- prefixes,
    invalid SameSite, duplicate cookies, passwords and readable role data in
    cookies, session cookies without __Host-.
  - **Headers**: legacy X-XSS-Protection, deprecated headers (HPKP,
    Expect-CT, Feature-Policy), invalid X-Frame-Options/nosniff, missing
    Permissions-Policy and COOP, HSTS without includeSubDomains, CSP hosts
    with known bypasses, missing object-src/base-uri, debug/profiler headers,
    source maps, shared-cache hits on authenticated responses, logout without
    Clear-Site-Data, HTTP auth challenges over HTTP, TRACE and WebDAV methods.
  - **Pages and scripts**: POST forms without CSRF tokens, password forms
    over HTTP, third-party scripts without SRI, known-compromised script
    domains (polyfill.io), DOM-XSS source/sink pairs, postMessage listeners
    without origin checks, rel=opener, unencrypted JSF ViewState,
    cryptominers, endpoints referenced in JavaScript, reflected parameters,
    and parameter names worth testing (Hunt-style).
  - **Tokens and secrets**: JWTs without expiry, with sensitive claims, or
    with remote key headers; secrets in Referer and session IDs in URL paths;
    16 more secret formats (GitLab, OpenAI, Anthropic, Slack and Discord
    webhooks, Azure, DigitalOcean, Shopify, Vault, …).
- **Findings always active while a Scope is defined**: a live count on the
  Findings nav item and on ZProxy's toolbar icon (high + medium), and
  Findings can't be hidden from the navigation.
- **Response bodies without Intercept**: while a Scope is defined, the
  debugger attaches in observe-only mode to in-scope tabs (Settings →
  "Capture response bodies without Intercept"; Chrome shows its debugging
  banner while active).
- **Findings severity chips are independent toggles.**
- **Intruder**: ten more payload types — Custom iterator, Regex generator,
  Encoding variants, Illegal Unicode, Character frobber, Bit flipper, ECB
  block shuffler, IP ranges, Random strings, UUIDs.
- **Scope → Add current site**: adds the active tab's domain with all
  subdomains (country domains like .co.uk handled).
- **Cookies → In scope** filter.

### Changed
- Defining a Scope for the first time un-hides the Scope view.

## 0.3.0 — 2026-10-29

### Added
- Settings → **Hide from navigation**: choose which of Findings, WebSockets,
  Access Control, Cookies, Decoder, Comparer, Match/Replace, and Scope
  appear in the side navigation. Hidden views still open when another view
  sends you there, and stay listed while open.
- The Scope badge in the header now opens the Scope view.

### Changed
- WebSockets, Access Control, Decoder, Comparer, Match/Replace, and Scope
  are hidden from the navigation by default. An install that changed any
  setting earlier keeps its saved list until Settings → Reset settings to
  defaults.
- The README has new screenshots of the Nordic interface.

### Fixed
- The method and URL fields in History, Intercept, and Repeater now use the
  theme's input styling (they had no `type` attribute, so the Nordic
  input styles never matched them).

## 0.2.0 — 2026-10-29

### Added
- **Nordic interface**: Polar Night (dark) and Snow Storm (light) themes plus
  "Match system", a custom icon set, an icon navigation rail that expands
  with the panel width, and micro-animations that respect reduced-motion.
- **Resizable panes** in Intercept, Repeater, and Findings — drag the
  handle or use the arrow keys; the size is remembered.
- **Findings**: 25+ new passive checks (weak CSP, short HSTS, reflected or
  `null` CORS origins, cacheable authenticated responses, JSON served as
  HTML, long-lived session cookies, secrets in URLs, credentials over HTTP,
  `alg: none` JWTs, SQL errors and stack traces, directory listings,
  internal IPs, mixed content, insecure form actions, open-redirect
  candidates), severity counts and stripes, and a Markdown report export.
- **Repeater**: rename and duplicate tabs, Pretty/Raw/Headers/Preview
  response views, find-in-response with highlighting, per-tab timeout,
  redirect notice, copy as cURL, import from cURL, tabs kept until the
  browser closes, per-tab send history, response diff, parallel send group.
- **Intruder**: seven new payload types (built-in fuzz lists, dates, case
  modification, character substitution, username generator, character
  blocks, null payloads), eleven new processing rules (find & replace, skip
  if matches, full/double URL-encoding, HTML, Base64url, hex, Unicode
  escape, reverse, trim, MD5), concurrency, retries, stop on first
  Grep-Match hit, and CSV export with formula-injection protection.
- **Decoder**: Base64url, URL (all characters), Unicode escape, binary,
  char codes, ROT13, and Gzip/deflate modes; Smart decode for layered
  encodings; Undo and Copy; an Inspect panel (JWT contents, Unix
  timestamps, length); MD5, CRC-32, and HMAC-SHA-256 hashes.
- **Match & Replace**: ten presets, a live rule tester with regex error
  reporting, duplicate, reorder, enable/disable all, and filtering.
- **Access Control** view (Autorize-style authorization testing),
  **WebSockets** view, response bodies in History while Intercept is
  attached, Cookie/Origin/Referer editing in Repeater, path/scheme/port
  Scope patterns, and Settings → Reset settings to defaults.

### Changed
- Intercept defaults to pausing requests only, and skips CSS, images,
  fonts, media, and scripts.

### Fixed
- Static Match & Replace rules now apply only to in-scope hosts (they
  previously applied to every site the browser visited).
- Turning off "Persist history to disk" now removes the on-disk copy.
- Editing a large or binary response no longer truncates or corrupts it;
  Forward keeps content-rule changes; several History capture races.

## 0.1.0

- Initial release: History, Intercept, Repeater, Intruder, Decoder,
  Comparer, Findings, Match & Replace, Cookies, Scope, Settings.
