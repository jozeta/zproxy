# Security Policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report it privately through GitHub instead: go to the **Security** tab of this repository and click
**Report a vulnerability** ([direct link](https://github.com/jozeta/zproxy/security/advisories/new)).
Include what you found, how to reproduce it, and the impact you expect.

This is a personal project maintained in spare time. You can expect an acknowledgement within a
week. Fixes are released as soon as practical, and you'll be credited in the advisory unless you
prefer otherwise.

## Scope

Of particular interest: captured page content executing inside ZProxy's own UI, scope rules that fail open, captured secrets leaking to storage or logs beyond what the docs describe, and permission misuse. See [`docs/SECURITY.md`](docs/SECURITY.md) and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Supported versions

Only the latest version on the `main` branch receives security fixes.

## Threat model

### Assets

- Captured traffic in `chrome.storage.session` (memory) or, if the user opts in, `chrome.storage.local`
  (`src/storage/history.js`): it holds tokens, cookies and PII.
- Match & Replace rules, Scope and Intercept rules (`src/storage/rules.js`): they reveal what is being tested.
- The extension's own powers: `debugger`, `cookies`, and optional `<all_urls>` host access.

### Untrusted input

- Every response, header, body, cookie and WebSocket frame from the site under test (captured through
  `webRequest` and CDP `Fetch` events in `src/background/` and `src/interception/`).
- Parsers fed that data: `src/parsers/` (HTTP, JSON, JWT, cookies, cURL), passive checks, the Decoder.
- Imported input: cURL commands, Match & Replace rule JSON files, wordlists.

### Trust boundaries

- Web page to extension: none by design; no content scripts, no `externally_connectable`. The extension
  never injects into pages.
- Captured data to the side panel UI: rendered with `textContent` or DOM nodes; HTML previews only in a
  `sandbox=""` iframe (`src/utils/sanitize.js`). Extension pages enforce Trusted Types.
- UI to service worker: `chrome.runtime` messages inside the extension (`src/ui/components/api.js`).
- Service worker to the browser: CDP over `chrome.debugger`, only on tabs the user attached or in scope.

### Top risks

1. **Captured content running in ZProxy's UI.** Guarded by `textContent`-only rendering, the sandboxed
   preview iframe (no scripts, opaque origin), CSP `script-src 'self'` with Trusted Types, and the
   no-unsanitized ESLint rule plus `tests/security.*.test.js`.
2. **Scope failing open and touching unrelated browsing.** `isInScope` in `src/background/scope.js`
   returns false for an empty or disabled scope; `<all_urls>` is requested only at first use.
3. **Captured secrets leaking.** History defaults to memory-only storage (`chrome.storage.session`).
   Gaps: `src/utils/redact.js` exists but no source file calls it today, so exports contain raw tokens,
   and persistent history, when enabled, is stored unencrypted.
4. **Importing hostile rule or settings files.** Imported files are parsed as data and never executed;
   regexes in rules are user-supplied and could be slow (ReDoS). There is no regex timeout today, so a
   pathological rule can stall the service worker.
5. **Misuse against targets without authorization.** Not enforceable in software; the Chrome debugging
   infobar is always visible while attached and scope starts empty (`docs/THREAT_MODEL.md`).
