// SEC-CSP-3: extension pages enforce Trusted Types; the one HTML sink (iframe srcdoc in
// src/utils/sanitize.js) goes through a single named policy that the CSP allows.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { toTrustedHtml, TRUSTED_TYPES_POLICY_NAME } from "../src/utils/sanitize.js";

const manifest = JSON.parse(readFileSync(new URL("../manifest.json", import.meta.url), "utf8"));
const csp = manifest.content_security_policy.extension_pages;

test("extension_pages CSP requires Trusted Types and allows only the named policy", () => {
  assert.match(csp, /require-trusted-types-for 'script'/);
  assert.ok(csp.includes(`trusted-types ${TRUSTED_TYPES_POLICY_NAME};`) || csp.endsWith(`trusted-types ${TRUSTED_TYPES_POLICY_NAME}`));
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /object-src 'self'/);
});

test("toTrustedHtml returns the plain string where Trusted Types is unavailable (Node)", () => {
  assert.equal(toTrustedHtml("<b>x</b>"), "<b>x</b>");
  assert.equal(toTrustedHtml(undefined), "");
});

test("toTrustedHtml wraps through a trustedTypes policy when the browser has one", () => {
  const calls = [];
  globalThis.trustedTypes = {
    createPolicy(name, rules) {
      calls.push(name);
      return { createHTML: (s) => ({ wrapped: rules.createHTML(s) }) };
    },
  };
  try {
    const out = toTrustedHtml("<i>y</i>", true);
    assert.deepEqual(out, { wrapped: "<i>y</i>" });
    assert.deepEqual(calls, [TRUSTED_TYPES_POLICY_NAME]);
  } finally {
    delete globalThis.trustedTypes;
  }
});
