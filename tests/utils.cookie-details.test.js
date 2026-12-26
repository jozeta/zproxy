import { test } from "node:test";
import assert from "node:assert/strict";
import { buildCookieDetails } from "../src/utils/cookie-details.js";

const form = (over = {}) => ({ domain: "example.com", name: "session", value: "v2", path: "/", secure: true, httpOnly: true, sameSite: "lax", expires: "", ...over });

test("a domain without a leading dot stays host-only: chrome.cookies.set gets no domain", () => {
  const d = buildCookieDetails(form());
  assert.equal("domain" in d, false);
  assert.equal(d.url, "https://example.com/");
});

test("a leading dot makes a domain cookie that also applies to subdomains", () => {
  const d = buildCookieDetails(form({ domain: ".example.com" }));
  assert.equal(d.domain, ".example.com");
  assert.equal(d.url, "https://example.com/");
});

test("other fields carry over; a parseable expiry becomes seconds", () => {
  const d = buildCookieDetails(form({ secure: false, path: "/app", expires: "2030-01-01T00:00:00Z" }));
  assert.equal(d.url, "http://example.com/app");
  assert.equal(d.expirationDate, Date.parse("2030-01-01T00:00:00Z") / 1000);
  assert.equal(d.httpOnly, true);
  assert.equal(d.sameSite, "lax");
});
