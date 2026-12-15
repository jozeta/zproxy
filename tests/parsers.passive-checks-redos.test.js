// Response bodies are attacker-controlled: a page under test must not be able
// to freeze the service worker (which also has to answer paused Intercept
// requests) with input that makes a passive check's regex backtrack. Each
// adversarial body below once took 1–53 seconds; the limit leaves wide
// headroom for slow CI machines while still failing on super-linear time.
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkResponse } from "../src/parsers/passive-checks.js";

const LIMIT_MS = 500;
const html = [{ name: "Content-Type", value: "text/html" }];

function timeCheck(body) {
  const start = performance.now();
  checkResponse({ method: "GET", url: "https://app.test/?q=x", headers: [] }, { statusCode: 200, headers: html, body });
  return performance.now() - start;
}

const ADVERSARIAL = {
  "dotted words (email and internal-hostname patterns)": "a.".repeat(100_000),
  "repeated eyJ fragments (JWT-like)": "eyJabcd.".repeat(30_000),
  "unclosed HTML comments": "<!--".repeat(75_000),
  "unclosed form tags": "<form method=post>".repeat(16_000),
};

for (const [name, body] of Object.entries(ADVERSARIAL)) {
  test(`passive checks stay fast on ${name}`, () => {
    const ms = timeCheck(body);
    assert.ok(ms < LIMIT_MS, `took ${ms.toFixed(0)} ms on a ${body.length}-char body (limit ${LIMIT_MS} ms)`);
  });
}

test("the bounded patterns still find real emails and internal hostnames", () => {
  const ids = checkResponse(
    { method: "GET", url: "https://app.test/", headers: [] },
    { statusCode: 200, headers: html, body: "Contact jane.doe@acme-corp.test — upstream db-01.prod.corp timed out" }
  ).map((f) => f.id);
  assert.ok(ids.includes("email-disclosed"));
  assert.ok(ids.includes("internal-hostname-disclosure"));
});

test("iterateForms: attributes and body, uppercase tags, look-alike tags, unclosed forms", async () => {
  const { iterateForms } = await import("../src/parsers/passive-checks-extended.js");
  const forms = [...iterateForms('<FORM method="post" action="/a"><input name=x></FORM><formula>no</formula><form id=b><input name=y>')];
  assert.equal(forms.length, 2);
  assert.match(forms[0].attrs, /method="post"/);
  assert.equal(forms[0].inner, "<input name=x>");
  assert.equal(forms[1].inner, "<input name=y>"); // unclosed: runs to the end
  // A form missing </form> stops at the next <form, so one doesn't swallow the next.
  assert.deepEqual([...iterateForms("<form a><b><form c><d></form>")].map((f) => f.inner), ["<b>", "<d>"]);
});

test("iterateComments: closed comments only, in order", async () => {
  const { iterateComments } = await import("../src/parsers/passive-checks-extended.js");
  assert.deepEqual([...iterateComments("a<!-- one -->b<!--two-->c<!-- never closed")], [" one ", "two"]);
  assert.deepEqual([...iterateComments("no comments")], []);
});

test("iterateForms keeps positions right when text before a form changes length when lowercased (İ)", async () => {
  const { iterateForms } = await import("../src/parsers/passive-checks-extended.js");
  const body = "İletişim GİRİŞ ".repeat(10) + '<form method="post"><input name="csrf_token"></form>';
  const [form] = [...iterateForms(body)];
  assert.equal(form.attrs, ' method="post"');
  assert.equal(form.inner, '<input name="csrf_token">');
});

test("iterateForms doesn't end a form at a custom element whose name starts with 'form'", async () => {
  const { iterateForms } = await import("../src/parsers/passive-checks-extended.js");
  const body = "<form method=post><input name=q><formly-form><input type=hidden name=_token></formly-form></form>";
  const forms = [...iterateForms(body)];
  assert.equal(forms.length, 1);
  assert.match(forms[0].inner, /name=_token/);
});
