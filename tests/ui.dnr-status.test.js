import { test } from "node:test";
import assert from "node:assert/strict";
import { describeDnrStatus } from "../src/ui/components/dnr-status.js";

test("no problems, no message", () => {
  assert.equal(describeDnrStatus({ error: null, skipped: [] }), "");
  assert.equal(describeDnrStatus(null), "");
});

test("each skipped static rule is named with its reason", () => {
  const text = describeDnrStatus({ error: null, skipped: [{ index: 2, name: "Strip CSP", problem: "URL filter uses a lookahead" }] });
  assert.match(text, /Strip CSP/);
  assert.match(text, /lookahead/);
  assert.match(text, /isn't active/i);
});

test("a failed sync says the static rules may be out of date", () => {
  assert.match(describeDnrStatus({ error: "boom", skipped: [] }), /couldn't update.*boom/i);
});
