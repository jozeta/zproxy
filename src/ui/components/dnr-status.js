// Wording for the static-rule (declarativeNetRequest) sync status, shared by
// the Match & Replace and Scope views. Pure, so it's unit-tested; the views
// render it with textContent.

/** A user-facing message for a rules:dnrStatus result, or "" when all is well. */
export function describeDnrStatus(status) {
  if (!status) return "";
  const lines = [];
  if (status.error) {
    lines.push(`⚠ ZProxy couldn't update the static rules in Chrome (${status.error}). Static rules may be out of date until the next successful save.`);
  }
  for (const s of status.skipped || []) {
    lines.push(`⚠ Static rule "${s.name}" isn't active: ${s.problem}. Fix it and it takes effect on the next save; the other rules are unaffected.`);
  }
  return lines.join("\n");
}

/** Fetches the status and shows it in `noticeEl` (hidden when empty). */
export async function showDnrStatus(ctx, noticeEl) {
  const status = await ctx.api("rules:dnrStatus").catch((err) => ({ error: err.message, skipped: [] }));
  const text = describeDnrStatus(status);
  noticeEl.hidden = !text;
  noticeEl.textContent = text;
}
