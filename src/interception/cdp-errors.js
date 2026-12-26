// Telling apart the two ways a CDP Fetch command on a paused request fails:
//  - the request is still paused, but the parameters were rejected (a bad
//    header, status 0, ...): it must stay listed so it can still be
//    forwarded or dropped some other way;
//  - the request is no longer paused at all (the page aborted it, its frame
//    navigated away, the tab closed or the debugger detached): CDP answers
//    "Invalid InterceptionId." to every command, so keeping it listed would
//    leave a dead item that nothing can ever clear.

const GONE = /invalid interception ?id|no such (request|interception)|not attached|no tab with|target closed|detached/i;

/** True when `err` means the paused request no longer exists in Chrome. */
export function isInterceptionGone(err) {
  return GONE.test(String(err?.message ?? err ?? ""));
}

/**
 * Runs `send` (the CDP call that releases a paused item), then removes the
 * item from `pending` — on success, or when Chrome says it's already gone.
 * Any other failure leaves it listed and rethrows.
 */
export async function releasePending(pending, fetchRequestId, send) {
  try {
    await send();
  } catch (err) {
    if (isInterceptionGone(err)) pending.delete(fetchRequestId);
    throw err;
  }
  pending.delete(fetchRequestId);
}
