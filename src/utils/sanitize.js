// Every view that renders captured (untrusted) traffic MUST go through here.
// Never use innerHTML/insertAdjacentHTML/document.write with request/response
// data anywhere else in the codebase — see docs/SECURITY.md "Preview isolation".

/** Set text content on an element without ever parsing it as markup. */
export function setTextSafely(element, text) {
  element.textContent = text ?? "";
}

export const TRUSTED_TYPES_POLICY_NAME = "zproxy-preview";

let policy = null;

/**
 * The only Trusted Types policy in ZProxy (manifest CSP: `trusted-types zproxy-preview`).
 * It is used for exactly one thing: the `srcdoc` of the sandboxed, script-less preview iframe
 * below. Where Trusted Types does not exist (Node tests) the string is returned unchanged.
 * `fresh` re-creates the policy (tests only).
 */
export function toTrustedHtml(htmlText, fresh = false) {
  const text = htmlText ?? "";
  const tt = globalThis.trustedTypes;
  if (!tt || typeof tt.createPolicy !== "function") return text;
  if (fresh || !policy) policy = tt.createPolicy(TRUSTED_TYPES_POLICY_NAME, { createHTML: (s) => s });
  return policy.createHTML(text);
}

/**
 * Renders an HTML body in a sandboxed iframe with scripting disabled.
 * `allow-scripts` and `allow-same-origin` are both intentionally omitted:
 * without allow-same-origin the frame is treated as opaque-origin, so even if
 * `allow-scripts` were mistakenly added later, script would still have no
 * access to cookies/storage/extension APIs. As written, scripts do not run
 * at all in this frame.
 */
export function renderSandboxedPreview(container, htmlText) {
  container.textContent = "";
  const iframe = document.createElement("iframe");
  iframe.setAttribute("sandbox", "");
  iframe.setAttribute("referrerpolicy", "no-referrer");
  iframe.srcdoc = toTrustedHtml(htmlText);
  iframe.className = "zp-sandboxed-preview";
  container.appendChild(iframe);
  return iframe;
}

/** For the rare case text must be embedded in an HTML attribute/string we build manually. */
export function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
