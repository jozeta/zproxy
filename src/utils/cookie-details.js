// The Cookies view's form -> chrome.cookies.set() details. Pure, so it's
// unit-tested.
//
// chrome.cookies.set makes a cookie host-only ONLY when `domain` is left out;
// passing domain "example.com" creates a ".example.com" domain cookie. So the
// form's convention — "example.com" = that host only, ".example.com" = also
// its subdomains — maps to omitting `domain` vs passing it. Passing it always
// used to turn an edit of a host-only cookie into a second, domain-wide
// cookie next to the untouched original.

/**
 * @param {{domain: string, name: string, value: string, path: string,
 *          secure: boolean, httpOnly: boolean, sameSite: string, expires: string}} form
 */
export function buildCookieDetails(form) {
  const domain = form.domain.trim();
  const path = form.path.trim() || "/";
  const details = {
    url: `${form.secure ? "https" : "http"}://${domain.replace(/^\./, "")}${path}`,
    name: form.name.trim(),
    value: form.value,
    path,
    secure: form.secure,
    httpOnly: form.httpOnly,
    sameSite: form.sameSite,
  };
  if (domain.startsWith(".")) details.domain = domain;
  const ms = Date.parse((form.expires || "").trim());
  if (!Number.isNaN(ms)) details.expirationDate = ms / 1000;
  return details;
}
