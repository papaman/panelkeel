// A screen that shows one of the account's domains at a time. The address names it.
import { el, t } from "../kit/dom.js";
import { field } from "../kit/form.js";
import { query, section } from "../kit/screen.js";

/** `make(domain)` returns the content. With one domain there is nothing to choose. */
export function byDomain(domains, make) {
  const place = el("div", { class: "area" });
  const open = (name) => place.replaceChildren(section(name, {}, make(name)));
  const first = domains.includes(query("domain")) ? query("domain") : domains[0];
  open(first);
  if (domains.length === 1) return place;
  const choice = field({ name: "domain", label: t("email.domain"), kind: "select", options: domains, value: first });
  choice.querySelector("select").addEventListener("change", (event) => {
    history.replaceState(null, "", `?${new URLSearchParams({ domain: event.target.value })}`);
    open(event.target.value);
  });
  return [choice, place];
}
