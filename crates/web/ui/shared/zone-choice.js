// The account's zones, and the part of the screen that shows the chosen one.
import { el, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { field } from "../kit/form.js";
import { area, query } from "../kit/screen.js";

/** `content(zone)` makes the part. The choice is kept in the address. */
export const zoneChoice = (content) =>
  area(async () => {
    const all = await uapi("DomainInfo/list_domains");
    // Subdomains have their records in the zone of the domain above.
    const zones = [...new Set([all.main_domain, ...all.addon_domains, ...all.parked_domains])];
    const place = el("div");
    const open = (zone) => place.replaceChildren(content(zone));
    const first = zones.includes(query("zone")) ? query("zone") : zones[0];
    open(first);
    if (zones.length === 1) return place;
    const choice = field({ name: "zone", label: t("zones.domain"), kind: "select", options: zones, value: first });
    choice.querySelector("select").addEventListener("change", (event) => {
      history.replaceState(null, "", `?${new URLSearchParams({ zone: event.target.value })}`);
      open(event.target.value);
    });
    return [choice, place];
  });
