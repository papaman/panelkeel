import { badge, button, code, el, note, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();

const domains = area(async () => {
  const [{ enabled }, rows] = await Promise.all([uapi("cPGreyList/has_greylisting_enabled"), uapi("cPGreyList/list_domains")]);
  if (enabled !== 1) return note("info", el("p", {}, t("customer.greylisting.missing")));
  const all = rows.length > 1 && ((on) => button(t(on ? "customer.greylisting.allon" : "customer.greylisting.alloff"), () => change(null, on)));
  return section(
    t("customer.greylisting.domains"),
    {
      about: t("customer.greylisting.domainsabout"),
      actions: all && [rows.some((d) => d.enabled !== 1) && all(true), rows.some((d) => d.enabled === 1) && all(false)],
    },
    table(
      {
        name: t("customer.greylisting.domains"),
        rows,
        empty: empty(t("email.nodomains")),
        find: t("email.finddomain"),
        columns: [
          { name: t("email.domain"), value: (d) => d.domain, show: (d) => code(d.domain) },
          { name: t("customer.greylisting.state"), value: state, show: (d) => badge(d.enabled === 1 ? "good" : "info", state(d)) },
        ],
        actions: (d) => {
          const on = d.enabled !== 1;
          return button(t(on ? "customer.greylisting.on" : "customer.greylisting.off"), () => change(d.domain, on), { about: d.domain });
        },
      },
      view,
    ),
  );
});

const state = (d) => t(d.enabled === 1 ? "customer.greylisting.waits" : "customer.greylisting.atonce");

/** Without a domain, all of them. */
async function change(domain, on) {
  try {
    if (domain) await uapi(`cPGreyList/${on ? "enable" : "disable"}_domains`, { domains: domain });
    else await uapi(`cPGreyList/${on ? "enable" : "disable"}_all_domains`);
    say(t(on ? "customer.greylisting.nowon" : "customer.greylisting.nowoff", { domain: domain ?? t("customer.greylisting.all") }));
  } catch (error) {
    say(error.message, "bad");
  }
  await domains.reload();
}

show(domains);
