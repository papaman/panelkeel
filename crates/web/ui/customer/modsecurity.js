import { badge, button, code, el, note, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
const domains = area(async () => {
  const [{ installed }, rows] = await Promise.all([uapi("ModSecurity/has_modsecurity_installed"), uapi("ModSecurity/list_domains")]);
  if (!installed) return note("info", el("p", {}, t("customer.modsecurity.missing")));
  const mixed = rows.length > 1;
  return section(
    t("customer.modsecurity.domains"),
    {
      about: t("customer.modsecurity.domainsabout"),
      actions: mixed && [
        rows.some((d) => !d.enabled) && button(t("customer.modsecurity.allon"), () => turn("enable_all_domains", {}, t("customer.modsecurity.nowallon"))),
        rows.some((d) => d.enabled) && button(t("customer.modsecurity.alloff"), () => off()),
      ].filter(Boolean),
    },
    table(
      {
        name: t("customer.modsecurity.domains"),
        rows,
        find: t("customer.modsecurity.find"),
        columns: [
          { name: t("customer.modsecurity.domain"), value: (d) => d.domain, show: (d) => code(d.domain) },
          { name: t("customer.modsecurity.also"), value: (d) => d.dependencies.join(" "), show: (d) => el("ul", { class: "plain" }, d.dependencies.map((n) => el("li", {}, code(n)))), wide: true },
          { name: t("customer.modsecurity.state"), value: state, show: (d) => badge(d.enabled ? "good" : "warn", state(d)) },
        ],
        actions: (d) =>
          d.enabled
            ? button(t("customer.modsecurity.off"), () => off(d.domain), { about: d.domain, kind: "danger" })
            : button(t("customer.modsecurity.on"), () => turn("enable_domains", { domains: d.domain }, t("customer.modsecurity.nowon", { domain: d.domain })), { about: d.domain }),
      },
      view,
    ),
  );
});

const state = (d) => t(d.enabled ? "customer.modsecurity.ison" : "customer.modsecurity.isoff");

async function turn(name, params, done) {
  try {
    await uapi(`ModSecurity/${name}`, params);
    say(done);
  } catch (error) {
    say(error.message, "bad");
  }
  await domains.reload();
}

/** For one domain, or for all without a name. */
function off(domain) {
  ask({
    title: domain ? t("customer.modsecurity.offtitle", { domain }) : t("customer.modsecurity.alltitle"),
    text: t("customer.modsecurity.offtext"),
    submit: t("customer.modsecurity.off"),
    danger: true,
    run: async () => {
      await uapi(`ModSecurity/${domain ? "disable_domains" : "disable_all_domains"}`, domain ? { domains: domain } : {});
      say(domain ? t("customer.modsecurity.nowoff", { domain }) : t("customer.modsecurity.nowalloff"));
      return domains.reload;
    },
  });
}

show(domains);
