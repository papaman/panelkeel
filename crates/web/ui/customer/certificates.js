import { badge, button, code, el, facts, may, note, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { table } from "../kit/table.js";
import { installFields, issuer, problemList, state, until } from "../shared/certificates.js";

const sites = area(async () => {
  const [domains, installed, problems, excluded] = await Promise.all([
    uapi("DomainInfo/domains_data", { format: "list" }),
    uapi("SSL/installed_hosts"),
    uapi("SSL/get_autossl_problems"),
    uapi("SSL/get_autossl_excluded_domains"),
  ]);
  const known = new Set([...problems.map((p) => p.domain), ...excluded.map((e) => e.excluded_domain)]);
  const names = domains.map((d) => d.domain);
  const open = domains.filter((d) => !installed.some((s) => s.servername === d.domain));
  return [
    problems.length > 0 && note("warn", el("p", {}, t("customer.certificates.problems")), problemList(problems)),
    installed.map((site) => siteBox(site, known)),
    open.map((d) =>
      section(d.domain, {}, empty(t("customer.certificates.none"))),
    ),
    may("sslinstall") && el("div", { class: "row" }, button(t("certificates.install.open"), () => install(names), { kind: "main" })),
  ];
});

function siteBox(site, known) {
  const c = site.certificate;
  const automatic = c.is_autossl && !c.is_self_signed;
  return section(
    site.servername,
    { actions: may("sslinstall") && button(t("customer.certificates.remove"), () => remove(site.servername), { about: site.servername }) },
    facts([
      [t("certificates.state"), state(c)],
      [t("certificates.until"), until(c)],
      [t("certificates.issuer"), issuer(c)],
      [t("certificates.source"), t(automatic ? "certificates.automatic" : c.is_self_signed ? "certificates.placeholder" : "certificates.own")],
      [t("certificates.covers"), el("ul", { class: "plain" }, c.domains.map((d) => el("li", {}, code(d))))],
    ]),
    c.is_self_signed ? note("info", el("p", {}, t("customer.certificates.selfsigned"))) : null,
    automaticNames([...site.fqdns, ...mailNames(site, known)]),
  );
}

/** Names for mail programs are no names of the website, so only those are shown that a certificate was asked for. */
const mailNames = (site, known) =>
  site.fqdns.map((d) => `mail.${d}`).filter((d) => known.has(d) || site.certificate.domains.includes(d));

/** Each name of the site, with whether its certificate comes and renews by itself. */
function automaticNames(names) {
  return area(async () => {
    const all = await Promise.all(names.map(async (domain) => ({ domain, ...(await uapi("SSL/get_autossl_renewal_status", { domain })) })));
    const running = all.some((d) => d.is_active);
    return [
      el("h3", {}, t("customer.certificates.automatic")),
      running
        ? el("p", { class: "about" }, t("customer.certificates.automaticabout"))
        : note("info", el("p", {}, t("customer.certificates.off"))),
      table({
        name: t("customer.certificates.automatic"),
        empty: t("customer.certificates.none"),
        rows: all,
        columns: [
          { name: t("certificates.name"), value: (d) => d.domain, show: (d) => code(d.domain) },
          { name: t("certificates.automaticstate"), value: status, show: (d) => badge(statusKind(d), status(d)) },
        ],
        actions: may("autossl") && ((d) =>
          button(t(d.is_excluded ? "customer.certificates.include" : "customer.certificates.exclude"), () => exclude(d), { about: d.domain })),
      }),
      running && may("autossl") && el("div", { class: "row" }, button(t("customer.certificates.check"), check)),
    ];
  });
}

function status(d) {
  if (d.is_excluded) return t("customer.certificates.excluded");
  if (d.has_problems) return t("customer.certificates.hasproblems");
  if (d.will_renew) return t("customer.certificates.renews");
  return t(d.is_active ? "customer.certificates.waiting" : "customer.certificates.notrunning");
}

const statusKind = (d) => (d.is_excluded ? "info" : d.has_problems ? "bad" : d.will_renew ? "good" : "info");

function exclude(d) {
  const back = Boolean(d.is_excluded);
  ask({
    title: t(back ? "customer.certificates.includetitle" : "customer.certificates.excludetitle", { domain: d.domain }),
    text: t(back ? "customer.certificates.includetext" : "customer.certificates.excludetext"),
    submit: t(back ? "customer.certificates.include" : "customer.certificates.exclude"),
    run: async () => {
      await uapi(`SSL/${back ? "remove" : "add"}_autossl_excluded_domains`, { domains: d.domain });
      say(t(back ? "customer.certificates.included" : "customer.certificates.nowexcluded", { domain: d.domain }));
      return sites.reload;
    },
  });
}

async function check() {
  try {
    await uapi("SSL/start_autossl_check");
    say(t("certificates.checkstarted"));
  } catch (error) {
    say(error.message, "bad");
  }
}

function install(domains) {
  ask({
    title: t("certificates.install.title"),
    text: t("certificates.install.text"),
    fields: installFields(domains),
    submit: t("certificates.install.go"),
    run: async (v) => {
      const done = await uapi("SSL/install_ssl", { domain: v.domain, cert: v.certificate, key: v.key, cabundle: v.chain });
      say(done.message);
      return sites.reload;
    },
  });
}

function remove(domain) {
  ask({
    title: t("customer.certificates.removetitle", { domain }),
    text: t("customer.certificates.removetext"),
    submit: t("customer.certificates.remove"),
    danger: true,
    run: async () => {
      await uapi("SSL/delete_ssl", { domain });
      say(t("customer.certificates.removed", { domain }));
      return sites.reload;
    },
  });
}

show(sites);
