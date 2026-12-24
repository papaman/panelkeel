import { button, code, el, link, may, note, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { field } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { installFields, issuer, problemList, state, until } from "../shared/certificates.js";

const automatic = () => area(async () => {
  const running = (await whm("get_autossl_providers")).data.payload.find((p) => p.enabled);
  return section(
    t("server.certificates.automatic"),
    {
      about: running ? t("server.certificates.running", { name: running.display_name }) : undefined,
      actions: running && button(t("server.certificates.checkall"), checkAll),
    },
    !running && note("info", el("p", {}, t("server.certificates.off"), " ", link(t("server.setup.name"), screenAt("setup")))),
  );
});

const view = memory({ sort: 3 });
const list = area(async () => {
  const [sites, accounts] = await Promise.all([whm("fetch_ssl_vhosts"), may("ssl") && may("list-accts") && whm("listaccts", { want: "domain" })]);
  const domains = accounts ? accounts.data.acct.map((a) => a.domain).sort() : [];
  return section(
    t("server.certificates.sites"),
    { actions: domains.length > 0 && button(t("certificates.install.open"), () => install(domains), { kind: "main" }) },
    table(
      {
        name: t("server.certificates.sites"),
        rows: sites.data.vhosts,
        empty: empty(t("server.certificates.none")),
        find: t("server.certificates.find"),
        columns: [
          { name: t("certificates.site"), value: (s) => s.servername, show: (s) => code(s.servername) },
          { name: t("server.accounts.user"), value: (s) => s.user, show: (s) => (may("acct-summary") ? link(s.user, screenAt("account", { user: s.user })) : code(s.user)) },
          { name: t("certificates.issuer"), value: (s) => issuer(s.crt) },
          { name: t("certificates.until"), value: (s) => s.crt.not_after, show: (s) => until(s.crt) },
          { name: t("certificates.state"), value: (s) => state(s.crt).textContent, show: (s) => state(s.crt) },
        ],
        actions: (s) => [
          may("cpanel-api") && button(t("server.certificates.names"), () => names(s), { about: s.servername }),
          may("ssl") && button(t("server.certificates.remove"), () => remove(s.servername), { about: s.servername, kind: "danger" }),
        ],
      },
      view,
    ),
  );
});

async function checkAll() {
  try {
    await whm("start_autossl_check_for_all_users");
    say(t("certificates.checkstarted"));
  } catch (error) {
    say(error.message, "bad");
  }
}

/** Which names of a site get automatic certificates, and what went wrong the last time. */
async function names(site) {
  let excluded, problems;
  try {
    const username = site.user;
    [excluded, problems] = await Promise.all([
      whm("get_autossl_user_excluded_domains", { username }),
      whm("get_autossl_problems_for_user", { username }),
    ]);
  } catch (error) {
    return say(error.message, "bad");
  }
  const out = excluded.data.payload.map((d) => d.excluded_domain);
  const wrong = problems.data.problems_by_domain;
  ask({
    title: t("server.certificates.namestitle", { domain: site.servername }),
    text: [t("server.certificates.namestext"), wrong.length > 0 && note("warn", problemList(wrong))],
    fields: site.domains.map((d) => field({ name: d, label: d, kind: "checkbox", value: !out.includes(d) })),
    submit: t("server.certificates.savenames"),
    run: async (v) => {
      const shown = site.domains.filter((d) => !v[d]);
      // Names that this list does not show stay as they are.
      const others = out.filter((d) => !site.domains.includes(d));
      await whm("set_autossl_user_excluded_domains", { username: site.user, domain: [...shown, ...others] });
      say(t("server.certificates.namessaved", { domain: site.servername }));
    },
  });
}

function install(domains) {
  ask({
    title: t("certificates.install.title"),
    text: t("certificates.install.text"),
    fields: installFields(domains),
    submit: t("certificates.install.go"),
    run: async (v) => {
      const done = await whm("installssl", { domain: v.domain, crt: v.certificate, key: v.key, cab: v.chain });
      say(done.reason);
      return list.reload;
    },
  });
}

function remove(domain) {
  ask({
    title: t("customer.certificates.removetitle", { domain }),
    text: t("customer.certificates.removetext"),
    submit: t("server.certificates.remove"),
    danger: true,
    run: async () => {
      await whm("delete_ssl_vhost", { host: domain });
      say(t("customer.certificates.removed", { domain }));
      return list.reload;
    },
  });
}

show(may("all") && automatic(), list);
