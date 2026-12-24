import { badge, code, el, facts, link, many, may, megabytes, note, number, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { HIGH, measure, measures, scale } from "../kit/gauge.js";
import { attention, beside, searchTools } from "../kit/overview.js";
import { area, main, section, show } from "../kit/screen.js";
import { daysLeft } from "../shared/certificates.js";

searchTools();

const or = (call, other) => call.catch((error) => (error.name === "Error" ? other : Promise.reject(error)));
const used = (a) => parseFloat(a.diskused) || 0;

/** The accounts with the least room, because they are the next to call. */
function fullest(accounts) {
  const limited = accounts.filter((a) => a.disklimit !== "unlimited" && parseFloat(a.disklimit) > 0);
  const part = (a) => used(a) / parseFloat(a.disklimit);
  const rows = limited.sort((a, b) => part(b) - part(a)).slice(0, 5);
  if (!rows.length) return null;
  const row = (a) =>
    el("li", {},
      link(a.domain, screenAt("account", { user: a.user })),
      scale(used(a), parseFloat(a.disklimit)),
      el("span", { class: "number" }, t("customer.home.of", { used: megabytes(used(a)), most: megabytes(parseFloat(a.disklimit)) })));
  return section(t("server.home.fullest"), { actions: link(t("server.account.back"), screenAt("accounts")) }, el("ul", { class: "ranks" }, rows.map(row)));
}

show(
  area(async () => {
    const [news, load, version, accounts, names, sites, provider, database, services, disks, reboot] = await Promise.all([
      or(whm("panelkeel_news"), null),
      whm("systemloadavg"),
      whm("version"),
      may("list-accts") && whm("listaccts", { want: "user,domain,suspended,diskused,disklimit" }),
      may("ns-config") && whm("get_nameserver_config"),
      may("ssl-info") && or(whm("fetch_ssl_vhosts"), null),
      may("all") && or(whm("get_autossl_providers"), null),
      may("all") && or(whm("current_mysql_version"), null),
      may("status") && or(whm("panelkeel_services"), null),
      may("all") && or(whm("getdiskusage"), null),
      may("all") && or(whm("system_needs_reboot"), null),
    ]);
    const all = accounts ? accounts.data.acct : [];
    const suspended = all.filter((a) => a.suspended).length;
    const servers = names ? names.data.nameservers : [];
    const soon = ((sites || null)?.data.vhosts ?? []).filter((s) => !s.crt.is_self_signed && daysLeft(s.crt) < 14).length;
    const running = (provider || null)?.data.payload.find((p) => p.enabled);
    const failing = ((services || null)?.data.service ?? []).filter((s) => s.monitored && (!s.running || s.problem)).map((s) => s.display_name);
    const full = ((disks || null)?.data.partition ?? []).filter((d) => Math.max(d.percentage, d.inodes_ipercentage) >= HIGH * 100).map((d) => d.mount);
    const two = new Intl.NumberFormat(document.documentElement.lang, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    beside(
      t("server.home.server"),
      facts([
        [t("frame.user"), main.dataset.user],
        may("all") && [t("server.home.automatic"), running ? badge("good", running.display_name) : badge("warn", t("server.home.notrunning"))],
        may("all") && [t("server.home.database"), database ? badge("good", `MariaDB ${database.data.version}`) : badge("bad", t("kit.unavailable"))],
        names && [t("server.home.names"), servers.length ? el("ul", { class: "plain" }, servers.map((n) => el("li", {}, code(n)))) : badge("warn", t("server.home.none"))],
        [t("server.home.compatible"), version.data.version],
      ]),
    );
    return [
      // Whoever wrote it for the resellers has it on a screen of its own.
      !may("all") && news?.data.resellers && note("info", el("h2", {}, t("frame.news")), el("p", { class: "lines" }, news.data.resellers)),
      attention(t("server.home.attention"), [
        failing.length > 0 && [t("server.home.failing", { names: failing.join(", ") }), t("server.services.name"), screenAt("services")],
        may("all") && full.length > 0 && [t("server.home.full", { names: full.join(", ") }), t("server.health.name"), screenAt("health")],
        may("all") && (reboot || null)?.answer.needs_reboot === 1 && [t("server.home.reboot"), t("server.health.name"), screenAt("health")],
        may("all") && !servers.length && [t("server.home.nonames"), t("server.name-servers.name"), screenAt("name-servers")],
        provider && !running && [t("server.home.noautomatic"), t("server.setup.name"), screenAt("setup")],
        soon > 0 && [many("server.home.expiring", soon), t("server.certificates.name"), screenAt("certificates")],
      ]),
      measures(
        accounts && measure(t("server.home.accounts"), number(all.length), el("p", { class: "hint" }, suspended ? t("server.home.suspended", { count: number(suspended) }) : t("server.home.allactive"))),
        accounts && measure(t("server.home.disk"), megabytes(all.reduce((sum, a) => sum + used(a), 0)), el("p", { class: "hint" }, t("server.home.diskhint"))),
        measure(
          t("server.home.load"),
          two.format(load.data.one),
          el("p", { class: "hint" }, t("server.home.loadhint", { five: two.format(load.data.five), fifteen: two.format(load.data.fifteen) })),
        ),
      ),
      fullest(all),
    ];
  }),
);
