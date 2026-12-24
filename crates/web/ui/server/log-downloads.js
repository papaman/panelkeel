import { limit, link, many, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { area, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory({ inAddress: true });

show(area(async () => {
  const [domains, kept] = await Promise.all([whm("get_domain_info"), whm("list_accounts_retention")]);
  const days = (user) => kept.data.accounts.find((a) => a.user === user)?.retention_days ?? kept.data.default_retention;
  const shown = (n) => (n === 0 ? t("server.log-downloads.ever") : limit(n, () => many("server.log-downloads.days", n)));
  // An alias has no log of its own: its visitors are in that of the website.
  const websites = domains.data.domains.filter((d) => d.domain_type !== "parked");
  return table({
    name: t("websites.website"),
    rows: websites,
    empty: t("server.accounts.none"),
    find: t("server.log-downloads.find"),
    columns: [
      { name: t("websites.website"), value: (d) => d.domain, wide: true },
      { name: t("server.accounts.user"), value: (d) => d.user },
      { name: t("server.log-downloads.archives"), value: (d) => days(d.user) || Infinity, show: (d) => shown(days(d.user)), number: true },
    ],
    actions: (d) => [
      link(t("server.log-downloads.visits"), screenAt("log-file", { account: d.user, domain: d.domain }), d.domain),
      // One log holds what all logins of the account sent.
      d.domain_type === "main" && link(t("server.log-downloads.ftp"), screenAt("log-file", { account: d.user }), d.user),
    ].filter(Boolean),
  }, view);
}));
