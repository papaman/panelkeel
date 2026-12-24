import { badge, button, code, dateOf, el, limit, link, may, megabytes, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { area, empty, show } from "../kit/screen.js";
import { scale } from "../kit/gauge.js";
import { memory, table } from "../kit/table.js";
import { openPanel } from "../shared/open-panel.js";

const view = memory({ inAddress: true });
const used = (a) => parseFloat(a.diskused) || 0;
// “9000M”, as the packages have it, or a plain number of megabytes.
const most = (a) => (a.disklimit === "unlimited" ? "unlimited" : parseFloat(a.disklimit));

show(
  area(async () => {
    const want = "user,domain,owner,email,plan,ip,diskused,disklimit,suspended,suspendreason,unix_startdate";
    const { data } = await whm("listaccts", { want });
    // Only worth a column where the accounts have different owners.
    const owners = new Set(data.acct.map((a) => a.owner)).size > 1;
    const create = () => may("create-acct") && el("a", { class: "button main", href: screenAt("create-account") }, t("server.create-account.name"));
    return [
      table(
        {
          name: t("server.accounts.name"),
          rows: data.acct,
          empty: empty(t("server.accounts.none"), create()),
          find: t("server.accounts.find"),
          create: create(),
          filter: {
            label: t("server.accounts.state"),
            options: [["", t("server.accounts.all")], ["active", t("server.accounts.active")], ["suspended", t("server.accounts.suspended")]],
            test: (a, state) => Boolean(a.suspended) === (state === "suspended"),
          },
          columns: [
            { name: t("server.accounts.domain"), value: (a) => a.domain, show: (a) => (may("acct-summary") ? link(a.domain, screenAt("account", { user: a.user })) : a.domain) },
            { name: t("server.accounts.user"), value: (a) => a.user, show: (a) => code(a.user) },
            owners && { name: t("server.accounts.owner"), value: (a) => a.owner, show: (a) => code(a.owner) },
            { name: t("server.accounts.package"), value: (a) => a.plan },
            {
              name: t("server.accounts.disk"),
              value: used,
              show: (a) => [
                t("customer.home.of", { used: megabytes(used(a)), most: limit(most(a), megabytes) }),
                most(a) !== "unlimited" && scale(used(a), most(a)),
              ],
            },
            { name: t("server.accounts.created"), value: (a) => a.unix_startdate, show: (a) => dateOf(a.unix_startdate) },
            {
              name: t("server.accounts.state"),
              value: (a) => t(a.suspended ? "server.accounts.suspended" : "server.accounts.active"),
              show: (a) =>
                a.suspended
                  ? el("div", {}, badge("bad", t("server.accounts.suspended")), el("p", { class: "hint" }, a.suspendreason))
                  : badge("good", t("server.accounts.active")),
            },
          ].filter(Boolean),
          actions: (a) => [!a.suspended && may("create-user-session") && button(t("server.account.open"), () => openPanel(a.user), { about: a.user })],
        },
        view,
      ),
    ];
  }),
);
