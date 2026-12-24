import { badge, button, limit, link, number, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory({ inAddress: true });

show(
  area(async () => {
    const [names, accounts] = await Promise.all([whm("listresellers"), whm("listaccts", { want: "user,domain,owner,suspended" })]);
    const all = accounts.data.acct;
    const resellers = await Promise.all(names.data.reseller.map(async (user) => (await whm("panelkeel_reseller", { user })).data.reseller));
    const others = all.filter((a) => !names.data.reseller.includes(a.user));
    const adds = () => others.length > 0 && button(t("server.resellers.create"), () => create(others), { kind: "main" });
    const account = (user) => all.find((a) => a.user === user);
    return [
      table(
        {
          name: t("server.resellers.name"),
          rows: resellers,
          empty: empty(t(others.length ? "server.resellers.none" : "server.resellers.noaccounts"), adds()),
          find: t("server.resellers.find"),
          create: adds(),
          columns: [
            { name: t("server.accounts.user"), value: (r) => r.user, show: (r) => link(r.user, screenAt("reseller", { user: r.user })) },
            { name: t("server.accounts.domain"), value: (r) => account(r.user)?.domain ?? "" },
            {
              name: t("server.accounts.name"),
              value: (r) => r.accounts.length,
              show: (r) => t("customer.home.of", { used: number(r.accounts.length), most: limit(r.account_limit) }),
              number: true,
            },
            {
              name: t("server.tokens.may"),
              value: (r) => (r.privileges.includes("all") ? Infinity : r.privileges.length),
              show: (r) => (r.privileges.includes("all") ? badge("warn", t("server.tokens.everything")) : number(r.privileges.length)),
              number: true,
            },
            {
              name: t("server.accounts.state"),
              value: (r) => t(account(r.user)?.suspended ? "server.accounts.suspended" : "server.accounts.active"),
              show: (r) => (account(r.user)?.suspended ? badge("bad", t("server.accounts.suspended")) : badge("good", t("server.accounts.active"))),
            },
          ],
        },
        view,
      ),
    ];
  }),
);

function create(accounts) {
  ask({
    title: t("server.resellers.create"),
    text: t("server.resellers.createtext"),
    fields: [
      { name: "user", label: t("server.resellers.account"), kind: "select", options: accounts.map((a) => [a.user, `${a.user} (${a.domain})`]) },
      { name: "makeowner", label: t("server.resellers.ownitself"), kind: "checkbox", hint: t("server.resellers.ownhint") },
    ],
    submit: t("server.resellers.create"),
    run: async ({ user, makeowner }) => {
      await whm("setupreseller", { user, makeowner: makeowner ? 1 : 0 });
      return () => location.assign(screenAt("reseller", { user }));
    },
  });
}
