import { badge, button, code, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const ROUTES = [
  ["auto", t("customer.mail-routing.auto")],
  ["local", t("customer.mail-routing.local")],
  ["secondary", t("customer.mail-routing.secondary")],
  ["remote", t("customer.mail-routing.remote")],
];
const word = (route) => ROUTES.find(([r]) => r === route)[1];
const view = memory({ inAddress: true });

const list = area(async () => table(
  {
    name: t("server.mail-routing.name"),
    rows: (await whm("panelkeel_mail_routing")).data.domains,
    empty: empty(t("email.nodomains")),
    find: t("email.finddomain"),
    filter: {
      label: t("server.mail-routing.goes"),
      options: [["", t("email.records.all")], ...ROUTES.slice(1)],
      test: (d, route) => d.detected === route,
    },
    columns: [
      { name: t("email.domain"), value: (d) => d.domain, show: (d) => code(d.domain) },
      { name: t("server.accounts.user"), value: (d) => d.user, show: (d) => code(d.user) },
      { name: t("server.mail-routing.goes"), value: (d) => word(d.detected), show: (d) => badge("info", word(d.detected)) },
      { name: t("server.mail-routing.chosen"), value: (d) => word(d.mxcheck) },
    ],
    actions: (d) => button(t("customer.mail-routing.change"), () => change(d), { about: d.domain }),
  },
  view,
));

function change({ user, domain, mxcheck: value }) {
  ask({
    title: t("customer.mail-routing.routetitle", { domain }),
    text: t("customer.mail-routing.routetext"),
    fields: [{ name: "mxcheck", label: t("customer.mail-routing.route"), kind: "select", options: ROUTES, value }],
    submit: t("customer.mail-routing.save"),
    run: async ({ mxcheck }) => {
      await whm("panelkeel_set_mail_routing", { user, domain, mxcheck });
      say(t("customer.mail-routing.changed", { domain }));
      return list.reload;
    },
  });
}

show(list);
