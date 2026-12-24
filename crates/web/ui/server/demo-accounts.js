import { badge, button, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();

const list = area(async () => {
  const [accounts, demos] = await Promise.all([whm("listaccts", { want: "user,domain" }), whm("panelkeel_demos")]);
  const is = (a) => demos.data.users.includes(a.user);
  return table({
    name: t("server.accounts.name"),
    rows: accounts.data.acct,
    empty: t("server.accounts.none"),
    find: t("server.accounts.find"),
    columns: [
      { name: t("server.accounts.domain"), value: (a) => a.domain },
      { name: t("server.accounts.user"), value: (a) => a.user },
      {
        name: t("server.accounts.state"),
        value: (a) => t(is(a) ? "server.demo-accounts.demo" : "server.demo-accounts.normal"),
        show: (a) => (is(a) ? badge("warn", t("server.demo-accounts.demo")) : t("server.demo-accounts.normal")),
      },
    ],
    actions: (a) => button(t(is(a) ? "server.demo-accounts.end" : "server.demo-accounts.begin"), () => change(a.user, !is(a)), { about: a.domain }),
  }, view);
});

function change(user, demo) {
  ask({
    title: t(demo ? "server.demo-accounts.begintitle" : "server.demo-accounts.endtitle", { user }),
    text: t(demo ? "server.demo-accounts.begintext" : "server.demo-accounts.endtext"),
    submit: t(demo ? "server.demo-accounts.begin" : "server.demo-accounts.end"),
    run: async () => {
      await whm("panelkeel_set_demo", { user, demo: demo ? 1 : 0 });
      say(t(demo ? "server.demo-accounts.begun" : "server.demo-accounts.ended", { user }));
      return list.reload;
    },
  });
}

show(list);
