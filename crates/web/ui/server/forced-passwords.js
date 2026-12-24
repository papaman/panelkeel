import { badge, button, el, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { area, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { choice } from "../shared/many.js";

const view = memory();

const list = area(async () => {
  const [accounts, forced] = await Promise.all([whm("listaccts", { want: "user,domain" }), whm("panelkeel_must_change_password")]);
  const all = accounts.data.acct;
  const must = new Set(forced.data.users);
  const chosen = choice(all.map((a) => a.user));
  const set = (on) => async () => {
    try {
      const users = chosen.names();
      await whm("forcepasswordchange", { users_json: JSON.stringify(Object.fromEntries(users.map((u) => [u, on]))) });
      say(t(on ? "server.forced-passwords.asked" : "server.forced-passwords.lifted", { users: users.join(", ") }));
    } catch (error) {
      return say(error.message, "bad");
    }
    await list.reload();
  };
  return [
    chosen.tools,
    table({
      name: t("server.accounts.name"),
      rows: all,
      empty: t("server.accounts.none"),
      find: t("server.accounts.find"),
      columns: [
        { name: t("server.accounts.domain"), value: (a) => a.domain, show: (a) => chosen.box(a.user, a.domain) },
        { name: t("server.accounts.user"), value: (a) => a.user },
        {
          name: t("kit.password"),
          value: (a) => t(must.has(a.user) ? "server.forced-passwords.must" : "server.forced-passwords.stays"),
          show: (a) => (must.has(a.user) ? badge("warn", t("server.forced-passwords.must")) : t("server.forced-passwords.stays")),
        },
      ],
    }, view),
    el("div", { class: "row" }, button(t("server.forced-passwords.ask"), set(1), { kind: "main" }), button(t("server.forced-passwords.lift"), set(0))),
  ];
});

show(list);
